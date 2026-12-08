# systemd-override-audit

Find every place a systemd unit has drifted from what its package shipped — masked units, full unit-file overrides in `/etc`, and drop-in `*.conf` snippets — and flag the drop-ins that quietly weaken a service.

![How systemd_override_audit.rb works](img/systemd-override-audit.png)

## Why

`systemctl edit nginx` is one of the best features of systemd, and one of the easiest ways to lose track of a server. Six months later nobody remembers that a drop-in reset `ExecStart=` to a debug binary, that someone set `NoNewPrivileges=no` "just to test", or that `/etc/systemd/system/postgresql.service` is a full copy that silently ignores every package update. `systemd-delta` lists the files, but it doesn't tell you which of them matter. This script does: it grades every change as `info`, `warn` or `crit` and exits non-zero so you can gate a CI job, a cron mail or an Ansible run on it.

## Prerequisites

- Ruby 3.1+ (stdlib only: `optparse`, `json`)
- Linux with systemd (or any directory tree via `--root` — a mounted image, a container rootfs, a backup)
- Read access to `/etc/systemd/system` and `/usr/lib/systemd/system` — no root needed on most distros

## Usage

```bash
ruby systemd_override_audit.rb                  # audit the running system
ruby systemd_override_audit.rb --root /mnt/img  # audit an offline image or rootfs
ruby systemd_override_audit.rb --json           # machine-readable
ruby systemd_override_audit.rb --fail-on warn   # exit 1 on warn or worse (default: crit)
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` usage error.

## How it works

1. **Two layers.** systemd searches admin directories (`/etc/systemd/system`, `/run/systemd/system`) before vendor directories (`/usr/local/lib`, `/usr/lib`, `/lib`). The script indexes every vendor unit by filename, first match wins — the same rule systemd uses.
2. **Masked units.** Any symlink in an admin dir pointing to `/dev/null` is a masked unit: it cannot be started, even manually. Reported as `warn`, because a masked unit is often a forgotten troubleshooting step.
3. **Full overrides.** A regular file in `/etc/systemd/system` with the same name as a vendor unit replaces it entirely. Package updates to that unit are ignored from then on — a classic source of "why didn't the security fix apply?".
4. **Drop-ins.** Every `<unit>.d/*.conf` is parsed into `key=value` pairs. Each drop-in is reported as `info` (so you have a full inventory), or `warn` if it targets a unit that doesn't exist (an orphan left behind after an uninstall).
5. **Risky directives.** A small `RISKY` table maps directive names to checks. An empty `ExecStart=` (the documented way to *replace* the command) is `crit` and the report shows the new command; `User=root`, `NoNewPrivileges=no`, `ProtectSystem=no`, `Restart=no` and secret-looking `Environment=` values are `warn`. Secret values are masked as `****` in the output — the script never echoes them.
6. **Output.** Findings are sorted by severity, printed as a table or JSON, and the exit code reflects `--fail-on`.

## Example output

Run against a test fixture tree (`--root /tmp/fx`):

```text
SEV   KIND      UNIT               DETAIL
CRIT  risky     sshd.service       ExecStart= -> ExecStart replaced - service now runs a different command (new: /usr/local/bin/sshd-debug -d)
                 /etc/systemd/system/sshd.service.d/override.conf
WARN  masked    cups.service       symlinked to /dev/null - unit cannot be started
                 /etc/systemd/system/cups.service
WARN  drop-in   ghost.service      drop-in for a unit that does not exist (orphan)
                 /etc/systemd/system/ghost.service.d/nice.conf
WARN  risky     nginx.service      NoNewPrivileges=no -> privilege escalation re-enabled
                 /etc/systemd/system/nginx.service.d/limits.conf
WARN  override  postgresql.service shadows /usr/lib/systemd/system/postgresql.service - vendor updates ignored
                 /etc/systemd/system/postgresql.service
WARN  risky     redis.service      Environment=REDIS_PASSWORD=**** -> secret-looking value in Environment=
                 /etc/systemd/system/redis.service.d/env.conf
WARN  risky     redis.service      Restart=no -> automatic restart turned off
                 /etc/systemd/system/redis.service.d/env.conf
WARN  risky     sshd.service       User=root -> service forced to run as root
                 /etc/systemd/system/sshd.service.d/override.conf
INFO  drop-in   nginx.service      sets LimitNOFILE, NoNewPrivileges
                 /etc/systemd/system/nginx.service.d/limits.conf
INFO  drop-in   redis.service      sets Environment, Restart
                 /etc/systemd/system/redis.service.d/env.conf
INFO  drop-in   sshd.service       sets ExecStart, User
                 /etc/systemd/system/sshd.service.d/override.conf

11 findings: 1 crit, 7 warn, 3 info
```

Exit code was `1` (a `crit` finding); with `--fail-on warn` it is also `1`. On a clean host it prints `No masked units, overrides or drop-ins found.` and exits `0`.

## Troubleshooting

- **Nothing reported but `systemctl cat foo` shows a drop-in** — it may live in a vendor `.d` directory (`/usr/lib/systemd/system/foo.service.d/`), which is the package's own drop-in and deliberately not audited. Add that path to `ADMIN_DIRS` if you want it covered.
- **User units** (`~/.config/systemd/user`) aren't scanned. Point `--root` at a tree containing them, or add the path to `ADMIN_DIRS`.
- **`Permission denied` warnings** — some hardened distros make `/etc/systemd/system/*.d` root-only. Run with `sudo`, the script is read-only.
- **Template units** (`getty@.service.d/`) are matched by their literal name, so a drop-in for `getty@tty1.service` will show as an orphan if only `getty@.service` exists. Treat those as informational.
- **False positive on `Environment=`** — the secret check is a simple regex on variable names containing PASS/SECRET/TOKEN/KEY. Move real secrets to `LoadCredential=` or an `EnvironmentFile=` with `0600` permissions anyway.

## Extending

- Add rules to the `RISKY` hash — e.g. `PrivateNetwork=no`, `MemoryMax=infinity`, `LimitCORE=infinity`.
- Store a baseline JSON per host role and diff against it, so only *new* drop-ins alert.
- Run it fleet-wide over SSH (see `ssh-fleet-runner` in this repo) and aggregate the JSON.
- Pair with `unit-hardening-audit` to score the *effective* unit after overrides with `systemd-analyze security`.

## References

- [systemd.unit(5) — unit file load path and drop-ins](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)
- [systemd-delta(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-delta.html)
- [systemd.exec(5) — User=, NoNewPrivileges=, ProtectSystem=](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [Ruby OptionParser docs](https://docs.ruby-lang.org/en/master/OptionParser.html)
