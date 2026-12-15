# linux-capabilities-audit

`setcap cap_sys_admin+ep` gives a binary most of root without an *s* bit anywhere in `ls -l`. This Ruby auditor finds file capabilities and capability-holding non-root processes, rates them, and catches drift against a baseline.

![linux_caps_audit.rb workflow](img/caps-audit-flow.png)

> Tutorial: Ruby for DevOps: Audit Linux File and Process Capabilities (the Root Powers a SUID Sweep Misses) on [tha-shed.com](https://tha-shed.com/)

## Why

Most hardening checklists include a SUID/SGID sweep: `find / -perm -4000`. It finds the classic way of handing a program root powers. Linux capabilities are the quieter way. Since kernel 2.6.24 root's powers have been split into about 40 named capabilities, and any one of them can be attached to a file with `setcap`. A binary with `cap_setuid+ep` can become root; one with `cap_dac_read_search+ep` can read `/etc/shadow`; one with `cap_sys_admin+ep` can do most of what root can. None of them has an `s` bit, so a SUID sweep will not see them.

Processes can hold capabilities too. systemd's `AmbientCapabilities=`, container runtimes and file caps can all leave a non-root process with powers that nobody wrote down.

`linux_caps_audit.rb` covers both. It runs `getcap -r` over the filesystem, reads every `/proc/<pid>/status`, decodes the hex bitmasks into names, rates each finding, and compares file caps against a baseline you saved earlier. This complements `perm-audit` in this repo, which handles SUID/SGID and world-writable files.

## Prerequisites

- **Ruby 2.7+** (tested on 3.3.6). Stdlib only: `optparse`, `json`, `open3`.
- **Linux** with the `getcap` binary: `apt install libcap2-bin` (Debian/Ubuntu) or `dnf install libcap` (RHEL/Fedora).
- **root** for a complete scan. As a normal user `getcap` skips unreadable directories and `/proc/<pid>/status` is still readable for all processes.

## Usage

```bash
sudo ruby linux_caps_audit.rb                        # all filesystems (skips /proc /sys /dev /run) + processes
sudo ruby linux_caps_audit.rb /usr /opt /srv         # limit the file scan
ruby linux_caps_audit.rb --no-procs /opt/app         # files only
sudo ruby linux_caps_audit.rb --save-baseline /etc/caps.baseline /usr /opt
sudo ruby linux_caps_audit.rb --baseline /etc/caps.baseline /usr /opt   # NEW / CHANGED / REMOVED
sudo ruby linux_caps_audit.rb --json > caps.json
```

## How it works

### 1. Two getcap formats

libcap changed its output around version 2.40. Older systems print `/usr/bin/ping = cap_net_raw+ep`; newer ones print `/usr/bin/ping cap_net_raw=ep`. `split_getcap_line` handles both: if the line contains ` = ` it splits there, otherwise a regex takes everything before the first ` cap_` or ` =` as the path. That keeps paths with spaces intact.

### 2. Parsing the capability text

`parse_caps_text` handles the full syntax: comma lists (`cap_a,cap_b=ep`), several clauses (`cap_a=ep cap_b+i`), removals (`cap_b-ep`), and the bare `=ep`, which means every capability. Only capabilities with the effective (`e`) or permitted (`p`) flag count. Inheritable-only (`=i`) grants nothing on its own, so it is not reported.

### 3. Rating and the allowlist

`HIGH` covers capabilities that are a short step from full root: `cap_sys_admin`, `cap_sys_module`, `cap_sys_ptrace`, `cap_setuid`, `cap_setgid`, `cap_dac_override`, `cap_dac_read_search`, `cap_setfcap`, `cap_bpf` and others. `MEDIUM` covers powerful but narrower ones such as `cap_net_raw`, `cap_net_admin` and `cap_sys_nice`. The allowlist matches by path suffix and capability set: `ping` with `cap_net_raw` is expected, but `ping` with `cap_net_raw` and `cap_sys_admin` is not, because `(caps - allowed).empty?` must be true.

### 4. Decoding process bitmasks

`/proc/<pid>/status` holds `CapEff: 000001ffffffffff` and similar hex strings. `decode_mask` converts the hex to an Integer and uses `Integer#[]` to test each bit; bit *n* is capability number *n* from the kernel header. Root processes are skipped because root holding capabilities is normal. A non-root process with effective capabilities is reported with its uid, any ambient capabilities, and whether `NoNewPrivs` is off. A process that exits mid-scan is skipped.

### 5. Baselines catch the change

`--save-baseline` writes `path<TAB>caps` lines. `--baseline` compares the current scan: a new file with capabilities or a changed set is HIGH, and a removed entry is MEDIUM (it might be an upgrade, or someone covering tracks). The exit code is 2 for any HIGH, 1 for MEDIUM only and 0 when clean, so it can gate a CI image build or a nightly cron job.

## Example output

Real run in the Linux test sandbox (Ruby 3.3.6, libcap getcap). Three test binaries got capabilities, a baseline was saved, then one binary's caps were changed and a new one was added. A `sleep` was started as uid 65534 with ambient `net_bind_service,net_raw` via `setpriv`. Then the Minitest suite.

```text
$ # out_demo.txt
linux_caps_audit: 5 file(s) carry capabilities, 6 finding(s)
  HIGH   drift   /tmp/capdemo/helper
         caps: cap_sys_ptrace
         note: NEW capability not in baseline
  HIGH   drift   /tmp/capdemo/net-probe
         caps: cap_setuid,cap_sys_admin
         note: CHANGED (was cap_net_admin,cap_net_raw)
  HIGH   file    /tmp/capdemo/backup-agent
         caps: cap_dac_read_search
  HIGH   file    /tmp/capdemo/helper
         caps: cap_sys_ptrace
  HIGH   file    /tmp/capdemo/net-probe
         caps: cap_setuid,cap_sys_admin
  MEDIUM process 25829/sleep
         caps: cap_net_bind_service,cap_net_raw
         note: uid=65534 ambient=cap_net_bind_service,cap_net_raw no_new_privs=0

$ # out_tests.txt
TestCapsAudit#test_baseline_drift = 0.00 s = .
TestCapsAudit#test_decode_mask = 0.00 s = .
TestCapsAudit#test_parse_caps_text = 0.00 s = .
TestCapsAudit#test_allowlist_does_not_cover_extra_caps = 0.00 s = .
TestCapsAudit#test_scan_with_fake_runner_rates_and_allowlists = 0.00 s = .
TestCapsAudit#test_proc_findings_skip_root_flag_nonroot = 0.00 s = .
TestCapsAudit#test_both_getcap_formats = 0.00 s = .
7 runs, 27 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **`getcap` not found (exit 3).** Install `libcap2-bin` (Debian/Ubuntu) or `libcap` (RHEL/Fedora/Alpine `libcap-utils`).
- **Scan is slow on big servers.** `getcap -r /` reads extended attributes on every file. Pass only the directories that hold executables (`/usr /opt /srv /home`) or exclude NFS mounts.
- **Nothing found inside a container image.** Some image builders and `docker cp` drop extended attributes. Scan the running container, or check that your build keeps `security.capability` xattrs.
- **A finding you expect.** Add it to `DEFAULT_ALLOW` (path suffix plus the exact allowed capabilities), or record it in the baseline so only changes are reported.
- **Process findings for container workloads.** Runtimes such as Docker grant a default set (`chown`, `net_bind_service`, `setuid`, ...) to the container's root, which may map to a non-root uid on the host with user namespaces. Review those against your runtime's `--cap-drop` settings rather than suppressing them.

## Extending

- Read `CapBnd` too and report containers or services whose bounding set was never reduced.
- Map process findings to systemd units through `/proc/<pid>/cgroup` (see `restart-needed-check` in this repo) and suggest `CapabilityBoundingSet=` lines.
- Run it in CI against a built image and fail the pipeline on any HIGH capability that is not in a reviewed allowlist.
- Combine with `perm-audit` output into one privileged-binaries report.

## References

- [capabilities(7) man page](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [getcap(8) man page](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [Ruby docs: Open3](https://docs.ruby-lang.org/en/3.3/Open3.html)

## License

MIT, see the repository [LICENSE](../LICENSE).
