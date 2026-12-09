# bits-job-audit

Hunt for abused **BITS** (Background Intelligent Transfer Service) jobs on Windows —
MITRE ATT&CK [T1197](https://attack.mitre.org/techniques/T1197/). Parses
`bitsadmin /list /allusers /verbose`, risk-scores every job, and exits non-zero when
something looks like persistence or exfiltration.

![Architecture](img/bits-job-audit-flow.png)

## Why

BITS is how Windows Update downloads in the background. Attackers like it because a
BITS job:

- survives reboots and runs as the user who owns it,
- can linger for up to 90 days by default, quietly retrying,
- can carry a **notification command line** that BITS itself launches when the transfer
  finishes — persistence that never touches Run keys, services or scheduled tasks,
- blends in with legitimate Microsoft traffic.

Most autorun/persistence sweeps don't look here at all.

## Prerequisites

| | |
|---|---|
| Ruby | 2.7+ (RubyInstaller on Windows; tested on 3.3.6) |
| Gems | none (`open3`, `json`, `uri`, `time`, `optparse`) |
| OS | Windows 7 / Server 2008 R2 or later for live collection |
| Privileges | **elevated** prompt — `/allusers` needs admin |

`bitsadmin.exe` is deprecated in favour of the PowerShell BITS cmdlets but still ships
in current Windows releases, and its `/verbose` output is the only built-in view that
shows the notification command line next to every job.

## Usage

```powershell
ruby bits_job_audit.rb                          # live, elevated
ruby bits_job_audit.rb --allow corp-cdn.example.com --allow sccm.corp.example
ruby bits_job_audit.rb --stuck-days 14 --json
bitsadmin /list /allusers /verbose > bits.txt ; ruby bits_job_audit.rb --input bits.txt
ruby bits_job_audit.rb --self-test              # anywhere, no Windows needed
```

| Severity | Rule |
|---|---|
| CRIT | job has a notification command line |
| HIGH | executable/script (`.exe .dll .ps1 .bat .vbs .js .hta .msi …`) dropped into AppData, Temp, ProgramData, Users\Public or Downloads from a non-allow-listed host |
| HIGH | `UPLOAD` job to a non-allow-listed host (possible exfiltration) |
| MED | download from a non-allow-listed host; raw IP in URL; executable over plain `http` |
| LOW | job stuck in `ERROR` / `SUSPENDED` / `TRANSIENT_ERROR` longer than `--stuck-days` |

Exit codes: `0` clean, `1` MED/LOW only, `2` HIGH/CRIT, `3` error.

The allow-list is a **suffix match on the URL host**, so
`msedge.b.tlu.dl.delivery.mp.microsoft.com` matches `delivery.mp.microsoft.com`, but
`delivery.mp.microsoft.com.evil.example` does not.

## How it works

1. **Collect** — `Open3.capture3("bitsadmin", "/list", "/allusers", "/verbose")`.
2. **Parse** — each job starts with `GUID: {…} DISPLAY: '…'`. Lines like
   `CREATION TIME: 12/8/2026 2:14:05 AM MODIFICATION TIME: …` hold several pairs, so the
   parser splits on the *known* key names instead of a generic `WORD:` pattern (a generic
   pattern breaks on the `AM`/`PM` in timestamps). File lines under `JOB FILES:` become
   `remote -> local` pairs; `NOTIFICATION COMMAND LINE: none` is ignored.
3. **Audit** — the rules above, sorted CRIT → LOW.
4. **Report** — a job table plus findings, or `--json`.

## Example output (`--self-test`)

```
  PASS parses 3 jobs
  ...
  PASS exit code 0 when clean
14/14 self-test checks passed

BITS JOB AUDIT - 3 job(s), 6 finding(s)

[CRIT] Font Cache Refresh (CORP\jdoe)
       notification command line set: 'C:\Users\jdoe\AppData\Local\Temp\fontcache.exe' NULL
[HIGH] sync (CORP\svc_backup)
       UPLOAD of C:\ProgramData\backup\hr_export.zip to untrusted host files.paste-drop.example
[HIGH] Font Cache Refresh (CORP\jdoe)
       executable payload fontcache.exe from 198.51.100.23 dropped into user-writable path ...
[MED ] Font Cache Refresh (CORP\jdoe)
       raw IP address in URL http://198.51.100.23/f/svc.exe
[MED ] Font Cache Refresh (CORP\jdoe)
       plain-http transfer of executable http://198.51.100.23/f/svc.exe
[LOW ] sync (CORP\svc_backup)
       stuck in TRANSIENT_ERROR for 19 days (BITS default job inactivity timeout is 90 days)
```

## Testing — what was and wasn't verified

This was written and tested on Linux, where `bitsadmin.exe` doesn't exist. The parser and
every rule were verified with the built-in `--self-test`, which feeds a fixture modelled on
real `bitsadmin /verbose` output (one benign Edge Update job, one notify-command dropper,
one stuck upload) through the same `parse` → `audit` → `exit_code` path used live. That
proves the logic; it does **not** prove that every Windows build/locale formats the output
identically. Before relying on it, run it once on a real host and compare against
`bitsadmin /list /allusers /verbose`. Non-English Windows localises the field names — the
parser expects English.

## Troubleshooting

- **`Unable to complete the operation` / access denied** — run from an elevated prompt.
- **0 jobs on a busy machine** — without `/allusers` (or without elevation) you only see your own jobs.
- **Lots of MED findings from your patch tool** — add its hosts with `--allow`.
- **Timestamps not parsed** — non-US date formats; the LOW "stuck" rule is skipped for those jobs rather than guessing.

## Extending

- Add a `--cancel GUID` action (`bitsadmin /cancel`) behind a confirmation flag.
- Cross-check with the `Microsoft-Windows-Bits-Client/Operational` event log (event IDs 3, 59, 60) for jobs that already finished and were cleaned up.
- Collect via PowerShell `Get-BitsTransfer -AllUsers | ConvertTo-Json` as an alternate source.
- Run across a fleet with WinRM and aggregate the JSON.

## References

- [MITRE ATT&CK T1197 — BITS Jobs](https://attack.mitre.org/techniques/T1197/)
- [bitsadmin command reference (Microsoft Learn)](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bitsadmin)
- [Background Intelligent Transfer Service (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/bits/background-intelligent-transfer-service-portal)
- Tutorial write-up: [tha-shed.com](https://tha-shed.com)
