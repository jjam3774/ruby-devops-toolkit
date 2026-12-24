# win-crashdump-audit

**Audit Windows Crash Dump Settings Before the Next Blue Screen (CrashControl Report)**

`win_crashdump_audit.rb` | Platform: Windows | Ruby 2.7+ | stdlib only

A server blue-screens at 3 a.m. and reboots. In the morning you go looking for the memory dump and there isn't one, because someone removed the page file two years ago to reclaim disk. This Ruby script checks that a Windows machine can write a dump, and lists the ones already on disk.

![Flow diagram: two reg query calls and the file system feed a parser, settings checks and dump checks, which produce a report and an exit code](img/win-crashdump-flow.png)

## The problem

When Windows hits a bug check it tries to save the contents of memory so the cause can be found later. Whether that works is decided by a handful of registry values under `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl`, set long before the crash. `CrashDumpEnabled` picks the dump type: 0 is none, 1 complete, 2 kernel, 3 small, 7 automatic. `AutoReboot` decides whether the box comes back by itself. `DumpFile` and `MinidumpDir` say where the result lands.

There is a second, less obvious dependency. During a crash Windows cannot trust the file system, so it writes the dump into the **page file** and copies it to `MEMORY.DMP` on the next boot. No page file on the boot volume and no `DedicatedDumpFile` means no dump, whatever `CrashDumpEnabled` says. Removing the page file from a server with plenty of RAM is a common tidy-up, and it quietly disables crash dumps.

None of this is visible until the day you need it. The script reads both registry keys with the built-in `reg query` command, applies a small set of rules, and also inventories the dump files that already exist, since a three-day-old minidump nobody noticed is useful news too.

## Prerequisites

- **Ruby 2.7 or newer** for Windows (RubyInstaller works). Standard library only: `json`, `open3`, `optparse`. No `win32ole`, no gems.
- **Windows 10/11 or Server 2016 and later.** `reg.exe` ships with all of them.
- **Reading the registry needs no elevation.** Listing `C:\Windows\Minidump` usually does, so run from an elevated prompt or as SYSTEM in a scheduled task to get the full inventory.

## Usage

```bat
ruby win_crashdump_audit.rb
ruby win_crashdump_audit.rb --expect kernel,automatic --recent-days 14
ruby win_crashdump_audit.rb --max-dump-gb 10 --json

rem scheduled task, daily at 06:00 as SYSTEM
schtasks /Create /TN "CrashDumpAudit" /SC DAILY /ST 06:00 /RU SYSTEM ^
  /TR "ruby C:\Tools\win_crashdump_audit.rb --json > C:\Logs\crashdump.json"
```

Exit codes: `0` OK, `1` WARNING, `2` CRITICAL, `3` could not read the data source.

## How it works

### Step 1: isolate the one Windows-only call

`RegReader#query` runs `reg query <key>` through `Open3.capture3`, which returns standard output, standard error and the exit status as three values. Passing the command as separate arguments avoids the shell, so the spaces in `Session Manager\Memory Management` need no quoting. A non-zero exit raises with reg's own error text.

Everything else in the file is plain string and file handling. That boundary is deliberate: it is what lets the rest be tested on any OS.

### Step 2: parse reg query output

Value lines are indented four spaces and use four spaces between name, type and data, for example `    AutoReboot    REG_DWORD    0x1`. Value names may contain single spaces, so `parse_reg` matches on the four-space separators with one regular expression instead of calling `split`. Header lines and subkey names do not match and are skipped.

A `case` on the type converts the data: `REG_DWORD` goes through `String#hex`, and `REG_MULTI_SZ`, which reg prints with a literal `\0` between entries, is split into an array. Note the single quotes in `split('\0')`: in Ruby that is a backslash followed by a zero, exactly what reg prints, not a NUL byte.

### Step 3: check the settings

`check_settings` looks up the dump type in `DUMP_TYPES` and builds findings. Type `none` is CRITICAL. A type outside `--expect` is a WARNING, which lets you enforce, say, kernel dumps only on hosts where a complete dump would not fit on disk.

Then the page file rule: if dumps are enabled but `PagingFiles` is empty and `DedicatedDumpFile` is unset, that is CRITICAL. `Array(memory['PagingFiles'])` turns a missing value into an empty array so the check reads the same either way. `AutoReboot=0`, `LogEvent=0` and `Overwrite=0` each add a WARNING with the consequence spelled out.

### Step 4: find the dump files

`DumpFile` and `MinidumpDir` are stored as `REG_EXPAND_SZ`, typically `%SystemRoot%\MEMORY.DMP`. `expand` substitutes variables from the environment hash, upper-casing names first because Windows treats them case-insensitively. An unknown variable is left as it was.

`Dir.glob` wants forward slashes even on Windows, so paths go through `tr('\\', '/')` first. Each file found is recorded with its size, modification time and age in days, newest first.

### Step 5: judge the dumps

`check_dumps` raises a WARNING if any dump is newer than `--recent-days`, because that means the machine crashed recently and someone should look. It raises another if all dumps together exceed `--max-dump-gb`, since complete dumps on big-memory servers eat system-drive space quickly.

### Step 6: one pure function ties it together

`audit(reader:, env:, opts:, now:)` receives everything it depends on. In production those are a real `RegReader`, `ENV.to_h` and `Time.now`. In tests they are a fake reader returning canned text, a hash pointing `SystemRoot` at a temp directory, and a fixed time. `run` is a thin wrapper that prints text or JSON and returns 0, 1, 2, or 3 if the registry could not be read.

## Example output

**This output comes from a stub harness on Linux, not from a Windows machine.** `reg.exe` does not exist in the test sandbox, so the harness feeds `reg query`-format text and a fake `%SystemRoot%` directory into the real `audit` and `render` code. The parsing, rules and report are exercised for real (its 7 unit tests pass); the `Open3` call to `reg.exe` and the exact text your Windows build prints are not. Run it once on a real host and compare before trusting it fleet-wide.

```text
### stub scenario: WEB01  (healthy: automatic dump, system-managed page file)
crash dump audit - WEB01
  dump type              automatic
  DumpFile               %SystemRoot%\MEMORY.DMP
  MinidumpDir            %SystemRoot%\Minidump
  AutoReboot             1
  LogEvent               1
  Overwrite              1
  AlwaysKeepMemoryDump   0
  DedicatedDumpFile      (not set)
  PagingFiles            ?:\pagefile.sys
dump files on disk: 0
STATUS: OK
(exit 0)

### stub scenario: SQL02  (two bug checks on disk, one 3 days old)
crash dump audit - SQL02
  dump type              automatic
  DumpFile               %SystemRoot%\MEMORY.DMP
  MinidumpDir            %SystemRoot%\Minidump
  AutoReboot             1
  LogEvent               1
  Overwrite              1
  AlwaysKeepMemoryDump   0
  DedicatedDumpFile      (not set)
  PagingFiles            c:\pagefile.sys 0 0
dump files on disk: 3
  2026-12-21 09:36    1.4 MiB     3d  Windows/MEMORY.DMP
  2026-12-21 09:36    402 KiB     3d  Windows/Minidump/122126-8765-01.dmp
  2026-11-08 02:24    379 KiB    46d  Windows/Minidump/110826-9281-01.dmp
[WARNING] 2 crash dump(s) written in the last 30 days - newest 2026-12-21 09:36 UTC
STATUS: WARNING
(exit 1)

### stub scenario: APP07  (page file removed "to save disk", auto-reboot off)
crash dump audit - APP07
  dump type              kernel
  DumpFile               %SystemRoot%\MEMORY.DMP
  MinidumpDir            %SystemRoot%\Minidump
  AutoReboot             0
  LogEvent               1
  Overwrite              1
  AlwaysKeepMemoryDump   0
  DedicatedDumpFile      (not set)
  PagingFiles            (none)
dump files on disk: 0
[CRITICAL] no page file and no DedicatedDumpFile: the dump has nowhere to be staged
[WARNING] AutoReboot=0: the server will sit on the blue screen until someone visits
STATUS: CRITICAL
(exit 2)

### stub scenario: KIOSK3 (dumps disabled outright)
crash dump audit - KIOSK3
  dump type              none
  DumpFile               %SystemRoot%\MEMORY.DMP
  MinidumpDir            %SystemRoot%\Minidump
  AutoReboot             1
  LogEvent               1
  Overwrite              1
  AlwaysKeepMemoryDump   0
  DedicatedDumpFile      (not set)
  PagingFiles            ?:\pagefile.sys
dump files on disk: 0
[CRITICAL] CrashDumpEnabled=0: no memory dump will be written on a bug check
STATUS: CRITICAL
(exit 2)
```

## Troubleshooting

- **Honest caveat first:** the script's logic was verified with a stub harness on Linux. The live `reg query` call was not executed. If `parse_reg` returns an empty hash on your system, run `reg query "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl"` by hand and compare the spacing with the regular expression.
- **`No such file or directory - reg`.** You are not on Windows, or `C:\Windows\System32` is missing from PATH in the task's environment.
- **Dump inventory is empty but you know dumps exist.** The Minidump folder is readable by administrators only. Run elevated. Also check that `SystemRoot` is set in the environment; scheduled tasks with a stripped environment may lack it.
- **`PagingFiles` shows `?:\pagefile.sys`.** That is the system-managed setting and counts as present. The script checks that a page file is configured, not that it is large enough for a complete dump.
- **Active memory dump shows as `complete`.** Windows stores it as `CrashDumpEnabled=1` plus `FilterPages=1`. The script reports the base type only.
- **32-bit Ruby on 64-bit Windows.** File system redirection does not affect `C:\Windows\MEMORY.DMP`, and these registry keys are not redirected, but use 64-bit Ruby to avoid surprises.

## Extending

- Compare page file size with installed RAM and warn when a complete dump cannot fit.
- Take a list of host names and run `reg query \\HOST\HKLM\...` against each, producing one fleet table.
- Add `--fix` that prints the `reg add` commands needed to reach policy, for review before anyone runs them.
- Pull the matching bug check event (source BugCheck, ID 1001) from the System log and attach the stop code to each dump.
- Archive dumps older than N days to a share, then report the space reclaimed.

## References

- [Microsoft Learn: Memory dump file options](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/memory-dump-file-options)
- [Microsoft Learn: reg query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-query)
- [Ruby docs: Open3](https://docs.ruby-lang.org/en/master/Open3.html)

## License

MIT, see the repository root.
