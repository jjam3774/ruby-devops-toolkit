# win-boot-perf-report

**Parses Diagnostics-Performance events 100-103 via Get-WinEvent to report boot times and rank the apps, drivers and services degrading them.**

"My laptop takes forever to start" is a ticket nobody can reproduce. Windows already records every boot's timing and names the services, drivers and apps that dragged it out. This Ruby script reads that log and ranks the offenders.

Platform: **Windows** · Language: Ruby (standard library only)

Full tutorial: [Ruby for DevOps: Find What Is Slowing Windows Boots (Diagnostics-Performance Event Report)](https://tha-shed.com/?p=29367)

![Diagram: the Diagnostics-Performance event log is read with Get-WinEvent ToXml, parsed with REXML into boot timings and ranked offenders](img/win-boot-perf-flow.png)

## The problem

Since Windows 7, the **Microsoft-Windows-Diagnostics-Performance/Operational** event log has recorded an Event ID 100 for each boot (total time, main-path time to the desktop, post-boot settling time, whether Windows judged it a degradation), plus Events 101, 102 and 103 naming the specific application, driver or service that slowed it.

Hardly anyone looks at it, because Event Viewer shows one event at a time and the useful fields are buried in XML. This script pulls the events with PowerShell, parses them in Ruby, and prints a boot history with a ranked list of offenders: the first thing to check when a fleet's boot times creep up after an agent rollout.

## Prerequisites

- Ruby 3.x for Windows ([RubyInstaller](https://rubyinstaller.org/)); tested logic on Ruby 3.3.6. Standard library only (`rexml` ships as a bundled gem with Ruby 3.x)
- Windows 10/11 or Windows Server 2016+ with Windows PowerShell 5.1 (`powershell.exe`)
- An **elevated** (Run as Administrator) prompt: the Diagnostics-Performance log is not readable by standard users
- Optional: `--xml-file` lets you analyse a dump from any machine on Linux or macOS

## Usage

```bash
ruby win_boot_perf_report.rb --help
ruby win_boot_perf_report.rb
ruby win_boot_perf_report.rb --max-events 500 --boots 10
ruby win_boot_perf_report.rb --warn-sec 60 --json
ruby win_boot_perf_report.rb --xml-file events.xml   # offline / testing
```

Exit codes: `0` OK, `1` WARN, `2` CRIT, `3` error.

## How it works

- **Ask PowerShell for raw XML.** `Get-WinEvent ... | ForEach-Object { $_.ToXml() }` returns each event exactly as stored, so Ruby doesn't have to scrape PowerShell's formatted table output.
- **Parse with REXML (stdlib).** The events are wrapped in a single `<Events>` root, stray `<?xml?>` declarations and a UTF-8 BOM are stripped, and every `EventData/Data[@Name]` becomes a hash key.
- **Boots vs. offenders.** ID 100 becomes a boot row (main-path, post-boot, total, startup-app count, degraded and after-update flags). IDs 101/102/103 are grouped by component `Name`, and their `DegradationTime` is summed across boots, so a service that adds 26 s to every boot outranks a one-off.
- **Honest testing.** Windows event APIs can't run on Linux, so the logic was verified with `--xml-file` against fixture events plus a mock harness that replaces `IO.popen`. See Troubleshooting.

### Step 1: Fetch events from PowerShell

`fetch_xml` runs `powershell.exe -NoProfile -NonInteractive -Command` with `Get-WinEvent -LogName 'Microsoft-Windows-Diagnostics-Performance/Operational' -MaxEvents N -ErrorAction Stop`. The argument array form of `IO.popen` avoids cmd.exe quoting surprises, and a non-zero exit raises a message that suggests an elevated prompt (the most common failure).

### Step 2: Parse the XML

Each `ToXml()` result is a full `<Event>` document, so `parse_events` removes the XML declarations, wraps everything in `<Events>` and walks `System/EventID`, `System/TimeCreated/@SystemTime` and `EventData/Data`. The output is a plain array of `{id:, time:, data:}` hashes that the rest of the script works on.

### Step 3: Build the boot history

`boots` keeps ID 100 events and pulls `MainPathBootTime` (power-on to usable desktop, the number users feel), `BootPostBootTime`, `BootTime`, `BootNumStartupApps`, `BootIsDegradation` and `BootIsRebootAfterInstall`. Boots more than 1.25x the median main-path time are flagged in the table.

### Step 4: Rank the offenders

`offenders` groups IDs 101 (app), 102 (driver) and 103 (service) by `Name`, counts hits, and sums `TotalTime` and `DegradationTime`. Sorting by summed degradation puts the repeat offender first. In the example, an endpoint agent service accounts for 80 s across three boots.

### Step 5: Status for automation

WARN if the latest main-path boot is over `--warn-sec` (90 s) or Windows flagged it as degraded; CRIT over `--crit-sec` (180 s); exit 3 on errors. `--json` emits the full structure for collection by your RMM or a scheduled task that ships it to a log pipeline.

## Example output

`$ ruby win_boot_perf_report.rb --xml-file sample_events.xml`

```text
BOOT (UTC)                MAIN      POST     TOTAL  APPS  FLAGS
2026-12-08 13:02         41.2s     28.0s     69.2s     9  
2026-12-10 12:58         43.9s     30.1s     74.0s     9  
2026-12-11 08:14         39.1s     26.4s     65.5s     9  
2026-12-12 16:30        118.4s     61.2s    179.6s    11  DEGRADED after-update +67% vs median
2026-12-15 07:55         44.0s     29.9s     73.9s    10  
2026-12-16 08:01         97.6s     52.1s    149.8s    12  DEGRADED +38% vs median
2026-12-17 07:58        102.3s     58.7s    161.1s    12  DEGRADED +44% vs median
2026-12-18 08:03         99.9s     55.3s    155.2s    12  DEGRADED +41% vs median

boots in log: 8   median main-path: 70.8s   worst: 118.4s   degraded: 4

top boot offenders (summed degradation time across all boots):
  KIND     NAME                          HITS    DEGRADED  FRIENDLY NAME
  service  VendorAgentSvc                   3       79.8s  Vendor Endpoint Agent
  app      OneDrive.exe                     3       12.0s  Microsoft OneDrive
  driver   nvlddmkm.sys                     1        9.8s  NVIDIA Windows Kernel Mode Driver
  app      Teams.exe                        1        2.1s  Microsoft Teams

STATUS: WARN (latest main-path boot 99.9s)
```

`$ ruby test_mock_harness.rb`

```text
  ok  builds a powershell.exe Get-WinEvent command
  ok  passes -MaxEvents and the right log name
  ok  parses all 16 events (tolerates stray <?xml?> decls)
  ok  finds 8 boots, sorted, with degraded/after-update flags
  ok  top offender is VendorAgentSvc with 3 hits / 79750 ms
  ok  median handles odd and even counts
  ok  non-zero PowerShell exit raises a helpful error
mock harness: all assertions passed
```

> Produced on Linux from fixture events shaped like real Event ID 100-103 records. The live Get-WinEvent path was exercised with a mock IO.popen, not on a real Windows host.

## Mock test harness (runs on Linux/macOS)

Save as `test_mock_harness.rb` next to the script, together with an XML dump saved as `sample_events.xml`, and run `ruby test_mock_harness.rb`. It replaces `IO.popen` so no PowerShell is needed:

```ruby
# Mock test harness for win_boot_perf_report.rb.
# Runs on Linux/macOS: replaces IO.popen so no PowerShell is needed, feeds the
# saved sample_events.xml through the real code path, and asserts on results.
require 'stringio'
require_relative 'win_boot_perf_report'

$captured = nil
$mock_ok = true
IO.define_singleton_method(:popen) do |argv, **_kw, &blk|
  $captured = argv
  $mock_ok ? `true` : `false` # sets $? to the exit status we want to simulate
  blk.call(StringIO.new($mock_ok ? File.read(File.join(__dir__, 'sample_events.xml')) : "Get-WinEvent : Attempted to perform an unauthorized operation.\n"))
end

def check(desc)
  raise "FAILED: #{desc}" unless yield
  puts "  ok  #{desc}"
end

xml = BootPerf.fetch_xml(50)
check('builds a powershell.exe Get-WinEvent command') { $captured[0] == 'powershell.exe' }
check('passes -MaxEvents and the right log name') { $captured.last.include?('-MaxEvents 50') && $captured.last.include?(LOG_NAME) }
ev = BootPerf.parse_events(xml)
check('parses all 16 events (tolerates stray <?xml?> decls)') { ev.size == 16 }
b = BootPerf.boots(ev)
check('finds 8 boots, sorted, with degraded/after-update flags') { b.size == 8 && b.last[:degraded] && b[3][:after_update] }
o = BootPerf.offenders(ev)
check('top offender is VendorAgentSvc with 3 hits / 79750 ms') { o.first[:name] == 'VendorAgentSvc' && o.first[:hits] == 3 && o.first[:degradation_ms] == 79_750 }
check('median handles odd and even counts') { BootPerf.median([1, 3, 2]) == 2 && BootPerf.median([1, 2, 3, 4]) == 2.5 }
$mock_ok = false
begin
  BootPerf.fetch_xml(5)
  check('non-zero PowerShell exit raises') { false }
rescue RuntimeError => e
  check('non-zero PowerShell exit raises a helpful error') { e.message.include?('elevated') }
end
puts 'mock harness: all assertions passed'
```

## Capturing a dump for offline analysis

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Diagnostics-Performance/Operational' |
  ForEach-Object { $_.ToXml() } | Out-File -Encoding utf8 events.xml
ruby win_boot_perf_report.rb --xml-file events.xml
```

## Troubleshooting

- **Honest note on testing:** this script was built and tested on Linux. The parsing, aggregation and status logic were verified against fixture XML and a mock harness (included in the README) that stubs `IO.popen`; the `powershell.exe` call itself was not run on a live Windows machine. Run it once by hand on a test box before rolling it out fleet-wide.
- **`Get-WinEvent failed (run from an elevated prompt?)`.** Open PowerShell or cmd with *Run as Administrator*. Under a scheduled task, run it as SYSTEM or tick "Run with highest privileges".
- **`no Event ID 100 (boot) records found`.** The log may be disabled (check Event Viewer > Applications and Services Logs > Microsoft > Windows > Diagnostics-Performance), or Fast Startup is on, which turns most shutdowns into hibernation so no full boot is recorded. Try `--max-events 1000` too.
- **Times look huge on VMs or first boots after an update.** Post-update boots (flagged `after-update`) legitimately run long. Judge the trend over several normal boots.

## Extending

- Run it against remote machines with `Get-WinEvent -ComputerName` (or `Invoke-Command`) and build a fleet-wide offender league table.
- Include IDs 200-203 (shutdown performance) for slow-shutdown tickets.
- Compare offenders before and after a software rollout date to prove (or clear) the new agent.
- Write the JSON to a share or HTTP endpoint from a weekly scheduled task.

## References

- [Microsoft Learn: Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [Microsoft Learn: EventRecord.ToXml](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventrecord.toxml)
- [Ruby REXML](https://ruby.github.io/rexml/)
- [RubyInstaller for Windows](https://rubyinstaller.org/)

## License

MIT, see the repository [LICENSE](../LICENSE).
