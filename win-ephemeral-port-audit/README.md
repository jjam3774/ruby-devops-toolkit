# win-ephemeral-port-audit

When a busy Windows server runs out of dynamic ports, outbound connections fail with error 10055 and event 4231 while CPU and memory look fine. This Ruby audit takes one PowerShell snapshot, measures how much of the port range is used, and shows which process and which remote endpoint are using it.

![diagram](img/ephemeral-port-flow.png)

> Tutorial: Ruby for DevOps: Catch Windows Ephemeral Port Exhaustion (TIME_WAIT, CLOSE_WAIT and BOUND Leaks) — on [tha-shed.com](https://tha-shed.com/)

## Why

Every outbound TCP connection a Windows host opens takes a local port from the **dynamic range**, which by default is 49152-65535, or 16,384 ports. An IIS app that opens a new `HttpClient` per request, a monitoring agent that binds sockets and never connects them, or a service that ignores closed connections can use them all up.

When that happens, new connections fail with *WSAENOBUFS (10055)* and the System log records Tcpip event **4227** or **4231**. Often nobody notices until it's an outage, because it doesn't look like a resource problem on any dashboard.

Ephemeral port exhaustion is one of those Windows failures where everything looks healthy until outbound calls start timing out: API requests, SQL connections, LDAP binds, health checks. Restarting the app pool makes it go away for a while, which tends to hide the cause.

`win_ephemeral_port_audit.rb` answers three questions in one run: *how close am I to the limit, who is using the ports, and is it a leak or just a lot of traffic?* It shells out to PowerShell once, then analyses the snapshot in plain Ruby, so the same logic runs in CI against saved captures.

## Prerequisites

- **Ruby 2.7+** on Windows ([RubyInstaller](https://rubyinstaller.org/); logic tested on 3.3.6). Stdlib only: `json`, `open3`, `optparse`; `minitest` for the tests.
- **Windows 8 / Server 2012 or later** with PowerShell 5.1+ and the built-in `NetTCPIP` module (`Get-NetTCPConnection`).
- A normal user can run it. Run elevated to see process names for services in other sessions; otherwise they show as `pid N`.

## Usage

```bash
ruby win_ephemeral_port_audit.rb                              # live, WARN 60% / CRIT 80%
ruby win_ephemeral_port_audit.rb --warn 50 --crit 70 --json
ruby win_ephemeral_port_audit.rb --save-snapshot C:\ops\ports-%date%.json   # capture during an incident
ruby win_ephemeral_port_audit.rb --snapshot ports.json         # analyze later, on any OS
ruby test_win_ephemeral_port_audit.rb                          # stub-harness tests (runs on Linux)
# Task Scheduler, every 5 minutes:
schtasks /create /sc minute /mo 5 /tn EphemeralPortAudit /tr "ruby C:\ops\win_ephemeral_port_audit.rb"
```

## How it works

### 1. The PowerShell snapshot

`PS_SCRIPT` is a single-quoted heredoc (`<<~'PS'`), so Ruby leaves `$_` and the backtick-n alone. It uses a calculated property, `@{ n = 'State'; e = { $_.State.ToString() } }`, because `ConvertTo-Json` otherwise serialises the state enum as an integer. `Open3.capture3('powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ...)` runs it with no profile scripts and no prompts.

### 2. Normalising ConvertTo-Json quirks

Two well-known PowerShell 5.1 JSON quirks are handled in `normalize`. A single result comes back as an object instead of a one-element array, and older hosts emit numeric states (`11` = TimeWait, `8` = CloseWait, `100` = Bound). TIME_WAIT sockets belong to PID 0 once the owning process has moved on, so they're labelled `Idle/TIME_WAIT` rather than a confusing "System Idle Process".

### 3. Measuring usage against the real range

`parse_dynamic_range` reads `Start Port` and `Number of Ports` from `netsh int ipv4 show dynamicport tcp`, so a host where someone narrowed the range is measured against its actual limit, not the default. Listening sockets are excluded, since they use a fixed service port. Everything else in the range counts, grouped by local IP, with wildcard binds added to every address.

### 4. Telling leaks from load

Usage over the threshold is the symptom; the other findings point to the cause. **CLOSE_WAIT** means the remote side closed the connection and the local process never called `close()`, which is a bug in that process. **BOUND** means `bind()` without `connect()`. Those sockets don't show in `netstat` but still use a port. A range that's mostly **TIME_WAIT** means many short-lived connections, and the fix is connection reuse (keep-alive, pooling, a single `HttpClient`), not shortening TIME_WAIT.

### 5. Config drift and exit codes

A range smaller than 16,384 ports and a `TcpTimedWaitDelay` above the 120-second default are both flagged, since both make exhaustion more likely. Findings use the same `[level, message]` pattern as the other audits in the repo. The exit code is the worst level, and `--json` gives the full breakdown for your monitoring.

## Example output

Get-NetTCPConnection can't run in the Linux test sandbox, so the alert paths ran against a synthetic --snapshot shaped exactly like the script's PowerShell output (an IIS host with a TIME_WAIT storm, a CLOSE_WAIT leak and a BOUND leak), plus the 8-test stub harness, plus the real sandbox run returning UNKNOWN.

```text
# synthetic snapshot shaped like --save-snapshot output from an IIS host (Get-NetTCPConnection cannot run in the Linux test sandbox)
$ ruby win_ephemeral_port_audit.rb --snapshot web-iis-03.json
Ephemeral port audit on WEB-IIS-03: WARN
  [WARN] 11929 of 16384 dynamic ports in use on 10.20.1.15 (72.8%)
  [WARN] w3wp holds 412 CLOSE_WAIT sockets - it is not closing connections the remote side ended
  [WARN] MonitoringAgent holds 310 BOUND sockets (bound, never connected) - likely a socket leak
  [WARN] 9874 of 11929 ephemeral ports are in TIME_WAIT - many short-lived connections; reuse connections (HTTP keep-alive, connection pooling) before touching registry knobs

  dynamic range : 49152-65535 (16384 ports)
  by state      : TimeWait=9874  Established=1333  CloseWait=412  Bound=310
  top processes :
      9874  Idle/TIME_WAIT
      1701  w3wp
       310  MonitoringAgent
        44  svchost
  top remote endpoints :
     11077  10.20.4.50:443
       412  10.20.7.12:8080
        86  10.20.2.30:1433
        44  20.42.65.88:443
exit=1

$ ruby test_win_ephemeral_port_audit.rb
8 runs, 29 assertions, 0 failures, 0 errors, 0 skips

# on the Linux sandbox itself:
$ ruby win_ephemeral_port_audit.rb
Ephemeral port audit: UNKNOWN - No such file or directory - powershell.exe
exit=3
```

## Troubleshooting

- **Tested on Linux with a stub harness, not on a live Windows host.** The parser, normaliser and rules are covered by 8 Minitest tests (29 assertions) that feed realistic `ConvertTo-Json` output through an injected runner. The PowerShell call itself is standard `NetTCPIP` cmdlets, but run it once on a staging box before you trust it in production.
- **UNKNOWN: could not parse the dynamic port range.** `netsh` output is localised. On a non-English Windows install, change the two regexes in `parse_dynamic_range`, or read `Get-NetTCPSetting`'s `DynamicPortRangeStartPort`/`DynamicPortRangeNumberOfPorts` instead.
- **Processes show as "pid 1234".** Run elevated. Without admin rights, `Get-Process` can't resolve every PID's name.
- **Slow on very busy hosts.** `Get-NetTCPConnection` with 50k+ entries can take several seconds. That's fine every 5 minutes; for faster sampling, filter on `-State` in the PowerShell script.
- **Before you widen the range** (`netsh int ipv4 set dynamicport tcp start=10000 num=55535`): check the CLOSE_WAIT/BOUND findings first. A bigger range only delays a leak.

## Extending

- Run it from the same scheduled task as `eventlog-triage` and attach the snapshot whenever event 4231 appears.
- Track usage % over time in a CSV and alert on the trend (for example, +10 points in an hour) rather than only an absolute threshold.
- Add a UDP pass with `Get-NetUDPEndpoint`. DNS-heavy services can exhaust UDP ephemeral ports the same way.
- Resolve the top remote endpoints with `Resolv` so the report says `api.internal:443` rather than an IP.

## References

- [Microsoft Learn: Troubleshoot port exhaustion issues](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcp-ip-port-exhaustion-troubleshooting)
- [Microsoft Learn: Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)
- [Microsoft Learn: default dynamic port range for TCP/IP](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/default-dynamic-port-range-tcpip-chang)

## License

MIT — see the repository [LICENSE](../LICENSE).
