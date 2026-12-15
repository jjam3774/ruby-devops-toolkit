# tcp-retrans-monitor

“The app is slow” and “the network is fine” can both be true until you look at retransmits. This zero-gem Ruby script reads the kernel's own TCP counters twice and tells you, in percent, how much traffic the box is sending twice.

![tcp_retrans_monitor.rb workflow](img/tcp-retrans-flow.png)

> Tutorial: Ruby for DevOps: Measure TCP Retransmission Rates from /proc/net/snmp (and Know When the Network Is the Problem) on [tha-shed.com](https://tha-shed.com/)

## Why

Packet loss rarely shows up as an error. It shows up as latency: a request that normally takes 40 ms takes 240 ms because one segment was lost and TCP waited a full retransmission timeout (RTO, at least 200 ms on Linux) before sending it again. Application dashboards blame the database, the database team blames the network, and the network team points at a green interface graph.

The kernel keeps exact counters for all of this. `RetransSegs` and `OutSegs` live in `/proc/net/snmp`; `TCPTimeouts`, `TCPSynRetrans` and `TCPAbortOnTimeout` live in `/proc/net/netstat`. The catch is that they count up from boot, so `netstat -s` on a box that has been up for 300 days tells you about the last 300 days. You need two reads and a subtraction.

`tcp_retrans_monitor.rb` does that subtraction, divides by the elapsed time and gives you a retransmit percentage you can alert on. It uses only the Ruby standard library and needs no root.

## Prerequisites

- **Ruby 2.7+** (tested on 3.3.6). Stdlib only: `optparse`, `json`, `time`.
- **Linux** with `/proc/net/snmp` and `/proc/net/netstat` (every mainstream kernel). No root needed; the files are world-readable.
- Works inside containers, but a container sees only its own network namespace's counters, which is usually what you want.

## Usage

```bash
ruby tcp_retrans_monitor.rb                     # one 5 s sample, human-readable table
ruby tcp_retrans_monitor.rb -i 10 -c 6          # six samples, 10 s apart (one minute)
ruby tcp_retrans_monitor.rb --warn 0.5 --crit 2 # stricter thresholds (percent)
ruby tcp_retrans_monitor.rb --json -c 60 -i 1 >> /var/log/tcp-retrans.jsonl
ruby tcp_retrans_monitor.rb --proc-root /tmp/capture   # read net/snmp + net/netstat from a copy

# cron: every 5 minutes, log only when something is wrong
*/5 * * * * ruby /opt/ops/tcp_retrans_monitor.rb -i 30 > /tmp/retrans.txt || logger -t tcp-retrans -f /tmp/retrans.txt
```

## How it works

### 1. One parser for two files

`/proc/net/snmp` and `/proc/net/netstat` use the same layout: a header line such as `Tcp: RtoAlgorithm RtoMin ...` followed by a value line `Tcp: 1 200 ...`. `parse_pairs` reads the file as lines, splits each on whitespace, takes them two at a time with `each_slice(2)`, checks that both lines start with the same section name, and zips names to integers. That gives `{"Tcp" => {"OutSegs" => 3656, ...}, "TcpExt" => {...}}` without hard-coding any column positions. Column order differs between kernel versions, so never parse these files by index.

### 2. Sample, sleep, sample

`read_sample` picks out the counters we track and stamps them with `Process.clock_gettime(Process::CLOCK_MONOTONIC)`. The monotonic clock matters: if NTP steps the wall clock during the sleep, `Time.now` differences can be wrong or even negative, while the monotonic clock only ever moves forward. Missing `TcpExt` keys on older kernels default to 0 instead of crashing.

### 3. Deltas into rates

`rates` subtracts the two samples. Every delta is clamped at zero with `[after - before, 0].max`, so a counter reset (a network namespace recreated, a captured file from a different boot) gives 0 instead of a huge negative number. The headline figure is `RetransSegs / OutSegs * 100`: the share of segments the host had to send again. Gauges such as `CurrEstab` (connections open right now) and `RtoMin` are reported from the newer sample as they are.

### 4. Judging the numbers

`classify` applies the rules. The ratio only counts when at least `--min-segs` segments went out (default 500); 2 retransmits out of 20 segments is 10% and means nothing. Defaults are WARN at 1% and CRIT at 3%, a reasonable starting point for LAN and data-center traffic; a long-haul WAN link can be noisier, so tune them after you have seen your normal range. Some signals do not depend on volume: any `TCPAbortOnTimeout` (a connection gave up after exhausting its retries) is CRIT, and one or more RTO timeouts or SYN retransmits per second is at least WARN. Each rule adds a plain-English reason to the output.

### 5. Output and exit codes

By default you get an aligned table. `--json` prints one JSON object per sample, which you can append to a `.jsonl` file or ship to a log pipeline. The exit code is the worst level seen across all samples (0 OK, 1 WARN, 2 CRIT) or 3 if the counters could not be read, so cron, Nagios-style checks and CI jobs can all use it directly.

## Example output

Real runs in the Linux test sandbox (Ruby 3.3.6). Run 1 is live, with a loopback load generator pushing ~50k segments/s (the sandbox's virtual network stack reports ~2% retransmits even on loopback, a fine example of why you baseline before you alert). Run 2 uses `--proc-root` against a captured copy of the counter files that was edited during the sleep to simulate a lossy link. Then the Minitest suite.

```text
$ # out_live.txt
[WARN] TCP retransmissions @ 2026-12-15T20:56:28Z
  interval            2.0 s
  segments out        120236 (60103.3/s)
  retransmitted       2253 (1126.22/s)
  retransmit ratio    1.874 %
  RTO timeouts/s      0.0
  SYN retransmits/s   0.0
  fast / slow-start   0 / 0
  lost retransmits    0
  aborted on timeout  0
  established now     69
  -> retransmit ratio 1.874% >= 1.0%
[WARN] TCP retransmissions @ 2026-12-15T20:56:30Z
  interval            2.0 s
  segments out        103128 (51547.6/s)
  retransmitted       2092 (1045.67/s)
  retransmit ratio    2.029 %
  RTO timeouts/s      0.0
  SYN retransmits/s   0.0
  fast / slow-start   0 / 0
  lost retransmits    0
  aborted on timeout  0
  established now     14
  -> retransmit ratio 2.029% >= 1.0%

$ # out_lossy.txt
[CRIT] TCP retransmissions @ 2026-12-15T20:56:37Z
  interval            5.0 s
  segments out        48210 (9640.8/s)
  retransmitted       1987 (397.35/s)
  retransmit ratio    4.122 %
  RTO timeouts/s      8.2
  SYN retransmits/s   1.8
  fast / slow-start   1650 / 212
  lost retransmits    18
  aborted on timeout  2
  established now     8
  -> retransmit ratio 4.122% >= 3.0%
  -> 2 connection(s) aborted after exhausting retries
  -> 8.2 RTO timeouts/s (stalls of >= 200 ms)
  -> 1.8 SYN retransmits/s (peer unreachable or overloaded?)

$ # out_tests.txt
TestTcpRetrans#test_lossy_link_is_crit = 0.00 s = .
TestTcpRetrans#test_low_traffic_ratio_is_not_judged = 0.00 s = .
TestTcpRetrans#test_abort_on_timeout_is_always_crit = 0.00 s = .
TestTcpRetrans#test_parse_pairs_zips_headers_and_values = 0.00 s = .
TestTcpRetrans#test_healthy_link_is_ok = 0.00 s = .
TestTcpRetrans#test_counter_reset_never_goes_negative = 0.00 s = .
6 runs, 14 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **Ratio shows 0.0 and "low traffic: ratio not judged".** Fewer than `--min-segs` segments went out during the interval. Lengthen `-i`, or lower `--min-segs` on quiet hosts.
- **WARN on a healthy LAN.** Some virtualized or containerized network stacks report a constant low level of retransmits (the sandbox used for testing showed about 2% even on loopback). Run the script for a day, look at the normal range, and set `--warn`/`--crit` above it.
- **Exit code 3.** `/proc/net/snmp` or `/proc/net/netstat` could not be read: not Linux, a hardened `/proc` mount, or a wrong `--proc-root`.
- **Numbers look per-container.** Counters are per network namespace. To see the host's view from inside a container, run it on the host or in a pod with `hostNetwork: true`.
- **Which connection is it?** These are host-wide counters. Once the script says there is a problem, use `ss -ti` to see per-socket `retrans:` and `rto:` values and find the peer.

## Extending

- Run `ss -tin` after a CRIT sample and parse `retrans:a/b` per socket to name the worst remote addresses.
- Add `UdpInErrors`/`RcvbufErrors` from the `Udp:` section for DNS and syslog servers.
- Expose the rates in Prometheus text format (see `prometheus-exporter` in this repo) instead of exit codes.
- Keep a rolling baseline (median of the last N samples) and alert on deviation rather than fixed percentages.

## References

- [Linux kernel docs: SNMP counter](https://docs.kernel.org/networking/snmp_counter.html)
- [RFC 6298: Computing TCP's Retransmission Timer](https://www.rfc-editor.org/rfc/rfc6298)
- [Ruby docs: Process.clock_gettime](https://docs.ruby-lang.org/en/3.3/Process.html)

## License

MIT, see the repository [LICENSE](../LICENSE).
