# udp-drop-monitor

Measures UDP receive drops per second and names the socket and process that lost the datagrams.

**Platform:** Linux  
**Script:** [`udp_drop_monitor.rb`](udp_drop_monitor.rb)  
**Dependencies:** Ruby 2.7+ standard library only

![How udp_drop_monitor.rb works](img/udp-drop-path.png)

## The problem

UDP has no acknowledgements and no retransmission. When a datagram arrives and the receiving socket's buffer is already full, the kernel discards it and increments a counter. The application never finds out.

This hits exactly the services sysadmins lean on: **syslog** receivers, **StatsD** and other metrics agents, **DNS** servers, SNMP trap receivers, and game or VoIP traffic.

Two files hold the evidence. `/proc/net/snmp` has host-wide totals such as `RcvbufErrors`. `/proc/net/udp` has a `drops` column per open socket. The script samples the first one twice to get a rate, then uses the second to say which port and process is losing data.

## Prerequisites

- Ruby 2.7 or newer (tested on 3.3.6). Standard library only.
- Linux with `/proc` mounted. The per-socket `drops` column is present on every currently supported kernel.
- Root (or sudo) to resolve the owning process of other users' sockets. Without it the report still works and the owner column says so.

## Usage

```
# 5 second sample with default thresholds
sudo ruby udp_drop_monitor.rb

# Longer sample, stricter thresholds, JSON for a collector
sudo ruby udp_drop_monitor.rb --interval 30 --warn 0.5 --crit 20 --json

# From cron: exit code 0 ok, 1 warn, 2 crit, 3 cannot read counters
*/5 * * * * root ruby /opt/tools/udp_drop_monitor.rb --interval 20 >> /var/log/udp_drops.log 2>&1
```

## Design notes

- **Rates, not totals.** Counters only ever grow since boot, so a big number may be from last month. The script takes two samples and divides the difference by the interval.
- **Header-driven parsing.** `/proc/net/snmp` has a line of column names followed by a line of values. The script zips them into a Hash, so it keeps working when a newer kernel adds a column.
- **Name the socket.** A host-wide rate tells you there is a problem. The `drops` column plus a walk of `/proc/PID/fd` tells you it is port 514 owned by rsyslogd.
- **Testable without a network.** `--proc-root` reads from any directory, and the sleep between samples is injectable, so the tests run in milliseconds.

## How it works

1. **Reading the counter pair.** `read_udp_counters` keeps only the lines starting with `Udp:`. There must be exactly two. `names.zip(values).to_h` pairs each column name with its number, giving a Hash such as `{"InDatagrams" => 6, "RcvbufErrors" => 0}`.
2. **Subtracting two samples.** `delta` subtracts the first sample from the second. Counters can reset (a network namespace restart, a wrap), which would produce a negative number, so `[value - before, 0].max` clamps the result at zero.
3. **Per-socket drops.** `read_socket_drops` reads `/proc/net/udp` and `/proc/net/udp6`, skips the header with `drop(1)`, and uses `filter_map` to both filter and transform in one pass. The port is stored in hexadecimal, so `to_i(16)` converts it.
4. **Finding the owner.** Every open file descriptor of every process appears as a symlink under `/proc/PID/fd/`. A socket's link reads `socket:[12345]`, where the number is the same inode shown in `/proc/net/udp`. `socket_owners` matches the two and reads `/proc/PID/comm` for the command name.
5. **Loss percentage.** Loss is `InErrors / (InDatagrams + InErrors)` over the sample. A high drop rate with a tiny percentage means a busy but mostly healthy receiver. A low rate with a high percentage means a quiet receiver that is losing most of what it gets.
6. **Severity.** `severity` returns `:crit` when buffer drops per second or the loss percent cross their thresholds, `:warn` for any smaller steady drop rate or any checksum errors, and `:ok` otherwise. Symbols such as `:crit` are Ruby's lightweight constant names.
7. **An injectable sleep.** `build_report(proc_root, opts, sleeper: method(:sleep))` takes the sleep function as an argument. Production uses the real `sleep`. Tests pass a lambda that rewrites the fixture file instead, simulating time passing.
8. **Tuning hints in the report.** The report ends with `net.core.rmem_default`, `net.core.rmem_max` and `net.ipv4.udp_mem`, read straight from `/proc/sys`. Those are the three settings you will reach for next.

## Example output

This is real output. A test helper bound UDP port 9125 with a 4 KB receive buffer and never read from it, while a sender pushed about 500 datagrams a second over loopback. The kernel dropped them and the monitor caught the socket and its process.

```
$ sudo ruby udp_drop_monitor.rb --interval 3
UDP drop report (3.0s sample) -> CRIT
COUNTER          PER SECOND     SINCE BOOT  MEANING
InDatagrams            0.00              6  datagrams delivered to a socket
NoPorts                0.00              0  datagrams for a port nobody listens on
InErrors             484.00           1692  datagrams dropped on receive (all reasons)
RcvbufErrors         484.00           1692  dropped because the socket receive buffer was full
SndbufErrors           0.00              0  sends that failed because the send buffer was full
InCsumErrors           0.00              0  dropped because the checksum was wrong
MemErrors              0.00              0  dropped because UDP hit its global memory limit
Receive loss during sample: 100.0%

FAM   PORT   DROPS      RXQ BYTES    UID    OWNER
IPv4  9125   1692       7680         0      28297/ruby

net.core.rmem_default = 212992
net.core.rmem_max = 4194304
net.ipv4.udp_mem = 190380	253843	380760
exit code: 2
```

## Troubleshooting

- **Owner column says `(run as root to resolve)`**: Reading another user's `/proc/PID/fd` needs root. Run with sudo.
- **`RcvbufErrors` is rising but no socket shows drops**: The socket that dropped the data has since closed (short-lived processes), or it lives in another network namespace such as a container. Run the script inside that namespace with `nsenter -t PID -n`.
- **Raising `SO_RCVBUF` in the application did nothing**: The kernel caps the request at `net.core.rmem_max`. Raise that sysctl first, then restart the service.
- **`InCsumErrors` is non-zero**: Corrupted datagrams are arriving. Look at the network path (bad NIC, cable, or a broken checksum offload setting) and not at buffers.
- **`MemErrors` is non-zero**: UDP as a whole hit its memory ceiling. Check `net.ipv4.udp_mem` (the values are in pages, not bytes).
- **How this was tested**: Live on a Linux 6.x VM with Ruby 3.3.6 using real loopback drops, plus four Minitest cases (9 assertions) against fixture files covering rate maths, thresholds, counter resets and socket-line parsing. IPv6 socket parsing was not exercised live because the sandbox has IPv6 disabled.

## Extending

- Keep the last sample in a state file so cron runs measure the whole gap between runs.
- Emit Prometheus textfile metrics per port.
- Add `/proc/net/softnet_stat` to separate drops that happen before UDP ever sees the packet.
- Alert only when the same port drops in three samples in a row.

## References

- [udp(7) Linux manual page](https://man7.org/linux/man-pages/man7/udp.7.html)
- [socket(7): SO_RCVBUF and rmem_max](https://man7.org/linux/man-pages/man7/socket.7.html)
- [RFC 4113: UDP MIB counters](https://www.rfc-editor.org/rfc/rfc4113)

Part of [ruby-devops-toolkit](https://github.com/jjam3774/ruby-devops-toolkit). MIT licensed.
