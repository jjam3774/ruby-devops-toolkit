# listen-queue-monitor

Catch TCP accept-queue overflows before users see "connection timed out". Samples the kernel's `ListenOverflows`/`ListenDrops` counters and every listening socket's queue fill, and alerts when a service can't `accept()` fast enough.

![How listen_queue_monitor.rb works](img/listen-queue-monitor.png)

## Why

When an application stalls — a blocked worker pool, a GC pause, a slow database call in the accept loop — finished TCP handshakes pile up in the kernel's per-socket **accept queue**. When that queue is full, the kernel simply drops the client's final ACK. Nothing is logged by the application, nothing shows in its error rate, and the client sees a slow connect or a timeout. The only evidence is two cumulative counters in `/proc/net/netstat` and the `Recv-Q`/`Send-Q` columns of `ss -ltn`. This script turns them into a rate, a per-socket fill percentage, and an exit code you can alert on.

## Prerequisites

- Ruby 3.1+ (stdlib only: `optparse`, `json`)
- Linux with `ss` from iproute2 (`apt install iproute2` / `dnf install iproute`)
- No root required — `/proc/net/netstat` and `ss -ltn` are world-readable

## Usage

```bash
ruby listen_queue_monitor.rb                    # 2 samples, 5s apart
ruby listen_queue_monitor.rb -i 10 -n 6         # 6 samples over a minute
ruby listen_queue_monitor.rb --warn-pct 50      # alert at 50% queue fill
ruby listen_queue_monitor.rb --json             # for Prometheus textfile / log shippers
```

Exit codes: `0` healthy, `1` overflows seen or a queue at/above `--warn-pct`, `2` usage or environment error.

## How it works

1. **Counters.** `/proc/net/netstat` contains a `TcpExt:` header line of names followed by a `TcpExt:` line of values. The script zips them into a hash and pulls `ListenOverflows` (accept queue full) and `ListenDrops` (any SYN dropped by a listener, a superset).
2. **Rate, not total.** Both counters are cumulative since boot, so a single reading of "28" means nothing. The script reads them at the start and end of the window and reports the delta and a per-minute rate.
3. **Per-socket fill.** For sockets in `LISTEN` state, `ss` reuses its columns: `Recv-Q` is the number of connections waiting in the accept queue *right now*, and `Send-Q` is the effective backlog. Fill % is `Recv-Q / Send-Q`.
4. **Peak, not snapshot.** Accept queues drain in milliseconds, so one snapshot almost always looks healthy. The script keeps the **peak** `Recv-Q` per socket across all samples.
5. **somaxconn clamp.** The kernel silently caps every `listen(backlog)` at `net.core.somaxconn`. If a socket's backlog equals a low somaxconn (under 4096), the app probably asked for more and didn't get it — that's an alert too.
6. **Report.** Sockets are sorted by fill with a small text bar, alerts are listed, and the exit code reflects whether anything needs attention.

## Example output

Captured in a Linux sandbox while a test server with `listen(8)` that never calls `accept()` was flooded with 40 connections:

```text
TCP listen queues  (window 6.0s)
  overflows: +20     (200.0/min, 28 since boot)
  drops:     +20     (200.0/min, 28 since boot)
  sysctl: somaxconn=4096  tcp_max_syn_backlog=512  tcp_syncookies=1

  LISTEN                        PEAK-Q BACKLOG   FILL
  127.0.0.1:9090                     9       8 112.5% ##########
  127.0.0.1:28471                    0     512   0.0%
  127.0.0.1:36869                    0     512   0.0%
  0.0.0.0:2024                       0     128   0.0%
  127.0.0.1:38317                    0    4096   0.0%

ALERT  20 accept-queue overflows in 6.0s
ALERT  20 SYNs dropped by listeners in 6.0s
ALERT  127.0.0.1:9090 queue 9/8 (112.5%)
```

Exit code `1`. After the test server was stopped, the same command printed `OK - no overflows, no saturated listeners` and exited `0`. Note the `9/8`: Linux admits `backlog + 1` connections before it starts dropping, so a fill above 100% is real, not a bug.

## Troubleshooting

- **`error: No such file or directory - ss`** — install iproute2. Minimal container images often lack it.
- **Overflows rising but every socket shows 0%** — the queue filled and drained between samples. Increase `-n` and lower `-i` (e.g. `-i 0.5 -n 40`), or trust the counter delta: it never misses.
- **Counters rising on a host with many services** — `ListenOverflows` is host-wide. Use the per-socket peak to find the culprit, or run inside the service's network namespace (`nsenter -t <pid> -n ruby listen_queue_monitor.rb`).
- **Containers** — `/proc/net/netstat` is per network namespace, so inside a container you see only that container's sockets. That's usually what you want.
- **Fix the cause, not the number** — raising `somaxconn` and the app's backlog (`listen 1024` in nginx, `backlog` in Puma) buys headroom, but a persistently full queue means the app is too slow to `accept()`: add workers or find the blocking call.

## Extending

- Write the JSON to a node_exporter textfile collector directory for Prometheus graphs.
- Add `TcpExt: TCPReqQFullDrop` and `TCPReqQFullDoCookies` for SYN-queue (half-open) pressure and SYN-flood detection.
- Map each listening port to its process with `ss -ltnp` (needs root) and include the service name in alerts.
- Run it from a systemd timer every minute and only page when overflows occur in three consecutive runs.

## References

- [ss(8) man page](https://man7.org/linux/man-pages/man8/ss.8.html)
- [listen(2) — backlog and somaxconn](https://man7.org/linux/man-pages/man2/listen.2.html)
- [Linux kernel docs: /proc/sys/net/core (somaxconn)](https://docs.kernel.org/admin-guide/sysctl/net.html)
- [Cloudflare blog: SYN packet handling in the wild](https://blog.cloudflare.com/syn-packet-handling-in-the-wild/)
