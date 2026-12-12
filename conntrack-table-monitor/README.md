# conntrack-table-monitor

When the conntrack table fills, the kernel logs *table full, dropping packet* and new connections just vanish: no RST, no error, only timeouts. This pure-Ruby monitor reads five `/proc` files and tells you how close you are, who is filling it, and whether packets were dropped since the last check.

![Data flow of conntrack_table_monitor.rb: five /proc files feed collect+evaluate, which remembers drop counters in a JSON state file and returns OK, WARN or CRIT](img/conntrack-flow.png)

## The problem

Every host running iptables/nftables NAT, Docker, Kubernetes kube-proxy, or a stateful firewall tracks each flow in the kernel's **conntrack table**. The table has a hard ceiling, `nf_conntrack_max`. Hit it and the kernel drops new packets on the floor.

The symptom is nasty: intermittent connect timeouts that look like a network problem, a load balancer problem, or an app problem. The only evidence is a rate-limited line in `dmesg` and some hex counters in `/proc/net/stat/nf_conntrack` that almost nobody graphs.

This script turns that into a cron/Nagios check with a clear answer: **how full is the table, are we dropping right now, and who is filling it?**

## Prerequisites

- Ruby 2.7+ (tested on Ruby 3.3.6). Stdlib only: `json`, `optparse`, `time`.
- Linux with the `nf_conntrack` module loaded (any host doing NAT, Docker, Kubernetes, or stateful firewalling).
- Root (or CAP_NET_ADMIN) only for the per-entry breakdown in `/proc/net/nf_conntrack`. Count, max and drop counters can be read by normal users.

## Usage

```bash
sudo ruby conntrack_table_monitor.rb --state-file /var/tmp/conntrack.json
sudo ruby conntrack_table_monitor.rb --json --top 10
ruby conntrack_table_monitor.rb --root ./fixture --warn 60 --crit 85
# cron, every 5 minutes:
*/5 * * * * root /usr/bin/ruby /opt/tools/conntrack_table_monitor.rb --state-file /var/tmp/ct.json || logger -t conntrack "check failed: $?"
```

## How it works

- **/proc only.** No `conntrack` CLI and no gems. Count, max and buckets are single integers; the stats file is per-CPU hex that we sum column by column.
- **Drops are cumulative since boot**, so a raw `drop=48` means nothing on its own. A tiny JSON state file stores the last value so the check reports *new* drops, and those are CRIT.
- **Only the first tuple counts.** Each entry line lists the original and reply directions. The parser takes the first `src=`/`dport=` so the reply side doesn't double the top-talker tallies.
- **--root** lets you replay a captured `/proc` tree, which is how the output tab was produced and how you can unit-test thresholds.

### Step 1: Read the simple counters

`read_int` returns `nil` instead of raising when a file is missing, so the script can tell "module not loaded" (UNKNOWN, exit 3) apart from "zero entries".

```ruby
def self.read_int(path)
  File.exist?(path) ? File.read(path).strip.to_i : nil
end
```

### Step 2: Sum the per-CPU hex stats

`/proc/net/stat/nf_conntrack` has a header row and one row of hex per CPU. Everything except `entries` (which is global and repeated) is summed. `drop` is the kernel's "table full" counter; `insert_failed` often points at races or hash clashes.

```ruby
lines.drop(1).each do |line|
  line.split.each_with_index do |hex, i|
    name = cols[i] or next
    next if name == 'entries'
    totals[name] += hex.to_i(16)
  end
end
```

### Step 3: Parse entries without double counting

A line holds the original tuple then the reply tuple. Ruby's `String#[]` with a regex returns the first match only, which is exactly the original direction.

```ruby
src   = line[/\bsrc=(\S+)/, 1]
dport = line[/\bdport=(\d+)/, 1]
```

### Step 4: Evaluate, with memory

Percent-full drives WARN/CRIT. New drops since the last run are always CRIT. `max/buckets > 8` means long hash chains (slow lookups under load), and TIME_WAIT over half of all entries usually means short-lived outbound connections without keep-alive.

```ruby
if prev
  d_drop = r[:drop] - prev['drop'].to_i
  findings << [:crit, "#{d_drop} packets dropped since last run (table full)"] if d_drop.positive?
end
```

## Example output

```text
$ ruby conntrack_table_monitor.rb --root fixture --state-file /tmp/ct.json
conntrack WARN: 58920/65536 entries [###########################...] 89.9%
  buckets=4096  max/bucket=16.0  drop=48 early_drop=0 insert_failed=3
  protocols : tcp=600 udp=40
  tcp states: TIME_WAIT=360 ESTABLISHED=180 SYN_SENT=60
  unreplied : 60
  top sources:
    10.0.4.17             200
    10.0.0.20              12
    10.0.0.24              12
    10.0.1.21              12
    10.0.1.23              12
  top dest ports:
    443                   240
    5432                  120
    6379                  120
    80                    120
    53                     40
  WARN table 89.9% full (58920/65536) >= 70.0%
  WARN 48 drops since boot (no state file yet to tell if recent)
  WARN max/buckets = 16.0 (>8 means long hash chains; raise nf_conntrack_buckets)
  WARN TIME_WAIT is 56% of tracked entries
exit=1

$ # 5 minutes later: kernel dropped 16 more packets on CPU1
$ ruby conntrack_table_monitor.rb --root fixture --state-file /tmp/ct.json
conntrack CRIT: 58920/65536 entries [###########################...] 89.9%
  buckets=4096  max/bucket=16.0  drop=64 early_drop=0 insert_failed=3
  protocols : tcp=600 udp=40
  tcp states: TIME_WAIT=360 ESTABLISHED=180 SYN_SENT=60
  unreplied : 60
  top sources:
    10.0.4.17             200
    10.0.0.20              12
    10.0.0.24              12
    10.0.1.21              12
    10.0.1.23              12
  top dest ports:
    443                   240
    5432                  120
    6379                  120
    80                    120
    53                     40
  WARN table 89.9% full (58920/65536) >= 70.0%
  CRIT 16 packets dropped since last run (table full)
  WARN max/buckets = 16.0 (>8 means long hash chains; raise nf_conntrack_buckets)
  WARN TIME_WAIT is 56% of tracked entries
exit=2
```

## Troubleshooting

- **UNKNOWN: nf_conntrack not loaded**. Nothing is being tracked, so there is nothing to fill. If you expected NAT/Docker here, check `lsmod | grep nf_conntrack`.
- **"entry list not readable"**. `/proc/net/nf_conntrack` needs root. Totals and drop counters still work without it.
- **/proc/net/nf_conntrack missing even as root**. Some distros only expose it with `nf_conntrack_procfs` / CONFIG_NF_CONNTRACK_PROCFS. Use `conntrack -L` output as a replacement source if needed.
- **Reading the full table is slow on very large tables** (hundreds of thousands of entries). Run the detailed breakdown less often, or drop the state file run to count-only by running as a non-root user.
- **Inside a container** you see the host's network namespace counters only if the container shares it; per-namespace counts can differ from the host total.
- **Testing note:** the output shown was produced by replaying a captured `/proc` fixture with `--root` in a Linux sandbox; the same sandbox's live run returned OK at 0/262144.

## Extending

- Push `count`, `max`, and drop deltas to Prometheus or StatsD so you get a trend line, not just a threshold.
- Auto-suggest a new `nf_conntrack_max` from RAM (each entry is roughly 300 bytes) and write it to `/etc/sysctl.d/` behind a `--fix` flag.
- Lower `nf_conntrack_tcp_timeout_time_wait` / `established` when TIME_WAIT dominates, and report the current timeout values alongside.
- Run it fleet-wide with the toolkit's `ssh-fleet-runner` and rank hosts by % full.

## References

- [Linux kernel docs: nf_conntrack sysctl](https://docs.kernel.org/networking/nf_conntrack-sysctl.html)
- [Ruby OptionParser docs](https://docs.ruby-lang.org/en/master/OptionParser.html)
- [conntrack-tools (netfilter.org)](https://conntrack-tools.netfilter.org/)
- Tutorial: [tha-shed.com](https://tha-shed.com/) — "Ruby for DevOps: Monitor the Linux Conntrack Table Before It Drops Packets"

## License

MIT — see the repository [LICENSE](../LICENSE).
