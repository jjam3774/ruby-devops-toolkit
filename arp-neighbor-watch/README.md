# arp-neighbor-watch

If your default gateway's MAC address changes without warning, you have either a router failover or someone in the middle of your traffic. This Ruby check reads `ip -j neigh`, remembers the gateway, and also catches shared MACs, dead neighbors and neighbor-table overflow.

![diagram](img/arp-watch-checks.png)

> Tutorial: Ruby for DevOps: Watch the Linux ARP/Neighbor Table for Gateway MAC Changes, Spoofing and Overflow — on [tha-shed.com](https://tha-shed.com/)

## Why

Most monitoring stops at "is the interface up" and "can I ping the gateway". Both still pass while an attacker on the same VLAN answers ARP for your gateway and forwards your traffic: the ping still works, it just takes a detour. A changed gateway MAC is a cheap, high-signal indicator. The only legitimate causes are a hardware swap or a first-hop-redundancy failover (VRRP/HSRP), and you want to know about those too.

`arp_neighbor_watch.rb` runs four checks every few minutes and exits with a monitoring-friendly status. The only dependencies are Ruby and `iproute2`, which is already on every modern distro.

## Prerequisites

- **Ruby 2.7+** (tested on 3.3.6). Stdlib only: `json`, `open3`, `optparse`, `time`.
- **Linux with iproute2 4.13+** for `ip -j` JSON output. Debian/Ubuntu: `apt install iproute2`. RHEL/Fedora: `dnf install iproute`.
- No root needed to read the table. The state file defaults to `/var/tmp/arp_neighbor_watch.json` and must be writable by whichever user runs the check.

## Usage

```bash
ruby arp_neighbor_watch.rb                          # text report, exit 0/1/2/3
ruby arp_neighbor_watch.rb --json
ruby arp_neighbor_watch.rb --allow-shared 00:00:5e:00:01:0a --fail-warn 50
ruby arp_neighbor_watch.rb --accept                 # accept a new gateway MAC as baseline
# cron, every 5 minutes:
*/5 * * * * ruby /opt/ops/arp_neighbor_watch.rb || logger -t arpwatch "exit $?"
```

Recorded `ip -j neigh show` snapshot used to test the alert path (`--input`), plus the `ip -j route show default` file (`--routes`):

```json
[{"dst":"192.168.10.1","dev":"eth0","lladdr":"de:ad:be:ef:00:66","state":["REACHABLE"]},
 {"dst":"192.168.10.20","dev":"eth0","lladdr":"de:ad:be:ef:00:66","state":["REACHABLE"]},
 {"dst":"192.168.10.21","dev":"eth0","lladdr":"52:54:00:aa:bb:02","state":["REACHABLE"]},
 {"dst":"192.168.10.99","dev":"eth0","state":["FAILED"]},
 {"dst":"192.168.10.98","dev":"eth0","state":["INCOMPLETE"]}]

// routes.json
[{"dst":"default","gateway":"192.168.10.1","dev":"eth0","protocol":"dhcp","flags":[]}]
```

## How it works

### 1. Gathering data with `Open3`

`json_from` runs `ip -j …` through `Open3.capture3`, which never invokes a shell. It parses stdout as JSON and raises with stderr on failure. If `ip` isn't installed at all, it prints an UNKNOWN message and exits 3, instead of dumping an `Errno::ENOENT` backtrace into your monitoring. The `--input`/`--routes` flags read the same JSON from files, which is how the output below was produced and how you can unit-test the rules.

### 2. Normalizing entries

iproute2 reports `state` as an array (`["REACHABLE"]`) and leaves out `lladdr` for unresolved entries. The script maps everything to a flat hash with a lowercase MAC, the first state and an IPv6 flag. IPv6 entries are listed, but the shared-MAC and table-size checks look at IPv4 only. A router's link-local `fe80::` address legitimately shares its MAC with its IPv4 address.

### 3. Gateway baseline

For each default route's `gateway`, the script looks up the neighbor entry. With no baseline (or with `--accept`) it records `{mac, since}`. If the MAC differs from the baseline it raises CRIT and **does not overwrite the baseline**. An early draft overwrote it, so the alert fired exactly once and then disappeared. The test run caught that. A gateway with no resolved MAC at all is a WARN, because it usually means the link or the route is broken.

### 4. Shared MACs, dead entries and table pressure

`group_by { |e| e[:mac] }` finds any MAC claiming more than one IPv4 address. FAILED plus INCOMPLETE entries are counted against `--fail-warn`. The IPv4 entry count is compared with `/proc/sys/net/ipv4/neigh/default/gc_thresh3`, the hard limit documented in the kernel's ip-sysctl reference: WARN at 75%, CRIT at 90%.

### 5. Output and scheduling

Text output is one summary line plus one line per finding. `--json` gives the same data to a dashboard. Here's a systemd timer or cron example: `*/5 * * * * ruby /opt/ops/arp_neighbor_watch.rb --allow-shared 00:00:5e:00:01:0a || logger -t arpwatch "neighbor check exit $?"`.

## Example output

The sandbox container has no iproute2 and no real LAN neighbors, so this run replays two recorded `ip -j neigh` snapshots: a normal day, then one where a new MAC took over the gateway IP and another host's IP. It also shows the alert persisting, then being accepted:

```text
$ ruby arp_neighbor_watch.rb --input neigh_day1.json --routes routes.json --fail-warn 2
neighbor table: 5 entries (REACHABLE=2 STALE=2 FAILED=1), IPv4 3/1024
  [INFO] learned gateway 192.168.10.1 -> 00:1a:2b:3c:4d:5e (baseline saved)
status: OK
exit=0
$ ruby arp_neighbor_watch.rb --input neigh_day2.json --routes routes.json --fail-warn 2
neighbor table: 5 entries (REACHABLE=3 FAILED=1 INCOMPLETE=1), IPv4 3/1024
  [CRIT] gateway 192.168.10.1 MAC changed 00:1a:2b:3c:4d:5e -> de:ad:be:ef:00:66 (baseline since 2026-12-10T17:49:52Z) - check for ARP spoofing or a VRRP/HSRP failover; rerun with --accept if expected
  [CRIT] MAC de:ad:be:ef:00:66 answers for 2 IPs: 192.168.10.1, 192.168.10.20
  [WARN] 2 FAILED/INCOMPLETE neighbors (e.g. 192.168.10.99, 192.168.10.98)
status: CRIT
exit=2
$ ruby arp_neighbor_watch.rb --input neigh_day2.json --routes routes.json --fail-warn 2   # next run: still alerting
neighbor table: 5 entries (REACHABLE=3 FAILED=1 INCOMPLETE=1), IPv4 3/1024
  [CRIT] gateway 192.168.10.1 MAC changed 00:1a:2b:3c:4d:5e -> de:ad:be:ef:00:66 (baseline since 2026-12-10T17:49:52Z) - check for ARP spoofing or a VRRP/HSRP failover; rerun with --accept if expected
exit=2
$ ruby arp_neighbor_watch.rb --input neigh_day2.json --routes routes.json --accept --allow-shared de:ad:be:ef:00:66
neighbor table: 5 entries (REACHABLE=3 FAILED=1 INCOMPLETE=1), IPv4 3/1024
  [INFO] learned gateway 192.168.10.1 -> de:ad:be:ef:00:66 (baseline saved)
status: OK
exit=0
```

## Troubleshooting

- **`UNKNOWN: 'ip' not found`**: install iproute2. On very old systems without `-j` support (iproute2 < 4.13), parse `/proc/net/arp` instead (columns: IP, HW type, Flags, HW address, Mask, Device).
- **Gateway shows "no resolved MAC"**: the entry may simply have expired. Some sites run `ping -c1 -W1 ` just before the check to refresh it.
- **Constant shared-MAC warnings for a router**: proxy-ARP and some firewalls answer for whole ranges. Add their MACs with `--allow-shared`. The VRRP virtual MAC range is `00:00:5e:00:01:xx`.
- **CRIT after a planned router swap**: expected. Run once with `--accept` to record the new baseline.
- **Could not save state**: point `--state` at a path the monitoring user can write. Don't use `/tmp` if systemd's PrivateTmp is enabled for the unit, because the file won't persist between runs.

## Extending

- Look up OUI vendor prefixes, so an alert says "gateway is now a Raspberry Pi Foundation device" instead of just showing a MAC.
- Ship findings to Slack or PagerDuty, or pair this with the repo's `alert-notifier`.
- Run it on every host in a VLAN and compare gateway MACs between hosts. Poisoning usually hits only some of them.
- Extend the overflow check to IPv6 (`net.ipv6.neigh.default.gc_thresh3`).
- Record the table every run and graph FAILED counts over time to spot scanners.

## References

- [ip-neighbour(8) man page](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html)
- [Linux kernel ip-sysctl (neigh gc_thresh)](https://docs.kernel.org/networking/ip-sysctl.html)
- [MITRE ATT&CK T1557.002 ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/)
- [Ruby Open3](https://docs.ruby-lang.org/en/master/Open3.html)
- [Tutorial on tha-shed.com](https://tha-shed.com/)
