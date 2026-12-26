# bond-failover-monitor

A bonded pair of NICs loses one link and keeps working, which is the point of bonding. Nobody notices until the second link drops months later and the server goes dark. This Ruby script reads the kernel's bonding status, remembers the last run, and tells you when a failover happened.

![Workflow diagram: read /proc/net/bonding, parse, evaluate, compare with saved state, report](img/bond-failover-monitor-flow.png)

**Platform:** Linux &nbsp;|&nbsp; **Script:** [`bond_failover_monitor.rb`](bond_failover_monitor.rb) &nbsp;|&nbsp; **Dependencies:** Ruby standard library only

## The problem

Network bonding joins two or more NICs into one logical interface so that a dead cable or switch port does not take the server off the network. When a link fails, the bond moves traffic to the surviving NIC and carries on.

That is also the problem. **A bond with one dead slave looks healthy from the outside.** Pings answer, the application works, and the only evidence is a counter in `/proc/net/bonding/bond0`. The redundancy you paid for is gone and nothing has told you.

This script checks every bond on the host, and keeps a small state file so it can report what changed since the last run: a failover, or a link failure count that went up.

## Prerequisites

- Ruby 2.7 or newer (tested on Ruby 3.3). Standard library only: `json`, `optparse`, `time`.
- Linux with the `bonding` kernel module loaded and at least one bond configured.
- No root needed. `/proc/net/bonding/*` is world-readable on stock kernels.
- A writable location for the state file. The default is `/var/tmp/bond_failover_monitor.json`.

## Usage

```bash
# Check every bond on this host
ruby bond_failover_monitor.rb

# Keep the state file somewhere else
ruby bond_failover_monitor.rb --state /var/lib/monitoring/bonds.json

# JSON for a monitoring pipeline, no state file
ruby bond_failover_monitor.rb --json --no-state

# Run against saved copies of the status files
ruby bond_failover_monitor.rb --proc-dir ./fixtures/run1 --state ./state.json
```

Exit codes: `0` healthy, `1` warnings, `2` critical, `3` the script could not run.

## How it works

### Step 1: Parsing `Key: value` lines

`parse_block` splits each line on the first colon and stores the pair in a hash. The `||=` keeps the first value seen for a key. That matters in 802.3ad (LACP) mode, where a slave block contains nested `details actor lacp pdu` sections that repeat keys such as `port state`.

### Step 2: Splitting the file into bond and slaves

`text.split(/^(?=Slave Interface:)/)` uses a lookahead, so the split happens just before each `Slave Interface:` line and the line itself stays with its block. The first piece is the bond header. The rest are slaves.

The result is a plain hash of strings and integers. Because it is plain data, the same hash can be printed, compared, and written to the state file as JSON without any conversion.

### Step 3: Rules that need no history

`evaluate` first applies checks that only look at the current file: bond down, slave down, a single-slave bond, slaves at different speeds, half duplex, link monitoring switched off, and for LACP a slave whose `Aggregator ID` differs from the active aggregator. That last one means the NIC is cabled to a switch port outside the port-channel, so it carries no traffic even though its link is up.

A down slave is CRIT even though the bond still works. The bond has no redundancy left, and that is the condition you want to hear about.

### Step 4: Rules that compare with the last run

If a previous record exists for this bond, the script compares the active slave and each slave's `Link Failure Count`. A changed active slave is a failover. A higher count is a link that dropped, even if it has since come back.

The state file is written to a temporary name and then renamed. A rename on the same filesystem is atomic, so a crash never leaves a half-written file for the next run to choke on.

### Step 5: Reporting

The text report prints one line per bond, one line per slave, then the findings. `--json` emits the same data for a monitoring system. The exit code is the worst level found.

## Example output

The output below comes from running the script on Ruby 3.3 against two sets of status files: a healthy pair of bonds, then the same bonds after `eth0` went down and `eth3` renegotiated at 1 Gb into a different aggregator. The sandbox has no physical bond, so the files are fixtures in the kernel's format.

```text
$ ruby bond_failover_monitor.rb --proc-dir fixtures/run1 --state state.json
bond0    OK    mode=fault-tolerance (active-backup)  active=eth0
  eth0       up    10000 Mbps  full     failures=0
  eth1       up    10000 Mbps  full     failures=1

bond1    OK    mode=IEEE 802.3ad Dynamic link aggregation  active=-
  eth2       up    10000 Mbps  full     failures=0
  eth3       up    10000 Mbps  full     failures=0

Summary: 2 bond(s), 0 critical, 0 warning(s) -> OK
exit=0

$ ruby bond_failover_monitor.rb --proc-dir fixtures/run2 --state state.json
bond0    CRIT  mode=fault-tolerance (active-backup)  active=eth1
  eth0       down  Unknown     Unknown  failures=1
  eth1       up    10000 Mbps  full     failures=1
  [CRIT] slave eth0 is down - redundancy lost
  [WARN] active slave is eth1, primary is eth0
  [WARN] failover since last run: eth0 -> eth1
  [WARN] slave eth0 link failures 0 -> 1 (+1 since last run)

bond1    WARN  mode=IEEE 802.3ad Dynamic link aggregation  active=-
  eth2       up    10000 Mbps  full     failures=0
  eth3       up    1000 Mbps   full     failures=2
  [WARN] slaves run at different speeds: 10000 Mbps vs 1000 Mbps
  [WARN] slave eth3 is in aggregator 2, active is 1 (not in the LACP bundle)
  [WARN] slave eth3 link failures 0 -> 2 (+2 since last run)

Summary: 2 bond(s), 1 critical, 6 warning(s) -> CRIT
exit=2
```

## Troubleshooting

- **`No bonds found`**: the bonding module is not loaded or no bond exists. Check with `lsmod | grep bonding` and `ls /proc/net/bonding`. Hosts that use the `team` driver or Open vSwitch bonds do not appear here.
- **Every run reports the same failure count increase**: the state file is not being saved. Check that the user running the script can write to the `--state` path.
- **Failover reported after a reboot**: the kernel resets `Link Failure Count` to zero at boot and the active slave may differ. Delete the state file as part of your boot sequence, or accept one noisy run.
- **`active slave is eth1, primary is eth0` never clears**: the bond's `primary_reselect` policy may be `failure`, which keeps traffic on the current slave after the primary recovers. That is a configuration choice, not a fault.
- **Tested against fixtures**: the parser was verified against active-backup and 802.3ad status files, not a live bond. Other modes (balance-rr, balance-xor, balance-tlb, balance-alb) use the same per-slave fields, but check the first run by eye against `cat /proc/net/bonding/bond0`.

## Extending

- Send WARN and CRIT findings to Slack or email. The `alert-notifier` tool in the same repo takes JSON on standard input.
- Read `/sys/class/net/<slave>/statistics/rx_errors` for each slave and flag a NIC that is up but collecting errors.
- Add a `--expect-slaves N` option so a bond that lost a slave from its configuration is caught too.
- Decode the LACP `port state` bits to report a partner that has stopped collecting or distributing.

## References

- [Linux kernel: Ethernet Bonding Driver HOWTO](https://www.kernel.org/doc/html/latest/networking/bonding.html)
- [Ruby docs: OptionParser](https://docs.ruby-lang.org/en/3.3/OptionParser.html)
- [Ruby docs: JSON](https://docs.ruby-lang.org/en/3.3/JSON.html)
- Full tutorial on [tha-shed.com](https://tha-shed.com/)

## License

MIT. See the repository [LICENSE](../LICENSE).
