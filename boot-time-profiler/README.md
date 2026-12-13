# boot-time-profiler

Rank the slowest systemd units at boot, enforce a boot-time budget, and flag regressions vs. history.

![Data flow: systemd-analyze output is parsed, ranked, checked against a budget and compared to a JSONL history](img/boot-profiler-flow.png)

## The problem

Boot time is one of those numbers nobody watches until it hurts: an autoscaling group that's slow to add capacity, a patch night that overruns, or a `NetworkManager-wait-online.service` that quietly started timing out after a network change. `systemd-analyze` already has the data, but it only shows one boot, with no history and no thresholds.

**boot_time_profiler.rb** wraps `systemd-analyze time` and `blame`, converts systemd's human-readable durations into numbers, ranks the slowest units, and keeps a one-line-per-boot JSONL history. If total boot time goes over your budget, or a unit gets meaningfully slower than its usual time, it exits `1`, so it slots straight into a systemd oneshot, a cron `@reboot` job, or your monitoring.

## Prerequisites

- Ruby 2.7+ (tested on Ruby 3.3.6); standard library only (`optparse`, `json`, `open3`). No gems needed.
- A Linux host booted with systemd (any modern Ubuntu, Debian, RHEL/Rocky/Alma, Fedora, SUSE, Arch).
- No root needed to read boot timings. Write access to wherever you keep the history file (e.g. `/var/lib/boot-profiler/`).
- Optional: captured `time.txt` and `blame.txt` from another machine, for offline analysis with `--from-dir`.

## Usage

```bash
ruby boot_time_profiler.rb                                  # analyse this host
ruby boot_time_profiler.rb --top 15 --budget 45             # exit 1 if boot > 45s
ruby boot_time_profiler.rb --history /var/lib/boot-profiler/history.jsonl
ruby boot_time_profiler.rb --from-dir ./captured --json     # analyse another host's output
```

## How it works

### Parsing systemd's durations

systemd prints durations for humans: `345ms`, `2.104s`, `1min 2.345s`, even `1h 3min 4s`. `parse_duration` uses one regex, `scan(/(\d+(?:\.\d+)?)\s*(h|min|ms|us|s)\b/)`, to pull every number/unit pair and multiplies each by a lookup table. The alternation order matters: `min` and `ms` come before `s`, so `2min` isn't read as `2m` + `in`.

### Reading the phase breakdown

`systemd-analyze time` prints one line like `Startup finished in 2.844s (kernel) + 6.120s (initrd) + 31.507s (userspace) = 46.585s`. Firmware and loader phases only appear on UEFI machines, so the parser splits on `=` and `+` and keeps whatever `(phase)` labels are present instead of assuming a fixed format. If boot hasn't finished yet (a unit is still starting), there is no "Startup finished" line, and the script exits `2` with a clear message.

### Ranking units

Each `blame` line is *duration* followed by *unit*. The unit name is always the last token, and durations can contain spaces, so the regex is `/\A(.+?)\s+(\S+)\z/`. Lines that don't parse are skipped rather than crashing the run. The text report draws a 30-character bar scaled to the slowest unit, so the outlier stands out at a glance.

### History and regression detection

Each run appends `{"at":...,"total":...,"units":{name: secs}}` to a JSONL file. The next run compares against the **median** of the last N boots (default 10). The median ignores the occasional fsck or cold-cache boot, where a mean would get dragged around.

A unit only counts as a regression if it's slower by **both** at least 2 seconds **and** 1.5x its baseline. Without the absolute floor, a unit going from 20ms to 60ms would show up as a 3x "regression" on every run. Units that weren't in any previous boot are listed separately as *new units*, which is often the real cause.

### One gotcha found while testing

The first version used `Hash.new { |h, k| h[k] = [] }` for the per-unit history. Every lookup during comparison then *inserted* the unit, so the "new units" list was always empty. The fix is a plain hash with `fetch(unit, [])`. It's a classic Ruby trap: an auto-vivifying default block changes the hash's keys as a side effect of reading it.

### Exit codes for automation

`0` = OK, `1` = over budget or regression, `2` = can't read data (not systemd, boot still in progress). To run it after every boot, use a oneshot unit ordered after `multi-user.target`, then alert on a non-zero exit.

## Example output

Tested with Ruby 3.3.6 against captured `systemd-analyze` output (the sandbox container doesn't boot with systemd). The output below is real. The last run shows how the script fails cleanly on a non-systemd host.

```text
$ ruby boot_time_profiler.rb --from-dir captured/ --history history.jsonl --budget 40 --no-save
Boot total: 46.58s  (firmware 4.21s + loader 1.90s + kernel 2.84s + initrd 6.12s + userspace 31.51s)
Budget:     40.00s  -> OVER BUDGET

Slowest 10 units:
   1. NetworkManager-wait-online.service    18.90s  ##############################
   2. docker.service                         7.31s  ############
   3. plymouth-quit-wait.service             4.88s  ########
   4. snapd.service                          3.20s  #####
   5. apt-daily-upgrade.service              2.95s  #####
   6. dev-mapper-vg0\x2droot.device          1.44s  ##
   7. systemd-journal-flush.service          1.12s  ##
   8. udisks2.service                        0.88s  #
   9. containerd.service                     0.64s  #
  10. fwupd.service                          0.41s  #

Versus median of last 3 boots (31.20s): +15.38s
  REGRESSION NetworkManager-wait-online.service: 6.10s -> 18.90s
  new units this boot: fwupd.service
[exit 1]

$ ruby boot_time_profiler.rb --from-dir captured/ --budget 60 --top 5
Boot total: 46.58s  (firmware 4.21s + loader 1.90s + kernel 2.84s + initrd 6.12s + userspace 31.51s)
Budget:     1m00.0s  -> ok

Slowest 5 units:
   1. NetworkManager-wait-online.service    18.90s  ##############################
   2. docker.service                         7.31s  ############
   3. plymouth-quit-wait.service             4.88s  ########
   4. snapd.service                          3.20s  #####
   5. apt-daily-upgrade.service              2.95s  #####
[exit 0]

$ ruby boot_time_profiler.rb   # on a non-systemd container
boot_time_profiler: systemd-analyze time failed: System has not been booted with systemd as init system (PID 1). Can't operate.
Failed to connect to bus: Host is down
[exit 2]
```

## Troubleshooting

- **`Bootup is not yet finished` / exit 2 right after boot:** some unit is still activating. Order your oneshot `After=multi-user.target`, or check `systemctl list-jobs`.
- **`System has not been booted with systemd`:** you're in a container or WSL1. Capture `systemd-analyze time` and `blame` on the real host, then use `--from-dir`.
- **`NetworkManager-wait-online` / `systemd-networkd-wait-online` at the top:** this is the most common culprit. It waits for *all* interfaces, including unplugged NICs. Use `--any` or limit it to specific interfaces.
- **Blame times add up to more than the total:** that's expected. Units start in parallel, and `blame` shows each unit's own activation time. Use `systemd-analyze critical-chain` to see what was actually on the critical path.
- **Lots of false regressions on VMs:** raise the thresholds in `compare(min_delta:, min_ratio:)` or increase `--keep`. Noisy-neighbour boots vary more than bare metal.

## Extending

- Parse `systemd-analyze critical-chain --no-pager` and report only units on the critical path.
- Push `total` and per-phase timings to Prometheus via the node_exporter textfile collector.
- Ship the JSONL history to a central host and compare boot times across a fleet of identical machines.
- Run `systemd-analyze plot > boot.svg` whenever a regression fires, and attach it to the alert.

## References

- [systemd-analyze(1) man page](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html)
- [Ruby Open3 docs](https://docs.ruby-lang.org/en/3.3/Open3.html)
- [Ruby OptionParser docs](https://docs.ruby-lang.org/en/3.3/OptionParser.html)
- Tutorial: *Ruby for DevOps: Profile systemd Boot Time and Catch Boot Regressions* on [tha-shed.com](https://tha-shed.com/)
