# disk-fill-forecast

**Samples df into a JSONL history and fits a least-squares trend per mount to alert on hours-until-full instead of % used.**

A 91% full disk that never grows is not an emergency. A 70% full disk growing 2 GiB an hour is. This Ruby script keeps a small history of `df` samples, fits a trend line per mount and alerts on *hours until full*.

Platform: **Linux** · Language: Ruby (standard library only)

Full tutorial: [Ruby for DevOps: Forecast When a Disk Will Fill (Linear-Trend Alerts from df)](https://tha-shed.com/?p=29366)

![Diagram: cron samples df into a JSONL history, a least-squares fit per mount projects the time until 95 percent used](img/disk-fill-forecast-flow.png)

## The problem

Most disk alerts are static thresholds: page at 90%, panic at 95%. That pages you about the archive volume that has sat at 91% for a year, and says nothing about the log volume that went from 60% to 85% overnight until it is almost too late.

What on-call actually needs to know is **how long until this fills up**. That takes a little history and a straight-line fit. No time-series database required: a JSON-lines file and 40 lines of least-squares maths in plain Ruby are enough.

## Prerequisites

- Ruby 2.7+ (tested on Ruby 3.3.6); standard library only (`json`, `optparse`, `time`, `fileutils`)
- Linux with GNU coreutils `df` (the `-P -k -T` flags); works on most BSDs with minor tweaks
- A scheduler (cron or a systemd timer) running it every 5-15 minutes so history builds up
- Write access to the history file location (default `~/.disk_fill_forecast/history.jsonl`)

## Usage

```bash
ruby disk_fill_forecast.rb --help
ruby disk_fill_forecast.rb                         # sample + forecast
ruby disk_fill_forecast.rb --history /var/lib/dff/history.jsonl
ruby disk_fill_forecast.rb --no-sample             # forecast from history only
ruby disk_fill_forecast.rb --window 12 --warn 72 --crit 12 --target 95
ruby disk_fill_forecast.rb --json
```

Exit codes: `0` OK, `1` WARN, `2` CRIT, `3` error.

## How it works

- **Sample cheaply.** Each run calls `df -P -k -T` once, drops pseudo filesystems (tmpfs, overlay, proc, cgroup and friends) and appends one JSON line per mount to a history file, holding an exclusive `flock` so two overlapping cron runs can't interleave lines.
- **Fit, don't diff.** Comparing just the first and last sample is fragile, because one log rotation skews it. Ordinary least squares over the whole window smooths noise, and **r²** says how much to trust the line.
- **Project from the fitted line.** hours_left = (target bytes - fitted bytes now) / slope. Flat or shrinking mounts report `never`, and mounts already past the target are CRIT immediately.
- **Don't page on jitter.** If r² is below 0.5 (noisy, bursty usage), the alert drops one level, so a CRIT becomes a WARN.

### Step 1: Parse `df` safely

`-P` forces POSIX one-line-per-filesystem output (long device names otherwise wrap onto two lines), `-k` fixes the unit at 1 KiB, and `-T` adds the filesystem type so pseudo filesystems can be skipped by type rather than by guessing from the mount path. Mount points with spaces are rejoined from the trailing fields.

### Step 2: Append to a JSONL history

One line per mount per run: `{ts, mount, fstype, size_kb, used_kb}`. JSON lines are append-friendly, `grep`-able, and a half-written line from a killed process is simply skipped by `load_history`'s `rescue JSON::ParserError` instead of breaking every future run.

### Step 3: Fit a line with least squares

`linear_fit` computes the slope and intercept of used-KiB against seconds, plus r². Timestamps are shifted to start at zero to keep the arithmetic well-conditioned. The slope is KiB/second, converted to GiB/hour for display.

### Step 4: Project hours to the target

The target defaults to **95%** (most filesystems reserve blocks for root, and many applications fail before 100%). `forecast` returns a state of `growing`, `flat_or_shrinking`, `over_target` or `insufficient` (fewer than `--min-samples` points), plus an ISO-8601 ETA.

### Step 5: Severity and exit codes

CRIT when full within `--crit` hours (default 12), WARN within `--warn` (default 72), with the r² downgrade above. Results sort worst-first, and the process exits 0/1/2 (3 on error), so the same script works as a cron mailer, a Nagios check or a CI gate.

## Example output

`$ ruby disk_fill_forecast.rb --history sample_history.jsonl --no-sample`

```text
SEV  MOUNT                      SIZE   USED    GROWTH/h     R2     TO 95%  NOTE
CRIT /scratch                  50.0G  97.0%    +0.00GiB   1.00        now  already past target
CRIT /var/log                  40.0G  87.2%    +0.35GiB   1.00       8.9h  eta 2026-12-20T05:55:55Z
WARN /data                    500.0G  70.4%    +2.00GiB   1.00       2.6d  eta 2026-12-22T10:31:38Z
OK   /srv                     100.0G  84.4%    +0.15GiB   0.11       3.1d  eta 2026-12-23T00:22:12Z
OK   /home                    200.0G  91.0%    -0.00GiB   0.68      never  flat or shrinking
OK   /boot                      1.0G  28.6%           -      -          ?  need 4 samples (have 1)
STATUS: CRIT
```

> Run against a 12-hour synthetic history (12 hourly samples per mount, plus one deliberately corrupt line). A live run on the sandbox correctly reported "need 4 samples (have 1)" on its first pass.

## History format

Each run appends one JSON object per mount to the history file (first lines of the synthetic test history shown):

```json
{"ts":1797674400,"mount":"/data","fstype":"xfs","size_kb":524288000,"used_kb":346079769.0}
{"ts":1797674400,"mount":"/var/log","fstype":"ext4","size_kb":41943040,"used_kb":32516598.0}
{"ts":1797674400,"mount":"/home","fstype":"ext4","size_kb":209715200,"used_kb":190845139.0}
{"ts":1797674400,"mount":"/srv","fstype":"ext4","size_kb":104857600,"used_kb":88437729.33385554}
{"ts":1797674400,"mount":"/scratch","fstype":"ext4","size_kb":52428800,"used_kb":50855936.0}
```

## Scheduling with a systemd timer

```ini
# /etc/systemd/system/disk-fill-forecast.service
[Service]
Type=oneshot
ExecStart=/usr/bin/ruby /opt/dff/disk_fill_forecast.rb --history /var/lib/dff/history.jsonl --json

# /etc/systemd/system/disk-fill-forecast.timer
[Timer]
OnCalendar=*:0/15
Persistent=true
[Install]
WantedBy=timers.target
```

## Troubleshooting

- **Every mount says `need 4 samples`.** Expected on the first runs. Schedule it, for example `*/15 * * * * ruby /opt/dff/disk_fill_forecast.rb --history /var/lib/dff/history.jsonl`, and forecasts start after an hour.
- **USED% differs from `df`'s Capacity column.** `df` computes used / (used + available), which excludes root-reserved blocks. This script uses used / size. Lower `--target` (e.g. 90) if you want headroom for the reserve.
- **Forecast swings after a cleanup.** A big delete makes the window non-linear. Shorten `--window` (e.g. 6 hours) for faster adaptation, or lengthen it for stability.
- **History file grows forever.** At 15-minute samples with 10 mounts it is about 1 MB/month. Rotate it with logrotate (`copytruncate`) or see Extending.

## Extending

- Prune history older than N days on each run (rewrite the file under the same `flock`).
- Track inode usage too (`df -i`) since a disk can "fill" on inodes with plenty of bytes free.
- Post CRIT results to Slack or Teams with the ETA in the message.
- Fit only the last N hours *and* the last 7 days and alert if either crosses the threshold (catches both bursts and slow creep).

## References

- [GNU coreutils: df invocation](https://www.gnu.org/software/coreutils/manual/html_node/df-invocation.html)
- [Ruby File#flock](https://docs.ruby-lang.org/en/master/File.html#method-i-flock)
- [Ruby JSON](https://docs.ruby-lang.org/en/master/JSON.html)
- [Wikipedia: Simple linear regression](https://en.wikipedia.org/wiki/Simple_linear_regression)

## License

MIT, see the repository [LICENSE](../LICENSE).
