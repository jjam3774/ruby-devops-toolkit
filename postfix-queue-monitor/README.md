# postfix-queue-monitor

A zero-gem Ruby health check for the Postfix mail queue. It reads `postqueue -j`,
reports message counts / size / oldest age per queue, **groups deferral reasons so 400
"Connection timed out" lines collapse into one row**, ranks the recipient domains and
senders that are piling up, and exits with Nagios-style codes so cron, Nagios or Icinga
can page on it.

![Architecture](img/postfix-queue-flow.png)

## Why

`mailq` tells you *that* mail is stuck. It doesn't tell you whether it's one dead MX
host, a full mailbox at one customer, or a DNS outage — and it doesn't page anyone.
A deferred queue that quietly grows for a weekend is how password-reset and invoice
emails go missing.

## Prerequisites

| | |
|---|---|
| Ruby | 2.7+ (tested on 3.3.6) |
| Gems | none — `json`, `open3`, `optparse` from stdlib |
| OS | Linux/BSD with Postfix **3.1+** (`postqueue -j` was added in 3.1) |
| Privileges | a user allowed to run `postqueue` (root, or `postdrop` group members depending on `authorized_mailq_users`) |

## Usage

```bash
sudo ruby postfix_queue_monitor.rb                      # defaults: warn 50 / crit 200 deferred, warn 1h / crit 4h age
sudo ruby postfix_queue_monitor.rb --warn-deferred 20 --crit-deferred 100 --warn-age 30m --crit-age 2h
sudo ruby postfix_queue_monitor.rb --json               # for dashboards / log shipping
postqueue -j > q.jsonl && ruby postfix_queue_monitor.rb --input q.jsonl   # offline / from another host
```

| Option | Default | Meaning |
|---|---|---|
| `--warn-deferred N` / `--crit-deferred N` | 50 / 200 | deferred-queue size thresholds |
| `--warn-age DUR` / `--crit-age DUR` | 1h / 4h | age of the oldest *stuck* message (deferred/hold/incoming/maildrop) |
| `--warn-hold N` | 1 | held mail never leaves on its own — warn as soon as any exists |
| `--top N` | 5 | rows in each "top" table |
| `--input FILE` | — | read saved `postqueue -j` output (`-` = stdin) |

Exit codes: `0` OK, `1` WARN, `2` CRIT, `3` UNKNOWN (postqueue failed, bad JSON).

Cron example (mails only when non-zero, via a wrapper of your choice):

```cron
*/10 * * * * root /usr/bin/ruby /opt/ops/postfix_queue_monitor.rb --json > /var/lib/ops/mailq.json || logger -t mailq "queue alert"
```

## How it works

1. **Collect** — `Open3.capture3("postqueue", "-j")`. Each output line is one JSON object
   with `queue_name`, `queue_id`, `arrival_time`, `message_size`, `sender` and
   `recipients[]` (each with an optional `delay_reason`).
2. **Summarize** — per queue: count, bytes and oldest age. The `active` queue is mail
   that is being delivered *right now*, so it is never counted as "stuck" and never
   feeds the top-domain/sender tables.
3. **Normalize** — `normalize_reason` strips the parts that differ between otherwise
   identical failures: `connect to mx1.example[203.0.113.25]:25` and
   `connect to mx2.example[203.0.113.26]:25` both become `connect to <host>[*]:25`.
   It only rewrites the hostname when it's followed by a `[`, so prose like
   *"Host or domain name not found"* is left alone.
4. **Evaluate** — thresholds produce WARN/CRIT notes; the worst one becomes the exit code.

## Example output

Live, against Postfix 3.8.6 in a sandbox (outbound delivery deferred on purpose via
`defer_transports = smtp`, two messages put on hold with `postsuper -h`):

```
$ sudo ruby postfix_queue_monitor.rb --warn-deferred 5 --warn-age 1m
POSTFIX QUEUE WARN - 8 message(s) queued

QUEUE         MSGS     KBYTES     OLDEST
deferred         6        1.3       106s
hold             2        0.4       106s

Top delay reasons:
      8  deferred transport

Top recipient domains:
      5  mx-down.example
      3  corp-mail.test
...
WARN: 6 deferred (>= 5)
WARN: oldest stuck message 106s old
WARN: 2 message(s) on hold - someone must release or delete them
```

Against a 42-message fixture with realistic, varied delay reasons:

```
POSTFIX QUEUE CRIT - 42 message(s) queued

QUEUE         MSGS     KBYTES     OLDEST
active           2        1.8         2s
deferred        37      100.3       7.7h
hold             3        6.0        28m

Top delay reasons:
     16  connect to <host>[*]:25: Connection timed out
     16  host <host>[*] said: 452 4.2.2 Mailbox full (in reply to RCPT TO command)
      8  Host or domain name not found. Name service error for name=old-vendor.example type=MX: Host not found, try again
```

## Troubleshooting

- **`postqueue: fatal: usage: postqueue -f | ...`** — your Postfix is older than 3.1 and has
  no `-j`. Upgrade, or parse `mailq` text output instead (much more fragile).
- **`postqueue: warning: Mail system is down -- accessing queue directly`** — harmless; Postfix
  isn't running but the queue files are still readable.
- **Permission denied** — check `authorized_mailq_users` in `main.cf`, or run as root.
- **Everything shows as `deferred transport`** — that's the literal reason Postfix records when
  a transport is listed in `defer_transports` (e.g. during maintenance); it's not a bug.
- **Huge queues (100k+)** — the script holds the parsed queue in memory; at ~300 bytes per
  message that's still only tens of MB, but run it less often than every minute.

## Extending

- Ship the `--json` output to your metrics pipeline and graph deferred count over time.
- Add `--release-hold` / `--requeue` actions behind a confirmation flag (`postsuper -H ALL`, `postqueue -f`).
- Alert per recipient domain (e.g. CRIT if any single domain has >100 deferred).
- Track message IDs between runs in a state file to report "stuck for > N runs".

## References

- [postqueue(1) manual — `-j` JSON format](https://www.postfix.org/postqueue.1.html)
- [Postfix QSHAPE_README — reading queue shape](https://www.postfix.org/QSHAPE_README.html)
- [Ruby `Open3` docs](https://docs.ruby-lang.org/en/3.3/Open3.html)
- Tutorial write-up: [tha-shed.com](https://tha-shed.com)
