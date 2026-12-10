# log-pii-scrubber

A vendor wants your app logs. Those logs contain customer emails, client IPs, a bearer token and somebody's card number. Here is a stdlib-only Ruby scrubber that redacts them, or swaps them for stable HMAC tokens so you can still trace one user through the incident.

![diagram](img/pii-scrubber-flow.png)

> Tutorial: Ruby for DevOps: Scrub PII and Secrets from Logs Before You Share Them (Redact or Pseudonymize with HMAC) — on [tha-shed.com](https://tha-shed.com/)

## Why

Every on-call engineer has done it: grabbed a few hundred lines of `app.log` and pasted them into a vendor ticket, a GitHub issue or a chat with an AI assistant. The OWASP Logging Cheat Sheet lists session IDs, access tokens, passwords, payment card data and personal data among the things that should be removed, masked, sanitized, hashed or encrypted before they ever reach a log. In practice, legacy apps and debug logging put them there anyway.

The fix is a one-command step before anything leaves your hands. `log_pii_scrubber.rb` streams any number of log files (or stdin) through an ordered set of regex rules. It writes a scrubbed copy and an optional JSON report of what it found, so you also learn which services are logging things they shouldn't.

## Prerequisites

- **Ruby 2.7+** (tested on 3.3.6). No gems: only `openssl`, `optparse` and `json` from the standard library.
- **Any OS**: Linux, macOS or Windows. The script just reads text files.
- For pseudo mode, a secret of 16+ characters in an environment variable (default `LOG_SCRUB_KEY`). Generate one with `ruby -rsecurerandom -e 'puts SecureRandom.hex(32)'` and keep it in your secrets manager, not in a script.

## Usage

```bash
ruby log_pii_scrubber.rb app.log                       # redact to stdout
ruby log_pii_scrubber.rb -o scrubbed/ *.log              # write <name>.scrubbed files
export LOG_SCRUB_KEY=$(ruby -rsecurerandom -e 'puts SecureRandom.hex(32)')
ruby log_pii_scrubber.rb -m pseudo --keep-subnet --report report.json app.log
zcat old.log.gz | ruby log_pii_scrubber.rb - > old.scrubbed.log
```

Sample input used for the example output (save it as `sample.log` to reproduce):

```text
2026-12-10T09:14:02Z INFO login ok user=alice.ng@example.com ip=203.0.113.42
2026-12-10T09:14:05Z WARN slow query from 10.20.30.41 took 2300ms order_id=4111111111111112
2026-12-10T09:14:09Z INFO charge card=4111 1111 1111 1111 amount=42.00 user=alice.ng@example.com
2026-12-10T09:15:11Z DEBUG Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.c2lnbmF0dXJlLWhlcmU
2026-12-10T09:15:30Z ERROR s3 upload failed key=AKIAIOSFODNN7EXAMPLE password=hunter2!
2026-12-10T09:16:00Z INFO ipv6 client 2001:db8:85a3:0:0:8a2e:370:7334 from 203.0.113.42
```

## How it works

### 1. The rule table

`RULES` is an ordered array of hashes: a `name`, a regex `re` and an optional `valid` lambda. Order is deliberate. Credential-shaped tokens (JWT, `AKIA…`/`ASIA…` keys, `Bearer …`, `password=…`) go first because they are the most damaging and the most specific. Emails, cards and IP addresses come after.

### 2. Keeping the key name with `\K`

Ruby's regex engine (Onigmo) won't accept a lookbehind with alternatives of different lengths inside `\b(?:password|passwd|…)=`. The first draft of this script failed with `invalid pattern in look-behind`. The fix is `\K`, which tells the engine to keep everything matched so far out of `$&`. So `gsub` replaces only the value, and you still see `password=[SECRET_KV]` in the output.

### 3. Validating before redacting

A naive 13–19 digit regex would wipe out order numbers, trace IDs and epoch timestamps. The card rule calls `luhn_valid?` first, the same mod-10 checksum card issuers use. In the sample, `4111 1111 1111 1111` (a well-known test card) is redacted and `order_id=4111111111111112` is left alone. About 1 in 10 random digit strings will still pass Luhn by chance, so read the troubleshooting section if that matters for your logs.

### 4. Redact vs. pseudonymize

In `redact` mode every hit becomes `[EMAIL]`, `[IPV4]` and so on. In `pseudo` mode, `token_for` computes `OpenSSL::HMAC.hexdigest('SHA256', key, "rule:value")` and keeps 10 hex characters. The same input and key always give the same token, which is why `alice.ng@example.com` appears twice as `[EMAIL:16bae84d8b]`. The script refuses to run pseudo mode with a short or missing key, because an unkeyed hash of an IPv4 address is trivially reversible.

`--keep-subnet` handles a common request: keep `203.0.113.x` so network people can still see which network a client was on.

### 5. Streaming and reporting

Files are read with `each_line`, so a 5 GB log never needs 5 GB of RAM. Invalid UTF-8 bytes are replaced instead of crashing the run. Counts per rule go to stderr, so stdout stays a clean scrubbed log you can pipe. `--report` writes the same counts as JSON for CI or audit evidence.

## Example output

Captured in the sandbox against the `sample.log` that ships in the repo folder. It's a real run, not a mock-up:

```text
$ ruby log_pii_scrubber.rb sample.log
2026-12-10T09:14:02Z INFO login ok user=[EMAIL] ip=[IPV4]
2026-12-10T09:14:05Z WARN slow query from [IPV4] took 2300ms order_id=4111111111111112
2026-12-10T09:14:09Z INFO charge card=[CARD] amount=42.00 user=[EMAIL]
2026-12-10T09:15:11Z DEBUG Authorization: Bearer [JWT]
2026-12-10T09:15:30Z ERROR s3 upload failed key=[AWS_KEY] password=[SECRET_KV]
2026-12-10T09:16:00Z INFO ipv6 client [IPV6] from [IPV4]
scrubbed 6 lines in 1 file(s): email=2 ipv4=3 card=1 jwt=1 aws_key=1 secret_kv=1 ipv6=1

$ LOG_SCRUB_KEY=... ruby log_pii_scrubber.rb -m pseudo --keep-subnet --report report.json sample.log
2026-12-10T09:14:02Z INFO login ok user=[EMAIL:16bae84d8b] ip=203.0.113.x
2026-12-10T09:14:05Z WARN slow query from 10.20.30.x took 2300ms order_id=4111111111111112
2026-12-10T09:14:09Z INFO charge card=[CARD:7b1796be56] amount=42.00 user=[EMAIL:16bae84d8b]
2026-12-10T09:15:11Z DEBUG Authorization: Bearer [JWT:86b712c4e3]
2026-12-10T09:15:30Z ERROR s3 upload failed key=[AWS_KEY:c0874f8921] password=[SECRET_KV:1c8371238a]
2026-12-10T09:16:00Z INFO ipv6 client [IPV6:b7b735a91c] from 203.0.113.x
scrubbed 6 lines in 1 file(s): email=2 ipv4=3 card=1 jwt=1 aws_key=1 secret_kv=1 ipv6=1

$ ruby log_pii_scrubber.rb -m pseudo sample.log   # no key set
error: pseudo mode needs a key of 16+ chars in $LOG_SCRUB_KEY
exit=1
```

## Troubleshooting

- **`invalid pattern in look-behind`**: you added a rule with a variable-length lookbehind. Rewrite it with `\K`, as the `secret_kv` rule does.
- **Order IDs or timestamps redacted as `[CARD]`**: some of them will pass Luhn by chance. Run with `--only jwt,aws_key,bearer,secret_kv,email,ipv4,ipv6` to skip the card rule, or tighten it to known issuer prefixes (4, 5[1-5], 3[47]…).
- **Version strings like `1.2.3.4` become `[IPV4]`**: they are valid dotted quads. Add a validator lambda that rejects your known version patterns, or use `--keep-subnet` so the damage is visible.
- **Pseudo tokens differ between runs**: a different key gives different tokens. Use one key per investigation and store it with the case.
- **Something still leaked**: regex only catches what it knows about. Names, street addresses and free-text notes need structured logging, or a dedicated DLP tool. Spot-check the output before you send it.

## Extending

- Add rules for your own secret formats (GitHub `ghp_` tokens, Slack `xox?-`, Stripe `sk_live_`), and give each one a unit test.
- Load rules from a YAML file so security can update patterns without touching Ruby.
- Run it as a `logrotate` `postrotate` hook, so rotated logs are scrubbed before they're shipped off-host.
- Add `--fail-on-find` so a CI job fails when test logs contain real-looking secrets.
- Parse JSON-lines logs with `JSON.parse` and scrub field by field, for example always hashing `user.email`.

## References

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [Ruby OpenSSL::HMAC](https://docs.ruby-lang.org/en/master/OpenSSL/HMAC.html)
- [Ruby Regexp docs (\K, lookbehind)](https://docs.ruby-lang.org/en/master/Regexp.html)
- [Luhn algorithm](https://en.wikipedia.org/wiki/Luhn_algorithm)
- [Tutorial on tha-shed.com](https://tha-shed.com/)
