# redis-health-check

A Redis health check in plain Ruby — **no `redis` gem, no `redis-cli`**. It speaks the
Redis wire protocol (RESP) over a `TCPSocket`, runs `INFO all`, and turns ~150 raw
counters into six verdicts with Nagios-style exit codes.

![Architecture](img/redis-health-flow.png)

## Why

Most Redis outages aren't "the process died". They're slower: memory creeps to
`maxmemory` and keys start getting evicted, a background save fails and Redis starts
refusing writes, a replica silently loses its master, or someone never set `maxmemory`
and the kernel OOM killer takes the box. All of that is visible in `INFO` — if
something reads it.

## Prerequisites

| | |
|---|---|
| Ruby | 2.7+ (tested on 3.3.6) |
| Gems | none (`socket`, `json`, `optparse`, `timeout`) |
| Redis | any version that speaks RESP2 (tested on 7.0.15) |
| OS | anything Ruby runs on — Linux, macOS, Windows |

## Usage

```bash
ruby redis_health_check.rb                                  # 127.0.0.1:6379
REDISCLI_AUTH='s3cret' ruby redis_health_check.rb --host cache01 --port 6380
REDISCLI_AUTH='s3cret' ruby redis_health_check.rb --user monitor   # Redis 6+ ACL user
ruby redis_health_check.rb --state /var/tmp/redis-6379.json --json # deltas + machine output
```

The password is read from `REDISCLI_AUTH` (the same variable `redis-cli` uses), so it
never appears in `ps` output or shell history.

| Check | WARN | CRIT |
|---|---|---|
| memory | ≥ `--mem-warn` % of maxmemory (80), or **maxmemory not set** | ≥ `--mem-crit` % (90) |
| evictions | any keys evicted since the previous run (`--state`) | — |
| fragmentation | ratio > `--frag-warn` (1.5) | ratio < 1.0 (swapping) |
| rdb / aof | unsaved changes older than `--save-age` (3600 s) | last BGSAVE / AOF write failed |
| replication | replica I/O lag > 30 s | replica link DOWN |
| clients | ≥ 80 % of maxclients | connections rejected since previous run |

Fragmentation is ignored while the dataset is under `--frag-min-mb` (100 MB) — on tiny
instances the allocator's fixed overhead makes the ratio meaningless (you'll see 4–9×).

Exit codes: `0` OK, `1` WARN, `2` CRIT, `3` UNKNOWN (connection refused, timeout, `NOAUTH`).

## How it works

1. **`Client#call`** encodes a command as a RESP array
   (`*2\r\n$4\r\nINFO\r\n$3\r\nall\r\n`) and `read_reply` decodes the five RESP2 reply
   types: `+` simple string, `-` error (raised as `ProtocolError`), `:` integer,
   `$` bulk string, `*` array.
2. **`parse_info`** turns the `key:value` lines into a Hash, skipping `# Section` headers.
3. **`CONFIG GET maxclients`** is attempted but rescued — managed Redis services often
   rename or disable `CONFIG`.
4. **`evaluate`** is a pure function of the INFO hash, the options and the previous
   sample, which makes it easy to unit-test without a server.
5. With `--state`, `evicted_keys` and `rejected_connections` are saved after each run so
   the next run alerts on *new* evictions rather than a lifetime total.

## Example output

Live against Redis 7.0.15 — a 2 MB `allkeys-lru` instance before and after writing
6,000 × 512-byte keys, a replica pointed at a dead master, and a forgotten password:

```
$ REDISCLI_AUTH=*** ruby redis_health_check.rb --port 6390 --state /tmp/r6390.json
REDIS CRIT - 127.0.0.1:6390 (redis 7.0.15, role master, up 10s)
  [CRIT] memory        100.1% of maxmemory (2.0MB / 2.0MB, policy allkeys-lru)
  [WARN] evictions     4554 key(s) evicted since last run 0s ago
  [OK  ] fragmentation ratio 4.36 (ignored: dataset < 100.0MB)
  [OK  ] rdb           last save 10s ago, 13481 unsaved change(s)
  [OK  ] replication   master with 0 connected replica(s)
  [OK  ] clients       1/10000 clients (0.0%)

$ ruby redis_health_check.rb --port 6391   # replica of a dead master
REDIS CRIT - 127.0.0.1:6391 (redis 7.0.15, role slave, up 11s)
  [WARN] memory        maxmemory not set - Redis will grow until the OOM killer steps in (used 943.1KB)
  [CRIT] replication   replica link to 127.0.0.1:6399 is DOWN (never synced since startup)

$ ruby redis_health_check.rb --port 6390   # forgot the password
REDIS UNKNOWN - 127.0.0.1:6390: ProtocolError: NOAUTH Authentication required.
```

## Troubleshooting

- **`NOAUTH` / `WRONGPASS`** — set `REDISCLI_AUTH`; with ACLs also pass `--user`.
- **`ERR unknown command 'CONFIG'`** — expected on many managed services; the clients
  check falls back to "maxclients unknown".
- **TLS-only endpoints** (port 6380 on many clouds) — this client is plain TCP. Wrap the
  socket with `OpenSSL::SSL::SSLSocket` (see Extending) or run it from a host with stunnel.
- **First run with `--state` shows no eviction delta** — there's no previous sample yet; the
  second run will.
- **Fragmentation always "ignored"** — lower `--frag-min-mb` if your production dataset is small.

## Extending

- TLS: `ssl = OpenSSL::SSL::SSLSocket.new(TCPSocket.new(h, p), ctx); ssl.connect` and use it as `@sock`.
- Loop over a list of `host:port` targets with threads for a fleet view.
- Add `LATENCY LATEST` and `SLOWLOG GET 10` to the report.
- Track `keyspace_hits` / `keyspace_misses` deltas for a cache hit-ratio check.

## References

- [Redis `INFO` command](https://redis.io/docs/latest/commands/info/)
- [Redis serialization protocol (RESP) spec](https://redis.io/docs/latest/develop/reference/protocol-spec/)
- [Redis key eviction](https://redis.io/docs/latest/develop/reference/eviction/)
- [Ruby `TCPSocket` docs](https://docs.ruby-lang.org/en/3.3/TCPSocket.html)
- Tutorial write-up: [tha-shed.com](https://tha-shed.com)
