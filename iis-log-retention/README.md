# iis-log-retention

IIS writes a log per site per day and never deletes one. Years later the C: drive fills and the web server stops logging, or stops serving. This stdlib-only Ruby script compresses old logs (verified before deleting the original), expires ancient archives, and never touches the file IIS is still writing.

![Lifecycle of an IIS log file under iis_log_retention.rb: active skipped, recent kept, older gzipped and verified, oldest archives deleted](img/iis-log-lifecycle.png)

## The problem

By default IIS logs every request to `C:\inetpub\logs\LogFiles\W3SVC<siteid>\u_exYYMMDD.log`. A busy site writes hundreds of megabytes a day and IIS has no retention setting. Eventually the system drive fills.

The usual fix is a scheduled PowerShell one-liner that deletes anything older than 30 days. That throws away logs you may need for a security investigation, and it happily deletes by modified time, which tools like antivirus can reset.

W3C logs are plain text and compress around 90%. Keep them, compressed, for longer, and only delete the archives.

## Prerequisites

- Ruby 2.7+ (tested on Ruby 3.3.6). Stdlib only: `zlib`, `fileutils`, `json`, `date`, `optparse`.
- Windows Server with IIS, run as an account that can modify the log folders (SYSTEM via Task Scheduler is typical).
- Any OS for testing against a copy of the log tree: the script is pure file logic.

## Usage

```bash
ruby iis_log_retention.rb                                   # dry run on C:/inetpub/logs/LogFiles
ruby iis_log_retention.rb --apply --compress-after 7 --delete-after 365
ruby iis_log_retention.rb --root D:\IISLogs --json --apply
ruby iis_log_retention.rb --root /tmp/LogFiles --today 2026-12-12   # test against a copy
```

## How it works

- **Date from the name.** `u_ex261201.log` means 2026-12-01 regardless of mtime. Hourly (`u_exYYMMDDHH`) and legacy `exYYMMDD` names parse too; anything else falls back to mtime.
- **Never the active file.** IIS rolls over at midnight UTC by default, so "today" is the UTC date (`--local-time` if the site uses LocalTimeRollover). Age 0 is always skipped.
- **Verify before delete.** gzip writes to a `.tmp`, is re-read to compare CRC32 and byte count, renamed, given the original mtime, and only then is the `.log` removed.
- **Dry run by default.** Nothing changes without `--apply`. Locked files are reported (exit 1) and the run continues.

### Step 1: Parse the date from the file name

The regex covers `u_ex`, `ex`, `nc`, `in` prefixes, optional hour, the `_x` custom-field suffix, and an optional `.gz`.

```ruby
NAME_RE = /\A(?:u_)?(?:ex|nc|in)(\d{2})(\d{2})(\d{2})(\d{2})?(?:_x)?\.log(\.gz)?\z/i
```

### Step 2: Decide each file's fate

Age 0 or less: skip. Archive older than `--delete-after`: delete. Plain log older than `--compress-after`: gzip. Everything else: keep. An old uncompressed log is compressed first and deleted on a later run, never deleted outright.

```ruby
if age <= 0
  site[:skipped_active] += 1
elsif gz && age > delete_after
  # delete
elsif !gz && age > compress_after
  # compress
end
```

### Step 3: Compress, verify, then delete

Streaming 1 MB at a time keeps memory flat even for multi-GB logs.

```ruby
Zlib::GzipReader.open(tmp) do |gz|
  while (chunk = gz.read(1 << 20))
    vcrc = Zlib.crc32(chunk, vcrc)
    vsize += chunk.bytesize
  end
end
raise "verify failed for #{src}" unless vcrc == crc && vsize == size
```

### Step 4: Schedule it

Run nightly from Task Scheduler as SYSTEM after a few dry runs look right.

```ruby
schtasks /Create /TN "IIS log retention" /SC DAILY /ST 02:30 /RU SYSTEM ^
  /TR "C:\Ruby33-x64\bin\ruby.exe C:\tools\iis_log_retention.rb --apply --json"
```

## Example output

```text
$ ruby iis_log_retention.rb --root /tmp/LogFiles --today 2026-12-12
IIS log retention DRY RUN -- /tmp/LogFiles (today=2026-12-12)
  W3SVC1     compress=23  delete=29  keep=67  active=1
      gzip   u_ex261112.log (30d, 379.1 KB)
      gzip   u_ex261113.log (29d, 379.1 KB)
      gzip   u_ex261114.log (28d, 379.1 KB)
      ... 20 more
      delete u_ex260815.log.gz (119d)
      delete u_ex260816.log.gz (118d)
      ... 27 more
  W3SVC2     compress=23  delete=0   keep=16  active=1
      gzip   u_ex261112.log (30d, 379.1 KB)
      gzip   u_ex261113.log (29d, 379.1 KB)
      gzip   u_ex261114.log (28d, 379.1 KB)
      ... 20 more
  total: 46 to compress, 29 to delete
  (dry run -- nothing changed; re-run with --apply)
exit=0

$ ruby iis_log_retention.rb --root /tmp/LogFiles --today 2026-12-12 --apply
IIS log retention APPLY -- /tmp/LogFiles (today=2026-12-12)
  W3SVC1     compress=23  delete=29  keep=67  active=1
      gzip   u_ex261112.log (30d, 379.1 KB) -> 26.4 KB (93% saved)
      gzip   u_ex261113.log (29d, 379.1 KB) -> 26.4 KB (93% saved)
      gzip   u_ex261114.log (28d, 379.1 KB) -> 26.4 KB (93% saved)
      ... 20 more
      delete u_ex260815.log.gz (119d)
      delete u_ex260816.log.gz (118d)
      ... 27 more
  W3SVC2     compress=23  delete=0   keep=16  active=1
      gzip   u_ex261112.log (30d, 379.1 KB) -> 26.4 KB (93% saved)
      gzip   u_ex261113.log (29d, 379.1 KB) -> 26.4 KB (93% saved)
      gzip   u_ex261114.log (28d, 379.1 KB) -> 26.4 KB (93% saved)
      ... 20 more
  total: 46 to compress, 29 to delete
  disk: 26.2 MB -> 9.4 MB (freed 16.8 MB)
exit=0

$ ruby test_iis_log_retention.rb
Finished in 0.004299s, 1395.7322 runs/s, 3954.5745 assertions/s.

6 runs, 17 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **Testing note:** all runs shown were against a generated 160-file W3C log tree on Linux. The script uses only portable Ruby, but run a dry run on a real server first and compare the plan with Explorer.
- **ERROR ... Permission denied**. Usually the active log held by IIS (only possible with LocalTimeRollover and the wrong `--local-time` setting) or an antivirus scan in progress. It's retried on the next run.
- **Nothing found**. Check the site's log directory in IIS Manager (Logging); many servers move logs to `D:\`. Use `--root`.
- **Central (per-server) W3C logging** writes to `W3SVC` without an ID; it is still picked up because every folder with `*.log` is scanned.
- **Your log shipper re-reads .gz files**. Exclude `*.gz` in the shipper's path pattern, or compress after the shipper's own lag window.

## Extending

- Move archives to cheaper storage (a NAS share or S3 via the AWS CLI) instead of deleting them.
- Add a free-space trigger: only compress when the drive is above N% used.
- Write a summary event to the Application event log with `eventcreate` so SCOM/Sentinel can alert on failures.
- Cover HTTPERR (`C:\Windows\System32\LogFiles\HTTPERR`) and FTP logs with additional roots.

## Tests (Minitest)

<details><summary><code>test_iis_log_retention.rb</code></summary>

```ruby
# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require 'zlib'
require_relative 'iis_log_retention'

class IisLogRetentionTest < Minitest::Test
  TODAY = Date.new(2026, 12, 12)

  def with_tree
    Dir.mktmpdir do |root|
      dir = File.join(root, 'W3SVC1')
      FileUtils.mkdir_p(dir)
      yield root, dir
    end
  end

  def test_parses_daily_hourly_and_gz_names
    assert_equal Date.new(2026, 12, 1), IisLogRetention.log_date('u_ex261201.log')
    assert_equal Date.new(2026, 12, 1), IisLogRetention.log_date('u_ex26120113.log')
    assert_equal Date.new(2026, 12, 1), IisLogRetention.log_date('u_ex261201.log.gz')
    assert_equal Date.new(2026, 12, 1), IisLogRetention.log_date('ex261201.log')
  end

  def test_active_file_never_touched_even_if_old_mtime
    with_tree do |root, dir|
      f = File.join(dir, 'u_ex261212.log')
      File.write(f, 'x' * 100)
      File.utime(Time.at(0), Time.at(0), f) # ancient mtime, but the name says today
      r = IisLogRetention.run(root: root, compress_after: 1, delete_after: 2, apply: true, today: TODAY)
      assert File.exist?(f)
      assert_equal 1, r[:sites][0][:skipped_active]
    end
  end

  def test_compress_roundtrips_and_removes_original
    with_tree do |root, dir|
      f = File.join(dir, 'u_ex261101.log')
      body = "#Fields: date time\n" + ("2026-11-01 00:00:00 GET /\n" * 5000)
      File.write(f, body)
      r = IisLogRetention.run(root: root, compress_after: 7, delete_after: 90, apply: true, today: TODAY)
      refute File.exist?(f)
      assert_equal body, Zlib::GzipReader.open("#{f}.gz", &:read)
      assert_operator r[:bytes_after], :<, r[:bytes_before]
      assert_empty Dir.glob(File.join(dir, '*.tmp'))
    end
  end

  def test_dry_run_changes_nothing
    with_tree do |root, dir|
      f = File.join(dir, 'u_ex260101.log')
      File.write(f, 'old')
      r = IisLogRetention.run(root: root, compress_after: 7, delete_after: 90, apply: false, today: TODAY)
      assert File.exist?(f)
      assert_equal 1, r[:compressed]
    end
  end

  def test_old_archives_deleted_but_uncompressed_old_logs_are_compressed_not_deleted
    with_tree do |root, dir|
      gz = File.join(dir, 'u_ex260101.log.gz')
      log = File.join(dir, 'u_ex260102.log')
      Zlib::GzipWriter.open(gz) { |g| g.write 'a' }
      File.write(log, 'b')
      IisLogRetention.run(root: root, compress_after: 7, delete_after: 90, apply: true, today: TODAY)
      refute File.exist?(gz)
      assert File.exist?("#{log}.gz") # compressed now, deleted on a later run
    end
  end

  def test_locked_file_is_reported_not_fatal
    with_tree do |root, dir|
      File.write(File.join(dir, 'u_ex261101.log'), 'locked')
      File.write(File.join(dir, 'u_ex261102.log'), 'fine')
      orig = IisLogRetention.method(:compress)
      IisLogRetention.define_singleton_method(:compress) do |src|
        raise Errno::EACCES, src if src.end_with?('261101.log') # what IIS/AV locks look like
        orig.call(src)
      end
      r = IisLogRetention.run(root: root, compress_after: 7, delete_after: 90, apply: true, today: TODAY)
      assert_equal 1, r[:errors].size
      assert File.exist?(File.join(dir, 'u_ex261102.log.gz'))
    ensure
      IisLogRetention.define_singleton_method(:compress, orig) if orig
    end
  end
end
```

</details>

## Fixture generator used for the example output

<details><summary><code>make_fixture.rb</code></summary>

```ruby
# Builds a fake IIS log tree: 2 sites, 120 days of daily W3C logs (old ones pre-gzipped).
require 'date'; require 'zlib'; require 'fileutils'
root = ARGV[0] || 'LogFiles'; today = Date.iso8601(ARGV[1] || '2026-12-12')
FileUtils.rm_rf(root)
line = ->(d, i) { "#{d} 0#{i % 9}:1#{i % 6}:22 10.0.0.5 GET /api/orders/#{i} - 443 - 203.0.113.#{i % 250} Mozilla/5.0 - 200 0 0 #{i % 400}\n" }
{ 'W3SVC1' => 120, 'W3SVC2' => 40 }.each do |site, days|
  dir = File.join(root, site); FileUtils.mkdir_p(dir)
  (0...days).each do |back|
    d = today - back
    name = File.join(dir, format('u_ex%02d%02d%02d.log', d.year % 100, d.month, d.day))
    body = "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n"
    body += (0...4000).map { |i| line.(d, i) }.join
    if back > 30
      Zlib::GzipWriter.open(name + '.gz') { |gz| gz.write body }
      File.utime(Time.now, d.to_time, name + '.gz')
    else
      File.write(name, body); File.utime(Time.now, d.to_time, name)
    end
  end
end
```

</details>

## References

- [Microsoft Learn: Managing IIS log file storage](https://learn.microsoft.com/en-us/iis/manage/provisioning-and-managing-iis/managing-iis-log-file-storage)
- [Ruby Zlib::GzipWriter docs](https://docs.ruby-lang.org/en/3.3/Zlib/GzipWriter.html)
- Tutorial: [tha-shed.com](https://tha-shed.com/) — "Ruby for DevOps: Compress and Expire IIS Logs Automatically"

## License

MIT — see the repository [LICENSE](../LICENSE).
