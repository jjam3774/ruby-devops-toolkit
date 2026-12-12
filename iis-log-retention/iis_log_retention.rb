#!/usr/bin/env ruby
# frozen_string_literal: true
#
# iis_log_retention.rb -- keep IIS W3C logs from eating the C: drive.
#
# IIS writes one log per site per day (u_exYYMMDD.log, or u_exYYMMDDHH.log with
# hourly rollover) and never deletes anything. This script walks every
# W3SVC<id> folder and:
#   1. gzips logs older than --compress-after days (verified, then original removed)
#   2. deletes .log.gz archives older than --delete-after days
#   3. never touches the current period's file (IIS holds it open)
# It is a DRY RUN unless you pass --apply.
#
# Pure Ruby stdlib (zlib, fileutils, json) -- the same code runs on Linux, so
# you can test it against a copy of the log tree before pointing it at a server.
#
# Usage:
#   ruby iis_log_retention.rb                                   # dry run, default root
#   ruby iis_log_retention.rb --apply --compress-after 7 --delete-after 90
#   ruby iis_log_retention.rb --root D:\IISLogs --json --apply
#   ruby iis_log_retention.rb --local-time   # if the site uses LocalTimeRollover
#
# Exit codes: 0 OK, 1 some files failed (locked/permission), 3 bad arguments/root

require 'date'
require 'fileutils'
require 'json'
require 'optparse'
require 'zlib'

module IisLogRetention
  # u_ex261212.log, u_ex26121209.log, ex261212.log, u_ex261212_x.log (W3C custom)
  NAME_RE = /\A(?:u_)?(?:ex|nc|in)(\d{2})(\d{2})(\d{2})(\d{2})?(?:_x)?\.log(\.gz)?\z/i

  # Date a log covers, from its NAME (mtime changes when the file is copied or
  # touched by AV scanners; the name is what IIS itself used). Falls back to mtime.
  def self.log_date(path)
    if (m = File.basename(path).match(NAME_RE))
      Date.new(2000 + m[1].to_i, m[2].to_i, m[3].to_i)
    else
      File.mtime(path).to_date
    end
  rescue Date::Error
    File.mtime(path).to_date
  end

  def self.site_dirs(root)
    dirs = Dir.glob(File.join(root, '*')).select { |d| File.directory?(d) }
    # W3SVC1, W3SVC2..., FTPSVC1, plus any custom per-site folder holding logs
    dirs.select { |d| Dir.glob(File.join(d, '*.{log,gz}')).any? }.sort
  end

  # gzip src -> src.gz, keep mtime, verify by decompressing and comparing size+CRC,
  # then delete src. Writes to a .tmp first so a crash never leaves a half archive.
  def self.compress(src)
    dst = "#{src}.gz"
    tmp = "#{dst}.tmp"
    crc = 0
    size = 0
    File.open(src, 'rb') do |inp|
      Zlib::GzipWriter.open(tmp, Zlib::BEST_COMPRESSION) do |gz|
        gz.mtime = File.mtime(src)
        gz.orig_name = File.basename(src)
        while (chunk = inp.read(1 << 20))
          gz.write(chunk)
          crc = Zlib.crc32(chunk, crc)
          size += chunk.bytesize
        end
      end
    end
    vcrc = 0
    vsize = 0
    Zlib::GzipReader.open(tmp) do |gz|
      while (chunk = gz.read(1 << 20))
        vcrc = Zlib.crc32(chunk, vcrc)
        vsize += chunk.bytesize
      end
    end
    raise "verify failed for #{src}" unless vcrc == crc && vsize == size
    File.rename(tmp, dst)
    File.utime(File.atime(src), File.mtime(src), dst)
    File.delete(src)
    File.size(dst)
  ensure
    File.delete(tmp) if tmp && File.exist?(tmp)
  end

  def self.run(root:, compress_after:, delete_after:, apply:, today:)
    report = { root: root, apply: apply, today: today.to_s, sites: [], errors: [],
               compressed: 0, deleted: 0, bytes_before: 0, bytes_after: 0 }
    site_dirs(root).each do |dir|
      site = { site: File.basename(dir), compressed: [], deleted: [], kept: 0, skipped_active: 0 }
      Dir.glob(File.join(dir, '*.{log,gz}')).sort.each do |path|
        size = File.size(path)
        report[:bytes_before] += size
        date = log_date(path)
        age = (today - date).to_i
        gz = path.end_with?('.gz')

        if age <= 0
          site[:skipped_active] += 1 # today's (or future-dated) file: IIS is writing it
          report[:bytes_after] += size
        elsif gz && age > delete_after
          site[:deleted] << { file: File.basename(path), age_days: age, bytes: size }
          if apply
            begin
              File.delete(path)
            rescue SystemCallError => e
              report[:errors] << "#{path}: #{e.message}"
              report[:bytes_after] += size
            end
          end
        elsif !gz && age > compress_after
          entry = { file: File.basename(path), age_days: age, bytes: size }
          if apply
            begin
              entry[:gz_bytes] = compress(path)
              report[:bytes_after] += entry[:gz_bytes]
            rescue SystemCallError, Zlib::Error, RuntimeError => e
              report[:errors] << "#{path}: #{e.message}" # usually EACCES: still locked
              report[:bytes_after] += size
              next
            end
          else
            report[:bytes_after] += size # dry run: no estimate, report real sizes only
          end
          site[:compressed] << entry
        else
          site[:kept] += 1
          report[:bytes_after] += size
        end
      end
      report[:compressed] += site[:compressed].size
      report[:deleted] += site[:deleted].size
      report[:sites] << site
    end
    report
  end

  def self.human(bytes)
    units = %w[B KB MB GB TB]
    i = 0
    f = bytes.to_f
    while f >= 1024 && i < units.size - 1
      f /= 1024
      i += 1
    end
    format('%.1f %s', f, units[i])
  end

  def self.render(r)
    out = ["IIS log retention #{r[:apply] ? 'APPLY' : 'DRY RUN'} -- #{r[:root]} (today=#{r[:today]})"]
    r[:sites].each do |s|
      out << format('  %-10s compress=%-3d delete=%-3d keep=%-3d active=%d',
                    s[:site], s[:compressed].size, s[:deleted].size, s[:kept], s[:skipped_active])
      s[:compressed].first(3).each do |c|
        gz = c[:gz_bytes] ? " -> #{human(c[:gz_bytes])} (#{(100 - c[:gz_bytes] * 100.0 / c[:bytes]).round}% saved)" : ''
        out << "      gzip   #{c[:file]} (#{c[:age_days]}d, #{human(c[:bytes])})#{gz}"
      end
      out << "      ... #{s[:compressed].size - 3} more" if s[:compressed].size > 3
      s[:deleted].first(2).each { |d| out << "      delete #{d[:file]} (#{d[:age_days]}d)" }
      out << "      ... #{s[:deleted].size - 2} more" if s[:deleted].size > 2
    end
    out << "  total: #{r[:compressed]} to compress, #{r[:deleted]} to delete"
    if r[:apply]
      out << "  disk: #{human(r[:bytes_before])} -> #{human(r[:bytes_after])} " \
             "(freed #{human(r[:bytes_before] - r[:bytes_after])})"
    end
    r[:errors].each { |e| out << "  ERROR #{e}" }
    out << '  (dry run -- nothing changed; re-run with --apply)' unless r[:apply]
    out.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { root: 'C:/inetpub/logs/LogFiles', compress_after: 7, delete_after: 90,
           apply: false, json: false, local_time: false }
  OptionParser.new do |o|
    o.banner = 'Usage: iis_log_retention.rb [options]'
    o.on('--root DIR', 'IIS log root (default C:/inetpub/logs/LogFiles)') { |v| opts[:root] = v.tr('\\', '/') }
    o.on('--compress-after DAYS', Integer, 'gzip .log files older than DAYS (default 7)') { |v| opts[:compress_after] = v }
    o.on('--delete-after DAYS', Integer, 'delete .gz archives older than DAYS (default 90)') { |v| opts[:delete_after] = v }
    o.on('--apply', 'Actually change files (default is dry run)') { opts[:apply] = true }
    o.on('--local-time', 'Use local date for "today" (sites with LocalTimeRollover)') { opts[:local_time] = true }
    o.on('--today YYYY-MM-DD', 'Pretend today is this date (testing)') { |v| opts[:today] = Date.iso8601(v) }
    o.on('--json', 'JSON output') { opts[:json] = true }
  end.parse!

  unless File.directory?(opts[:root])
    warn "no such directory: #{opts[:root]}"
    exit 3
  end
  if opts[:delete_after] <= opts[:compress_after]
    warn '--delete-after must be greater than --compress-after'
    exit 3
  end
  # IIS rolls logs over at midnight UTC by default, so "today" is the UTC date.
  today = opts[:today] || (opts[:local_time] ? Date.today : Time.now.utc.to_date)
  r = IisLogRetention.run(root: opts[:root], compress_after: opts[:compress_after],
                          delete_after: opts[:delete_after], apply: opts[:apply], today: today)
  puts opts[:json] ? JSON.pretty_generate(r) : IisLogRetention.render(r)
  exit r[:errors].empty? ? 0 : 1
end
