#!/usr/bin/env ruby
# frozen_string_literal: true
#
# disk_fill_forecast.rb
# ---------------------------------------------------------------------------
# Predict WHEN each filesystem will fill up, not just how full it is now.
#
# Every run samples `df -P -k` for real (non-pseudo) filesystems and appends
# one JSON line per mount to a history file. It then fits a least-squares line
# (bytes used vs. time) over the recent window for each mount and projects the
# time until usage reaches the target percentage (default 95%).
#
# A disk that is 70% full but growing 4 GiB/hour is more urgent than one that
# is 91% full and flat - static "% used" alerts miss the first and nag about
# the second. This script alerts on hours-until-full instead.
#
# Usage:
#   ruby disk_fill_forecast.rb                         # sample + forecast
#   ruby disk_fill_forecast.rb --history /var/lib/dff/history.jsonl
#   ruby disk_fill_forecast.rb --no-sample             # forecast from history only
#   ruby disk_fill_forecast.rb --window 12 --warn 72 --crit 12 --target 95
#   ruby disk_fill_forecast.rb --json
#
# Schedule it (e.g. every 15 min via cron or a systemd timer) so it builds
# up history; a forecast needs at least --min-samples points in the window.
#
# Exit codes: 0 = OK, 1 = WARN, 2 = CRIT, 3 = error.
# ---------------------------------------------------------------------------
require 'optparse'
require 'json'
require 'time'
require 'fileutils'

PSEUDO_FS = %w[tmpfs devtmpfs proc sysfs overlay squashfs cgroup cgroup2 devpts
               mqueue debugfs tracefs securityfs pstore efivarfs autofs fusectl
               configfs nsfs ramfs hugetlbfs bpf binfmt_misc rpc_pipefs].freeze

Sample = Struct.new(:ts, :mount, :fstype, :size_kb, :used_kb, keyword_init: true)

module DiskFillForecast
  module_function

  # Run df and return Sample structs for real filesystems.
  # -P = POSIX one-line-per-fs output, -k = 1K blocks, -T = include fstype.
  def sample_df(now = Time.now)
    out = IO.popen(%w[df -P -k -T], err: File::NULL, &:read)
    parse_df(out, now)
  end

  def parse_df(text, now = Time.now)
    text.lines.drop(1).filter_map do |line|
      f = line.split
      next if f.size < 7
      fstype = f[1]
      next if PSEUDO_FS.include?(fstype)
      size_kb = f[2].to_i
      next if size_kb.zero?
      Sample.new(ts: now.to_i, mount: f[6..].join(' '), fstype: fstype, size_kb: size_kb, used_kb: f[3].to_i)
    end
  end

  def append_history(file, samples)
    FileUtils.mkdir_p(File.dirname(file))
    File.open(file, 'a') do |io|
      io.flock(File::LOCK_EX) # two overlapping cron runs must not interleave lines
      samples.each { |s| io.puts(JSON.generate(s.to_h)) }
    end
  end

  def load_history(file)
    return [] unless File.exist?(file)
    File.foreach(file).filter_map do |line|
      h = JSON.parse(line, symbolize_names: true)
      Sample.new(**h)
    rescue JSON::ParserError
      nil # skip a torn/corrupt line instead of dying
    end
  end

  # Ordinary least squares: returns [slope, intercept, r2] for y = slope*x + b.
  # x is seconds relative to the first sample to keep the numbers small.
  def linear_fit(xs, ys)
    n = xs.size.to_f
    mx = xs.sum / n
    my = ys.sum / n
    sxx = xs.sum { |x| (x - mx)**2 }
    return [0.0, my, 0.0] if sxx.zero?
    sxy = xs.zip(ys).sum { |x, y| (x - mx) * (y - my) }
    slope = sxy / sxx
    intercept = my - slope * mx
    ss_tot = ys.sum { |y| (y - my)**2 }
    ss_res = xs.zip(ys).sum { |x, y| (y - (slope * x + intercept))**2 }
    r2 = ss_tot.zero? ? 1.0 : 1.0 - ss_res / ss_tot
    [slope, intercept, r2]
  end

  # Forecast one mount. Returns a hash with growth rate and hours to target.
  def forecast(samples, target_pct:, min_samples:)
    samples = samples.sort_by(&:ts)
    latest = samples.last
    used_pct = 100.0 * latest.used_kb / latest.size_kb
    base = { mount: latest.mount, fstype: latest.fstype, size_gib: (latest.size_kb / 1048576.0).round(1),
             used_pct: used_pct.round(1), samples: samples.size }
    return base.merge(state: :insufficient) if samples.size < min_samples

    t0 = samples.first.ts
    xs = samples.map { |s| (s.ts - t0).to_f }
    ys = samples.map { |s| s.used_kb.to_f }
    slope, intercept, r2 = linear_fit(xs, ys) # slope = KiB per second
    rate_gib_h = slope * 3600 / 1048576.0
    target_kb = latest.size_kb * target_pct / 100.0
    base = base.merge(rate_gib_per_hour: rate_gib_h.round(3), r2: r2.round(3))

    return base.merge(state: :over_target, hours_left: 0.0) if latest.used_kb >= target_kb
    return base.merge(state: :flat_or_shrinking) if slope <= 0

    # Project from the fitted line at "now" (smoother than the raw last point).
    now_x = (latest.ts - t0).to_f
    fitted_now = slope * now_x + intercept
    hours = (target_kb - fitted_now) / slope / 3600.0
    hours = 0.0 if hours.negative?
    base.merge(state: :growing, hours_left: hours.round(1), eta: Time.at(latest.ts + hours * 3600).utc.iso8601)
  end

  def severity(fc, warn_h:, crit_h:, min_r2:)
    case fc[:state]
    when :over_target then :crit
    when :growing
      # A noisy fit (low r2) is downgraded one level - don't page on jitter.
      level = if fc[:hours_left] <= crit_h then :crit
              elsif fc[:hours_left] <= warn_h then :warn
              else :ok
              end
      level = { crit: :warn, warn: :ok, ok: :ok }[level] if fc[:r2] < min_r2
      level
    else :ok
    end
  end

  def human_hours(h)
    return 'now' if h <= 0
    return format('%.1fh', h) if h < 48
    format('%.1fd', h / 24.0)
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { history: File.expand_path('~/.disk_fill_forecast/history.jsonl'), sample: true,
           window_h: 24.0, target: 95.0, warn_h: 72.0, crit_h: 12.0, min_samples: 4,
           min_r2: 0.5, json: false, mounts: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: disk_fill_forecast.rb [options]'
    o.on('--history FILE', 'JSONL history file') { |v| opts[:history] = v }
    o.on('--no-sample', 'Do not run df; forecast from history only') { opts[:sample] = false }
    o.on('--window HOURS', Float, 'Fit over the last HOURS of samples (default 24)') { |v| opts[:window_h] = v }
    o.on('--target PCT', Float, 'Forecast time to reach PCT used (default 95)') { |v| opts[:target] = v }
    o.on('--warn HOURS', Float, 'WARN when full within HOURS (default 72)') { |v| opts[:warn_h] = v }
    o.on('--crit HOURS', Float, 'CRIT when full within HOURS (default 12)') { |v| opts[:crit_h] = v }
    o.on('--min-samples N', Integer, 'Samples needed before forecasting (default 4)') { |v| opts[:min_samples] = v }
    o.on('--min-r2 R', Float, 'Downgrade alerts when fit r^2 below R (default 0.5)') { |v| opts[:min_r2] = v }
    o.on('--mount PATH', 'Only report this mount (repeatable)') { |v| (opts[:mounts] ||= []) << v }
    o.on('--json', 'Emit JSON') { opts[:json] = true }
  end.parse!

  begin
    include DiskFillForecast
    if opts[:sample]
      fresh = sample_df
      append_history(opts[:history], fresh)
    end
    history = load_history(opts[:history])
    raise "no history in #{opts[:history]} yet" if history.empty?

    newest = history.map(&:ts).max
    cutoff = newest - (opts[:window_h] * 3600)
    by_mount = history.select { |s| s.ts >= cutoff }.group_by(&:mount)
    by_mount.select! { |m, _| opts[:mounts].include?(m) } if opts[:mounts]

    results = by_mount.map do |_, samples|
      fc = forecast(samples, target_pct: opts[:target], min_samples: opts[:min_samples])
      fc.merge(severity: severity(fc, warn_h: opts[:warn_h], crit_h: opts[:crit_h], min_r2: opts[:min_r2]))
    end
    order = { crit: 0, warn: 1, ok: 2 }
    results.sort_by! { |r| [order[r[:severity]], r[:hours_left] || Float::INFINITY] }
    status = results.map { |r| { ok: 0, warn: 1, crit: 2 }[r[:severity]] }.max || 0

    if opts[:json]
      puts JSON.pretty_generate(target_pct: opts[:target], window_hours: opts[:window_h], results: results,
                                status: %w[OK WARN CRIT][status])
    else
      puts format('%-4s %-22s %8s %6s %11s %6s %10s  %s', 'SEV', 'MOUNT', 'SIZE', 'USED', 'GROWTH/h', 'R2',
                  "TO #{opts[:target].to_i}%", 'NOTE')
      results.each do |r|
        rate = r[:rate_gib_per_hour] ? format('%+.2fGiB', r[:rate_gib_per_hour]) : '-'
        r2 = r[:r2] ? format('%.2f', r[:r2]) : '-'
        left, note = case r[:state]
                     when :growing then [DiskFillForecast.human_hours(r[:hours_left]), "eta #{r[:eta]}"]
                     when :over_target then ['now', 'already past target']
                     when :flat_or_shrinking then ['never', 'flat or shrinking']
                     else ['?', "need #{opts[:min_samples]} samples (have #{r[:samples]})"]
                     end
        puts format('%-4s %-22s %7.1fG %5.1f%% %11s %6s %10s  %s', r[:severity].to_s.upcase, r[:mount][0, 22],
                    r[:size_gib], r[:used_pct], rate, r2, left, note)
      end
      puts "STATUS: #{%w[OK WARN CRIT][status]}"
    end
    exit status
  rescue StandardError => e
    warn "disk_fill_forecast: #{e.message}"
    exit 3
  end
end
