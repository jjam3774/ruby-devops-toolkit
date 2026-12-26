#!/usr/bin/env ruby
# frozen_string_literal: true

# disk_io_latency_monitor.rb - Sample /proc/diskstats twice and report, per
# disk, how long reads and writes are taking (await), how busy the device is
# (util%), how deep its queue is, and how much it is moving. It is the part
# of `iostat -x` you actually look at, in a form cron and monitoring can use.
#
# Standard library only. Read-only.
#
# Exit codes: 0 = healthy, 1 = warnings, 2 = critical, 3 = usage/runtime error

require 'json'
require 'optparse'

SEVERITY = { 'OK' => 0, 'WARN' => 1, 'CRIT' => 2 }.freeze
SECTOR_BYTES = 512 # /proc/diskstats always counts 512-byte sectors

# Field positions after "major minor name" (Documentation/admin-guide/iostats.rst)
FIELDS = %i[reads reads_merged sectors_read ms_reading
            writes writes_merged sectors_written ms_writing
            in_flight ms_io weighted_ms_io].freeze

# Parse the text of /proc/diskstats into { "sda" => { reads: 123, ... } }.
def parse_diskstats(text)
  text.each_line.with_object({}) do |line, h|
    cols = line.split
    next if cols.size < 14 # very old kernels print short lines for partitions

    # Newer kernels append discard and flush counters; we only need the first 11.
    h[cols[2]] = FIELDS.zip(cols[3, FIELDS.size].map(&:to_i)).to_h
  end
end

# Decide which names are whole disks worth reporting.
def whole_disk?(name, sys_dir)
  return false if name.match?(/\A(loop|ram|zram|fd|sr)\d+/)
  # /sys/block lists whole devices only, so it is the reliable test.
  return File.directory?(File.join(sys_dir, name)) if File.directory?(sys_dir)

  # Fallback for offline files: drop names that look like partitions.
  !name.match?(/\A(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+)\d+\z|\A(nvme\d+n\d+|mmcblk\d+)p\d+\z/)
end

# 1 = spinning disk, 0 = SSD/NVMe, nil = unknown.
def rotational(name, sys_dir)
  path = File.join(sys_dir, name, 'queue', 'rotational')
  File.file?(path) ? File.read(path).strip : nil
end

# Turn two samples of one device into rates for the interval between them.
def rates(before, after, seconds)
  d = FIELDS.to_h { |f| [f, after[f] - before[f]] }
  # A negative delta means the counters wrapped or the device was re-created.
  return nil if d.reject { |k, _| k == :in_flight }.values.any?(&:negative?)

  ms = seconds * 1000.0
  {
    r_s: d[:reads] / seconds,
    w_s: d[:writes] / seconds,
    r_mb_s: d[:sectors_read] * SECTOR_BYTES / 1_048_576.0 / seconds,
    w_mb_s: d[:sectors_written] * SECTOR_BYTES / 1_048_576.0 / seconds,
    # await = time spent on requests / number of requests completed.
    r_await: d[:reads].zero? ? 0.0 : d[:ms_reading].to_f / d[:reads],
    w_await: d[:writes].zero? ? 0.0 : d[:ms_writing].to_f / d[:writes],
    queue: d[:weighted_ms_io] / ms,           # average requests in flight
    util: [d[:ms_io] / ms * 100.0, 100.0].min # share of time with I/O in flight
  }
end

def classify(row, opts)
  notes = []
  level = 'OK'
  bump = ->(l) { level = l if SEVERITY[l] > SEVERITY[level] }

  { 'read' => row[:r_await], 'write' => row[:w_await] }.each do |kind, await|
    if await >= opts[:await_crit]
      bump.call('CRIT')
      notes << format('%s await %.1f ms >= %d ms', kind, await, opts[:await_crit])
    elsif await >= opts[:await_warn]
      bump.call('WARN')
      notes << format('%s await %.1f ms >= %d ms', kind, await, opts[:await_warn])
    end
  end

  # util% only means "saturated" on a device that serves one request at a
  # time. SSD and NVMe work in parallel, so 100% there is not a problem alone.
  if row[:util] >= opts[:util_warn] && row[:rotational] != '0'
    bump.call('WARN')
    notes << format('util %.0f%% >= %d%%', row[:util], opts[:util_warn])
  end
  [level, notes]
end

def analyse(first, second, seconds, opts)
  second.keys.select { |n| first.key?(n) && whole_disk?(n, opts[:sys_dir]) }.sort.filter_map do |name|
    r = rates(first[name], second[name], seconds)
    next if r.nil?
    next if opts[:hide_idle] && (r[:r_s] + r[:w_s]).zero?

    r[:device] = name
    r[:rotational] = rotational(name, opts[:sys_dir])
    r[:status], r[:notes] = classify(r, opts)
    r
  end
end

def print_report(rows, seconds)
  puts format('Interval: %.1fs', seconds)
  puts format('%-10s %-4s %8s %8s %8s %8s %8s %8s %6s %6s  %s',
              'DEVICE', 'TYPE', 'r/s', 'w/s', 'rMB/s', 'wMB/s', 'r_await', 'w_await', 'queue', 'util%', 'STATUS')
  rows.each do |r|
    type = { '1' => 'hdd', '0' => 'ssd' }.fetch(r[:rotational], '?')
    puts format('%-10s %-4s %8.1f %8.1f %8.2f %8.2f %8.2f %8.2f %6.2f %6.1f  %s',
                r[:device], type, r[:r_s], r[:w_s], r[:r_mb_s], r[:w_mb_s],
                r[:r_await], r[:w_await], r[:queue], r[:util], r[:status])
    r[:notes].each { |n| puts "  -> #{n}" }
  end
  puts '(no matching devices)' if rows.empty?
end

opts = { interval: 5.0, count: 1, await_warn: 20, await_crit: 100, util_warn: 90,
         stats: '/proc/diskstats', sys_dir: '/sys/block', json: false, hide_idle: false }
OptionParser.new do |o|
  o.banner = 'Usage: disk_io_latency_monitor.rb [options]'
  o.on('-i', '--interval SEC', Float, 'Seconds between samples (default 5)') { |v| opts[:interval] = v }
  o.on('-c', '--count N', Integer, 'Number of intervals to report (default 1)') { |v| opts[:count] = v }
  o.on('--await-warn MS', Integer, 'Warn at this await (default 20)') { |v| opts[:await_warn] = v }
  o.on('--await-crit MS', Integer, 'Critical at this await (default 100)') { |v| opts[:await_crit] = v }
  o.on('--util-warn PCT', Integer, 'Warn at this util% on spinning disks (default 90)') { |v| opts[:util_warn] = v }
  o.on('--hide-idle', 'Skip devices with no I/O in the interval') { opts[:hide_idle] = true }
  o.on('--json', 'Emit JSON instead of a table') { opts[:json] = true }
  o.on('--before FILE', 'Offline: first saved copy of /proc/diskstats') { |v| opts[:before] = v }
  o.on('--after FILE', 'Offline: second saved copy (use with --interval)') { |v| opts[:after] = v }
  o.on('--sys-dir DIR', 'Where to look for /sys/block (default /sys/block)') do |v|
    opts[:sys_dir] = v
    opts[:sys_dir_given] = true
  end
end.parse!

begin
  usage_error = if !opts[:interval].positive? then '--interval must be greater than 0'
                elsif opts[:before].nil? != opts[:after].nil? then '--before and --after must be used together'
                end
  if usage_error
    warn "error: #{usage_error}"
    exit 3
  end
  # Saved files come from another machine, so this host's /sys/block would
  # filter out every device. Only use it offline when explicitly pointed at one.
  opts[:sys_dir] = '/nonexistent' if opts[:before] && !opts[:sys_dir_given]

  worst = 'OK'
  reports = []
  if opts[:before]
    # Offline mode: compare two files captured earlier, e.g. from a support bundle.
    pairs = [[parse_diskstats(File.read(opts[:before])), parse_diskstats(File.read(opts[:after])), opts[:interval]]]
  else
    pairs = Enumerator.new do |y|
      prev = parse_diskstats(File.read(opts[:stats]))
      prev_t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      opts[:count].times do
        sleep opts[:interval]
        cur = parse_diskstats(File.read(opts[:stats]))
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        y << [prev, cur, now - prev_t] # use the measured gap, not the requested one
        prev = cur
        prev_t = now
      end
    end
  end

  pairs.each do |first, second, seconds|
    rows = analyse(first, second, seconds, opts)
    rows.each { |r| worst = r[:status] if SEVERITY[r[:status]] > SEVERITY[worst] }
    opts[:json] ? reports << { interval_s: seconds.round(2), devices: rows } : print_report(rows, seconds)
  end
  puts JSON.pretty_generate(status: worst, samples: reports) if opts[:json]
  puts "Overall: #{worst}" unless opts[:json]
  exit SEVERITY[worst]
rescue SystemCallError => e
  warn "error: #{e.message}"
  exit 3
end
