#!/usr/bin/env ruby
# frozen_string_literal: true
#
# boot_time_profiler.rb - Profile systemd boot time, rank the slowest units,
# and catch boot-time regressions by comparing against a saved history.
#
# Data source: `systemd-analyze time` and `systemd-analyze blame`
# (or captured copies of their output via --from-dir, for offline analysis
# of a different machine or for testing).
#
# Usage:
#   ruby boot_time_profiler.rb                       # analyse this host
#   ruby boot_time_profiler.rb --top 15 --budget 45  # fail if boot > 45s
#   ruby boot_time_profiler.rb --history /var/lib/boot-profiler/history.jsonl
#   ruby boot_time_profiler.rb --from-dir ./captured --json
#
# Exit codes: 0 = OK, 1 = over budget or regression detected, 2 = usage/data error
#
require 'optparse'
require 'json'
require 'open3'
require 'time'

module BootTimeProfiler
  # Parse the human-readable durations systemd prints:
  #   "1min 2.345s", "345ms", "2.104s", "1h 3min 4s", "980us"
  # Returns seconds as a Float.
  UNIT_SECONDS = {
    'h' => 3600.0, 'min' => 60.0, 's' => 1.0, 'ms' => 0.001, 'us' => 0.000001
  }.freeze

  def self.parse_duration(text)
    parts = text.to_s.scan(/(\d+(?:\.\d+)?)\s*(h|min|ms|us|s)\b/)
    raise ArgumentError, "unparseable duration: #{text.inspect}" if parts.empty?

    parts.sum { |num, unit| num.to_f * UNIT_SECONDS.fetch(unit) }
  end

  # `systemd-analyze time` looks like:
  #   Startup finished in 3.120s (kernel) + 9.881s (initrd) + 24.402s (userspace) = 37.404s
  #   graphical.target reached after 24.380s in userspace.
  # Some phases (firmware, loader, initrd) only appear on some machines.
  def self.parse_time(output)
    line = output.lines.find { |l| l.include?('Startup finished in') }
    raise ArgumentError, 'no "Startup finished" line (is boot still in progress?)' unless line

    head, total = line.split('=', 2)
    phases = {}
    head.sub('Startup finished in', '').split('+').each do |chunk|
      next unless (m = chunk.strip.match(/\A(.+?)\s+\((\w+)\)\z/))

      phases[m[2]] = parse_duration(m[1])
    end
    { phases: phases, total: parse_duration(total) }
  end

  # `systemd-analyze blame` lines: "<duration> <unit>", e.g. "1min 2.001s docker.service"
  def self.parse_blame(output)
    output.lines.filter_map do |line|
      line = line.strip
      next if line.empty?

      # The unit name is the last whitespace-separated token; everything before it is the duration.
      dur, unit = line.match(/\A(.+?)\s+(\S+)\z/)&.captures
      next unless unit

      { unit: unit, seconds: parse_duration(dur).round(3) }
    rescue ArgumentError
      nil # skip anything that isn't a blame line
    end.sort_by { |u| -u[:seconds] }
  end

  # Read the two outputs either live from systemd-analyze or from captured files.
  def self.collect(from_dir: nil)
    if from_dir
      time_out  = File.read(File.join(from_dir, 'time.txt'))
      blame_out = File.read(File.join(from_dir, 'blame.txt'))
    else
      time_out  = run!('systemd-analyze', 'time')
      blame_out = run!('systemd-analyze', 'blame', '--no-pager')
    end
    parse_time(time_out).merge(units: parse_blame(blame_out))
  end

  def self.run!(*cmd)
    out, err, status = Open3.capture3(*cmd)
    raise "#{cmd.join(' ')} failed: #{err.strip}" unless status.success?

    out
  rescue Errno::ENOENT
    raise "#{cmd.first} not found - this host does not appear to use systemd"
  end

  # Compare this boot against the median of the last N saved boots.
  # A unit "regressed" if it is slower by more than both an absolute and a relative margin,
  # which stops tiny units (20ms -> 60ms) from spamming the report.
  def self.compare(current, history, min_delta: 2.0, min_ratio: 1.5)
    return nil if history.empty?

    median = ->(arr) { s = arr.sort; s.empty? ? nil : s[s.size / 2] }
    base_total = median.(history.map { |h| h['total'] })
    # Plain hash + fetch: a Hash.new { } default block would silently insert
    # every unit we look up, hiding units that are new this boot.
    by_unit = {}
    history.each { |h| h['units'].each { |u, secs| (by_unit[u] ||= []) << secs } }

    regressions = current[:units].filter_map do |u|
      base = median.(by_unit.fetch(u[:unit], []))
      next unless base
      next unless u[:seconds] - base >= min_delta && u[:seconds] >= base * min_ratio

      { unit: u[:unit], now: u[:seconds], baseline: base.round(3) }
    end
    new_units = current[:units].map { |u| u[:unit] } - by_unit.keys
    { baseline_total: base_total, samples: history.size,
      total_delta: (current[:total] - base_total).round(3),
      regressions: regressions, new_units: new_units }
  end

  def self.load_history(path, keep:)
    return [] unless path && File.exist?(path)

    File.readlines(path).filter_map { |l| JSON.parse(l) rescue nil }.last(keep)
  end

  def self.append_history(path, report)
    dir = File.dirname(path)
    Dir.mkdir(dir) unless Dir.exist?(dir)
    record = { 'at' => Time.now.utc.iso8601, 'total' => report[:total],
               'units' => report[:units].to_h { |u| [u[:unit], u[:seconds]] } }
    File.open(path, 'a') { |f| f.puts(JSON.generate(record)) }
  end

  def self.fmt(secs)
    secs >= 60 ? format('%dm%04.1fs', secs / 60, secs % 60) : format('%.2fs', secs)
  end

  def self.render(report, cmp, top:, budget:)
    out = []
    phase_txt = report[:phases].map { |k, v| "#{k} #{fmt(v)}" }.join(' + ')
    out << "Boot total: #{fmt(report[:total])}  (#{phase_txt})"
    out << "Budget:     #{fmt(budget)}  -> #{report[:total] > budget ? 'OVER BUDGET' : 'ok'}" if budget
    out << ''
    out << "Slowest #{top} units:"
    width = report[:units].first(top).map { |u| u[:unit].size }.max || 10
    longest = report[:units].first&.dig(:seconds).to_f
    report[:units].first(top).each_with_index do |u, i|
      bar = '#' * (longest.positive? ? (u[:seconds] / longest * 30).round : 0)
      out << format('  %2d. %-*s %9s  %s', i + 1, width, u[:unit], fmt(u[:seconds]), bar)
    end
    if cmp
      out << ''
      out << "Versus median of last #{cmp[:samples]} boots (#{fmt(cmp[:baseline_total])}): " \
             "#{cmp[:total_delta] >= 0 ? '+' : ''}#{format('%.2f', cmp[:total_delta])}s"
      if cmp[:regressions].empty?
        out << '  no unit regressions'
      else
        cmp[:regressions].each do |r|
          out << "  REGRESSION #{r[:unit]}: #{fmt(r[:baseline])} -> #{fmt(r[:now])}"
        end
      end
      out << "  new units this boot: #{cmp[:new_units].join(', ')}" unless cmp[:new_units].empty?
    end
    out.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { top: 10, budget: nil, history: nil, keep: 10, json: false, from_dir: nil, save: true }
  OptionParser.new do |o|
    o.banner = 'Usage: boot_time_profiler.rb [options]'
    o.on('--top N', Integer, 'Show the N slowest units (default 10)') { |v| opts[:top] = v }
    o.on('--budget SECS', Float, 'Exit 1 if total boot exceeds SECS') { |v| opts[:budget] = v }
    o.on('--history FILE', 'JSONL history file for regression checks') { |v| opts[:history] = v }
    o.on('--keep N', Integer, 'Compare against the last N boots (default 10)') { |v| opts[:keep] = v }
    o.on('--no-save', 'Do not append this boot to the history file') { opts[:save] = false }
    o.on('--from-dir DIR', 'Read time.txt and blame.txt captured from another host') { |v| opts[:from_dir] = v }
    o.on('--json', 'Emit JSON instead of a text report') { opts[:json] = true }
  end.parse!

  begin
    report  = BootTimeProfiler.collect(from_dir: opts[:from_dir])
    history = BootTimeProfiler.load_history(opts[:history], keep: opts[:keep])
    cmp     = BootTimeProfiler.compare(report, history)
    BootTimeProfiler.append_history(opts[:history], report) if opts[:history] && opts[:save]
  rescue StandardError => e
    warn "boot_time_profiler: #{e.message}"
    exit 2
  end

  if opts[:json]
    puts JSON.pretty_generate(report.merge(comparison: cmp))
  else
    puts BootTimeProfiler.render(report, cmp, top: opts[:top], budget: opts[:budget])
  end

  failed = (opts[:budget] && report[:total] > opts[:budget]) || (cmp && !cmp[:regressions].empty?)
  exit(failed ? 1 : 0)
end
