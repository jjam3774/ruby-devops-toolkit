#!/usr/bin/env ruby
# frozen_string_literal: true
#
# conntrack_table_monitor.rb -- watch the Linux netfilter connection-tracking
# table before it fills up and the kernel starts silently dropping packets
# ("nf_conntrack: table full, dropping packet").
#
# Reads only /proc (no conntrack-tools, no gems):
#   /proc/sys/net/netfilter/nf_conntrack_count    current entries
#   /proc/sys/net/netfilter/nf_conntrack_max      hard ceiling
#   /proc/sys/net/netfilter/nf_conntrack_buckets  hash table size
#   /proc/net/stat/nf_conntrack                   per-CPU counters (hex): drop, insert_failed...
#   /proc/net/nf_conntrack                        the entries themselves (optional, needs root)
#
# Usage:
#   sudo ruby conntrack_table_monitor.rb                 # human report
#   sudo ruby conntrack_table_monitor.rb --json          # machine output
#   ruby conntrack_table_monitor.rb --root ./fixture     # replay a captured /proc tree
#   ... --warn 70 --crit 90 --top 5 --state-file /var/tmp/ct.json
#
# Exit codes (Nagios style): 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN

require 'json'
require 'optparse'
require 'time'

module ConntrackMonitor
  # Read a single integer from a /proc file, nil if the file is missing.
  def self.read_int(path)
    File.exist?(path) ? File.read(path).strip.to_i : nil
  end

  # /proc/net/stat/nf_conntrack: first line is a header of column names,
  # then one line per CPU with hex values. We sum each column across CPUs.
  def self.read_stats(path)
    return {} unless File.exist?(path)
    lines = File.readlines(path, chomp: true).reject(&:empty?)
    return {} if lines.size < 2
    cols = lines.first.split
    totals = Hash.new(0)
    lines.drop(1).each do |line|
      line.split.each_with_index do |hex, i|
        name = cols[i] or next
        next if name == 'entries' # 'entries' is global, repeated per CPU -- don't sum it
        totals[name] += hex.to_i(16)
      end
    end
    totals
  end

  # One /proc/net/nf_conntrack line looks like:
  # ipv4 2 tcp 6 431999 ESTABLISHED src=10.0.0.5 dst=10.0.0.9 sport=51234 dport=443 ... [ASSURED] ...
  # Only the FIRST src=/dst=/dport= belong to the original direction; the
  # second set describes the reply tuple, so we stop at the first match.
  def self.parse_entry(line)
    f = line.split
    return nil if f.size < 6
    proto = f[2]
    state = proto == 'tcp' ? f[5] : nil
    src = line[/\bsrc=(\S+)/, 1]
    dport = line[/\bdport=(\d+)/, 1]
    { proto: proto, state: state, src: src, dport: dport,
      assured: line.include?('[ASSURED]'), unreplied: line.include?('[UNREPLIED]') }
  end

  def self.tally_top(entries, key, n)
    entries.map { |e| e[key] }.compact.tally.sort_by { |k, v| [-v, k.to_s] }.first(n).to_h
  end

  def self.collect(root:, top:)
    nf = File.join(root, 'proc/sys/net/netfilter')
    count = read_int(File.join(nf, 'nf_conntrack_count'))
    max = read_int(File.join(nf, 'nf_conntrack_max'))
    buckets = read_int(File.join(nf, 'nf_conntrack_buckets'))
    raise "nf_conntrack not loaded (no #{nf}/nf_conntrack_count)" if count.nil? || max.nil?

    stats = read_stats(File.join(root, 'proc/net/stat/nf_conntrack'))
    table = File.join(root, 'proc/net/nf_conntrack')
    entries = []
    if File.readable?(table)
      File.foreach(table) { |l| (e = parse_entry(l)) and entries << e }
    end

    {
      count: count, max: max, buckets: buckets,
      pct: max.positive? ? (count * 100.0 / max).round(1) : 0.0,
      max_per_bucket: buckets.to_i.positive? ? (max.to_f / buckets).round(1) : nil,
      drop: stats['drop'].to_i, early_drop: stats['early_drop'].to_i,
      insert_failed: stats['insert_failed'].to_i,
      entries_read: entries.size,
      by_proto: tally_top(entries, :proto, 10),
      tcp_states: tally_top(entries, :state, 12),
      unreplied: entries.count { |e| e[:unreplied] },
      top_src: tally_top(entries, :src, top),
      top_dport: tally_top(entries, :dport, top)
    }
  end

  # Turn the raw numbers into findings with a severity each.
  def self.evaluate(r, warn:, crit:, prev: nil)
    findings = []
    if r[:pct] >= crit
      findings << [:crit, "table #{r[:pct]}% full (#{r[:count]}/#{r[:max]}) >= #{crit}%"]
    elsif r[:pct] >= warn
      findings << [:warn, "table #{r[:pct]}% full (#{r[:count]}/#{r[:max]}) >= #{warn}%"]
    end
    # Drops are cumulative since boot, so compare with the previous run if we have one.
    if prev
      d_drop = r[:drop] - prev['drop'].to_i
      d_fail = r[:insert_failed] - prev['insert_failed'].to_i
      findings << [:crit, "#{d_drop} packets dropped since last run (table full)"] if d_drop.positive?
      findings << [:warn, "#{d_fail} insert_failed since last run"] if d_fail.positive?
    elsif r[:drop].positive?
      findings << [:warn, "#{r[:drop]} drops since boot (no state file yet to tell if recent)"]
    end
    if r[:max_per_bucket] && r[:max_per_bucket] > 8
      findings << [:warn, "max/buckets = #{r[:max_per_bucket]} (>8 means long hash chains; raise nf_conntrack_buckets)"]
    end
    tw = r[:tcp_states]['TIME_WAIT'].to_i
    if r[:entries_read].positive? && tw * 100.0 / r[:entries_read] > 50
      findings << [:warn, "TIME_WAIT is #{(tw * 100.0 / r[:entries_read]).round}% of tracked entries"]
    end
    findings
  end

  def self.status_of(findings)
    return 'CRIT' if findings.any? { |s, _| s == :crit }
    return 'WARN' if findings.any? { |s, _| s == :warn }
    'OK'
  end

  def self.bar(pct, width = 30)
    filled = (pct / 100.0 * width).round.clamp(0, width)
    '[' + '#' * filled + '.' * (width - filled) + ']'
  end

  def self.render(r, findings, status)
    out = []
    out << "conntrack #{status}: #{r[:count]}/#{r[:max]} entries #{bar(r[:pct])} #{r[:pct]}%"
    out << "  buckets=#{r[:buckets] || '?'}  max/bucket=#{r[:max_per_bucket] || '?'}  " \
           "drop=#{r[:drop]} early_drop=#{r[:early_drop]} insert_failed=#{r[:insert_failed]}"
    if r[:entries_read].positive?
      out << "  protocols : #{r[:by_proto].map { |k, v| "#{k}=#{v}" }.join(' ')}"
      out << "  tcp states: #{r[:tcp_states].map { |k, v| "#{k}=#{v}" }.join(' ')}"
      out << "  unreplied : #{r[:unreplied]}"
      out << '  top sources:'
      r[:top_src].each { |k, v| out << format('    %-18s %6d', k, v) }
      out << '  top dest ports:'
      r[:top_dport].each { |k, v| out << format('    %-18s %6d', k, v) }
    else
      out << '  (entry list not readable -- run as root for per-source breakdown)'
    end
    findings.each { |sev, msg| out << "  #{sev.to_s.upcase.ljust(4)} #{msg}" }
    out.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { root: '/', warn: 70.0, crit: 90.0, top: 5, json: false, state_file: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: conntrack_table_monitor.rb [options]'
    o.on('--root DIR', 'Read /proc from DIR (fixture replay)') { |v| opts[:root] = v }
    o.on('--warn PCT', Float, 'Warn at %% full (default 70)') { |v| opts[:warn] = v }
    o.on('--crit PCT', Float, 'Critical at %% full (default 90)') { |v| opts[:crit] = v }
    o.on('--top N', Integer, 'Top-N sources/ports (default 5)') { |v| opts[:top] = v }
    o.on('--state-file PATH', 'Remember drop counters between runs') { |v| opts[:state_file] = v }
    o.on('--json', 'JSON output') { opts[:json] = true }
  end.parse!

  begin
    r = ConntrackMonitor.collect(root: opts[:root], top: opts[:top])
    prev = nil
    if opts[:state_file] && File.exist?(opts[:state_file])
      prev = JSON.parse(File.read(opts[:state_file])) rescue nil
    end
    findings = ConntrackMonitor.evaluate(r, warn: opts[:warn], crit: opts[:crit], prev: prev)
    status = ConntrackMonitor.status_of(findings)
    if opts[:state_file]
      File.write(opts[:state_file], JSON.generate('drop' => r[:drop], 'insert_failed' => r[:insert_failed],
                                                  'at' => Time.now.utc.iso8601))
    end
    if opts[:json]
      puts JSON.pretty_generate(r.merge(status: status, findings: findings.map { |s, m| { severity: s, message: m } }))
    else
      puts ConntrackMonitor.render(r, findings, status)
    end
    exit({ 'OK' => 0, 'WARN' => 1, 'CRIT' => 2 }[status])
  rescue StandardError => e
    warn "conntrack UNKNOWN: #{e.message}"
    exit 3
  end
end
