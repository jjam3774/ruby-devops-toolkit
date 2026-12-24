#!/usr/bin/env ruby
# frozen_string_literal: true

# softnet_drop_monitor.rb - catch packets the kernel dropped before any
# application (or tcpdump) ever saw them.
#
# Reads /proc/net/softnet_stat twice, diffs the per-CPU counters, and flags:
#   * dropped      - the per-CPU input backlog queue overflowed (packets lost)
#   * time_squeeze - the NET_RX softirq ran out of budget with work remaining
#   * imbalance    - one CPU is doing nearly all of the packet processing
#
# Stdlib only. Ruby 2.7+. Linux only. No root required.
#
# Usage:
#   ruby softnet_drop_monitor.rb                 # sample for 5 seconds
#   ruby softnet_drop_monitor.rb --interval 30   # longer sample
#   ruby softnet_drop_monitor.rb --state /var/tmp/softnet.json   # cron mode
#   ruby softnet_drop_monitor.rb --json          # machine-readable
#
# Exit codes: 0 = OK, 1 = WARNING, 2 = CRITICAL, 3 = could not read counters.

require 'json'
require 'optparse'

module SoftnetDropMonitor
  # Column positions in /proc/net/softnet_stat (all values are hexadecimal).
  # Columns 3-7 are historical and always zero on modern kernels.
  COLUMNS = { processed: 0, dropped: 1, time_squeeze: 2,
              received_rps: 9, flow_limit: 10 }.freeze

  SYSCTLS = %w[netdev_max_backlog netdev_budget netdev_budget_usecs].freeze

  # One row per CPU -> array of hashes with integer counters.
  def self.parse(text)
    text.each_line.map(&:split).reject(&:empty?).each_with_index.map do |cols, row|
      stats = COLUMNS.transform_values { |idx| cols[idx].to_s.hex }
      # Newer (5.x) kernels add an explicit CPU id in column 12. Older ones do
      # not, and rows for offline CPUs are skipped, so fall back to row order.
      stats[:cpu] = cols[12] ? cols[12].hex : row
      stats
    end
  end

  # Subtract an earlier sample from a later one, CPU by CPU.
  # A counter that went backwards means a reboot or a 32-bit wrap; in that
  # case the "after" value itself is the best delta we can report.
  def self.delta(before, after)
    earlier = before.to_h { |s| [s[:cpu], s] }
    after.map do |now|
      prev = earlier[now[:cpu]] || {}
      diff = { cpu: now[:cpu] }
      COLUMNS.each_key do |key|
        change = now[key] - prev.fetch(key, 0)
        diff[key] = change.negative? ? now[key] : change
      end
      diff
    end
  end

  # Turn per-CPU deltas into a list of findings, worst first.
  def self.evaluate(deltas, opts)
    findings = []
    total = deltas.sum { |d| d[:processed] }

    deltas.each do |d|
      if d[:dropped] >= opts[:drop_crit]
        findings << { level: :critical, cpu: d[:cpu],
                      msg: "cpu#{d[:cpu]} dropped #{d[:dropped]} packets (backlog queue overflowed)" }
      end
      if d[:time_squeeze] >= opts[:squeeze_warn]
        findings << { level: :warning, cpu: d[:cpu],
                      msg: "cpu#{d[:cpu]} time_squeeze #{d[:time_squeeze]} (softirq budget exhausted)" }
      end
      if d[:flow_limit].positive?
        findings << { level: :warning, cpu: d[:cpu],
                      msg: "cpu#{d[:cpu]} flow_limit dropped #{d[:flow_limit]} packets" }
      end
    end

    # Imbalance only means something with several CPUs and real traffic.
    if deltas.size > 1 && total >= opts[:min_packets]
      busiest = deltas.max_by { |d| d[:processed] }
      share = busiest[:processed] * 100.0 / total
      if share >= opts[:imbalance_pct]
        findings << { level: :warning, cpu: busiest[:cpu],
                      msg: format('cpu%<cpu>d handled %<share>.0f%% of %<total>d packets (check RSS/RPS)',
                                  cpu: busiest[:cpu], share: share, total: total) }
      end
    end
    findings.sort_by { |f| f[:level] == :critical ? 0 : 1 }
  end

  def self.advice(findings)
    text = findings.map { |f| f[:msg] }.join(' ')
    tips = []
    tips << 'raise net.core.netdev_max_backlog (e.g. sysctl -w net.core.netdev_max_backlog=5000)' if text.include?('backlog')
    tips << 'raise net.core.netdev_budget / netdev_budget_usecs so each softirq pass drains more' if text.include?('time_squeeze')
    tips << 'spread receive work: enable RSS queues (ethtool -L) or RPS (rps_cpus)' if text.include?('RSS/RPS')
    tips
  end

  def self.read_sysctls(proc_root)
    SYSCTLS.to_h do |name|
      path = File.join(proc_root, 'sys/net/core', name)
      [name, File.readable?(path) ? File.read(path).to_i : nil]
    end
  end

  def self.status(findings)
    return 'CRITICAL' if findings.any? { |f| f[:level] == :critical }

    findings.empty? ? 'OK' : 'WARNING'
  end

  def self.render(deltas, findings, sysctls, seconds)
    out = []
    out << format('softnet report - %<n>d CPUs, sample window %<s>ss', n: deltas.size, s: seconds)
    out << format('%-5<c>s %12<p>s %9<d>s %9<q>s %9<r>s', c: 'CPU', p: 'processed', d: 'dropped', q: 'squeezed', r: 'rps')
    deltas.each do |d|
      out << format('%-5<c>s %12<p>d %9<d>d %9<q>d %9<r>d', c: "cpu#{d[:cpu]}", p: d[:processed],
                                                             d: d[:dropped], q: d[:time_squeeze], r: d[:received_rps])
    end
    out << "sysctl: #{sysctls.map { |k, v| "#{k}=#{v || 'n/a'}" }.join('  ')}"
    findings.each { |f| out << "[#{f[:level].to_s.upcase}] #{f[:msg]}" }
    advice(findings).each { |tip| out << "  -> #{tip}" }
    out << "STATUS: #{status(findings)}"
    out.join("\n")
  end

  def self.parse_options(argv)
    opts = { interval: 5.0, proc_root: '/proc', drop_crit: 1, squeeze_warn: 10,
             imbalance_pct: 90.0, min_packets: 1000, json: false, state: nil }
    OptionParser.new do |o|
      o.banner = 'Usage: softnet_drop_monitor.rb [options]'
      o.on('-i', '--interval SEC', Float, 'Seconds between the two samples (default 5)') { |v| opts[:interval] = v }
      o.on('-s', '--state FILE', 'Compare against the last run saved in FILE (cron mode)') { |v| opts[:state] = v }
      o.on('--drop-crit N', Integer, 'Drops per CPU that count as CRITICAL (default 1)') { |v| opts[:drop_crit] = v }
      o.on('--squeeze-warn N', Integer, 'time_squeeze per CPU that counts as WARNING (default 10)') { |v| opts[:squeeze_warn] = v }
      o.on('--imbalance-pct P', Float, 'Warn if one CPU handles >= P% of packets (default 90)') { |v| opts[:imbalance_pct] = v }
      o.on('--min-packets N', Integer, 'Ignore imbalance below N packets (default 1000)') { |v| opts[:min_packets] = v }
      o.on('--proc DIR', 'Alternate /proc root (for testing)') { |v| opts[:proc_root] = v }
      o.on('--json', 'Emit JSON instead of a table') { opts[:json] = true }
    end.parse!(argv)
    opts
  end

  # Returns [before, after, seconds]. In --state mode "before" comes from the
  # previous run, so cron can call this once a minute with no sleep at all.
  def self.collect(opts)
    path = File.join(opts[:proc_root], 'net/softnet_stat')
    if opts[:state]
      after = parse(File.read(path))
      saved = File.exist?(opts[:state]) ? JSON.parse(File.read(opts[:state]), symbolize_names: true) : nil
      File.write(opts[:state], JSON.generate(at: Time.now.to_i, cpus: after))
      before = saved ? saved[:cpus] : after
      seconds = saved ? Time.now.to_i - saved[:at] : 0
      [before, after, seconds]
    else
      before = parse(File.read(path))
      sleep opts[:interval]
      [before, parse(File.read(path)), opts[:interval]]
    end
  end

  def self.run(argv)
    opts = parse_options(argv)
    before, after, seconds = collect(opts)
    deltas = delta(before, after)
    findings = evaluate(deltas, opts)
    sysctls = read_sysctls(opts[:proc_root])
    if opts[:json]
      puts JSON.pretty_generate(status: status(findings), window_seconds: seconds,
                                cpus: deltas, sysctl: sysctls, findings: findings,
                                advice: advice(findings))
    else
      puts render(deltas, findings, sysctls, seconds)
    end
    { 'OK' => 0, 'WARNING' => 1, 'CRITICAL' => 2 }.fetch(status(findings))
  rescue Errno::ENOENT, Errno::EACCES => e
    warn "softnet_drop_monitor: #{e.message}"
    3
  end
end

exit SoftnetDropMonitor.run(ARGV) if $PROGRAM_NAME == __FILE__
