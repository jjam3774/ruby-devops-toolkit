#!/usr/bin/env ruby
# frozen_string_literal: true
#
# irq_affinity_report.rb - find the CPU that is drowning in hardware interrupts.
#
# Reads /proc/interrupts twice (default 5 s apart), turns the counter deltas
# into per-second rates, joins them with /proc/irq/<n>/smp_affinity_list and
# effective_affinity_list, and reports:
#
#   * per-CPU device-interrupt load and each CPU's share of the total
#   * an imbalance ratio (busiest CPU / mean CPU)
#   * the hottest individual IRQs, where they are allowed to run, and where
#     the kernel actually delivers them
#   * whether irqbalance is running
#
# Exit codes: 0 = balanced (or too quiet to judge), 1 = warning, 2 = usage/read error.
#
# Usage:
#   ruby irq_affinity_report.rb                       # 5 s sample of the live host
#   ruby irq_affinity_report.rb --interval 10 --top 15
#   ruby irq_affinity_report.rb --json
#   ruby irq_affinity_report.rb --snapshot a.txt --snapshot b.txt --interval 5   # offline
#
# Stdlib only. Linux only (it reads procfs). Tested on Ruby 3.3.

require 'optparse'
require 'json'

module IrqAffinity
  # One parsed row of /proc/interrupts.
  Irq = Struct.new(:id, :counts, :chip, :name, keyword_init: true) do
    # Numeric IRQ lines are real device interrupts; rows like LOC/RES/CAL are
    # per-CPU architectural counters that cannot be re-pinned, so we keep them
    # out of the "device" balance math.
    def device?
      id.match?(/\A\d+\z/)
    end

    def total
      counts.sum
    end
  end

  module_function

  # Parse the text of /proc/interrupts into an array of Irq structs.
  # The header line names the CPU columns ("CPU0 CPU1 ..."), which is how we
  # know how many numeric columns each row has (offline CPUs are omitted from
  # the header, so we must not assume 0..nproc-1).
  def parse(text)
    lines = text.lines.map(&:rstrip).reject(&:empty?)
    raise ArgumentError, 'empty /proc/interrupts input' if lines.empty?

    cpus = lines.shift.split.map { |c| Integer(c.sub('CPU', '')) }
    rows = lines.map do |line|
      id, rest = line.split(':', 2)
      next nil if rest.nil?

      fields = rest.split
      counts = []
      # Take up to one numeric column per CPU. Rows like "ERR:  0" have fewer.
      while counts.size < cpus.size && fields.first&.match?(/\A\d+\z/)
        counts << Integer(fields.shift)
      end
      counts.fill(0, counts.size...cpus.size)
      # What remains is "chip  hwirq-edge  device-name" for device IRQs,
      # or a description for architectural counters.
      chip = id.strip.match?(/\A\d+\z/) ? fields.shift.to_s : ''
      fields.shift if chip != '' && fields.first&.match?(/-(edge|level|fasteoi)\z/)
      Irq.new(id: id.strip, counts: counts, chip: chip, name: fields.join(' '))
    end.compact
    [cpus, rows]
  end

  # Turn two snapshots into per-second rates per IRQ per CPU.
  # Counters only go up, but a CPU being hot-plugged can reset a column,
  # so negative deltas are clamped to zero instead of producing nonsense.
  def rates(before, after, seconds)
    prev = before.to_h { |irq| [irq.id, irq] }
    after.map do |irq|
      old = prev[irq.id]
      deltas = irq.counts.each_with_index.map do |c, i|
        base = old ? old.counts[i].to_i : 0
        [(c - base), 0].max / seconds.to_f
      end
      Irq.new(id: irq.id, counts: deltas, chip: irq.chip, name: irq.name)
    end
  end

  # Read a /proc/irq/<n>/<file> affinity list, returning nil if unavailable
  # (containers, older kernels, or IRQs that have gone away).
  def affinity(proc_root, id, file)
    path = File.join(proc_root, 'irq', id, file)
    File.read(path).strip
  rescue SystemCallError
    nil
  end

  # Expand "0-3,8,10-11" into [0,1,2,3,8,10,11].
  def expand_list(list)
    return [] if list.nil? || list.empty?

    list.split(',').flat_map do |part|
      lo, hi = part.split('-').map(&:to_i)
      hi ? (lo..hi).to_a : [lo]
    end
  end

  def irqbalance_running?(proc_root)
    Dir.glob(File.join(proc_root, '[0-9]*', 'comm')).any? do |f|
      File.read(f).strip == 'irqbalance'
    rescue SystemCallError
      false
    end
  end

  # Build the full report hash from rate rows.
  def analyze(cpus, rate_rows, proc_root:, top:, imbalance_warn:, hot_share:, min_rate:, min_total: 100.0)
    devices = rate_rows.select(&:device?)
    per_cpu = cpus.each_index.map { |i| devices.sum { |r| r.counts[i] } }
    total = per_cpu.sum
    mean = cpus.empty? ? 0 : total / cpus.size
    busiest_idx = per_cpu.each_with_index.max_by(&:first)&.last || 0
    ratio = mean.positive? ? per_cpu[busiest_idx] / mean : 0.0

    hot = devices.select { |r| r.total >= min_rate }
                 .sort_by { |r| -r.total }
                 .first(top)
                 .map do |r|
      allowed = affinity(proc_root, r.id, 'smp_affinity_list')
      effective = affinity(proc_root, r.id, 'effective_affinity_list')
      eff_cpus = expand_list(effective)
      # Which CPU actually handled most of this IRQ during the window?
      handled_on = r.counts.each_with_index.max_by(&:first).last
      {
        irq: r.id, name: r.name, chip: r.chip,
        rate: r.total.round(1),
        share_of_total: total.positive? ? (r.total / total * 100).round(1) : 0.0,
        allowed: allowed, effective: effective,
        handled_mostly_on: cpus[handled_on],
        pinned_single_cpu: eff_cpus.size == 1 || (eff_cpus.empty? && r.counts.count(&:positive?) == 1)
      }
    end

    findings = []
    # A box doing 3 interrupts a second is "imbalanced" in a way nobody cares
    # about. Below --min-total the percentages are noise, so judge nothing.
    quiet = total < min_total
    if !quiet && ratio >= imbalance_warn
      findings << "CPU#{cpus[busiest_idx]} handles #{pct(per_cpu[busiest_idx], total)}% of device " \
                  "interrupts (#{ratio.round(2)}x the per-CPU mean, threshold #{imbalance_warn}x)"
    end
    hot.each do |h|
      next if quiet
      next unless h[:share_of_total] >= hot_share && h[:pinned_single_cpu]

      findings << "IRQ #{h[:irq]} (#{h[:name]}) is #{h[:share_of_total]}% of all device interrupts " \
                  "and lands on a single CPU (CPU#{h[:handled_mostly_on]})"
    end
    # Several queues of one NIC/disk stacked on the same CPU is the classic
    # case: each queue alone looks fine, together they saturate one core.
    hot.select { |h| h[:pinned_single_cpu] }
       .group_by { |h| h[:handled_mostly_on] }
       .each do |cpu, group|
      share = group.sum { |h| h[:share_of_total] }.round(1)
      next if quiet || group.size < 2 || share < hot_share

      findings << "#{group.size} single-CPU IRQs are stacked on CPU#{cpu} (#{share}% of device interrupts): " +
                  group.map { |h| "#{h[:irq]}/#{h[:name]}" }.join(', ')
    end

    suggestions = []
    unless findings.empty?
      suggestions << 'start irqbalance: systemctl enable --now irqbalance' unless irqbalance_running?(proc_root)
      spare = per_cpu.each_with_index.min_by(&:first)&.last || 0
      stacked = hot.select { |h| h[:pinned_single_cpu] && h[:handled_mostly_on] == cpus[busiest_idx] }
      stacked.drop(1).each_with_index do |h, i|
        target = cpus[(spare + i) % cpus.size]
        suggestions << "echo #{target} | sudo tee /proc/irq/#{h[:irq]}/smp_affinity_list   # move #{h[:name]}"
      end
    end

    {
      cpus: cpus.size,
      device_irq_rate_total: total.round(1),
      per_cpu: cpus.each_with_index.map do |c, i|
        { cpu: c, rate: per_cpu[i].round(1), share: pct(per_cpu[i], total) }
      end,
      busiest_cpu: cpus[busiest_idx],
      imbalance_ratio: ratio.round(2),
      irqbalance_running: irqbalance_running?(proc_root),
      hot_irqs: hot,
      findings: findings,
      suggestions: suggestions,
      quiet: quiet,
      status: findings.empty? ? 'OK' : 'WARN'
    }
  end

  def pct(part, whole)
    whole.positive? ? (part / whole * 100).round(1) : 0.0
  end

  def bar(share, width = 30)
    filled = (share / 100.0 * width).round
    ('#' * filled).ljust(width, '.')
  end

  def render_text(rep, seconds)
    out = []
    out << "IRQ affinity report  (#{rep[:cpus]} CPUs, #{seconds}s sample, " \
           "irqbalance: #{rep[:irqbalance_running] ? 'running' : 'NOT running'})"
    out << "Device interrupts: #{rep[:device_irq_rate_total]}/s total, " \
           "imbalance #{rep[:imbalance_ratio]}x (busiest: CPU#{rep[:busiest_cpu]})"
    out << ''
    out << format('%-6s %10s %7s  %s', 'CPU', 'irq/s', 'share', 'load')
    rep[:per_cpu].each do |c|
      out << format('%-6s %10.1f %6.1f%%  %s', "CPU#{c[:cpu]}", c[:rate], c[:share], bar(c[:share]))
    end
    out << ''
    out << 'Hottest device IRQs:'
    out << format('  %-5s %-24s %9s %6s  %-10s %-10s %s', 'IRQ', 'device', 'irq/s', 'share', 'allowed', 'effective', 'mostly on')
    rep[:hot_irqs].each do |h|
      out << format('  %-5s %-24s %9.1f %5.1f%%  %-10s %-10s CPU%s',
                    h[:irq], h[:name][0, 24], h[:rate], h[:share_of_total],
                    h[:allowed] || '?', h[:effective] || '?', h[:handled_mostly_on])
    end
    out << '  (none above the minimum rate)' if rep[:hot_irqs].empty?
    out << ''
    if rep[:findings].empty?
      out << (rep[:quiet] ? 'OK: device interrupt rate is below --min-total; too quiet to judge balance.' : 'OK: device interrupt load looks balanced.')
    else
      rep[:findings].each { |f| out << "WARN: #{f}" }
      out << ''
      out << 'Suggested next steps (review before running):'
      rep[:suggestions].each { |s| out << "  #{s}" }
    end
    out.join("\n")
  end
end

# ---------------------------------------------------------------- CLI ----
if $PROGRAM_NAME == __FILE__
  opts = { interval: 5.0, top: 10, json: false, proc_root: '/proc', snapshots: [],
           imbalance_warn: 2.0, hot_share: 40.0, min_rate: 1.0, min_total: 100.0 }
  OptionParser.new do |o|
    o.banner = 'Usage: irq_affinity_report.rb [options]'
    o.on('-i', '--interval SEC', Float, 'Seconds between samples (default 5)') { |v| opts[:interval] = v }
    o.on('-t', '--top N', Integer, 'How many hot IRQs to list (default 10)') { |v| opts[:top] = v }
    o.on('--imbalance X', Float, 'Warn when busiest CPU >= X times the mean (default 2.0)') { |v| opts[:imbalance_warn] = v }
    o.on('--hot-share PCT', Float, 'Warn when one single-CPU IRQ is >= PCT% of total (default 40)') { |v| opts[:hot_share] = v }
    o.on('--min-rate N', Float, 'Ignore IRQs below N/s (default 1)') { |v| opts[:min_rate] = v }
    o.on('--min-total N', Float, 'Skip judging when all devices total < N/s (default 100)') { |v| opts[:min_total] = v }
    o.on('--proc-root DIR', 'Alternate procfs root (default /proc)') { |v| opts[:proc_root] = v }
    o.on('--snapshot FILE', 'Use saved /proc/interrupts text (pass twice)') { |v| opts[:snapshots] << v }
    o.on('-j', '--json', 'Emit JSON') { opts[:json] = true }
  end.parse!

  begin
    if opts[:snapshots].size == 2
      cpus, before = IrqAffinity.parse(File.read(opts[:snapshots][0]))
      _, after = IrqAffinity.parse(File.read(opts[:snapshots][1]))
    elsif opts[:snapshots].empty?
      src = File.join(opts[:proc_root], 'interrupts')
      cpus, before = IrqAffinity.parse(File.read(src))
      sleep opts[:interval]
      _, after = IrqAffinity.parse(File.read(src))
    else
      warn '--snapshot must be given exactly twice (before and after)'
      exit 2
    end
  rescue SystemCallError, ArgumentError => e
    warn "error: #{e.message}"
    exit 2
  end

  rates = IrqAffinity.rates(before, after, opts[:interval])
  report = IrqAffinity.analyze(cpus, rates, proc_root: opts[:proc_root], top: opts[:top],
                                            imbalance_warn: opts[:imbalance_warn],
                                            hot_share: opts[:hot_share], min_rate: opts[:min_rate],
                                            min_total: opts[:min_total])
  puts opts[:json] ? JSON.pretty_generate(report) : IrqAffinity.render_text(report, opts[:interval])
  exit(report[:status] == 'OK' ? 0 : 1)
end
