#!/usr/bin/env ruby
# frozen_string_literal: true

# buddyinfo_frag_report.rb - explain "plenty of free memory, but allocation
# failed" by measuring how fragmented each memory zone is.
#
# Reads /proc/buddyinfo (free blocks per size class), computes the share of
# free memory that is unusable for a contiguous allocation of a given order,
# and cross-checks the compaction counters in /proc/vmstat.
#
# Stdlib only. Ruby 2.7+. Linux only. No root required.
#
# Usage:
#   ruby buddyinfo_frag_report.rb                # judge 2 MiB blocks (order 9)
#   ruby buddyinfo_frag_report.rb --order 4      # judge 64 KiB blocks
#   ruby buddyinfo_frag_report.rb --json
#
# Exit codes: 0 = OK, 1 = WARNING, 2 = CRITICAL, 3 = could not read /proc.

require 'json'
require 'optparse'

module BuddyinfoFragReport
  Zone = Struct.new(:node, :name, :counts, keyword_init: true) do
    # Free pages in this zone: a block of order N holds 2**N pages.
    def free_pages
      counts.each_with_index.sum { |blocks, order| blocks << order }
    end

    # Pages sitting in blocks big enough to satisfy an order-N request.
    def usable_pages(order)
      counts.each_with_index.sum { |blocks, o| o >= order ? blocks << o : 0 }
    end

    # "Unusable free space index": 0.0 = every free page could serve the
    # request, 1.0 = none of the free memory is in large enough blocks.
    def unusable_index(order)
      free = free_pages
      return 0.0 if free.zero?

      (free - usable_pages(order)).to_f / free
    end

    # Largest order that still has at least one free block (nil if none).
    def largest_free_order
      counts.rindex(&:positive?)
    end

    def label
      "node#{node}/#{name}"
    end
  end

  LINE = /\ANode\s+(\d+),\s+zone\s+(\S+)\s+(.+)\z/.freeze
  VMSTAT_KEYS = %w[compact_stall compact_fail compact_success
                   thp_fault_alloc thp_fault_fallback].freeze

  # "Node 0, zone   Normal   15  137  89 ..." -> Zone structs.
  def self.parse(text)
    text.each_line.filter_map do |line|
      match = LINE.match(line.strip)
      next unless match

      Zone.new(node: match[1].to_i, name: match[2], counts: match[3].split.map(&:to_i))
    end
  end

  def self.parse_vmstat(text)
    all = text.each_line.to_h { |l| k, v = l.split; [k, v.to_i] }
    VMSTAT_KEYS.to_h { |k| [k, all[k]] }
  end

  def self.human(bytes)
    units = %w[B KiB MiB GiB TiB]
    value = bytes.to_f
    unit = units.shift
    while value >= 1024 && units.any?
      value /= 1024
      unit = units.shift
    end
    format(value >= 100 || unit == 'B' ? '%<v>.0f %<u>s' : '%<v>.1f %<u>s', v: value, u: unit)
  end

  # Build one result row per zone and grade it against the thresholds.
  def self.evaluate(zones, opts)
    zones.map do |zone|
      index = zone.unusable_index(opts[:order])
      free_bytes = zone.free_pages * opts[:page_size]
      level =
        if opts[:ignore].include?(zone.name) || free_bytes < opts[:min_free_mb] * 1024 * 1024
          :skipped # tiny or legacy zones (DMA) would only produce noise
        elsif index >= opts[:crit] then :critical
        elsif index >= opts[:warn] then :warning
        else :ok
        end
      { zone: zone.label, free_bytes: free_bytes,
        usable_blocks: zone.usable_pages(opts[:order]) >> opts[:order],
        largest_free_order: zone.largest_free_order,
        unusable_index: index.round(3), level: level }
    end
  end

  def self.status(rows)
    levels = rows.map { |r| r[:level] }
    return 'CRITICAL' if levels.include?(:critical)

    levels.include?(:warning) ? 'WARNING' : 'OK'
  end

  # Compaction failures prove the kernel already tried to defragment and lost.
  def self.vmstat_notes(vmstat)
    notes = []
    stall = vmstat['compact_stall'].to_i
    fail_count = vmstat['compact_fail'].to_i
    if stall.positive? && fail_count * 2 >= stall
      notes << "direct compaction failed #{fail_count} of #{stall} times since boot"
    end
    fallback = vmstat['thp_fault_fallback'].to_i
    notes << "#{fallback} huge-page faults fell back to 4 KiB pages since boot" if fallback.positive?
    notes
  end

  def self.render(rows, vmstat, opts)
    block = human(opts[:page_size] << opts[:order])
    out = ["memory fragmentation report - target order #{opts[:order]} (#{block} contiguous)"]
    out << format('%-16<z>s %10<f>s %8<b>s %8<l>s %9<i>s  %<s>s',
                  z: 'ZONE', f: 'FREE', b: 'BLOCKS', l: 'LARGEST', i: 'UNUSABLE', s: 'STATE')
    rows.each do |r|
      largest = r[:largest_free_order] ? human(opts[:page_size] << r[:largest_free_order]) : '-'
      out << format('%-16<z>s %10<f>s %8<b>d %8<l>s %8<i>.1f%%  %<s>s',
                    z: r[:zone], f: human(r[:free_bytes]), b: r[:usable_blocks], l: largest,
                    i: r[:unusable_index] * 100, s: r[:level].to_s.upcase)
    end
    out << "vmstat: #{vmstat.map { |k, v| "#{k}=#{v || 'n/a'}" }.join('  ')}" if vmstat
    vmstat_notes(vmstat || {}).each { |n| out << "[NOTE] #{n}" }
    if status(rows) != 'OK'
      out << '  -> try a manual compaction: echo 1 > /proc/sys/vm/compact_memory (root)'
      out << '  -> for huge pages, reserve them at boot (hugepages=N) before memory fragments'
    end
    out << "STATUS: #{status(rows)}"
    out.join("\n")
  end

  def self.parse_options(argv)
    opts = { order: 9, warn: 0.80, crit: 0.95, proc_root: '/proc', page_size: nil,
             ignore: %w[DMA], min_free_mb: 16, json: false }
    OptionParser.new do |o|
      o.banner = 'Usage: buddyinfo_frag_report.rb [options]'
      o.on('-o', '--order N', Integer, 'Allocation order to judge (default 9 = 2 MiB on 4 KiB pages)') { |v| opts[:order] = v }
      o.on('--warn F', Float, 'Unusable index for WARNING (default 0.80)') { |v| opts[:warn] = v }
      o.on('--crit F', Float, 'Unusable index for CRITICAL (default 0.95)') { |v| opts[:crit] = v }
      o.on('--ignore-zones LIST', Array, 'Zones to skip (default DMA)') { |v| opts[:ignore] = v }
      o.on('--min-free-mb N', Integer, 'Skip zones with less free memory than this (default 16)') { |v| opts[:min_free_mb] = v }
      o.on('--page-size BYTES', Integer, 'Override page size (default: getconf PAGESIZE)') { |v| opts[:page_size] = v }
      o.on('--proc DIR', 'Alternate /proc root (for testing)') { |v| opts[:proc_root] = v }
      o.on('--json', 'Emit JSON instead of a table') { opts[:json] = true }
    end.parse!(argv)
    opts[:page_size] ||= detect_page_size
    opts
  end

  def self.detect_page_size
    size = `getconf PAGESIZE 2>/dev/null`.to_i
    size.positive? ? size : 4096
  rescue Errno::ENOENT
    4096
  end

  def self.run(argv)
    opts = parse_options(argv)
    zones = parse(File.read(File.join(opts[:proc_root], 'buddyinfo')))
    raise ArgumentError, 'no zones found in buddyinfo' if zones.empty?
    raise ArgumentError, "order must be 0..#{zones.first.counts.size - 1}" unless (0...zones.first.counts.size).cover?(opts[:order])

    vmstat_path = File.join(opts[:proc_root], 'vmstat')
    vmstat = File.readable?(vmstat_path) ? parse_vmstat(File.read(vmstat_path)) : nil
    rows = evaluate(zones, opts)
    if opts[:json]
      puts JSON.pretty_generate(status: status(rows), order: opts[:order], page_size: opts[:page_size],
                                zones: rows, vmstat: vmstat, notes: vmstat_notes(vmstat || {}))
    else
      puts render(rows, vmstat, opts)
    end
    { 'OK' => 0, 'WARNING' => 1, 'CRITICAL' => 2 }.fetch(status(rows))
  rescue Errno::ENOENT, Errno::EACCES, ArgumentError => e
    warn "buddyinfo_frag_report: #{e.message}"
    3
  end
end

exit BuddyinfoFragReport.run(ARGV) if $PROGRAM_NAME == __FILE__
