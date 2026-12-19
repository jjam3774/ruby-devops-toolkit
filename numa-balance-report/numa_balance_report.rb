#!/usr/bin/env ruby
# frozen_string_literal: true
#
# numa_balance_report.rb
# ---------------------------------------------------------------------------
# Report per-NUMA-node memory balance and cross-node allocation pressure on
# Linux, straight from sysfs. Optionally show where a single process's pages
# actually live (via /proc/<pid>/numa_maps).
#
# Why: on multi-socket servers a database or JVM that keeps allocating on the
# "wrong" node pays a remote-memory latency penalty on every access, and one
# node running out of free memory while the other sits idle can trigger
# reclaim/swap even though `free -m` says the box has plenty of RAM.
#
# Data sources (no gems, no root needed for the node summary):
#   /sys/devices/system/node/node*/meminfo   - per-node MemTotal/MemFree
#   /sys/devices/system/node/node*/numastat  - numa_hit/miss/foreign counters
#   /sys/devices/system/node/node*/cpulist   - CPUs attached to the node
#   /sys/devices/system/node/node*/distance  - SLIT distance row
#   /proc/sys/kernel/numa_balancing          - automatic NUMA balancing knob
#   /proc/<pid>/numa_maps                    - per-process page placement
#
# Usage:
#   ruby numa_balance_report.rb                      # human-readable report
#   ruby numa_balance_report.rb --json               # machine-readable
#   ruby numa_balance_report.rb --pid 1234           # add per-process placement
#   ruby numa_balance_report.rb --miss-warn 5 --imbalance-warn 30
#   ruby numa_balance_report.rb --root ./fixture     # read a captured sysfs tree
#
# Exit codes: 0 = OK, 1 = WARN, 2 = CRIT (usable from cron / Nagios / CI).
# ---------------------------------------------------------------------------
require 'optparse'
require 'json'

Node = Struct.new(:id, :mem_total_kb, :mem_free_kb, :hit, :miss, :foreign,
                  :local, :other, :cpus, :distance, keyword_init: true) do
  def used_pct
    return 0.0 if mem_total_kb.to_i.zero?
    100.0 * (mem_total_kb - mem_free_kb) / mem_total_kb
  end

  def free_pct
    100.0 - used_pct
  end

  # Share of allocations that had to land on THIS node even though the
  # process preferred another one (numa_miss), relative to all allocations.
  def miss_pct
    total = hit.to_i + miss.to_i
    total.zero? ? 0.0 : 100.0 * miss / total
  end

  # Share of allocations served from this node by a process running on a
  # CPU of a different node (other_node). High = lots of remote traffic.
  def remote_pct
    total = local.to_i + other.to_i
    total.zero? ? 0.0 : 100.0 * other / total
  end
end

class NumaReport
  attr_reader :nodes, :findings, :balancing

  def initialize(root: '/', miss_warn: 5.0, miss_crit: 20.0,
                 imbalance_warn: 30.0, free_crit: 5.0)
    @root = root
    @miss_warn = miss_warn
    @miss_crit = miss_crit
    @imbalance_warn = imbalance_warn
    @free_crit = free_crit
    @findings = []
  end

  def path(*parts)
    File.join(@root, *parts)
  end

  # --- collection ---------------------------------------------------------

  def collect
    node_dirs = Dir.glob(path('sys/devices/system/node/node[0-9]*')).sort_by { |d| d[/\d+\z/].to_i }
    raise "no NUMA nodes found under #{path('sys/devices/system/node')}" if node_dirs.empty?

    @nodes = node_dirs.map { |dir| read_node(dir) }
    bal = path('proc/sys/kernel/numa_balancing')
    @balancing = File.exist?(bal) ? File.read(bal).strip : nil
    self
  end

  def read_node(dir)
    id = dir[/\d+\z/].to_i
    mem = parse_meminfo(File.read(File.join(dir, 'meminfo')))
    stat = parse_kv(File.read(File.join(dir, 'numastat')))
    Node.new(
      id: id,
      mem_total_kb: mem['MemTotal'],
      mem_free_kb: mem['MemFree'],
      hit: stat['numa_hit'], miss: stat['numa_miss'], foreign: stat['numa_foreign'],
      local: stat['local_node'], other: stat['other_node'],
      cpus: read_opt(File.join(dir, 'cpulist')),
      distance: read_opt(File.join(dir, 'distance')).split.map(&:to_i)
    )
  end

  # Lines look like: "Node 0 MemTotal:  8216068 kB"
  def parse_meminfo(text)
    text.each_line.with_object({}) do |line, h|
      next unless line =~ /\ANode\s+\d+\s+(\w+):\s+(\d+)/
      h[Regexp.last_match(1)] = Regexp.last_match(2).to_i
    end
  end

  # Lines look like: "numa_hit 140588"
  def parse_kv(text)
    text.each_line.with_object({}) do |line, h|
      k, v = line.split
      h[k] = v.to_i if k
    end
  end

  def read_opt(file)
    File.exist?(file) ? File.read(file).strip : ''
  end

  # Sum the N<node>=<pages> tokens across every mapping of a process.
  def process_placement(pid)
    file = path('proc', pid.to_s, 'numa_maps')
    raise "cannot read #{file} (process gone, or need root?)" unless File.readable?(file)

    pages = Hash.new(0)
    File.foreach(file) do |line|
      line.scan(/\bN(\d+)=(\d+)/) { |n, count| pages[n.to_i] += count.to_i }
    end
    total = pages.values.sum
    { pid: pid, total_pages: total,
      per_node: pages.sort.to_h.transform_values { |c| { pages: c, pct: total.zero? ? 0.0 : (100.0 * c / total).round(1) } } }
  end

  # --- analysis -----------------------------------------------------------

  def analyze
    @findings = []
    if @nodes.size == 1
      @findings << [:info, 'single NUMA node - no cross-node penalty possible on this host']
    end

    @nodes.each do |n|
      if n.miss_pct >= @miss_crit
        @findings << [:crit, format('node%d: %.1f%% of allocations were misses (preferred node was full)', n.id, n.miss_pct)]
      elsif n.miss_pct >= @miss_warn
        @findings << [:warn, format('node%d: %.1f%% numa_miss rate', n.id, n.miss_pct)]
      end
      if n.free_pct < @free_crit
        @findings << [:crit, format('node%d: only %.1f%% free (%d MiB) - local reclaim/swap likely', n.id, n.free_pct, n.mem_free_kb / 1024)]
      end
    end

    if @nodes.size > 1
      frees = @nodes.map(&:free_pct)
      spread = frees.max - frees.min
      if spread >= @imbalance_warn
        tight = @nodes.min_by(&:free_pct)
        @findings << [:warn, format('free-memory spread across nodes is %.1f points (node%d is the tight one)', spread, tight.id)]
      end
      if @balancing == '0'
        @findings << [:info, 'kernel.numa_balancing=0 (automatic page migration disabled)']
      end
    end
    self
  end

  def status
    return 2 if @findings.any? { |s, _| s == :crit }
    return 1 if @findings.any? { |s, _| s == :warn }
    0
  end

  # --- output -------------------------------------------------------------

  def to_h(placement = nil)
    {
      nodes: @nodes.map do |n|
        n.to_h.merge(used_pct: n.used_pct.round(1), miss_pct: n.miss_pct.round(2),
                     remote_pct: n.remote_pct.round(2))
      end,
      numa_balancing: @balancing,
      findings: @findings.map { |s, m| { severity: s, message: m } },
      process: placement,
      status: %w[OK WARN CRIT][status]
    }
  end

  def render(placement = nil)
    out = []
    out << format('%-6s %10s %10s %7s %12s %8s %8s  %s', 'NODE', 'TOTAL_MiB', 'FREE_MiB', 'USED%',
                  'NUMA_HIT', 'MISS%', 'REMOTE%', 'CPUS')
    @nodes.each do |n|
      out << format('node%-2d %10d %10d %6.1f%% %12d %7.2f%% %7.2f%%  %s', n.id, n.mem_total_kb / 1024,
                    n.mem_free_kb / 1024, n.used_pct, n.hit, n.miss_pct, n.remote_pct, n.cpus)
    end
    if @nodes.size > 1
      out << ''
      out << 'distance matrix (10 = local):'
      @nodes.each { |n| out << format('  node%-2d %s', n.id, n.distance.map { |d| d.to_s.rjust(4) }.join) }
    end
    out << ''
    out << "kernel.numa_balancing = #{@balancing || 'n/a'}"
    if placement
      out << ''
      out << format('process %d: %d pages resident', placement[:pid], placement[:total_pages])
      placement[:per_node].each do |node, v|
        bar = '#' * (v[:pct] / 5).round
        out << format('  node%-2d %10d pages %5.1f%% %s', node, v[:pages], v[:pct], bar)
      end
    end
    out << ''
    if @findings.empty?
      out << '[OK] no NUMA balance problems detected'
    else
      @findings.each { |s, m| out << "[#{s.to_s.upcase}] #{m}" }
    end
    out << "STATUS: #{%w[OK WARN CRIT][status]}"
    out.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { root: '/', json: false, pid: nil, miss_warn: 5.0, miss_crit: 20.0,
           imbalance_warn: 30.0, free_crit: 5.0 }
  OptionParser.new do |o|
    o.banner = 'Usage: numa_balance_report.rb [options]'
    o.on('--json', 'Emit JSON') { opts[:json] = true }
    o.on('--pid PID', Integer, 'Also report page placement for this PID') { |v| opts[:pid] = v }
    o.on('--miss-warn PCT', Float, 'WARN when node miss rate >= PCT (default 5)') { |v| opts[:miss_warn] = v }
    o.on('--miss-crit PCT', Float, 'CRIT when node miss rate >= PCT (default 20)') { |v| opts[:miss_crit] = v }
    o.on('--imbalance-warn PTS', Float, 'WARN when free%% spread >= PTS (default 30)') { |v| opts[:imbalance_warn] = v }
    o.on('--free-crit PCT', Float, 'CRIT when a node has < PCT free (default 5)') { |v| opts[:free_crit] = v }
    o.on('--root DIR', 'Read sysfs/procfs from DIR (for fixtures/tests)') { |v| opts[:root] = v }
  end.parse!

  begin
    report = NumaReport.new(root: opts[:root], miss_warn: opts[:miss_warn], miss_crit: opts[:miss_crit],
                            imbalance_warn: opts[:imbalance_warn], free_crit: opts[:free_crit]).collect.analyze
    placement = opts[:pid] ? report.process_placement(opts[:pid]) : nil
    puts opts[:json] ? JSON.pretty_generate(report.to_h(placement)) : report.render(placement)
    exit report.status
  rescue StandardError => e
    warn "numa_balance_report: #{e.message}"
    exit 3
  end
end
