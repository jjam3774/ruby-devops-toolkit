#!/usr/bin/env ruby
# frozen_string_literal: true
#
# listen_queue_monitor.rb - catch TCP accept-queue overflows before users see
# "connection timed out". When an app can't accept() fast enough, the kernel's
# per-socket accept queue fills up and new handshakes are silently dropped.
# The only traces are two counters in /proc/net/netstat (ListenOverflows,
# ListenDrops) and the Recv-Q/Send-Q columns of `ss -ltn`.
#
# This script samples both over an interval and reports:
#   * the overflow/drop RATE (the counters are cumulative since boot)
#   * every listening socket's queue fill (Recv-Q / Send-Q backlog)
#   * backlogs silently clamped by net.core.somaxconn
#
# Pure Ruby stdlib + the `ss` binary (iproute2). Linux only. No root needed.
#
# Usage:
#   ruby listen_queue_monitor.rb                     # 1 x 5s sample
#   ruby listen_queue_monitor.rb -i 10 -n 6          # 6 samples, 10s apart
#   ruby listen_queue_monitor.rb --warn-pct 50 --json
#
# Exit codes: 0 healthy, 1 overflows seen or a queue >= --warn-pct, 2 usage/env error.

require 'optparse'
require 'json'

class ListenQueueMonitor
  Socket = Struct.new(:addr, :queued, :backlog, keyword_init: true) do
    def fill_pct = backlog.zero? ? 0.0 : (queued * 100.0 / backlog).round(1)
  end

  def initialize(proc_root: '/proc', ss_cmd: 'ss -ltnH', warn_pct: 80)
    @proc_root = proc_root
    @ss_cmd    = ss_cmd
    @warn_pct  = warn_pct
  end

  # Cumulative TcpExt counters. /proc/net/netstat has pairs of lines:
  # a header line of names and a value line, both prefixed "TcpExt:".
  def counters
    lines = File.readlines(File.join(@proc_root, 'net/netstat')).select { |l| l.start_with?('TcpExt:') }
    names, values = lines.first(2).map { |l| l.split[1..] }
    stats = names.zip(values.map(&:to_i)).to_h
    { overflows: stats.fetch('ListenOverflows', 0), drops: stats.fetch('ListenDrops', 0) }
  end

  def sysctl(name)
    File.read(File.join(@proc_root, 'sys', name.tr('.', '/'))).to_i
  rescue Errno::ENOENT
    nil
  end

  # For LISTEN sockets, ss reports Recv-Q = connections waiting in the accept
  # queue right now, and Send-Q = the effective backlog (already clamped to
  # somaxconn by the kernel).
  def sockets
    out = IO.popen(@ss_cmd.split, err: %i[child out], &:read)
    raise "#{@ss_cmd} failed: #{out.strip}" unless $?.success?

    out.each_line.filter_map do |line|
      f = line.split
      next if f.size < 4
      # Some ss versions omit the State column when filtering with -l.
      f.shift if f.first == 'LISTEN'
      Socket.new(queued: f[0].to_i, backlog: f[1].to_i, addr: f[2])
    end
  end

  # Take `samples` measurements `interval` seconds apart. Socket fill is the
  # PEAK seen across samples - accept queues drain in milliseconds, so a single
  # snapshot almost always looks healthy.
  def sample(interval:, samples:)
    start = counters
    peak  = Hash.new { |h, k| h[k] = Socket.new(addr: k, queued: 0, backlog: 0) }
    samples.times do |i|
      sockets.each do |s|
        p = peak[s.addr]
        p.backlog = s.backlog
        p.queued  = [p.queued, s.queued].max
      end
      sleep interval unless i == samples - 1
    end
    finish  = counters
    elapsed = interval * [samples - 1, 1].max
    build_report(start, finish, elapsed, peak.values)
  end

  def build_report(start, finish, elapsed, socks)
    somaxconn = sysctl('net.core.somaxconn')
    delta     = finish.to_h { |k, v| [k, v - start[k]] }
    alerts    = []
    alerts << "#{delta[:overflows]} accept-queue overflows in #{elapsed}s" if delta[:overflows].positive?
    alerts << "#{delta[:drops]} SYNs dropped by listeners in #{elapsed}s" if delta[:drops].positive?
    socks.each do |s|
      alerts << "#{s.addr} queue #{s.queued}/#{s.backlog} (#{s.fill_pct}%)" if s.fill_pct >= @warn_pct
      if somaxconn && s.backlog == somaxconn && somaxconn < 4096
        alerts << "#{s.addr} backlog capped at somaxconn=#{somaxconn} (app may have asked for more)"
      end
    end
    {
      'elapsed_s' => elapsed,
      'since_boot' => finish,
      'delta' => delta,
      'rate_per_min' => delta.transform_values { |v| (v * 60.0 / elapsed).round(1) },
      'sysctl' => { 'somaxconn' => somaxconn, 'tcp_max_syn_backlog' => sysctl('net.ipv4.tcp_max_syn_backlog'),
                    'tcp_syncookies' => sysctl('net.ipv4.tcp_syncookies') },
      'sockets' => socks.sort_by { |s| -s.fill_pct }.map { |s| s.to_h.transform_keys(&:to_s).merge('fill_pct' => s.fill_pct) },
      'alerts' => alerts
    }
  end

  def self.print_text(r)
    puts "TCP listen queues  (window #{r['elapsed_s']}s)"
    puts format('  overflows: +%-6d (%.1f/min, %d since boot)', r['delta'][:overflows], r['rate_per_min'][:overflows], r['since_boot'][:overflows])
    puts format('  drops:     +%-6d (%.1f/min, %d since boot)', r['delta'][:drops], r['rate_per_min'][:drops], r['since_boot'][:drops])
    puts "  sysctl: " + r['sysctl'].map { |k, v| "#{k}=#{v.inspect}" }.join('  ')
    puts
    puts format('  %-28s %7s %7s %6s', 'LISTEN', 'PEAK-Q', 'BACKLOG', 'FILL')
    r['sockets'].each do |s|
      bar = '#' * [(s['fill_pct'] / 10).round, 10].min
      puts format('  %-28s %7d %7d %5.1f%% %s', s['addr'], s['queued'], s['backlog'], s['fill_pct'], bar)
    end
    puts
    if r['alerts'].empty?
      puts 'OK - no overflows, no saturated listeners'
    else
      r['alerts'].each { |a| puts "ALERT  #{a}" }
    end
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { interval: 5, samples: 2, warn_pct: 80, json: false, proc: '/proc' }
  begin
    OptionParser.new do |o|
      o.banner = 'Usage: listen_queue_monitor.rb [options]'
      o.on('-i', '--interval SEC', Float, 'Seconds between samples (default 5)') { |v| opts[:interval] = v }
      o.on('-n', '--samples N', Integer, 'Number of samples (default 2)') { |v| opts[:samples] = v }
      o.on('--warn-pct PCT', Integer, 'Alert when a queue peaks at this % full (default 80)') { |v| opts[:warn_pct] = v }
      o.on('--proc DIR', 'Alternate /proc (testing)') { |v| opts[:proc] = v }
      o.on('--json', 'Emit JSON') { opts[:json] = true }
    end.parse!
    raise OptionParser::InvalidArgument, '--samples must be >= 1' if opts[:samples] < 1
  rescue OptionParser::ParseError => e
    warn e.message
    exit 2
  end

  begin
    mon = ListenQueueMonitor.new(proc_root: opts[:proc], warn_pct: opts[:warn_pct])
    report = mon.sample(interval: opts[:interval], samples: opts[:samples])
  rescue Errno::ENOENT, RuntimeError => e
    warn "error: #{e.message} (Linux with iproute2 required)"
    exit 2
  end

  opts[:json] ? puts(JSON.pretty_generate(report)) : ListenQueueMonitor.print_text(report)
  exit(report['alerts'].empty? ? 0 : 1)
end
