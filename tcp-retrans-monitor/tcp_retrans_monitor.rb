#!/usr/bin/env ruby
# frozen_string_literal: true
#
# tcp_retrans_monitor.rb -- TCP retransmission rate monitor for Linux
#
# Samples the kernel's TCP counters in /proc/net/snmp ("Tcp:" rows) and
# /proc/net/netstat ("TcpExt:" rows) twice, N seconds apart, and turns the
# deltas into rates a human can act on:
#
#   * retransmit ratio  = RetransSegs / OutSegs over the interval (the
#     single best "is the network hurting?" number)
#   * RTO timeouts/s    = TCPTimeouts (a full retransmission timeout --
#     the connection stalled for >= RtoMin, usually 200 ms)
#   * SYN retrans/s     = TCPSynRetrans (handshakes that had to be resent:
#     an unreachable or overloaded peer)
#   * fast/slow-start retrans, lost retransmits, aborts on timeout
#
# Counters are monotonically increasing since boot, so a single read only
# tells you history. Two reads tell you *now*. That is the whole trick.
#
# Usage:
#   ruby tcp_retrans_monitor.rb                     # 5 s sample, table output
#   ruby tcp_retrans_monitor.rb -i 10 -c 6          # 6 samples, 10 s apart
#   ruby tcp_retrans_monitor.rb --warn 1 --crit 3   # thresholds in percent
#   ruby tcp_retrans_monitor.rb --json              # one JSON object per sample
#   ruby tcp_retrans_monitor.rb --proc-root /tmp/fixture  # read captured files
#
# Exit codes: 0 = OK, 1 = WARN, 2 = CRIT, 3 = could not read counters.
# Pure stdlib (optparse, json, time). Ruby 2.7+.

require 'optparse'
require 'json'
require 'time'

module TcpRetrans
  # Counters we care about, and which file/section they live in.
  SNMP_KEYS   = %w[OutSegs RetransSegs InSegs InErrs OutRsts EstabResets CurrEstab RtoMin].freeze
  NETSTAT_KEYS = %w[TCPTimeouts TCPSynRetrans TCPFastRetrans TCPSlowStartRetrans
                    TCPLostRetransmit TCPAbortOnTimeout TCPRetransFail].freeze

  # /proc/net/snmp and /proc/net/netstat share one format: pairs of lines,
  # a header line ("Tcp: Name1 Name2 ...") followed by a value line
  # ("Tcp: 1 200 ..."). Zip each pair into a Hash keyed by section.
  def self.parse_pairs(text)
    sections = {}
    text.each_line.map(&:split).each_slice(2) do |header, values|
      next if header.nil? || values.nil? || header.first != values.first

      name = header.first.chomp(':')
      sections[name] = header.drop(1).zip(values.drop(1).map(&:to_i)).to_h
    end
    sections
  end

  # One snapshot of every counter we track, plus a monotonic timestamp.
  Sample = Struct.new(:at, :counters)

  def self.read_sample(proc_root = '/proc')
    snmp    = parse_pairs(File.read(File.join(proc_root, 'net/snmp')))
    netstat = parse_pairs(File.read(File.join(proc_root, 'net/netstat')))
    tcp     = snmp.fetch('Tcp') { raise "no 'Tcp:' section in #{proc_root}/net/snmp" }
    ext     = netstat.fetch('TcpExt', {}) # older kernels may lack some keys

    counters = {}
    SNMP_KEYS.each    { |k| counters[k] = tcp.fetch(k, 0) }
    NETSTAT_KEYS.each { |k| counters[k] = ext.fetch(k, 0) }
    Sample.new(Process.clock_gettime(Process::CLOCK_MONOTONIC), counters)
  end

  # Turn two samples into rates. Gauges (CurrEstab, RtoMin) are reported
  # as-is from the newer sample; everything else is a delta.
  def self.rates(before, after)
    secs = after.at - before.at
    secs = 1.0 if secs <= 0
    d = ->(k) { [after.counters[k] - before.counters[k], 0].max } # guard counter wrap/reset

    out_segs = d.call('OutSegs')
    retrans  = d.call('RetransSegs')
    {
      'interval_s'        => secs.round(2),
      'out_segs'          => out_segs,
      'retrans_segs'      => retrans,
      'retrans_pct'       => out_segs.zero? ? 0.0 : (retrans * 100.0 / out_segs).round(3),
      'out_segs_per_s'    => (out_segs / secs).round(1),
      'retrans_per_s'     => (retrans / secs).round(2),
      'rto_timeouts_per_s'=> (d.call('TCPTimeouts') / secs).round(2),
      'syn_retrans_per_s' => (d.call('TCPSynRetrans') / secs).round(2),
      'fast_retrans'      => d.call('TCPFastRetrans'),
      'slow_start_retrans'=> d.call('TCPSlowStartRetrans'),
      'lost_retransmit'   => d.call('TCPLostRetransmit'),
      'abort_on_timeout'  => d.call('TCPAbortOnTimeout'),
      'in_errs'           => d.call('InErrs'),
      'estab_resets'      => d.call('EstabResets'),
      'curr_estab'        => after.counters['CurrEstab'],
      'rto_min_ms'        => after.counters['RtoMin']
    }
  end

  # Severity rules. The ratio only means something with enough traffic:
  # 1 retransmit out of 20 segments is 5% but tells you nothing.
  def self.classify(r, warn_pct:, crit_pct:, min_segs:)
    reasons = []
    level = 0
    if r['out_segs'] >= min_segs
      if r['retrans_pct'] >= crit_pct
        level = 2
        reasons << "retransmit ratio #{r['retrans_pct']}% >= #{crit_pct}%"
      elsif r['retrans_pct'] >= warn_pct
        level = 1
        reasons << "retransmit ratio #{r['retrans_pct']}% >= #{warn_pct}%"
      end
    end
    if r['abort_on_timeout'].positive?
      level = [level, 2].max
      reasons << "#{r['abort_on_timeout']} connection(s) aborted after exhausting retries"
    end
    if r['rto_timeouts_per_s'] >= 1.0
      level = [level, 1].max
      reasons << "#{r['rto_timeouts_per_s']} RTO timeouts/s (stalls of >= #{r['rto_min_ms']} ms)"
    end
    if r['syn_retrans_per_s'] >= 1.0
      level = [level, 1].max
      reasons << "#{r['syn_retrans_per_s']} SYN retransmits/s (peer unreachable or overloaded?)"
    end
    reasons << 'low traffic: ratio not judged' if r['out_segs'] < min_segs
    [level, reasons]
  end

  LEVELS = %w[OK WARN CRIT].freeze

  def self.render_table(r, level, reasons)
    rows = [
      ['interval',             "#{r['interval_s']} s"],
      ['segments out',         "#{r['out_segs']} (#{r['out_segs_per_s']}/s)"],
      ['retransmitted',        "#{r['retrans_segs']} (#{r['retrans_per_s']}/s)"],
      ['retransmit ratio',     "#{r['retrans_pct']} %"],
      ['RTO timeouts/s',       r['rto_timeouts_per_s']],
      ['SYN retransmits/s',    r['syn_retrans_per_s']],
      ['fast / slow-start',    "#{r['fast_retrans']} / #{r['slow_start_retrans']}"],
      ['lost retransmits',     r['lost_retransmit']],
      ['aborted on timeout',   r['abort_on_timeout']],
      ['established now',      r['curr_estab']]
    ]
    width = rows.map { |k, _| k.size }.max
    lines = rows.map { |k, v| "  #{k.ljust(width)}  #{v}" }
    lines.unshift("[#{LEVELS[level]}] TCP retransmissions @ #{Time.now.utc.iso8601}")
    reasons.each { |why| lines << "  -> #{why}" }
    lines.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { interval: 5.0, count: 1, warn: 1.0, crit: 3.0, min_segs: 500, json: false, proc_root: '/proc' }
  OptionParser.new do |o|
    o.banner = 'Usage: tcp_retrans_monitor.rb [options]'
    o.on('-i', '--interval SECS', Float, 'Seconds between reads (default 5)') { |v| opts[:interval] = v }
    o.on('-c', '--count N', Integer, 'Number of samples (default 1)') { |v| opts[:count] = v }
    o.on('--warn PCT', Float, 'WARN at this retransmit % (default 1.0)') { |v| opts[:warn] = v }
    o.on('--crit PCT', Float, 'CRIT at this retransmit % (default 3.0)') { |v| opts[:crit] = v }
    o.on('--min-segs N', Integer, 'Ignore ratio below N segments out (default 500)') { |v| opts[:min_segs] = v }
    o.on('--json', 'Emit one JSON object per sample') { opts[:json] = true }
    o.on('--proc-root DIR', 'Read net/snmp + net/netstat from DIR (testing)') { |v| opts[:proc_root] = v }
  end.parse!

  worst = 0
  begin
    prev = TcpRetrans.read_sample(opts[:proc_root])
    opts[:count].times do
      sleep opts[:interval]
      cur = TcpRetrans.read_sample(opts[:proc_root])
      r = TcpRetrans.rates(prev, cur)
      level, reasons = TcpRetrans.classify(r, warn_pct: opts[:warn], crit_pct: opts[:crit], min_segs: opts[:min_segs])
      worst = [worst, level].max
      if opts[:json]
        puts JSON.generate(r.merge('level' => TcpRetrans::LEVELS[level], 'reasons' => reasons,
                                   'at' => Time.now.utc.iso8601))
      else
        puts TcpRetrans.render_table(r, level, reasons)
      end
      $stdout.flush
      prev = cur
    end
  rescue Errno::ENOENT, Errno::EACCES, RuntimeError => e
    warn "tcp_retrans_monitor: cannot read TCP counters: #{e.message}"
    exit 3
  end
  exit worst
end
