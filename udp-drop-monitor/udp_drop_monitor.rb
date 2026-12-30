#!/usr/bin/env ruby
# frozen_string_literal: true

# udp_drop_monitor.rb - find UDP datagrams the kernel threw away.
#
# UDP has no retransmission. When a socket's receive buffer is full the
# kernel drops the datagram and only bumps a counter. This script samples
# the "Udp:" counters in /proc/net/snmp twice, reports the per-second rates,
# and lists the sockets in /proc/net/udp (and udp6) whose own drop counter
# is non-zero, with the owning process when it can be found.
#
# Standard library only. Works on Ruby 2.7+.

require 'json'
require 'optparse'

# Counters we care about, with a plain-English meaning.
MEANING = {
  'InDatagrams'  => 'datagrams delivered to a socket',
  'NoPorts'      => 'datagrams for a port nobody listens on',
  'InErrors'     => 'datagrams dropped on receive (all reasons)',
  'RcvbufErrors' => 'dropped because the socket receive buffer was full',
  'SndbufErrors' => 'sends that failed because the send buffer was full',
  'InCsumErrors' => 'dropped because the checksum was wrong',
  'MemErrors'    => 'dropped because UDP hit its global memory limit'
}.freeze

# /proc/net/snmp holds pairs of lines per protocol: a header line with the
# column names, then a line with the values. Return the Udp pair as a Hash.
def read_udp_counters(proc_root)
  lines = File.readlines(File.join(proc_root, 'net', 'snmp')).grep(/\AUdp:/)
  raise 'no Udp: lines in net/snmp' unless lines.size == 2

  names  = lines[0].split.drop(1)
  values = lines[1].split.drop(1).map(&:to_i)
  names.zip(values).to_h
end

# Subtract two samples. Counters are unsigned and can wrap or be reset, so a
# negative difference is clamped to zero rather than reported as a huge rate.
def delta(before, after)
  after.to_h { |name, value| [name, [value - before.fetch(name, 0), 0].max] }
end

# Per-socket drop counters. The last column of /proc/net/udp is "drops".
# Columns: sl local_address rem_address st tx_queue rx_queue tr tm->when
#          retrnsmt uid timeout inode ref pointer drops
def read_socket_drops(proc_root)
  %w[udp udp6].flat_map do |file|
    path = File.join(proc_root, 'net', file)
    next [] unless File.readable?(path)

    File.readlines(path).drop(1).filter_map do |line|
      cols = line.split
      next if cols.size < 13

      drops = cols[-1].to_i
      next if drops.zero?

      port = cols[1].split(':').last.to_i(16)
      { 'family' => file == 'udp' ? 'IPv4' : 'IPv6', 'port' => port,
        'uid' => cols[7].to_i, 'inode' => cols[9].to_i, 'drops' => drops,
        'rx_queue_bytes' => cols[4].split(':').last.to_i(16) }
    end
  end
end

# Map socket inode -> "pid/command" by reading the fd symlinks of every
# process. Needs root to see other users' processes; without it the owner is
# simply left blank.
def socket_owners(proc_root, inodes)
  owners = {}
  return owners if inodes.empty?

  Dir.glob(File.join(proc_root, '[0-9]*', 'fd', '*')).each do |fd|
    target = File.readlink(fd) rescue next
    next unless target =~ /\Asocket:\[(\d+)\]\z/

    inode = Regexp.last_match(1).to_i
    next unless inodes.include?(inode)

    pid = fd.split('/')[-3]
    comm = File.read(File.join(proc_root, pid, 'comm')).strip rescue '?'
    owners[inode] ||= "#{pid}/#{comm}"
  end
  owners
end

def read_sysctl(proc_root, name)
  File.read(File.join(proc_root, 'sys', *name.split('.'))).strip
rescue SystemCallError
  'n/a'
end

# Decide the severity from the buffer-full drop rate and the loss percent.
def severity(rates, loss_pct, opts)
  drop_rate = rates['RcvbufErrors'] + rates.fetch('MemErrors', 0)
  return :crit if drop_rate >= opts[:crit] || loss_pct >= opts[:crit_pct]
  return :warn if drop_rate >= opts[:warn] || rates['InCsumErrors'].positive?

  :ok
end

def build_report(proc_root, opts, sleeper: method(:sleep))
  first = read_udp_counters(proc_root)
  sleeper.call(opts[:interval])
  second = read_udp_counters(proc_root)

  diff  = delta(first, second)
  rates = diff.transform_values { |v| (v / opts[:interval].to_f).round(2) }
  seen  = diff['InDatagrams'] + diff['InErrors']
  loss  = seen.zero? ? 0.0 : (100.0 * diff['InErrors'] / seen).round(2)

  sockets = read_socket_drops(proc_root)
  owners  = socket_owners(proc_root, sockets.map { |s| s['inode'] })
  sockets.each { |s| s['owner'] = owners[s['inode']] }

  {
    'interval_s' => opts[:interval], 'rates_per_s' => rates, 'totals_since_boot' => second,
    'receive_loss_pct' => loss, 'severity' => severity(rates, loss, opts).to_s,
    'sockets_with_drops' => sockets.sort_by { |s| -s['drops'] },
    'sysctl' => %w[net.core.rmem_default net.core.rmem_max net.ipv4.udp_mem]
      .to_h { |k| [k, read_sysctl(proc_root, k)] }
  }
end

def print_report(report)
  puts "UDP drop report (#{report['interval_s']}s sample) -> #{report['severity'].upcase}"
  puts format('%-14s %12s %14s  %s', 'COUNTER', 'PER SECOND', 'SINCE BOOT', 'MEANING')
  MEANING.each do |name, meaning|
    next unless report['rates_per_s'].key?(name)

    puts format('%-14s %12.2f %14d  %s', name, report['rates_per_s'][name],
                report['totals_since_boot'][name], meaning)
  end
  puts "Receive loss during sample: #{report['receive_loss_pct']}%"
  puts

  if report['sockets_with_drops'].empty?
    puts 'No socket currently open has dropped datagrams.'
  else
    puts format('%-5s %-6s %-10s %-12s %-6s %s', 'FAM', 'PORT', 'DROPS', 'RXQ BYTES', 'UID', 'OWNER')
    report['sockets_with_drops'].each do |s|
      puts format('%-5s %-6d %-10d %-12d %-6d %s', s['family'], s['port'], s['drops'],
                  s['rx_queue_bytes'], s['uid'], s['owner'] || '(run as root to resolve)')
    end
  end
  puts
  report['sysctl'].each { |k, v| puts "#{k} = #{v}" }
end

def main(argv)
  opts = { proc_root: '/proc', interval: 5.0, warn: 1.0, crit: 50.0, crit_pct: 1.0, json: false }
  OptionParser.new do |o|
    o.banner = 'Usage: udp_drop_monitor.rb [options]'
    o.on('--interval SECONDS', Float, 'time between the two samples (default 5)') { |v| opts[:interval] = v }
    o.on('--warn RATE', Float, 'warn at this many buffer drops/sec (default 1)') { |v| opts[:warn] = v }
    o.on('--crit RATE', Float, 'critical at this many buffer drops/sec (default 50)') { |v| opts[:crit] = v }
    o.on('--crit-pct PCT', Float, 'critical at this receive loss percent (default 1)') { |v| opts[:crit_pct] = v }
    o.on('--proc-root DIR', 'read from DIR instead of /proc (for testing)') { |v| opts[:proc_root] = v }
    o.on('--json', 'print JSON instead of a table') { opts[:json] = true }
  end.parse!(argv)
  abort 'interval must be greater than zero' unless opts[:interval].positive?

  report = build_report(opts[:proc_root], opts)
  opts[:json] ? puts(JSON.pretty_generate(report)) : print_report(report)
  { 'ok' => 0, 'warn' => 1, 'crit' => 2 }.fetch(report['severity'])
rescue Errno::ENOENT => e
  warn "cannot read kernel counters: #{e.message}"
  3
end

exit(main(ARGV)) if $PROGRAM_NAME == __FILE__
