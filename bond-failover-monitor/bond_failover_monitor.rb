#!/usr/bin/env ruby
# frozen_string_literal: true

# bond_failover_monitor.rb - Report the health of Linux bonded network
# interfaces by reading /proc/net/bonding/*, and remember what it saw last
# time so it can tell you when a failover or a new link failure happened.
#
# Standard library only. Read-only: it never touches the network config.
#
# Exit codes: 0 = healthy, 1 = warnings, 2 = critical, 3 = usage/runtime error

require 'json'
require 'optparse'
require 'time'

SEVERITY = { 'OK' => 0, 'WARN' => 1, 'CRIT' => 2 }.freeze

# One finding about one bond. level is 'WARN' or 'CRIT'.
Finding = Struct.new(:level, :bond, :message)

# Turn "Key Name: value" lines into a hash. Only the FIRST occurrence of a
# key is kept, because 802.3ad files repeat keys such as "port state" inside
# nested "details actor/partner lacp pdu" blocks.
def parse_block(lines)
  lines.each_with_object({}) do |line, h|
    key, value = line.strip.split(':', 2)
    next if value.nil?

    h[key.strip] ||= value.strip
  end
end

# Parse one /proc/net/bonding/<bond> file into a plain hash.
def parse_bond(name, text)
  # The file is a bond-level header followed by one block per slave. Every
  # slave block starts with a "Slave Interface:" line, so split on that.
  head, *slave_chunks = text.split(/^(?=Slave Interface:)/)
  info = parse_block(head.lines)

  slaves = slave_chunks.map do |chunk|
    s = parse_block(chunk.lines)
    {
      'name' => s['Slave Interface'],
      'mii' => s['MII Status'],
      'speed' => s['Speed'],
      'duplex' => s['Duplex'],
      'failures' => s['Link Failure Count'].to_i,
      'aggregator' => s['Aggregator ID']
    }
  end

  {
    'name' => name,
    'mode' => info['Bonding Mode'],
    'mii' => info['MII Status'],
    'active' => info['Currently Active Slave'],
    'primary' => info['Primary Slave'].to_s.split.first, # "eth0 (primary_reselect always)"
    'miimon' => info['MII Polling Interval (ms)'].to_i,
    'arp_interval' => info['ARP Polling Interval (ms)'].to_i,
    'active_aggregator' => head[/Active Aggregator Info:.*?Aggregator ID:\s*(\d+)/m, 1],
    'slaves' => slaves
  }
end

# Compare a bond against the rules, and against the previous run if we have one.
def evaluate(bond, previous)
  out = []
  add = ->(level, msg) { out << Finding.new(level, bond['name'], msg) }
  slaves = bond['slaves']
  up = slaves.select { |s| s['mii'] == 'up' }

  add.call('CRIT', 'bond is DOWN (no usable slave)') unless bond['mii'] == 'up'
  add.call('WARN', 'bond has no slaves configured') if slaves.empty?
  add.call('WARN', 'only one slave configured - no redundancy') if slaves.size == 1

  slaves.reject { |s| s['mii'] == 'up' }.each do |s|
    add.call('CRIT', "slave #{s['name']} is #{s['mii']} - redundancy lost")
  end

  # Slaves negotiating different speeds usually means a bad cable or a port
  # that fell back to 1G. In LACP mode the slower port is dropped entirely.
  speeds = up.map { |s| s['speed'] }.uniq
  add.call('WARN', "slaves run at different speeds: #{speeds.join(' vs ')}") if speeds.size > 1
  up.each do |s|
    add.call('WARN', "slave #{s['name']} is #{s['duplex']} duplex") unless s['duplex'] == 'full'
  end

  # Without miimon or ARP monitoring the bond never notices a dead link.
  if bond['miimon'].zero? && bond['arp_interval'].zero?
    add.call('WARN', 'link monitoring is off (miimon=0 and no ARP monitor)')
  end

  # 802.3ad: a slave whose aggregator differs from the active one is cabled
  # to a switch port that is not in the same port-channel.
  if bond['active_aggregator']
    up.each do |s|
      next if s['aggregator'] == bond['active_aggregator']

      add.call('WARN', "slave #{s['name']} is in aggregator #{s['aggregator']}, " \
                       "active is #{bond['active_aggregator']} (not in the LACP bundle)")
    end
  end

  # active-backup: traffic is not on the preferred NIC.
  primary = bond['primary']
  if primary && primary != 'None' && bond['active'] && bond['active'] != primary
    add.call('WARN', "active slave is #{bond['active']}, primary is #{primary}")
  end

  return out unless previous

  # History checks: what changed since the last run?
  if previous['active'] && bond['active'] && previous['active'] != bond['active']
    add.call('WARN', "failover since last run: #{previous['active']} -> #{bond['active']}")
  end
  old = previous['slaves'].to_h { |s| [s['name'], s['failures']] }
  slaves.each do |s|
    before = old[s['name']]
    next if before.nil? || s['failures'] <= before

    add.call('WARN', "slave #{s['name']} link failures #{before} -> #{s['failures']} " \
                     "(+#{s['failures'] - before} since last run)")
  end
  out
end

def worst(findings)
  findings.map(&:level).max_by { |l| SEVERITY[l] } || 'OK'
end

def load_state(path)
  return {} unless path && File.file?(path)

  JSON.parse(File.read(path)).fetch('bonds', {})
rescue JSON::ParserError
  warn "warning: state file #{path} is not valid JSON, ignoring it"
  {}
end

def save_state(path, bonds)
  payload = { 'saved_at' => Time.now.utc.iso8601, 'bonds' => bonds.to_h { |b| [b['name'], b] } }
  tmp = "#{path}.tmp"
  File.write(tmp, JSON.pretty_generate(payload))
  File.rename(tmp, path) # atomic: a crash never leaves a half-written state file
end

def print_report(bonds, findings)
  bonds.each do |b|
    mine = findings.select { |f| f.bond == b['name'] }
    puts format('%-8s %-4s  mode=%s  active=%s', b['name'], worst(mine), b['mode'], b['active'] || '-')
    b['slaves'].each do |s|
      puts format('  %-10s %-5s %-11s %-8s failures=%d', s['name'], s['mii'], s['speed'], s['duplex'], s['failures'])
    end
    mine.each { |f| puts "  [#{f.level}] #{f.message}" }
    puts
  end
  crit = findings.count { |f| f.level == 'CRIT' }
  warns = findings.count { |f| f.level == 'WARN' }
  puts "Summary: #{bonds.size} bond(s), #{crit} critical, #{warns} warning(s) -> #{worst(findings)}"
end

options = { proc_dir: '/proc/net/bonding', state: '/var/tmp/bond_failover_monitor.json', json: false }
OptionParser.new do |o|
  o.banner = 'Usage: bond_failover_monitor.rb [options]'
  o.on('--proc-dir DIR', 'Directory holding bond status files (default /proc/net/bonding)') { |v| options[:proc_dir] = v }
  o.on('--state FILE', 'Where to remember the previous run') { |v| options[:state] = v }
  o.on('--no-state', 'Do not read or write a state file') { options[:state] = nil }
  o.on('--json', 'Emit JSON instead of text') { options[:json] = true }
end.parse!

begin
  files = Dir.glob(File.join(options[:proc_dir], '*')).select { |f| File.file?(f) }.sort
  if files.empty?
    puts "No bonds found in #{options[:proc_dir]} (is the bonding module loaded?)"
    exit 0
  end

  bonds = files.map { |f| parse_bond(File.basename(f), File.read(f)) }
  previous = load_state(options[:state])
  findings = bonds.flat_map { |b| evaluate(b, previous[b['name']]) }
  save_state(options[:state], bonds) if options[:state]

  if options[:json]
    puts JSON.pretty_generate('status' => worst(findings), 'bonds' => bonds,
                              'findings' => findings.map(&:to_h))
  else
    print_report(bonds, findings)
  end
  exit SEVERITY[worst(findings)]
rescue SystemCallError => e
  warn "error: #{e.message}"
  exit 3
end
