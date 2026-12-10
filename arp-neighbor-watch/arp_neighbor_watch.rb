#!/usr/bin/env ruby
# frozen_string_literal: true
#
# arp_neighbor_watch.rb - watch the Linux IPv4/IPv6 neighbor (ARP/NDP) table
# for the things that quietly break networks:
#   * the default gateway's MAC address changing (ARP spoofing or a failover)
#   * one MAC answering for several IPs (spoofing, or a proxy-ARP device)
#   * piles of FAILED / INCOMPLETE entries (dead hosts, scans, bad routes)
#   * the table approaching net.ipv4.neigh.default.gc_thresh3, after which
#     the kernel logs "neighbour table overflow" and starts dropping entries
#
# Reads `ip -j neigh show` (iproute2 JSON) and remembers the gateway MAC in a
# small JSON state file between runs. Stdlib only.
#
# Usage:
#   ruby arp_neighbor_watch.rb [--state FILE] [--json] [--allow-shared MAC,...]
#   ruby arp_neighbor_watch.rb --input neigh.json --routes routes.json   # replay/test
# Exit: 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN (ip(8) missing)
require 'json'
require 'open3'
require 'optparse'
require 'time'

opts = { state: '/var/tmp/arp_neighbor_watch.json', json: false, allow_shared: [],
         fail_warn: 20, usage_warn: 0.75, usage_crit: 0.9 }
OptionParser.new do |o|
  o.on('--state FILE', 'where to remember the gateway MAC') { |v| opts[:state] = v }
  o.on('--json', 'machine-readable output') { opts[:json] = true }
  o.on('--allow-shared LIST', 'MACs allowed to own many IPs (routers, LBs)') do |v|
    opts[:allow_shared] = v.downcase.split(',').map(&:strip)
  end
  o.on('--fail-warn N', Integer, 'FAILED+INCOMPLETE count that warns') { |v| opts[:fail_warn] = v }
  o.on('--input FILE', 'read neighbor JSON from a file instead of ip(8)') { |v| opts[:input] = v }
  o.on('--routes FILE', 'read default-route JSON from a file') { |v| opts[:routes] = v }
  o.on('--thresh N', Integer, 'override gc_thresh3') { |v| opts[:thresh] = v }
  o.on('--accept', 'accept the current gateway MAC as the new baseline') { opts[:accept] = true }
end.parse!

# Run a command and parse its JSON, or read a fixture file for testing.
def json_from(cmd, file)
  return JSON.parse(File.read(file)) if file

  begin
    out, err, st = Open3.capture3(*cmd)
  rescue Errno::ENOENT
    warn "UNKNOWN: '#{cmd.first}' not found - install iproute2 (apt install iproute2 / dnf install iproute)"
    exit 3
  end
  raise "#{cmd.join(' ')} failed: #{err.strip}" unless st.success?

  out.strip.empty? ? [] : JSON.parse(out)
end

neigh  = json_from(%w[ip -j neigh show], opts[:input])
routes = json_from(%w[ip -j route show default], opts[:routes])
thresh = opts[:thresh] ||
         (File.read('/proc/sys/net/ipv4/neigh/default/gc_thresh3').to_i rescue 1024)

# Normalize: iproute2 emits {"dst","dev","lladdr","state":["REACHABLE"]}
entries = neigh.map do |n|
  { ip: n['dst'], dev: n['dev'], mac: n['lladdr']&.downcase,
    state: Array(n['state']).first || 'UNKNOWN', v6: n['dst'].to_s.include?(':') }
end

findings = []
add = ->(level, msg) { findings << { level: level, msg: msg } }

# 1) Gateway MAC vs. remembered baseline
gateways = routes.map { |r| [r['gateway'], r['dev']] }.select(&:first)
state = File.exist?(opts[:state]) ? (JSON.parse(File.read(opts[:state])) rescue {}) : {}
gateways.each do |gw, dev|
  e = entries.find { |x| x[:ip] == gw }
  if e.nil? || e[:mac].nil?
    add.call(:warn, "gateway #{gw} (#{dev}) has no resolved MAC (state #{e ? e[:state] : 'absent'})")
    next
  end
  known = state[gw]
  if known.nil? || opts[:accept]
    add.call(:info, "learned gateway #{gw} -> #{e[:mac]} (baseline saved)")
    state[gw] = { 'mac' => e[:mac], 'since' => Time.now.utc.iso8601 }
  elsif known['mac'] != e[:mac]
    # Keep the OLD baseline: the alert keeps firing every run until a human
    # confirms the change with --accept (a failover you expected, a new router).
    add.call(:crit, "gateway #{gw} MAC changed #{known['mac']} -> #{e[:mac]} " \
                    "(baseline since #{known['since']}) - check for ARP spoofing or a VRRP/HSRP failover; " \
                    'rerun with --accept if expected')
  end
end

# 2) One MAC claiming several IPv4 addresses
v4 = entries.reject { |e| e[:v6] || e[:mac].nil? }
v4.group_by { |e| e[:mac] }.each do |mac, list|
  next if list.size < 2 || opts[:allow_shared].include?(mac)

  ips = list.map { |e| e[:ip] }.sort
  level = (ips & gateways.map(&:first)).empty? ? :warn : :crit
  add.call(level, "MAC #{mac} answers for #{ips.size} IPs: #{ips.join(', ')}")
end

# 3) Unresolved entries
bad = entries.select { |e| %w[FAILED INCOMPLETE].include?(e[:state]) }
if bad.size >= opts[:fail_warn]
  add.call(:warn, "#{bad.size} FAILED/INCOMPLETE neighbors (e.g. #{bad.first(3).map { |e| e[:ip] }.join(', ')})")
end

# 4) Table pressure vs gc_thresh3 (IPv4 entries)
usage = thresh.positive? ? v4.size.to_f / thresh : 0
if usage >= opts[:usage_crit]
  add.call(:crit, "IPv4 neighbor table at #{v4.size}/#{thresh} (#{(usage * 100).round}%) - raise gc_thresh3")
elsif usage >= opts[:usage_warn]
  add.call(:warn, "IPv4 neighbor table at #{v4.size}/#{thresh} (#{(usage * 100).round}%)")
end

begin
  File.write(opts[:state], JSON.pretty_generate(state))
rescue SystemCallError => e
  add.call(:warn, "could not save state to #{opts[:state]}: #{e.message}")
end

worst = if findings.any? { |f| f[:level] == :crit } then 2
        elsif findings.any? { |f| f[:level] == :warn } then 1
        else 0
        end
by_state = entries.group_by { |e| e[:state] }.transform_values(&:size)

if opts[:json]
  puts JSON.pretty_generate(status: %w[OK WARN CRIT][worst], entries: entries.size,
                            by_state: by_state, gc_thresh3: thresh, findings: findings)
else
  puts "neighbor table: #{entries.size} entries (#{by_state.map { |k, v| "#{k}=#{v}" }.join(' ')}), " \
       "IPv4 #{v4.size}/#{thresh}"
  findings.each { |f| puts "  [#{f[:level].to_s.upcase}] #{f[:msg]}" }
  puts "status: #{%w[OK WARN CRIT][worst]}"
end
exit worst
