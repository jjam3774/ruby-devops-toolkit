#!/usr/bin/env ruby
# frozen_string_literal: true

# win_proxy_audit.rb - audit every place Windows keeps a proxy setting.
#
# Windows has (at least) three proxy configurations that do not know about
# each other:
#   * WinINET  - per-user, registry "Internet Settings" (browsers, most GUI apps)
#   * WinHTTP  - machine-wide, "netsh winhttp" (services, Windows Update, agents)
#   * HTTP_PROXY / HTTPS_PROXY environment variables (curl, git, Ruby, Python)
# A server where these disagree fails in confusing ways, and a stray proxy or
# a PAC file fetched over plain HTTP is a traffic-interception risk.
#
# The script shells out to reg.exe and netsh.exe (both ship with Windows), so
# it needs no gems. Pass --fixture-dir to replay saved command output on any
# operating system; that is how the logic is tested off Windows.

require 'json'
require 'open3'
require 'optparse'
require 'uri'

INET = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
KEYS = {
  'hkcu_inet'   => "HKCU\\#{INET}",
  'hklm_inet'   => "HKLM\\#{INET}",
  'hklm_policy' => 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings',
  'hklm_winhttp' => "HKLM\\#{INET}\\WinHttp"
}.freeze

# Runs real commands on Windows.
class LiveSource
  def reg(key_id)
    out, _err, status = Open3.capture3('reg', 'query', KEYS.fetch(key_id))
    status.success? ? out : '' # a missing key is normal, treat it as empty
  end

  def netsh
    out, _err, _status = Open3.capture3('netsh', 'winhttp', 'show', 'proxy')
    out
  end

  def env
    ENV.to_h
  end
end

# Replays saved output: <dir>/hkcu_inet.txt, netsh.txt, env.txt (KEY=value).
class FixtureSource
  def initialize(dir)
    @dir = dir
  end

  def reg(key_id)
    read("#{key_id}.txt")
  end

  def netsh
    read('netsh.txt')
  end

  def env
    read('env.txt').lines.map(&:strip).reject(&:empty?).to_h { |l| l.split('=', 2) }
  end

  private

  def read(name)
    path = File.join(@dir, name)
    File.exist?(path) ? File.read(path) : ''
  end
end

# Parse "reg query" output into { "ValueName" => value }. DWORDs become
# Integers. Lines look like:  "    ProxyEnable    REG_DWORD    0x1"
def parse_reg(text)
  text.each_line.with_object({}) do |line, values|
    match = line.match(/\A\s{4}(\S.*?)\s{4}(REG_\w+)\s{4}(.*?)\s*\z/)
    next unless match

    name, type, raw = match.captures
    values[name] = type == 'REG_DWORD' ? raw.strip.to_i(16) : raw.strip
  end
end

# Parse "netsh winhttp show proxy". Returns { 'proxy' => nil } for direct access.
def parse_netsh(text)
  proxy  = text[/Proxy Server\(s\)\s*:\s*(.+)/, 1]
  bypass = text[/Bypass List\s*:\s*(.+)/, 1]
  bypass = nil if bypass.to_s.strip == '(none)'
  { 'proxy' => proxy&.strip, 'bypass' => bypass&.strip }
end

# "http=a:8080;https=b:8443" or plain "a:8080" -> sorted list of host:port.
def proxy_hosts(value)
  return [] if value.nil? || value.strip.empty?

  value.split(/[;\s]+/).map { |part| part.sub(/\A\w+=/, '').sub(%r{\A\w+://}, '').sub(%r{/\z}, '').downcase }
       .reject(&:empty?).uniq.sort
end

Finding = Struct.new(:severity, :area, :message)

def audit(src, expected)
  hkcu   = parse_reg(src.reg('hkcu_inet'))
  hklm   = parse_reg(src.reg('hklm_inet'))
  policy = parse_reg(src.reg('hklm_policy'))
  wpad   = parse_reg(src.reg('hklm_winhttp'))
  winhttp = parse_netsh(src.netsh)
  env = src.env.select { |k, _| k =~ /\A(https?|all|no)_proxy\z/i }

  # ProxySettingsPerUser=0 means "one proxy for the whole machine, from HKLM".
  per_machine = policy['ProxySettingsPerUser'] == 0
  inet = per_machine ? hklm : hkcu
  inet_on = inet['ProxyEnable'] == 1
  inet_hosts = inet_on ? proxy_hosts(inet['ProxyServer']) : []
  http_hosts = proxy_hosts(winhttp['proxy'])
  env_hosts  = env.reject { |k, _| k.casecmp?('no_proxy') }.values.flat_map { |v| proxy_hosts(v.sub(/\A.*@/, '')) }.uniq

  f = []
  f << Finding.new(:warn, 'WinINET', "ProxyServer is set (#{inet['ProxyServer']}) but ProxyEnable is 0 - stale setting") \
    if !inet_on && !inet['ProxyServer'].to_s.empty?

  pac = inet['AutoConfigURL']
  if pac
    sev = pac.downcase.start_with?('https://') ? :info : :crit
    note = sev == :crit ? ' - not HTTPS, the script can be replaced in transit' : ''
    f << Finding.new(sev, 'WinINET', "PAC script in use: #{pac}#{note}")
  end

  f << Finding.new(:warn, 'Consistency', "WinINET uses #{inet_hosts.join(', ')} but WinHTTP is direct - services will bypass the proxy") \
    if inet_hosts.any? && http_hosts.empty?
  f << Finding.new(:warn, 'Consistency', "WinHTTP uses #{http_hosts.join(', ')} but WinINET is direct") \
    if http_hosts.any? && inet_hosts.empty? && pac.nil?
  f << Finding.new(:warn, 'Consistency', "WinINET (#{inet_hosts.join(', ')}) and WinHTTP (#{http_hosts.join(', ')}) point at different proxies") \
    if inet_hosts.any? && http_hosts.any? && (inet_hosts & http_hosts).empty?

  env.each do |name, value|
    next if name.casecmp?('no_proxy')

    f << Finding.new(:crit, 'Environment', "#{name} contains a username/password - visible to every process") \
      if value =~ %r{://[^/@\s]+:[^/@\s]+@}
  end
  system_hosts = (inet_hosts + http_hosts).uniq
  f << Finding.new(:warn, 'Consistency', "environment proxy (#{env_hosts.join(', ')}) differs from system proxy (#{system_hosts.join(', ')})") \
    if env_hosts.any? && system_hosts.any? && (env_hosts & system_hosts).empty?

  [inet['ProxyOverride'], winhttp['bypass']].compact.each do |list|
    broad = list.split(';').map(&:strip).select { |e| e == '*' || e =~ /\A\*\.[a-z]{2,6}\z/i }
    f << Finding.new(:warn, 'Bypass', "very broad bypass entry: #{broad.join(', ')}") if broad.any?
  end

  f << Finding.new(:info, 'WinINET', 'proxy is per-user (ProxySettingsPerUser is not 0) - each account can set its own') \
    unless per_machine
  f << Finding.new(:info, 'WPAD', 'WinHTTP auto-discovery (WPAD) is not disabled (DisableWpad is not 1) - consider disabling it on servers that never use it') \
    unless wpad['DisableWpad'] == 1

  unless expected.empty?
    allowed = expected.map(&:downcase)
    (system_hosts + env_hosts).uniq.reject { |h| allowed.include?(h) }.each do |h|
      f << Finding.new(:crit, 'Policy', "unexpected proxy #{h} (not in --expect list)")
    end
  end

  { 'scope' => per_machine ? 'per-machine (HKLM)' : 'per-user (HKCU)',
    'wininet' => { 'enabled' => inet_on, 'proxy' => inet['ProxyServer'], 'bypass' => inet['ProxyOverride'], 'pac' => pac },
    'winhttp' => winhttp, 'environment' => env.transform_values { |v| v.sub(%r{://[^/@\s]+@}, '://***@') },
    'findings' => f.map { |x| { 'severity' => x.severity.to_s, 'area' => x.area, 'message' => x.message } } }
end

def print_report(r)
  puts "Windows proxy audit - WinINET scope: #{r['scope']}"
  w = r['wininet']
  puts format('  %-12s %s', 'WinINET', w['enabled'] ? w['proxy'] : 'direct (ProxyEnable=0)')
  puts format('  %-12s %s', 'PAC script', w['pac'] || '(none)')
  puts format('  %-12s %s', 'WinHTTP', r['winhttp']['proxy'] || 'direct')
  puts format('  %-12s %s', 'Environment', r['environment'].empty? ? '(no proxy variables)' : r['environment'].map { |k, v| "#{k}=#{v}" }.join('  '))
  puts
  r['findings'].each { |x| puts format('%-5s %-12s %s', x['severity'].upcase, x['area'], x['message']) }
  puts 'No findings.' if r['findings'].empty?
end

def main(argv)
  opts = { expected: [], json: false, fixture: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: win_proxy_audit.rb [options]'
    o.on('--expect HOST:PORT', 'an approved proxy (repeatable); anything else is CRIT') { |v| opts[:expected] << v }
    o.on('--fixture-dir DIR', 'replay saved reg/netsh output instead of running them') { |v| opts[:fixture] = v }
    o.on('--json', 'print JSON instead of text') { opts[:json] = true }
  end.parse!(argv)

  if opts[:fixture].nil? && RUBY_PLATFORM !~ /mswin|mingw|cygwin/
    warn 'Not on Windows: use --fixture-dir DIR to audit saved command output.'
    return 3
  end

  src = opts[:fixture] ? FixtureSource.new(opts[:fixture]) : LiveSource.new
  report = audit(src, opts[:expected])
  opts[:json] ? puts(JSON.pretty_generate(report)) : print_report(report)

  sevs = report['findings'].map { |x| x['severity'] }
  sevs.include?('crit') ? 2 : (sevs.include?('warn') ? 1 : 0)
end

exit(main(ARGV)) if $PROGRAM_NAME == __FILE__
