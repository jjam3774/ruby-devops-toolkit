#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_ephemeral_port_audit.rb - catch Windows ephemeral (dynamic) TCP port
# exhaustion before outbound connections start failing.
#
# Symptom this prevents: a busy Windows box (IIS app pool calling an API, a
# build agent, a SQL client, a proxy) suddenly can't open outbound connections.
# Errors read "An operation on a socket could not be performed because the
# system lacked sufficient buffer space or because a queue was full"
# (WSAENOBUFS, 10055) or Event ID 4227/4231 in the System log. Cause: every
# outbound TCP connection needs a local port from the dynamic range (default
# 49152-65535, 16,384 ports), and a leak, a TIME_WAIT storm, or sockets left in
# CLOSE_WAIT/BOUND quietly use them all up.
#
# What it does (one PowerShell call, then pure Ruby):
#   * reads the dynamic port range (netsh int ipv4 show dynamicport tcp),
#   * counts ports from that range in use, per local IP address,
#   * breaks usage down by state, by owning process, and by remote endpoint,
#   * flags CLOSE_WAIT and BOUND pile-ups per process (classic app-side leaks),
#   * flags a dynamic range shrunk below the Windows default.
#
# Exit codes: 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN.
#
# Usage (on Windows, normal user is fine; elevated shows all process names):
#   ruby win_ephemeral_port_audit.rb [--warn 60] [--crit 80] [--json]
#   ruby win_ephemeral_port_audit.rb --save-snapshot snap.json   # capture for later/offline analysis
#   ruby win_ephemeral_port_audit.rb --snapshot snap.json        # analyze a saved capture (any OS)
#
# Stdlib only. Ruby 2.7+ (RubyInstaller on Windows). Needs PowerShell 5.1+ with
# the NetTCPIP module (Windows 8 / Server 2012 and later).

require 'json'
require 'open3'
require 'optparse'

module WinEphemeralPortAudit
  OK = 0
  WARN = 1
  CRIT = 2
  UNKNOWN = 3
  LEVELS = { OK => 'OK', WARN => 'WARN', CRIT => 'CRIT', UNKNOWN => 'UNKNOWN' }.freeze
  WINDOWS_DEFAULT_PORTS = 16_384

  # One PowerShell round-trip returns everything as JSON. State is converted to
  # a string, otherwise ConvertTo-Json emits the enum's integer value.
  PS_SCRIPT = <<~'PS'
    $ErrorActionPreference = 'Stop'
    $conns = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort,
      @{ n = 'State'; e = { $_.State.ToString() } }, OwningProcess
    $procs = Get-Process | Select-Object Id, ProcessName
    $netsh = (netsh int ipv4 show dynamicport tcp) -join "`n"
    $tw = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -ErrorAction SilentlyContinue).TcpTimedWaitDelay
    [pscustomobject]@{
      hostname = $env:COMPUTERNAME
      netsh_dynamicport = $netsh
      tcp_timed_wait_delay = $tw
      connections = @($conns)
      processes = @($procs)
    } | ConvertTo-Json -Depth 4 -Compress
  PS

  DEFAULT_RUNNER = lambda do
    out, err, st = Open3.capture3('powershell.exe', '-NoProfile', '-NonInteractive', '-Command', PS_SCRIPT)
    raise "PowerShell failed (exit #{st.exitstatus}): #{err.strip}" unless st.success?

    out
  end

  # Parse netsh output:
  #   Protocol tcp Dynamic Port Range
  #   ---------------------------------
  #   Start Port      : 49152
  #   Number of Ports : 16384
  def self.parse_dynamic_range(text)
    start = text[/Start Port\s*:\s*(\d+)/, 1]
    count = text[/Number of Ports\s*:\s*(\d+)/, 1]
    return nil unless start && count

    { start: start.to_i, count: count.to_i, last: start.to_i + count.to_i - 1 }
  end

  # Normalise ConvertTo-Json quirks: a single object instead of a 1-element
  # array, and numeric State values from older hosts.
  STATE_NAMES = { 1 => 'Closed', 2 => 'Listen', 3 => 'SynSent', 4 => 'SynReceived', 5 => 'Established',
                  6 => 'FinWait1', 7 => 'FinWait2', 8 => 'CloseWait', 9 => 'Closing', 10 => 'LastAck',
                  11 => 'TimeWait', 12 => 'DeleteTCB', 100 => 'Bound' }.freeze

  def self.normalize(snapshot)
    conns = snapshot['connections']
    conns = [conns] if conns.is_a?(Hash)
    procs = snapshot['processes']
    procs = [procs] if procs.is_a?(Hash)
    names = (procs || []).to_h { |p| [p['Id'], p['ProcessName']] }
    names[0] ||= 'Idle/TIME_WAIT' # TIME_WAIT sockets are owned by PID 0 after the process lets go
    (conns || []).map do |c|
      state = c['State'].is_a?(Integer) ? STATE_NAMES.fetch(c['State'], c['State'].to_s) : c['State'].to_s
      {
        laddr: c['LocalAddress'], lport: c['LocalPort'].to_i,
        raddr: c['RemoteAddress'], rport: c['RemotePort'].to_i,
        state: state, pid: c['OwningProcess'].to_i,
        process: names.fetch(c['OwningProcess'].to_i, "pid #{c['OwningProcess']}")
      }
    end
  end

  # Pure analysis: normalised connections + range -> report hash with findings.
  def self.analyze(conns, range, timed_wait_delay: nil, warn_pct: 60, crit_pct: 80,
                   close_wait_limit: 50, bound_limit: 200, top: 5)
    findings = []
    return { findings: [[UNKNOWN, 'could not parse the dynamic port range from netsh']] } unless range

    # Listening sockets don't consume ephemeral ports; everything else in range does.
    eph = conns.select { |c| c[:state] != 'Listen' && c[:lport].between?(range[:start], range[:last]) }

    # Windows hands out ephemeral ports per local address, so measure each address
    # separately; 0.0.0.0 / :: (wildcard BOUND sockets) count against every address.
    by_addr = eph.group_by { |c| c[:laddr] }
    wildcard = (by_addr.delete('0.0.0.0') || []) + (by_addr.delete('::') || [])
    by_addr = { '(wildcard)' => [] } if by_addr.empty?
    per_addr = by_addr.map do |addr, list|
      used = (list.map { |c| c[:lport] } + wildcard.map { |c| c[:lport] }).uniq.size
      { address: addr, used: used, pct: (used * 100.0 / range[:count]).round(1) }
    end.sort_by { |h| -h[:used] }
    worst = per_addr.first

    level = if worst[:pct] >= crit_pct then CRIT
            elsif worst[:pct] >= warn_pct then WARN
            else OK
            end
    findings << [level, format('%d of %d dynamic ports in use on %s (%.1f%%)',
                               worst[:used], range[:count], worst[:address], worst[:pct])]

    by_state = eph.group_by { |c| c[:state] }.transform_values(&:size).sort_by { |_, n| -n }.to_h
    by_proc  = eph.group_by { |c| c[:process] }.transform_values(&:size).sort_by { |_, n| -n }.first(top).to_h
    by_dest  = eph.reject { |c| c[:state] == 'Bound' }
                  .group_by { |c| "#{c[:raddr]}:#{c[:rport]}" }.transform_values(&:size)
                  .sort_by { |_, n| -n }.first(top).to_h

    # App-side leaks: the remote side closed, our process never called close().
    eph.select { |c| c[:state] == 'CloseWait' }.group_by { |c| c[:process] }.each do |name, list|
      next if list.size < close_wait_limit

      findings << [WARN, "#{name} holds #{list.size} CLOSE_WAIT sockets - it is not closing connections the remote side ended"]
    end
    # BOUND: bind() called but never connected/listened. Invisible in netstat, still eats a port.
    eph.select { |c| c[:state] == 'Bound' }.group_by { |c| c[:process] }.each do |name, list|
      next if list.size < bound_limit

      findings << [WARN, "#{name} holds #{list.size} BOUND sockets (bound, never connected) - likely a socket leak"]
    end

    tw = by_state.fetch('TimeWait', 0)
    if eph.size.positive? && tw * 100.0 / eph.size >= 50 && worst[:pct] >= warn_pct
      findings << [WARN, "#{tw} of #{eph.size} ephemeral ports are in TIME_WAIT - many short-lived connections; " \
                         'reuse connections (HTTP keep-alive, connection pooling) before touching registry knobs']
    end

    if range[:count] < WINDOWS_DEFAULT_PORTS
      findings << [WARN, "dynamic range is only #{range[:count]} ports (#{range[:start]}-#{range[:last]}); " \
                         "Windows default is #{WINDOWS_DEFAULT_PORTS}"]
    end
    if timed_wait_delay && timed_wait_delay.to_i > 120
      findings << [WARN, "TcpTimedWaitDelay is #{timed_wait_delay}s (default 120) - TIME_WAIT ports are held longer"]
    end

    { range: range, ephemeral_in_use: eph.size, per_address: per_addr, by_state: by_state,
      top_processes: by_proc, top_destinations: by_dest, findings: findings }
  end

  def self.render(host, r, status)
    out = ["Ephemeral port audit on #{host}: #{LEVELS[status]}"]
    r[:findings].each { |lvl, msg| out << "  [#{LEVELS[lvl]}] #{msg}" }
    return out.join("\n") unless r[:range]

    out << ''
    out << "  dynamic range : #{r[:range][:start]}-#{r[:range][:last]} (#{r[:range][:count]} ports)"
    out << "  by state      : #{r[:by_state].map { |k, v| "#{k}=#{v}" }.join('  ')}"
    out << '  top processes :'
    r[:top_processes].each { |k, v| out << format('    %6d  %s', v, k) }
    out << '  top remote endpoints :'
    r[:top_destinations].each { |k, v| out << format('    %6d  %s', v, k) }
    out.join("\n")
  end

  def self.main(argv, runner: DEFAULT_RUNNER)
    o = { warn: 60.0, crit: 80.0, close_wait: 50, bound: 200, json: false, snapshot: nil, save: nil }
    OptionParser.new do |p|
      p.banner = 'Usage: win_ephemeral_port_audit.rb [options]'
      p.on('--warn PCT', Float, 'WARN at this % of the range in use (default 60)') { |v| o[:warn] = v }
      p.on('--crit PCT', Float, 'CRIT at this % (default 80)') { |v| o[:crit] = v }
      p.on('--close-wait N', Integer, 'WARN when one process holds N+ CLOSE_WAIT (default 50)') { |v| o[:close_wait] = v }
      p.on('--bound N', Integer, 'WARN when one process holds N+ BOUND (default 200)') { |v| o[:bound] = v }
      p.on('--snapshot FILE', 'Analyze a saved JSON snapshot instead of the live host') { |v| o[:snapshot] = v }
      p.on('--save-snapshot FILE', 'Also save the raw snapshot JSON to FILE') { |v| o[:save] = v }
      p.on('--json', 'JSON output') { o[:json] = true }
    end.parse!(argv)

    raw = o[:snapshot] ? File.read(o[:snapshot]) : runner.call
    File.write(o[:save], raw) if o[:save]
    snap = JSON.parse(raw)
    report = analyze(normalize(snap), parse_dynamic_range(snap['netsh_dynamicport'].to_s),
                     timed_wait_delay: snap['tcp_timed_wait_delay'], warn_pct: o[:warn], crit_pct: o[:crit],
                     close_wait_limit: o[:close_wait], bound_limit: o[:bound])
    status = report[:findings].map(&:first).max
    if o[:json]
      puts JSON.pretty_generate(report.merge(host: snap['hostname'], status: LEVELS[status],
                                             findings: report[:findings].map { |l, m| { level: LEVELS[l], message: m } }))
    else
      puts render(snap['hostname'] || 'localhost', report, status)
    end
    status
  rescue Errno::ENOENT, RuntimeError, JSON::ParserError => e
    puts "Ephemeral port audit: UNKNOWN - #{e.message}"
    UNKNOWN
  end
end

exit WinEphemeralPortAudit.main(ARGV) if $PROGRAM_NAME == __FILE__
