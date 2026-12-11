# frozen_string_literal: true
# Stub harness for win_ephemeral_port_audit.rb. Get-NetTCPConnection and netsh
# only exist on Windows, so these tests feed snapshot JSON shaped exactly like
# the script's PowerShell output (ConvertTo-Json -Compress) through an injected
# runner. They prove the parsing and the rules, not the PowerShell call itself.
#   ruby test_win_ephemeral_port_audit.rb
require 'minitest/autorun'
require 'json'
require_relative 'win_ephemeral_port_audit'

class TestWinEphemeralPortAudit < Minitest::Test
  W = WinEphemeralPortAudit
  NETSH = "\nProtocol tcp Dynamic Port Range\n---------------------------------\n" \
          "Start Port      : 49152\nNumber of Ports : 16384\n"

  # Build a snapshot: spec is a list of [count, state, pid, remote] tuples.
  def snapshot(spec, netsh: NETSH, laddr: '10.0.0.5', tw_delay: nil)
    port = 49_152
    conns = [{ 'LocalAddress' => '0.0.0.0', 'LocalPort' => 443, 'RemoteAddress' => '0.0.0.0',
               'RemotePort' => 0, 'State' => 'Listen', 'OwningProcess' => 4 }]
    spec.each do |count, state, pid, remote|
      count.times do
        conns << { 'LocalAddress' => state == 'Bound' ? '0.0.0.0' : laddr, 'LocalPort' => port,
                   'RemoteAddress' => remote.split(':').first, 'RemotePort' => remote.split(':').last.to_i,
                   'State' => state, 'OwningProcess' => pid }
        port += 1
      end
    end
    { 'hostname' => 'WEB01', 'netsh_dynamicport' => netsh, 'tcp_timed_wait_delay' => tw_delay,
      'connections' => conns,
      'processes' => [{ 'Id' => 4, 'ProcessName' => 'System' }, { 'Id' => 4120, 'ProcessName' => 'w3wp' },
                      { 'Id' => 812, 'ProcessName' => 'agent' }] }.to_json
  end

  def run_main(json, *args)
    out, = capture_io { @code = W.main(args, runner: -> { json }) }
    [@code, out]
  end

  def test_parse_dynamic_range
    assert_equal({ start: 49_152, count: 16_384, last: 65_535 }, W.parse_dynamic_range(NETSH))
    assert_nil W.parse_dynamic_range('garbage')
  end

  def test_quiet_host_is_ok_and_listen_is_ignored
    code, out = run_main(snapshot([[200, 'Established', 4120, '10.0.0.20:1433']]))
    assert_equal W::OK, code
    assert_includes out, '200 of 16384 dynamic ports in use on 10.0.0.5 (1.2%)'
  end

  def test_time_wait_storm_is_crit_with_advice
    code, out = run_main(snapshot([[12_000, 'TimeWait', 0, '10.0.0.30:443'], [1_500, 'Established', 4120, '10.0.0.30:443']]))
    assert_equal W::CRIT, code
    assert_includes out, '13500 of 16384'
    assert_includes out, 'are in TIME_WAIT'
    assert_includes out, 'Idle/TIME_WAIT'
  end

  def test_close_wait_and_bound_leaks_flagged_per_process
    code, out = run_main(snapshot([[80, 'CloseWait', 4120, '10.0.0.40:8080'], [250, 'Bound', 812, '0.0.0.0:0']]))
    assert_equal W::WARN, code
    assert_includes out, 'w3wp holds 80 CLOSE_WAIT'
    assert_includes out, 'agent holds 250 BOUND'
  end

  def test_wildcard_bound_counts_against_each_address
    rep = W.analyze(W.normalize(JSON.parse(snapshot([[100, 'Bound', 812, '0.0.0.0:0'], [50, 'Established', 4120, '1.2.3.4:443']]))),
                    W.parse_dynamic_range(NETSH))
    assert_equal 150, rep[:per_address].first[:used]
  end

  def test_shrunk_range_and_long_timed_wait_delay
    small = NETSH.sub('49152', '60000').sub('16384', '5536')
    code, out = run_main(snapshot([[3_500, 'Established', 4120, '10.0.0.20:1433']], netsh: small, tw_delay: 240))
    assert_equal W::WARN, code
    assert_includes out, 'dynamic range is only 5536 ports (60000-65535)'
    assert_includes out, 'TcpTimedWaitDelay is 240s'
  end

  def test_numeric_state_and_single_object_quirks
    snap = { 'hostname' => 'X', 'netsh_dynamicport' => NETSH,
             'connections' => { 'LocalAddress' => '10.0.0.5', 'LocalPort' => 50_000, 'RemoteAddress' => '1.1.1.1',
                                'RemotePort' => 443, 'State' => 8, 'OwningProcess' => 9 },
             'processes' => { 'Id' => 9, 'ProcessName' => 'curl' } }
    conns = W.normalize(snap)
    assert_equal 'CloseWait', conns.first[:state]
    assert_equal 'curl', conns.first[:process]
  end

  def test_unparseable_range_and_powershell_failure_are_unknown
    code, = run_main(snapshot([], netsh: 'The requested operation requires elevation'))
    assert_equal W::UNKNOWN, code
    out, = capture_io { @code = W.main([], runner: -> { raise 'PowerShell failed (exit 1): boom' }) }
    assert_equal W::UNKNOWN, @code
    assert_includes out, 'boom'
  end
end
