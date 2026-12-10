# win-winrm-audit

WinRM is how Ansible, PowerShell Remoting and plenty of attackers reach a Windows box. One `winrm quickconfig` and a forum answer later, you can end up with Basic auth over HTTP and `TrustedHosts=*`. This Ruby audit finds those settings and grades them.

![diagram](img/winrm-audit-flow.png)

> Tutorial: Ruby for DevOps: Audit WinRM and PowerShell Remoting (Listeners, Basic Auth, AllowUnencrypted, TrustedHosts) — on [tha-shed.com](https://tha-shed.com/)

## Why

Microsoft's own remoting security guidance is reassuring about the defaults: Kerberos or NTLM authentication, message-level encryption even over HTTP, Basic auth off. The trouble is that real fleets drift away from the defaults. A Linux Ansible controller that couldn't do Kerberos got Basic auth and AllowUnencrypted. An admin couldn't reach a workgroup box and set `TrustedHosts` to `*`. Each change made sense on the day it was made, and none of them shows up in Group Policy reports if it was set locally.

`win_winrm_audit.rb` takes a snapshot of all of it in one elevated PowerShell call and grades it, with exit codes your monitoring or a scheduled task can act on. The same JSON snapshot can be saved with `--dump` and re-audited anywhere.

## Prerequisites

- **Ruby 2.7+ for Windows** (RubyInstaller, tested logic on 3.3.6). Stdlib only.
- **Windows PowerShell 5.1** (`powershell.exe`, built into Windows 10/11 and Server 2016+).
- **An elevated prompt.** The `WSMan:` provider and the listener settings need administrator rights.
- Optional: any OS for `--input` replay and for running `test_win_winrm_audit.rb` (Minitest ships with Ruby).

## Usage

```bash
# elevated PowerShell / cmd
ruby win_winrm_audit.rb
ruby win_winrm_audit.rb --json --cert-days 45
ruby win_winrm_audit.rb --dump > %COMPUTERNAME%-winrm.json
ruby win_winrm_audit.rb --input APP-SRV-07-winrm.json   # audit a saved snapshot anywhere
```

Example snapshot (the shape `--dump` prints), used with `--input` to test the rules on any OS:

```json
{"host":"APP-SRV-07","service":{"status":"Running","start_type":"Automatic"},
 "listeners":[{"Address":"*","Transport":"HTTP","Port":"5985","Hostname":"","Enabled":"true","URLPrefix":"wsman","CertificateThumbprint":"","ListeningOn":"10.0.4.17"}],
 "certs":{},
 "server":{"allow_unencrypted":"true","basic":"true","credssp":"false","kerberos":"true"},
 "client":{"allow_unencrypted":"false","basic":"true","trusted_hosts":"*"}}
```

## How it works

### 1. One PowerShell call, JSON out

`PS_COLLECT` is a heredoc with a single-quoted delimiter (`<<~'PS'`), so Ruby doesn't try to interpolate PowerShell's `$` variables. It reads `Get-Service WinRM`, walks each `WSMan:\localhost\Listener\*` container into a hash (Address, Transport, Port, CertificateThumbprint…), looks up listener certificates in `Cert:\LocalMachine\My`, and reads the service and client `AllowUnencrypted`, `Auth\Basic`, `Auth\CredSSP` and `TrustedHosts` values. A small `V()` helper returns `$null` rather than throwing when a setting path doesn't exist.

### 2. Running it safely from Ruby

`Open3.capture3('powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_COLLECT)` passes arguments as an array, so no shell sits in between. A non-zero exit raises with PowerShell's stderr (usually "run elevated"). A missing `powershell.exe` exits 3 (UNKNOWN).

### 3. The rules

`audit()` is a pure function from snapshot to findings, which makes it testable. If the service isn't running, that's INFO and the audit stops: remoting is off. Each HTTPS listener must have a certificate it can find, and that certificate must not expire within `--cert-days`. On the service side, `AllowUnencrypted=true` is CRIT. `Auth\Basic=true` is CRIT when there's no HTTPS listener or unencrypted traffic is allowed, and WARN otherwise. CredSSP is WARN because it delegates full credentials to the server. On the client side, a bare `*` in TrustedHosts is CRIT, and partial wildcards such as `*.lab.local` are WARN.

### 4. Normalizing WSMan values

WSMan returns booleans as the strings `"true"` and `"false"`. `truthy?` compares case-insensitively and treats `nil` (a setting that isn't present) as false, so a missing key never produces a false alarm.

### 5. Testing without Windows

`--input FILE` skips collection, and `--now` pins the clock so certificate-expiry maths is deterministic. The Minitest file runs the real script against three recorded snapshots (weak, hardened and stopped) and checks exit codes, messages and JSON output: 5 tests, 18 assertions, all passing in the sandbox.

## Example output

Windows and the WSMan provider can't run in the Linux sandbox, so this output is the real script replaying recorded snapshots shaped exactly like the PowerShell collector's JSON, followed by the Minitest results:

```text
PS C:\ops> ruby win_winrm_audit.rb   # replayed from fixtures/weak.json
WinRM audit for APP-SRV-07
  [INFO] listener HTTP *:5985
  [CRIT] Service AllowUnencrypted=true - message bodies can cross the wire in clear text
  [CRIT] Service Auth\Basic=true - passwords are only base64-encoded and there is NO HTTPS listener
  [WARN] Client Auth\Basic=true
  [CRIT] Client TrustedHosts="*" - this machine will authenticate (NTLM) to ANY host without verifying who it is
status: CRIT
exit=2
PS C:\ops> ruby win_winrm_audit.rb   # replayed from fixtures/hardened.json
WinRM audit for MGMT-01
  [INFO] listener HTTPS *:5986
  [WARN] HTTPS *:5986: certificate CN=mgmt-01.corp.example expires in 17 days
status: WARN
exit=1
$ ruby test_win_winrm_audit.rb
Finished in 0.408605s, 12.2367 runs/s, 44.0523 assertions/s.

5 runs, 18 assertions, 0 failures, 0 errors, 0 skips
```

## Tests

And the stub/mock harness used to verify the rules on Linux, replaying recorded snapshots from `fixtures/`:

<details><summary>test_win_winrm_audit.rb</summary>

```ruby
# Stub/mock test harness: WSMan/PowerShell can't run on Linux, so we feed
# recorded snapshots through the same audit() rules and assert the verdicts.
require 'minitest/autorun'
require 'json'
require 'open3'

class WinRMAuditTest < Minitest::Test
  NOW = '2026-12-10T12:00:00Z'
  def run_audit(fixture, *extra)
    out, _err, st = Open3.capture3('ruby', File.join(__dir__, 'win_winrm_audit.rb'), '--input',
                                   File.join(__dir__, 'fixtures', fixture), '--now', NOW, *extra)
    [out, st.exitstatus]
  end

  def test_weak_host_is_critical
    out, code = run_audit('weak.json')
    assert_equal 2, code
    assert_match(/AllowUnencrypted=true/, out)
    assert_match(/Basic=true .*NO HTTPS listener/, out)
    assert_match(/TrustedHosts="\*"/, out)
  end

  def test_hardened_host_warns_only_on_cert_expiry
    out, code = run_audit('hardened.json')
    assert_equal 1, code
    assert_match(/expires in 17 days/, out)
    refute_match(/CRIT/, out)
  end

  def test_cert_window_is_configurable
    _out, code = run_audit('hardened.json', '--cert-days', '10')
    assert_equal 0, code
  end

  def test_stopped_service_is_ok
    out, code = run_audit('stopped.json')
    assert_equal 0, code
    assert_match(/remoting is off/, out)
  end

  def test_json_output
    out, = run_audit('weak.json', '--json')
    data = JSON.parse(out)
    assert_equal 'CRIT', data['status']
    assert(data['findings'].count { |f| f['level'] == 'crit' } >= 3)
  end
end
```

</details>

Run with `ruby test_win_winrm_audit.rb` (fixtures: `weak.json` above plus a hardened HTTPS host and a stopped-service host).

## Troubleshooting

- **`PowerShell failed (run elevated?)`**: reading `WSMan:\localhost` needs an administrator prompt. In a scheduled task, tick "Run with highest privileges".
- **Listener list is empty but WinRM is running**: the listeners may come from Group Policy ("Allow remote server management through WinRM"). Check `winrm enumerate winrm/config/listener` to compare.
- **HTTPS certificate "not found"**: the thumbprint on the listener points to a certificate that was deleted or renewed. Re-bind the listener to the new thumbprint with `Set-Item WSMan:\localhost\Listener\\CertificateThumbprint`, or recreate it.
- **Garbled JSON or a parse error**: a profile script or banner printed text to stdout. The script already uses `-NoProfile`. Check for logon scripts that write output.
- **Honest caveat**: this run verified the Ruby rules with a Minitest stub harness against recorded snapshots. The PowerShell collector wasn't executed on a real Windows host in this sandbox. Run `--dump` once and review the JSON before you trust it fleet-wide.

## Extending

- Check the Windows Firewall rules for 5985/5986 (`Get-NetFirewallRule -DisplayGroup 'Windows Remote Management'`) and flag any that are open to `Any` remote address.
- Fan out across a fleet with the repo's `ssh-fleet-runner` or `Invoke-Command`, save one `--dump` per host and audit them centrally.
- Add a `--fix` mode that prints, but doesn't run, the exact `Set-Item WSMan:\…` commands to remediate each finding.
- Add Session Configuration checks (`Get-PSSessionConfiguration`) for endpoints that grant access to non-admin groups.
- Send `--json` output to the repo's `prometheus-exporter` as a `winrm_audit_status` gauge.

## References

- [Microsoft: Security considerations for PowerShell Remoting using WinRM](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security)
- [Microsoft: Installation and configuration for WinRM](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management)
- [MITRE ATT&CK T1021.006 Windows Remote Management](https://attack.mitre.org/techniques/T1021/006/)
- [Ruby Open3](https://docs.ruby-lang.org/en/master/Open3.html)
- [Tutorial on tha-shed.com](https://tha-shed.com/)
