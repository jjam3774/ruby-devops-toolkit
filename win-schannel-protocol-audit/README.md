# win-schannel-protocol-audit

"We turned off TLS 1.0 years ago" is true on the servers someone remembered. SChannel's switches live in the registry, a missing key means *OS default*, and the default depends on the Windows build. This Ruby audit reads every switch, tells you what the box will really negotiate, and writes a .reg file that fixes only the drift.

![How win_schannel_protocol_audit.rb judges each protocol: registry reader, resolve state, severity, optional .reg fix](img/schannel-audit-flow.png)

## The problem

SChannel is the TLS stack under IIS, RDP, WinRM over HTTPS, SQL Server, LDAPS, and every .NET Framework `HttpWebRequest`. Which protocol versions it offers is controlled by registry keys under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols`, separately for the **Server** and **Client** side.

Three things make this easy to get wrong: keys that don't exist fall back to a build-dependent default; `DisabledByDefault=1` does not actually disable a protocol (apps can still ask for it); and .NET Framework 4.x apps ignore the OS settings unless two more values are set, once for 64-bit and once under WOW6432Node.

This script reads all of it in one pass and gives each finding a severity your monitoring can act on.

## Prerequisites

- Ruby 3.x on Windows (RubyInstaller; tested logic on Ruby 3.3.6). Stdlib only: `win32/registry` ships with Windows Ruby.
- Read access to HKLM, which normal users have. No elevation needed to audit; elevation is needed to import the generated .reg.
- Any OS for `--snapshot` replay (CI, a Linux jump box).

## Usage

```bash
ruby win_schannel_protocol_audit.rb
ruby win_schannel_protocol_audit.rb --json > schannel.json
ruby win_schannel_protocol_audit.rb --emit-reg fix_schannel.reg   # review, then: reg import fix_schannel.reg (reboot)
ruby win_schannel_protocol_audit.rb --snapshot server01.json      # replay on any OS
```

### Capturing a snapshot on a server without Ruby

```powershell
$base='HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
$out=@{ '_build' = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber }
Get-ChildItem "$base\Protocols","$base\Ciphers" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
  $k=$_; $k.GetValueNames() | ForEach-Object { $out[($k.Name -replace '^HKEY_LOCAL_MACHINE\\','') + '\' + $_] = $k.GetValue($_) } }
'SOFTWARE\Microsoft\.NETFramework\v4.0.30319','SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319' | ForEach-Object {
  $p=$_; $i=Get-ItemProperty "HKLM:\$p" -ErrorAction SilentlyContinue
  'SchUseStrongCrypto','SystemDefaultTlsVersions' | ForEach-Object { if ($i.$_ -ne $null) { $out["$p\$_"]=$i.$_ } } }
$out | ConvertTo-Json | Set-Content server01.json
```

## How it works

- **One question, two readers.** Both readers answer `value(path, name)`. The live one uses `win32/registry`; the snapshot one reads a JSON export, so the same audit logic runs on Linux CI.
- **KEY_WOW64_64KEY (0x100).** A 32-bit Ruby would otherwise be silently redirected to WOW6432Node and audit the wrong hive.
- **Three states, not two.** Missing key = `default` (WARN for legacy protocols), `0` = disabled, anything else = enabled. `0xFFFFFFFF`, which some older hardening guides use, is enabled too.
- **The fix is written, never applied.** `--emit-reg` produces a CRLF .reg containing only the keys that drifted, for review and `reg import` in a change window. A reboot is required for SChannel changes.

### Step 1: Read the registry safely

A missing key or value raises `Win32::Registry::Error`; we turn that into `nil`, which later becomes the `default` state.

```ruby
def value(path, name)
  @hklm.open(path, @access) { |k| k[name] }
rescue Win32::Registry::Error
  nil
end
```

### Step 2: Resolve each protocol/role

Every protocol is checked twice (Server and Client) because they are independent switches.

```ruby
state = if enabled.nil? then :default
        elsif enabled.zero? then :disabled
        else :enabled
        end
```

### Step 3: Turn states into severities

Legacy protocol enabled = CRIT, unless `DisabledByDefault=1` softens it to WARN. Legacy left to default = WARN. TLS 1.2 disabled = CRIT, because that is an outage waiting to happen. TLS 1.3 disabled is only flagged on builds 20348+ (Server 2022 / Windows 11) where it exists.

```ruby
when :enabled
  sev = row[:disabled_by_default] == 1 ? :warn : :crit
```

### Step 4: Check .NET and ciphers

RC4, 3DES and NULL cipher keys should hold `Enabled=0`. For .NET Framework 4.x, both `SchUseStrongCrypto` and `SystemDefaultTlsVersions` must be 1 in both the 64-bit and WOW6432Node hives.

```ruby
NET_KEYS = ['SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319',
            'SOFTWARE\\WOW6432Node\\Microsoft\\.NETFramework\\v4.0.30319']
```

## Example output

```text
$ ruby test_win_schannel_protocol_audit.rb

Finished in 0.002104s, 5703.2513 runs/s, 12832.3154 assertions/s.

12 runs, 27 assertions, 0 failures, 0 errors, 0 skips

$ ruby win_schannel_protocol_audit.rb --snapshot sample_snapshot.json --emit-reg fix_schannel.reg
wrote fix_schannel.reg (review, then: reg import fix_schannel.reg)
SChannel audit: CRIT (build 17763)

  PROTOCOL  SERVER     CLIENT    
  SSL 2.0   disabled   disabled  
  SSL 3.0   disabled   disabled  
  TLS 1.0   disabled   enabled   
  TLS 1.1   enabled    default   
  TLS 1.2   default    default   
  TLS 1.3   default    default   

  WARN TLS 1.0 Client explicitly ENABLED (DisabledByDefault=1, apps can still opt in)
  CRIT TLS 1.1 Server explicitly ENABLED
  WARN TLS 1.1 Client not configured -- relying on the OS default
  WARN cipher Triple DES 168 not explicitly disabled
  WARN cipher NULL not explicitly disabled
  WARN .NET 32-bit: SchUseStrongCrypto != 1
  WARN .NET 32-bit: SystemDefaultTlsVersions != 1
exit=2
```

## Troubleshooting

- **Honest testing note:** `win32/registry` can't run on Linux, so the live reader was verified with a fake `Win32::Registry` module in the Minitest harness (it asserts the KEY_WOW64_64KEY flag and nil-on-missing behaviour), and the audit logic with a JSON snapshot. Run it once on a real server before trusting it fleet-wide.
- **Everything shows `default`**. Normal on a fresh install: nobody has set SChannel keys. Decide your baseline, then use `--emit-reg`.
- **Changes didn't take effect**. SChannel reads these keys at boot. Reboot after `reg import`.
- **Cipher key names**. The script checks `Triple DES 168`; some older hardening scripts wrote `Triple DES 168/168` instead. If your fleet used a different spelling, add it to `WEAK_CIPHERS` and confirm on one box which name SChannel honours.
- **An app broke after disabling TLS 1.0/1.1**. Usually an old .NET Framework app; set the two .NET values the script flags, or upgrade the client. Check the System event log for SChannel event 36874/36888.
- **Group Policy or Intune overrides**. The *SSL Cipher Suite Order* policy controls suites, not protocol switches; if a GPO writes these keys, fix the GPO, not the box.

## Extending

- Add the cipher-suite order (`HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002`) and flag CBC or non-ECDHE suites at the top.
- Pair it with the toolkit's `tls-cipher-audit` to confirm from the outside, with a real handshake, what the registry says.
- Collect snapshots fleet-wide over WinRM and produce a CSV of which servers still allow TLS 1.0.
- Emit a PowerShell DSC or Intune remediation script instead of a .reg.

## Tests (Minitest stub harness, runs on Linux)

<details><summary><code>test_win_schannel_protocol_audit.rb</code></summary>

```ruby
# frozen_string_literal: true
# Stub/mock harness: SChannel lives in the Windows registry, which cannot be
# read on Linux. These tests exercise the audit logic through SnapshotReader
# and the live WinRegistryReader through a fake Win32::Registry module.
require 'minitest/autorun'
require 'json'

# --- fake win32/registry, installed before the script loads ----------------
module Win32
  class Registry
    class Error < StandardError; end
    KEY_READ = 0x20019
    FAKE = {} # "path" => { "Name" => value }
    class Key
      def initialize(h) = @h = h
      def [](name) = @h.key?(name) ? @h[name] : raise(Error, 'value not found')
    end
    class Hive
      attr_reader :opened_with
      def open(path, access)
        @opened_with = access
        h = FAKE[path] or raise Error, 'key not found'
        yield Key.new(h)
      end
    end
    HKEY_LOCAL_MACHINE = Hive.new
  end
end
$LOADED_FEATURES << 'win32/registry.rb'

require_relative 'win_schannel_protocol_audit'

class SchannelAuditTest < Minitest::Test
  B = SchannelAudit::BASE

  def hardened
    h = {}
    SchannelAudit::LEGACY.product(%w[Server Client]).each do |p, r|
      h["#{B}\\Protocols\\#{p}\\#{r}\\Enabled"] = 0
      h["#{B}\\Protocols\\#{p}\\#{r}\\DisabledByDefault"] = 1
    end
    SchannelAudit::WEAK_CIPHERS.each { |c| h["#{B}\\Ciphers\\#{c}\\Enabled"] = 0 }
    SchannelAudit::NET_KEYS.each do |k|
      h["#{k}\\SchUseStrongCrypto"] = 1
      h["#{k}\\SystemDefaultTlsVersions"] = 1
    end
    h
  end

  def run_audit(h, build: 20_348)
    SchannelAudit.audit(SchannelAudit::SnapshotReader.new(h), build: build)
  end

  def test_fully_hardened_is_ok
    r = run_audit(hardened)
    assert_equal 'OK', r[:status]
    assert_empty r[:findings]
  end

  def test_legacy_explicitly_enabled_is_crit
    h = hardened.merge("#{B}\\Protocols\\TLS 1.0\\Server\\Enabled" => 1,
                       "#{B}\\Protocols\\TLS 1.0\\Server\\DisabledByDefault" => 0)
    r = run_audit(h)
    assert_equal 'CRIT', r[:status]
    assert(r[:findings].any? { |f| f[:message].include?('TLS 1.0 Server explicitly ENABLED') })
  end

  def test_0xffffffff_counts_as_enabled
    h = hardened.merge("#{B}\\Protocols\\TLS 1.1\\Server\\Enabled" => 0xFFFFFFFF,
                       "#{B}\\Protocols\\TLS 1.1\\Server\\DisabledByDefault" => 0)
    assert_equal 'CRIT', run_audit(h)[:status]
  end

  def test_enabled_but_disabled_by_default_is_only_warn
    h = hardened.merge("#{B}\\Protocols\\TLS 1.0\\Client\\Enabled" => 1)
    r = run_audit(h)
    assert_equal 'WARN', r[:status]
    assert(r[:findings].any? { |f| f[:message].include?('apps can still opt in') })
  end

  def test_missing_key_is_os_default_warning
    h = hardened.reject { |k, _| k.include?('SSL 3.0\\Client') }
    r = run_audit(h)
    assert_equal 'WARN', r[:status]
    row = r[:protocols].find { |x| x[:proto] == 'SSL 3.0' && x[:role] == 'Client' }
    assert_equal :default, row[:state]
  end

  def test_tls12_disabled_is_crit
    h = hardened.merge("#{B}\\Protocols\\TLS 1.2\\Server\\Enabled" => 0)
    assert_equal 'CRIT', run_audit(h)[:status]
  end

  def test_tls13_disabled_only_flagged_on_capable_builds
    h = hardened.merge("#{B}\\Protocols\\TLS 1.3\\Server\\Enabled" => 0)
    assert_equal 'WARN', run_audit(h, build: 20_348)[:status]
    assert_equal 'OK', run_audit(h, build: 17_763)[:status]
  end

  def test_dotnet_32bit_gap_detected
    h = hardened.reject { |k, _| k.include?('WOW6432Node') }
    r = run_audit(h)
    assert(r[:findings].any? { |f| f[:message].start_with?('.NET 32-bit') })
  end

  def test_reg_fix_only_touches_drift_and_uses_crlf
    h = hardened.merge("#{B}\\Protocols\\TLS 1.0\\Server\\Enabled" => 1)
    reg = SchannelAudit.reg_fix(run_audit(h))
    assert reg.start_with?("Windows Registry Editor Version 5.00\r\n")
    assert_includes reg, 'Protocols\\TLS 1.0\\Server]'
    refute_includes reg, 'Protocols\\SSL 2.0'
    refute_includes reg, 'Ciphers'
  end

  def test_snapshot_reader_is_case_insensitive
    rd = SchannelAudit::SnapshotReader.new('SYSTEM\\Foo\\Enabled' => '1')
    assert_equal 1, rd.value('system\\foo', 'enabled')
  end

  def test_live_reader_uses_wow64_64key_and_maps_missing_to_nil
    Win32::Registry::FAKE.clear
    Win32::Registry::FAKE["#{B}\\Protocols\\TLS 1.0\\Server"] = { 'Enabled' => 0 }
    rd = SchannelAudit::WinRegistryReader.new
    assert_equal 0, rd.value("#{B}\\Protocols\\TLS 1.0\\Server", 'Enabled')
    assert_nil rd.value("#{B}\\Protocols\\TLS 1.0\\Server", 'DisabledByDefault')
    assert_nil rd.value("#{B}\\Protocols\\SSL 2.0\\Server", 'Enabled')
    assert_equal 0x20019 | 0x100, Win32::Registry::HKEY_LOCAL_MACHINE.opened_with
  end

  def test_sample_snapshot_end_to_end
    data = JSON.parse(File.read(File.join(__dir__, 'sample_snapshot.json')))
    build = data.delete('_build')
    r = SchannelAudit.audit(SchannelAudit::SnapshotReader.new(data), build: build)
    assert_equal 'CRIT', r[:status]
  end
end
```

</details>

## Sample snapshot used in the example output

<details><summary><code>sample_snapshot.json</code></summary>

```json
{
  "_build": 17763,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 2.0\\Server\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 2.0\\Server\\DisabledByDefault": 1,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 2.0\\Client\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Client\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Client\\Enabled": 1,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Client\\DisabledByDefault": 1,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Server\\Enabled": 4294967295,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers\\RC4 128/128\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers\\RC4 64/128\\Enabled": 0,
  "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers\\RC4 40/128\\Enabled": 0,
  "SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319\\SchUseStrongCrypto": 1,
  "SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319\\SystemDefaultTlsVersions": 1
}
```

</details>

## References

- [Microsoft Learn: TLS registry settings](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings)
- [Microsoft Learn: TLS best practices with .NET Framework](https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls)
- [Ruby Win32::Registry docs](https://docs.ruby-lang.org/en/3.3/Win32/Registry.html)
- Tutorial: [tha-shed.com](https://tha-shed.com/) — "Ruby for DevOps: Audit Windows SChannel TLS Protocols from the Registry"

## License

MIT — see the repository [LICENSE](../LICENSE).
