# win-smb-signing-audit

Grade SMB signing, SMB1 and insecure-guest settings from the registry by OS build, with Set-Smb* fixes.

![win_smb_signing_audit.rb workflow](img/smb-signing-flow.png)

## The problem

SMB signing adds a signature to every SMB message so the receiver can detect tampering. Without it, an attacker in the middle of an SMB session can relay the authentication to another server or alter traffic. That is the core of many NTLM relay attacks against Windows networks.

The defaults have moved. Microsoft's SMB signing overview says that domain controllers have long required signing for anyone connecting to them, and its SMB security hardening page says Windows 11 24H2 and Windows Server 2025 require signing for outbound and inbound connections by default, and Windows 11 Pro no longer allows insecure guest logons by default. Older builds don't, so a mixed fleet has a mixed posture. A registry value that isn't set therefore means something different on build 17763 than on build 26100.

`win_smb_signing_audit.rb` reads the relevant values with Ruby's bundled `win32/registry`, takes the OS build into account when a value is unset, grades each check PASS / WARN / FAIL, and prints the matching `Set-SmbServerConfiguration` / `Set-SmbClientConfiguration` command. The registry reader is pluggable, so the same logic runs against JSON fixtures on Linux for CI.

## Prerequisites

- Windows 10/11 or Windows Server 2016+ to audit live; any OS for `--fixture` mode
- Ruby 3.x (RubyInstaller on Windows; tested here on Ruby 3.3.6); standard library only: `win32/registry`, `json`, `optparse`
- No elevation needed to read these keys; an elevated PowerShell to apply the printed fixes

## Usage

```bash
ruby win_smb_signing_audit.rb                 # audit this host
ruby win_smb_signing_audit.rb --json > smb.json
# offline / CI: grade saved registry values on any OS
ruby win_smb_signing_audit.rb --fixture FS01.json
# exit 0 all PASS, 1 any WARN, 2 any FAIL, 3 error
```

## How it works

### 1. Reading HKLM safely

`WindowsRegistry#read` opens the key with `KEY_READ | 0x100`. `0x100` is `KEY_WOW64_64KEY`; without it, a 32-bit Ruby on 64-bit Windows silently reads the `WOW6432Node` view. A missing key returns `:missing_key` and a missing value returns `:missing_value`, because the difference matters: a missing `mrxsmb10` key means the SMB1 client driver isn't installed at all.

### 2. Grading by OS build

`build_number` reads `CurrentBuildNumber` from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`. `grade_required` then decides: explicitly `1` is PASS, explicitly anything else is FAIL, and unset is WARN on build 26100 or later (secure by default, but a GPO or image change could undo it) and FAIL on older builds.

### 3. SMB1 on both sides

The server side reads `SMB1` under LanmanServer (0 = disabled). The client side checks the `mrxsmb10` driver: key absent or `Start=4` means the SMB1 client can't load. If the SMB1 value is unset, the script tells you to confirm with `Get-SmbServerConfiguration` rather than guessing.

### 4. Insecure guest logons

Guest sessions can't be signed, so a client that allows insecure guest logons undermines signing. The script checks the Group Policy location first, then the service parameter, and reports which one it found.

### 5. Remediation output

Each FAIL or WARN prints the PowerShell command that fixes it (`Set-SmbServerConfiguration -RequireSecuritySignature $true`, `Disable-WindowsOptionalFeature -FeatureName SMB1Protocol`, and so on). Encryption settings are reported as INFO: useful hardening, but not required for signing.

## Example output

```text
$ ruby win_smb_signing_audit.rb --fixture FS01-legacy.json
SMB signing audit - FS01-legacy (build 17763)

[FAIL] SMB server requires signing      server signing not set; build 17763 does not require it by default
[FAIL] SMB client requires signing      client signing not set; build 17763 does not require it by default
[WARN] SMB1 server protocol off         SMB1 value not set; confirm with Get-SmbServerConfiguration | Select EnableSMB1Protocol
[FAIL] SMB1 client driver off           SMB1 client driver mrxsmb10 can load (Start=3)
[FAIL] Insecure guest logons blocked    insecure guest logons ALLOWED via policy (=1); guest sessions cannot be signed
[INFO] SMB server encryption            not enforced server-wide (optional; per-share encryption may still be set)
[INFO] SMB client requires encryption   not required (optional hardening)

Overall: FAIL

Remediation (elevated PowerShell; test on one host first):
  Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
  Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
  Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
  Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
  Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force
$ echo $?
2

$ ruby win_smb_signing_audit.rb --fixture PC24H2-implicit.json
SMB signing audit - PC24H2-implicit (build 26100)

[WARN] SMB server requires signing      server signing not set; build 26100 requires it by default - pin it so policy drift can't undo it
[WARN] SMB client requires signing      client signing not set; build 26100 requires it by default - pin it so policy drift can't undo it
[WARN] SMB1 server protocol off         SMB1 value not set; confirm with Get-SmbServerConfiguration | Select EnableSMB1Protocol
[PASS] SMB1 client driver off           mrxsmb10 driver not installed (SMB1 client feature removed)
[WARN] Insecure guest logons blocked    AllowInsecureGuestAuth not set; default depends on edition/build - set it to 0 explicitly
[INFO] SMB server encryption            not enforced server-wide (optional; per-share encryption may still be set)
[INFO] SMB client requires encryption   not required (optional hardening)

Overall: WARN

Remediation (elevated PowerShell; test on one host first):
  Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
  Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
  Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
  Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force
$ echo $?
1

$ ruby test_smb.rb   # stubbed Win32::Registry harness, run on Linux
4 runs, 9 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **`cannot load such file -- win32/registry`.** You're not on Windows, or using a Ruby built without it. Use `--fixture` on non-Windows systems.
- **Values look wrong on a 64-bit host.** Make sure you're running the script as written; it adds `KEY_WOW64_64KEY`, so 32-bit Rubies read the real hive.
- **A NAS or old printer breaks after enabling client signing.** Some third-party SMB servers don't support signing. Microsoft's guidance is to update the device; as a scoped exception, use the SMB client's per-server settings rather than turning signing off globally.
- **WARN on a brand-new 24H2 host.** That's by design: it's secure by default, but nothing records that intent. Set the values explicitly by GPO so a future baseline can't quietly change them.
- **Honest testing note.** The Windows registry calls can't run on the Linux sandbox this was built on. The grading logic was verified with three JSON host fixtures and a minitest harness that stubs `Win32::Registry` (including asserting that the `0x100` WOW64 flag is passed). Run it on one real host before relying on it fleet-wide.

## Extending

- Run it across servers with WinRM (`winrm` gem) or collect `reg export` output and feed it through `--fixture` centrally.
- Add live checks via PowerShell (`Get-SmbConnection | Select Dialect, Signed, Encrypted`) to see which current sessions are actually signed.
- Turn on Microsoft's signing audit settings (`-AuditClientDoesNotSupportSigning`) and parse the SMBServer audit events to find clients that would break before enforcing.
- Emit results as JSON into your CMDB and graph the share of the fleet that is PASS over time.

## References

- [Microsoft Learn: What is SMB signing?](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- [Microsoft Learn: SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening)
- [Microsoft Learn: Control SMB signing behavior](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
- [win32-registry on RubyGems](https://rubygems.org/gems/win32-registry)
- Tutorial on tha-shed.com: see the "Ruby for DevOps" category at https://tha-shed.com/

## License

MIT, see the repository [LICENSE](../LICENSE).
