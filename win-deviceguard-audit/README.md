# win-deviceguard-audit

Verify that Virtualization-Based Security (VBS), Credential Guard and Memory Integrity (HVCI) are actually **running** on a Windows host — not just "configured" in Group Policy — using the `Win32_DeviceGuard` WMI class from Ruby.

![How deviceguard_audit.rb works](img/win-deviceguard-audit.png)

## Why

Credential Guard isolates LSA secrets (NTLM hashes, Kerberos tickets) inside a VBS enclave so that tools like Mimikatz can't lift them from memory. Memory Integrity (HVCI) stops unsigned or vulnerable kernel drivers from loading. Both are switched on by policy — and both silently do nothing on a machine without Secure Boot, without virtualization enabled in firmware, or still waiting for a reboot. Your GPO report says 100%; reality might be 80%. `Win32_DeviceGuard` is the one place that reports what is actually running, and this script turns it into a pass/fail check with hints about *why* a feature isn't running.

## Prerequisites

- Windows 10/11 or Windows Server 2016+
- Ruby 3.1+ for Windows (RubyInstaller). `win32ole` is in the stdlib through Ruby 3.4; on Ruby 3.5/4.0+ it is a bundled gem — add `gem 'win32ole'` to your Gemfile if you use Bundler
- No admin rights needed to read `Win32_DeviceGuard` on current Windows builds
- Any OS for testing via `--fixture` JSON captures

## Usage

```powershell
ruby deviceguard_audit.rb                        # audit this machine (baseline: cg,hvci)
ruby deviceguard_audit.rb --require cg,hvci,sgsl # add System Guard Secure Launch
ruby deviceguard_audit.rb --json                 # one JSON document per host
ruby deviceguard_audit.rb --fixture host.json    # replay a saved capture (Linux/macOS too)
```

Service short names: `cg` Credential Guard, `hvci` Memory Integrity, `sgsl` System Guard Secure Launch, `smm` SMM Firmware Measurement, `kshs` Kernel-mode HW-enforced Stack Protection, `hvpt` Hypervisor-Enforced Paging Translation.

Exit codes: `0` compliant, `1` baseline not met, `2` usage or WMI error.

## How it works

1. **The WMI query.** `WmiSource` connects to `winmgmts:\\.\root\Microsoft\Windows\DeviceGuard` with `WIN32OLE.connect` and runs `SELECT * FROM Win32_DeviceGuard`. It copies seven properties into a plain Ruby hash, so the rest of the script never touches COM.
2. **Swappable source.** `FixtureSource` returns the same hash from a JSON file. The `Auditor` only calls `source.device_guard`, which is what makes the logic testable on Linux.
3. **Three states per service.** `SecurityServicesRunning` containing the ID → `running`; only `SecurityServicesConfigured` containing it → `configured, NOT running`; neither → `off`. WMI returns `nil` (not `[]`) for an empty array, so every array goes through `Array(...)` first.
4. **VBS itself.** `VirtualizationBasedSecurityStatus` is `0` (off), `1` (enabled, not running) or `2` (running). Anything but `2` is a problem, because nothing else can run without it.
5. **Hardware hints.** `AvailableSecurityProperties` lists what the platform supports (1 = hypervisor, 2 = Secure Boot, 3 = DMA protection...). If Secure Boot or hypervisor support is missing, the report says so — that is the usual reason a GPO-enabled feature isn't running. If hardware looks fine, it suggests a pending reboot.
6. **Baseline and exit code.** `--require` chooses which services must be `running`; the result is `COMPLIANT` or `NOT COMPLIANT` with a list of problems.

## Example output

Replayed from a fixture of a machine where policy enabled Credential Guard and HVCI but Secure Boot is off in firmware:

```text
Device Guard audit: WS-FIN-022
  VBS status ............ enabled, NOT running
  Kernel code integrity . off   User-mode CI: off

  [WARN] * Credential Guard                           configured, NOT running
  [WARN] * Memory Integrity (HVCI)                    configured, NOT running
  [ -- ]   System Guard Secure Launch                 off
  [ -- ]   SMM Firmware Measurement                   off
  [ -- ]   Kernel-mode HW-enforced Stack Protection   off
  [ -- ]   Hypervisor-Enforced Paging Translation     off
    (* = required by baseline)

  Hardware available: Hypervisor support, DMA protection, NX protections
  Hardware missing:   Secure Boot, Secure Memory Overwrite, SMM mitigations, MBEC/GMET, APIC virtualization

RESULT: NOT COMPLIANT
  - VBS is enabled, NOT running
  - Credential Guard is configured, NOT running
  - Memory Integrity (HVCI) is configured, NOT running
  hint: Secure Boot not available/enabled in firmware
```

Exit code `1`. A compliant fixture (VBS running, CG + HVCI running, all hardware present) prints `RESULT: COMPLIANT` and exits `0`.

## Troubleshooting

- **How this was tested.** The WMI path can only execute on Windows. In a Linux sandbox the script was verified two ways: `--fixture` JSON captures for both compliant and non-compliant hosts, and a stub harness that replaces `WIN32OLE` with a fake COM object so `WmiSource`'s real code runs (4 tests, 11 assertions, all passing). Property names and values follow Microsoft's `Win32_DeviceGuard` documentation; run it on a real host before relying on it fleet-wide.
- **`error: win32ole not available`** — you are not on Windows (use `--fixture`), or on Ruby 3.5+ without the `win32ole` gem installed.
- **`Invalid namespace`** — Windows 10 before 1607 / Server 2012 R2 has no DeviceGuard namespace. Those builds can't run Credential Guard via this path.
- **Everything shows `configured, NOT running` and no hardware is missing** — reboot. VBS starts with the hypervisor at boot.
- **Inside a VM** — nested virtualization must be exposed to the guest (Hyper-V: `Set-VMProcessor -ExposeVirtualizationExtensions $true`) or VBS reports hypervisor support missing.
- **Capturing a fixture from a real host** — `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard | ConvertTo-Json` produces the same property names the script reads.

## Extending

- Run it remotely: change the moniker to `\\\\HOSTNAME\\root\\...` and loop over a host list (needs DCOM/WMI firewall rules), or collect `--json` via your RMM.
- Also read `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LsaCfgFlags` with `win32/registry` to report UEFI-lock vs no-lock Credential Guard.
- Add `CodeIntegrityPolicyEnforcementStatus` (`enforced` for App Control / WDAC) to the baseline.
- Feed the JSON into a dashboard alongside `bitlocker-compliance-audit` and `win-lsa-protection-audit` from this repo for a full endpoint-hardening view.

## References

- [Enable memory integrity (documents Win32_DeviceGuard) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
- [Configure Credential Guard — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)
- [Ruby WIN32OLE documentation](https://ruby-doc.org/stdlib-3.1.0/libdoc/win32ole/rdoc/WIN32OLE.html)
