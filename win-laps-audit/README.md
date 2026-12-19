# win-laps-audit

**Platform:** Windows · **Script:** [`win_laps_audit.rb`](win_laps_audit.rb) · **Ruby:** 2.7+ (tested on 3.3.6) · **Gems:** none

> Resolve the effective Windows LAPS policy across CSP/GPO/local/legacy registry roots, apply documented defaults, flag weak or shadowed settings.

Companion tutorial on tha-shed.com: *Ruby for DevOps: Audit Windows LAPS Policy and Catch Shadowed Settings*

![architecture](img/architecture.png)

## The problem

Shared local administrator passwords are one of the oldest lateral-movement gifts in Windows networks. Windows LAPS fixes that by rotating the local admin password on each machine and backing it up to Active Directory or Microsoft Entra ID. It has shipped in Windows itself since the April 2023 updates, but out of the box `BackupDirectory` is `0`, which means it's disabled.

The subtle part is where policy comes from. Windows LAPS checks four registry roots in a fixed order (CSP/Intune, Group Policy, local config, legacy Microsoft LAPS) and uses the **first root that has any explicit setting**. Settings are never merged across roots. A single `PasswordAgeDays` value pushed by an MDM pilot two years ago makes the machine ignore your carefully built GPO entirely and fall back to defaults for everything else, including 'backup disabled'.

`win_laps_audit.rb` reproduces that resolution logic, fills in Microsoft's documented defaults, marks which values were explicit, and checks the result against a hardening baseline.

## Prerequisites

- Windows 10/11 or Windows Server 2019+ with the April 2023 (or later) cumulative update for Windows LAPS
- Ruby 3.0+ from RubyInstaller; `win32/registry` ships with it, so no gems are needed
- An elevated prompt is recommended (HKLM policy keys are normally readable by users, but some hardened builds restrict them)
- Any OS for offline use: `--fixture file.json` audits exported values without touching a registry

## Usage

```sh
ruby win_laps_audit.rb
ruby win_laps_audit.rb --json
ruby win_laps_audit.rb --max-age 30 --min-length 15
ruby win_laps_audit.rb --fixture sample.json   # offline / CI, any OS
```

## How it works

### 1. Four roots, first one wins

`ROOTS` lists the four keys in the precedence order Microsoft documents. `effective_policy` walks them in order and returns the first one whose key exists **and** has at least one value. An empty key falls through to the next root; a key with even one value stops the search.

That is exactly the behavior that causes surprises, so the report always prints `Effective root` and the full key path first. When you see `LAPS CSP` on a machine you believe is GPO-managed, you've found your problem.

### 2. Defaults, and showing what was explicit

Values the winning root doesn't set come from `DEFAULTS`, taken from Microsoft's policy-settings documentation (backup 0, 30 days, length 14, complexity 4, AD encryption on, post-auth 'reset + sign out' after 24 h). The script remembers which keys were explicit and tags everything else with `(default)`, which is the quickest way to see that 'backup disabled' came from a default rather than from a choice someone made.

### 3. Legacy LAPS

The old Microsoft LAPS (AdmPwd) used different value names. `normalize_legacy` maps `AdmPwdEnabled`, `AdminAccountName` and `PwdExpirationProtectionEnabled` onto their modern names, and applies legacy mode's different default for expiration protection. Legacy mode has no password encryption and no post-authentication actions, so the report says 'n/a' rather than pretending they're on, and raises a migration warning.

### 4. Baseline checks

`check` raises `CRIT` for backup disabled and for AD backup with encryption off (the password would be readable by anyone who can read the attribute). It raises `WARN` for rotation older than `--max-age`, length under `--min-length` (skipped for passphrase complexities 6-8, where length doesn't apply), legacy-compat complexity 1-3, Entra backup with fewer than 7 days, expiration protection off, and post-authentication actions disabled.

Exit `0` means compliant, `1` means findings, and `2` means LAPS isn't configured at all or the script couldn't run. Combined with `--json`, that is enough to roll results up across a fleet through WinRM or your RMM tool.

### 5. Registry access and testing off Windows

`RegistrySource` opens keys with `KEY_READ | KEY_WOW64_64KEY` (0x0100), so a 32-bit Ruby still reads the real 64-bit policy keys instead of the WOW6432Node mirror. `FixtureSource` reads the same structure from JSON, which is how the tool was tested and how you can audit exported values from machines you can't run Ruby on.

## Example output

`$ ruby win_laps_audit.rb   # CSP value shadowing the GPO`

```text
Effective root : LAPS CSP
Registry key   : HKLM\Software\Microsoft\Policies\LAPS
Backup         : Disabled (default)
Rotation       : every 90 days
Length         : 14 (default)
Complexity     : 4 - upper+lower+digits+special (default)
AD encryption  : on (default)
Post-auth      : reset + sign out (default), delay 24h (default)
Managed account: built-in Administrator (RID 500)

[CRIT] BackupDirectory=Disabled             password is never backed up, so LAPS is not rotating anything
[WARN] PasswordAgeDays=90                   rotation every 90 days exceeds baseline of 30
```

### Weak GPO

`$ ruby win_laps_audit.rb --fixture weak_gpo.json`

```text
Effective root : LAPS Group Policy
Registry key   : HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS
Backup         : Active Directory
Rotation       : every 180 days
Length         : 8
Complexity     : 2 - upper+lower
AD encryption  : OFF
Post-auth      : reset + sign out (default), delay 0h
Managed account: built-in Administrator (RID 500)

[WARN] PasswordAgeDays=180                  rotation every 180 days exceeds baseline of 30
[WARN] PasswordLength=8                     length below baseline of 14
[WARN] PasswordComplexity=2 (upper+lower)   legacy-compat complexity; use 4 or a passphrase option
[CRIT] ADPasswordEncryptionEnabled=0        AD backup stored in clear text (readable by anyone with attribute read)
[WARN] PostAuthenticationResetDelay=0       post-authentication actions disabled; a used password stays valid until normal expiry
```

### Compliant GPO

`$ ruby win_laps_audit.rb --fixture good_gpo.json`

```text
Effective root : LAPS Group Policy
Registry key   : HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS
Backup         : Active Directory
Rotation       : every 30 days
Length         : 20
Complexity     : 4 - upper+lower+digits+special
AD encryption  : on
Post-auth      : reset + sign out, delay 8h
Managed account: built-in Administrator (RID 500)

PASS - LAPS policy meets baseline.
```

### Stub harness (fake Win32::Registry)

`$ ruby test_registry_stub.rb`

```text
Run options: --seed 10870

# Running:

.......

Finished in 0.001039s, 6736.9426 runs/s, 12511.4648 assertions/s.

7 runs, 13 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **Honest testing note:** this script was developed in a Linux sandbox where `win32/registry` doesn't exist. The registry code path was verified with a stub harness that fakes `Win32::Registry` (7 minitest cases, 13 assertions: 64-bit view flag, missing keys, CSP shadowing GPO, empty-key fall-through, the Entra 7-day minimum, passphrase length skip and exit codes) plus JSON fixtures for GPO, shadowed, weak, legacy and unconfigured scenarios. Please test on a real Windows host before relying on it.
- **`error: win32/registry not available`.** You're not on Windows (or not on RubyInstaller). Use `--fixture`.
- **Report shows the wrong root.** Check for leftover MDM settings with `reg query HKLM\Software\Microsoft\Policies\LAPS`. Removing the stray value (or the Intune assignment that sets it) hands control back to GPO.
- **Policy looks right but no password is in AD.** Policy is only half of it. Confirm the schema was extended (`Update-LapsADSchema`), the computer has permission to write its own attributes (`Set-LapsADComputerSelfPermission`), and check the `Microsoft-Windows-LAPS/Operational` event log.

## Extending

- Read the `Microsoft-Windows-LAPS/Operational` event log through `win32ole` and WMI to confirm the last successful rotation, not just the policy.
- Call `Get-LapsADPassword -AsPlainText:$false` via PowerShell to check the expiration timestamp actually stored in AD.
- Export fixtures from many machines with `reg export` and audit them centrally with `--fixture`.
- Add a `--baseline file.yml` so different OUs (servers vs. kiosks) get different thresholds.

## References

- [Microsoft Learn: Configure policy settings for Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings)
- [Microsoft Learn: LAPS CSP](https://learn.microsoft.com/windows/client-management/mdm/laps-csp)
- [ruby/win32-registry (GitHub)](https://github.com/ruby/win32-registry)

## License

MIT, see the repository [LICENSE](../LICENSE).
