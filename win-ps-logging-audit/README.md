# win-ps-logging-audit

When something bad runs on a Windows server, PowerShell's own logs are usually the best record of it, if logging was on before it happened. This Ruby script reads the registry and checks all six settings that decide whether it was.

![win_ps_logging_audit.rb workflow](img/ps-logging-flow.png)

> Tutorial: Ruby for DevOps: Audit PowerShell Logging on Windows (Script Block, Module, Transcription, PS 7 and the 2.0 Downgrade) on [tha-shed.com](https://tha-shed.com/)

## Why

PowerShell is the first tool most attackers reach for on Windows, and its logs are the best record of what they did. Script Block Logging (event 4104) records the code that actually ran, after de-obfuscation. Module Logging (4103) records pipeline execution. Transcription writes the full input and output to text files. On a default install most of this is off.

There are also two gaps that catch teams who did turn logging on. PowerShell 7 (`pwsh.exe`) reads its own policy key, `PowerShellCore`, and ignores the Windows PowerShell settings unless told to use them. And if the old PowerShell 2.0 engine is still installed, `powershell -version 2` starts a session that predates all of these logs and AMSI.

`win_ps_logging_audit.rb` reads the same registry values Group Policy writes and reports PASS/WARN/FAIL for six checks, each with the GPO path or command that fixes it.

## Prerequisites

- **Ruby 2.7+ on Windows** ([RubyInstaller](https://rubyinstaller.org/) builds include `win32/registry`). Stdlib only: `win32/registry`, `optparse`, `json`.
- **Windows 10/11 or Server 2016+.** No elevation needed; these keys are readable by normal users.
- To test the logic on Linux or macOS, use `--fixture` with a JSON file of registry values, or run the Minitest suite with its Hash-backed fake registry.

## Usage

```bash
ruby win_ps_logging_audit.rb                      # table on the local host
ruby win_ps_logging_audit.rb --json               # for a fleet collector
ruby win_ps_logging_audit.rb --min-log-mb 1024    # require a 1 GB Operational log
ruby win_ps_logging_audit.rb --fixture host.json  # any OS: read values from JSON instead of the registry

# fleet: run through WinRM / your RMM and collect JSON
Invoke-Command -ComputerName (Get-Content servers.txt) { ruby C:\ops\win_ps_logging_audit.rb --json }
```

## How it works

### 1. A registry adapter you can swap

All registry access goes through `PsLoggingAudit::Registry`, which has three methods: `read(path, name)`, `key?(path)` and `value_names(path)`. On Windows it wraps `Win32::Registry::HKEY_LOCAL_MACHINE.open` and returns `nil` for missing keys or values instead of raising. The checks only call those three methods, so the test suite passes in a small `FakeRegistry` backed by a Hash, and `--fixture` builds the same thing from JSON. That is how every check was verified on Linux.

### 2. Always the 64-bit view

If you run a 32-bit Ruby on 64-bit Windows, `HKLM\SOFTWARE` is silently redirected to `HKLM\SOFTWARE\WOW6432Node`, where the policy keys do not exist, and every check would wrongly FAIL. Opening keys with `KEY_READ | KEY_WOW64_64KEY` (`0x0100`) asks for the real 64-bit view whatever Ruby's bitness.

### 3. The six checks

**Script Block Logging** reads `EnableScriptBlockLogging` under `Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`; off is a FAIL because 4104 is the most useful single event. **Module Logging** needs `EnableModuleLogging=1` and a `ModuleNames` subkey whose value names include `*`; a named list misses new modules, so it is a WARN. **Transcription** checks `EnableTranscripting`, a non-empty `OutputDirectory` (empty means each user's Documents folder, which they can delete) and `EnableInvocationHeader`, and notes whether the path is a UNC share.

**PowerShell 7** is checked only if `PowerShellCore\InstalledVersions` exists; it then needs either its own `EnableScriptBlockLogging` or the "Use Windows PowerShell Policy setting" value under `Policies\Microsoft\PowerShellCore\ScriptBlockLogging`. **PowerShell 2.0** is flagged when `PowerShell\1\PowerShellEngine\PowerShellVersion` starts with 2. **The Operational log** fails if the channel is disabled and warns if `MaxSize` is below `--min-log-mb` (default 256); a missing value means the 15 MB default, which a busy server can fill in hours.

### 4. Results you can act on

Each check returns a `Check` struct with an id, status, detail and fix. The table prints the fix under every non-PASS line, `--json` emits the same structs for a collector, and the exit code is 2 for any FAIL, 1 for any WARN and 0 when everything passes. Exit 3 means the script was run outside Windows without `--fixture`.

## Example output

Verified honestly: this script reads the Windows registry, which does not exist in the Linux test sandbox. The run below uses `--fixture` with a JSON file describing a typical partly-configured server (script block logging on, module logging for one module, PowerShell 7 installed without policy, 2.0 engine present, default log size). The same check functions run on Windows against the real registry. Then the Minitest suite with its fake registry.

```text
$ # out_demo.txt
PowerShell logging audit -- WEB-PROD-07
  [PASS] Script Block Logging   enabled -> event 4104
  [WARN] Module Logging         enabled only for: ActiveDirectory
         fix: Use "*" so new modules are covered
  [WARN] Transcription          not enabled by policy
         fix: GPO: Turn on PowerShell Transcription, output to a write-only UNC share
  [FAIL] PowerShell 7 coverage  pwsh is installed but has NO script block logging policy
         fix: Run $PSHOME\InstallPSCorePolicyDefinitions.ps1, then enable Administrative Templates > PowerShell Core > Turn on PowerShell Script Block Logging (or tick "Use Windows PowerShell Policy setting")
  [FAIL] PowerShell 2.0 engine  installed (PowerShellVersion=2.0): `powershell -version 2` skips 4104/4103/AMSI
         fix: Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
  [WARN] Operational log        15 MB (default) < 256 MB: 4104 events roll over fast
         fix: wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456

$ # out_tests.txt
TestPsLoggingAudit#test_pwsh_installed_without_policy_fails = 0.00 s = .
TestPsLoggingAudit#test_disabled_operational_log_fails = 0.00 s = .
TestPsLoggingAudit#test_transcription_without_dir_warns = 0.00 s = .
TestPsLoggingAudit#test_min_log_threshold_is_configurable = 0.00 s = .
TestPsLoggingAudit#test_hardened_host_all_pass = 0.00 s = .
TestPsLoggingAudit#test_out_of_the_box_host = 0.00 s = .
TestPsLoggingAudit#test_ps2_engine_fails = 0.00 s = .
TestPsLoggingAudit#test_module_logging_without_star_warns = 0.00 s = .
8 runs, 16 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **Every check FAILs on a host you know is configured.** You are probably on a 32-bit Ruby and something bypassed the 64-bit view, or the settings come from local registry edits under `HKCU` rather than policy. Confirm with `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /s`.
- **`cannot load such file -- win32/registry`.** Use a RubyInstaller build on Windows. In Ruby 3.5 and later `win32-registry` moves to a bundled gem; if it is missing, `gem install win32-registry`.
- **PowerShell 7 FAIL after enabling the policy.** pwsh's templates are separate: run `$PSHOME\InstallPSCorePolicyDefinitions.ps1` (or copy `PowerShellCoreExecutionPolicy.admx/.adml` to your central store), then enable the setting under Administrative Templates > PowerShell Core. Confirm the value name your template writes with `reg query HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore /s`. pwsh logs to `PowerShellCore/Operational`, not the Windows PowerShell channel.
- **PS 2.0 FAIL but the feature looks off.** Confirm with `Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root`. Microsoft has been removing the 2.0 engine from current Windows releases; the registry key can outlive the feature on upgraded systems.
- **Not tested on a live Windows host in this run.** The check logic is covered by the fake-registry tests and the `--fixture` run; the `Win32::Registry` adapter is thin, but run it once on a test server before rolling it out.

## Extending

- Add Protected Event Logging (`Policies\Microsoft\Windows\EventLog\ProtectedEventLogging`) so 4104 contents are encrypted at rest.
- Check the AMSI provider list and Constrained Language Mode / WDAC status alongside logging.
- Collect `--json` from every server and build a fleet table (see `winpolicy-audit` and `win-eventlog-size-audit` in this repo).
- Add a `--fix` mode that writes the policy values for hosts outside domain Group Policy.

## References

- [Microsoft Learn: about_Logging_Windows](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)
- [Microsoft Learn: about_Group_Policy_Settings](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings)
- [RubyInstaller for Windows](https://rubyinstaller.org/)

## License

MIT, see the repository [LICENSE](../LICENSE).
