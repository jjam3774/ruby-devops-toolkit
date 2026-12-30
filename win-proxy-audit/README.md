# win-proxy-audit

Compares the three Windows proxy stacks and flags stale, conflicting, insecure or unapproved proxy settings.

**Platform:** Windows  
**Script:** [`win_proxy_audit.rb`](win_proxy_audit.rb)  
**Dependencies:** Ruby 2.7+ standard library only

![How win_proxy_audit.rb works](img/win-proxy-audit-flow.png)

## The problem

Windows has three independent proxy configurations. **WinINET** is per user and lives in the registry under `Internet Settings`; browsers and most desktop apps use it. **WinHTTP** is machine-wide, set with `netsh winhttp`; services, Windows Update and agents running as SYSTEM use it. **Environment variables** such as `HTTPS_PROXY` drive command-line tools like curl, git, Ruby and Python.

Fixing one does not fix the others. That is why an admin can browse fine in an RDP session while every background service on the same box fails to reach the internet.

There is a security side too. A proxy sees or relays all outbound traffic, so an **unexpected proxy**, a **PAC script fetched over plain HTTP**, or a **password embedded in an environment variable** all deserve a loud alert.

## Prerequisites

- Windows 10/11 or Windows Server 2016 and newer for a live run.
- Ruby 2.7 or newer (tested on 3.3.6), for example from RubyInstaller. Standard library only: `json`, `open3`, `optparse`.
- No administrator rights are needed to read these settings. Run it as the account whose proxy you care about, since the HKCU part is per user.
- Any OS with Ruby for `--fixture-dir` mode.

## Usage

```
# Audit this machine, as the current user
ruby win_proxy_audit.rb

# Declare the approved proxy; anything else becomes CRIT
ruby win_proxy_audit.rb --expect proxy01.corp.example:8080 --json

# Capture a server's state once, then audit it anywhere
mkdir fx
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" > fx\hkcu_inet.txt
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings" > fx\hklm_inet.txt
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" > fx\hklm_policy.txt
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" > fx\hklm_winhttp.txt
netsh winhttp show proxy > fx\netsh.txt
set > fx\env.txt
ruby win_proxy_audit.rb --fixture-dir fx
```

## Design notes

- **No gems, no COM.** The script runs `reg query` and `netsh winhttp show proxy`, which ship with every Windows version, and parses their text output.
- **A source object.** `LiveSource` runs the real commands. `FixtureSource` reads the same output from saved files. `audit` accepts either, so all the decision logic runs on any operating system.
- **Normalise before comparing.** `http=proxy:8080;https=proxy:8080` and `http://proxy:8080/` are both reduced to `proxy:8080` so the three stacks can be compared directly.
- **Secrets never reach the report.** Credentials in a proxy URL are flagged as CRIT and masked as `***` in both text and JSON output.

## How it works

1. **Two interchangeable sources.** `LiveSource` and `FixtureSource` both answer three messages: `reg(key_id)`, `netsh` and `env`. Ruby does not need a declared interface for this. Any object that responds to those methods will do, which is called duck typing.
2. **Running a command safely.** `Open3.capture3('reg', 'query', key)` passes each argument separately, so no shell is involved and nothing needs quoting. It returns standard output, standard error and a status object. A missing registry key is normal here and is treated as empty text.
3. **Parsing reg.exe output.** Each value line is four spaces, a name, four spaces, a type, four spaces and the data. One regular expression in `parse_reg` captures the three parts. `REG_DWORD` data such as `0x1` is converted with `to_i(16)`.
4. **Which hive counts.** If the policy value `ProxySettingsPerUser` is 0, Windows uses a single machine-wide WinINET proxy from HKLM. Otherwise each user has their own in HKCU. The script reads the policy first and picks the right hive.
5. **Normalising proxy strings.** `proxy_hosts` splits on semicolons, removes a `http=` style prefix and any URL scheme, lowercases, and returns a sorted list without duplicates. Comparing two stacks is then a set intersection: `(inet_hosts & http_hosts).empty?`.
6. **The checks.** `audit` builds a list of `Finding` structs: stale `ProxyServer` with `ProxyEnable` 0, a PAC URL that is not HTTPS, stacks that disagree, credentials in an environment variable, over-broad bypass entries such as `*.com`, auto-discovery left on, and any proxy not named with `--expect`.
7. **Conditional appends.** Lines such as `f << Finding.new(...) if condition` use Ruby's trailing `if`. The finding is only added when the condition holds, which keeps each rule to one readable statement.
8. **Exit codes.** 2 for any CRIT, 1 for any WARN, 0 otherwise, and 3 when run off Windows without fixtures. INFO findings never change the exit code.

## Example output

These runs replay saved `reg query` and `netsh` output (fixture files), because the commands themselves only exist on Windows. The fixture text follows the documented output layout of both tools.

```
$ ruby win_proxy_audit.rb --fixture-dir fixtures/misconfigured --expect proxy01.corp.example:8080
Windows proxy audit - WinINET scope: per-user (HKCU)
  WinINET      http=proxy01.corp.example:8080;https=proxy01.corp.example:8080
  PAC script   http://wpad.corp.example/proxy.pac
  WinHTTP      direct
  Environment  HTTPS_PROXY=http://***@10.20.0.15:3128  NO_PROXY=localhost,127.0.0.1

CRIT  WinINET      PAC script in use: http://wpad.corp.example/proxy.pac - not HTTPS, the script can be replaced in transit
WARN  Consistency  WinINET uses proxy01.corp.example:8080 but WinHTTP is direct - services will bypass the proxy
CRIT  Environment  HTTPS_PROXY contains a username/password - visible to every process
WARN  Consistency  environment proxy (10.20.0.15:3128) differs from system proxy (proxy01.corp.example:8080)
WARN  Bypass       very broad bypass entry: *.com
INFO  WinINET      proxy is per-user (ProxySettingsPerUser is not 0) - each account can set its own
INFO  WPAD         WinHTTP auto-discovery (WPAD) is not disabled (DisableWpad is not 1) - consider disabling it on servers that never use it
CRIT  Policy       unexpected proxy 10.20.0.15:3128 (not in --expect list)
exit code: 2

$ ruby win_proxy_audit.rb --fixture-dir fixtures/clean --expect proxy01.corp.example:8080
Windows proxy audit - WinINET scope: per-machine (HKLM)
  WinINET      proxy01.corp.example:8080
  PAC script   (none)
  WinHTTP      proxy01.corp.example:8080
  Environment  (no proxy variables)

No findings.
exit code: 0

$ ruby win_proxy_audit.rb        # on Linux, without fixtures
Not on Windows: use --fixture-dir DIR to audit saved command output.
exit code: 3
```

## Troubleshooting

- **Run under a scheduled task as SYSTEM, the HKCU section is empty**: HKCU then means the SYSTEM profile. That is correct for auditing what services see. Run it as a real user to audit that user's WinINET settings.
- **`netsh winhttp show proxy` prints a deprecation note**: Newer Windows builds prefer `netsh winhttp show advproxy`, which has a different output format. `show proxy` still works there. If Microsoft removes it, change `LiveSource#netsh` and `parse_netsh`; nothing else needs to move.
- **Non-English Windows**: `netsh` output is localised, so the `Proxy Server(s)` label will not match. Either run with an English display language for the session or adapt the two patterns in `parse_netsh`. `reg query` output is not localised.
- **The WPAD finding**: The script reports INFO when `DisableWpad` is not 1 under the WinHttp key. Check Microsoft's current WPAD guidance for your OS version before changing it fleet-wide, since some environments rely on auto-discovery.
- **A proxy is set by Group Policy and keeps coming back**: Query `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings` directly. Values under the Policies key are re-applied at every policy refresh, so fix the GPO and not the registry.
- **How this was tested**: This script could not be executed against a real Windows registry in the Linux sandbox. The parsing and decision logic was verified with fixture files and a stub source: seven Minitest cases (17 assertions) pass on Ruby 3.3.6. `LiveSource` is a thin wrapper around two commands and is the only untested part, so do a first run by hand on one server.

## Extending

- Loop over every loaded user hive under `HKEY_USERS` to audit all signed-in accounts at once.
- Add a `--fix` mode that runs `netsh winhttp import proxy source=ie` after confirmation.
- Fetch the PAC file and report which proxies it can return.
- Collect the JSON from every server over WinRM and diff it against a golden baseline.

## References

- [Microsoft Learn: reg query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-query)
- [Microsoft Learn: netsh winhttp commands](https://learn.microsoft.com/en-us/windows/win32/winhttp/netsh-exe-commands)
- [Microsoft Security Bulletin MS16-077 (WPAD)](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-077)
- [Ruby Open3](https://docs.ruby-lang.org/en/3.3/Open3.html)

Part of [ruby-devops-toolkit](https://github.com/jjam3774/ruby-devops-toolkit). MIT licensed.
