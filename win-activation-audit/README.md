# win-activation-audit

A Windows server activated by KMS has to renew every 180 days. When a firewall change or a retired KMS host breaks that, nothing fails for months. This Ruby script reads the licensing data from WMI and flags clients whose renewals have quietly stopped.

![Workflow diagram: WMI or fixture source, query licensing classes, decode, assess, report](img/win-activation-audit-flow.png)

**Platform:** Windows &nbsp;|&nbsp; **Script:** [`win_activation_audit.rb`](win_activation_audit.rb) &nbsp;|&nbsp; **Dependencies:** Ruby standard library only

## The problem

Most Windows servers in a company are activated by a Key Management Service (KMS) host on the internal network. The activation lasts 180 days, and each client tries to renew it every 7 days. On a healthy server the countdown never falls much below 173 days.

**When renewal breaks, the server says nothing.** It stays licensed and keeps counting down. Months later it enters notification mode, with a watermark on the desktop and recurring activation prompts, and you find out the KMS host was decommissioned in the spring.

`slmgr /dlv` shows the state of one machine in a dialog box. This script reads the same WMI classes and prints one row per licence with a status, so it can run across a fleet.

## Prerequisites

- Ruby 2.7 or newer for Windows (tested on Ruby 3.3). RubyInstaller builds include `win32ole`. From Ruby 3.5 it becomes a bundled gem, so add `gem "win32ole"` to your Gemfile if you run under Bundler.
- Windows Server 2012 or Windows 8 and newer.
- A standard user can read the licensing classes locally. Querying a remote machine with `--host` needs administrator rights there and WMI allowed through its firewall.
- No Windows machine is needed to try the logic: `--fixture file.json` runs on any OS.

## Usage

```bash
# Audit this machine
ruby win_activation_audit.rb

# Audit a remote server
ruby win_activation_audit.rb --host SRV-APP-07

# Windows licences only, JSON output
ruby win_activation_audit.rb --windows-only --json

# Stricter KMS warning: flag after two missed renewals
ruby win_activation_audit.rb --kms-warn-days 165

# Run the logic from saved WMI answers (any OS)
ruby win_activation_audit.rb --fixture fixtures/stale_kms.json
```

Exit codes: `0` healthy, `1` warnings, `2` critical, `3` the script could not run.

## How it works

### Step 1: Two interchangeable data sources

`WmiSource` connects to the `root\cimv2` namespace with `WIN32OLE.connect` and turns each result object into a plain hash. `obj.send(f)` reads a WMI property by name. The `require 'win32ole'` sits inside the constructor, so the file still loads on Linux.

`FixtureSource` has the same `query` method but reads a JSON file. Ruby does not need a declared interface for this. Any object that responds to `query` will do.

### Step 2: Asking only for installed licences

`SoftwareLicensingProduct` lists every licence the OS knows about, often hundreds of rows. The `WHERE PartialProductKey IS NOT NULL` clause keeps only those with a product key installed, which is usually one for Windows and one per Office product.

### Step 3: Decoding the row

`LicenseStatus` is a number from 0 to 6, and the `LICENSE_STATUS` hash turns it into words. The activation channel is not a separate property on older systems, so `channel_of` reads it from the `Description` text, for example `VOLUME_KMSCLIENT channel`.

`GracePeriodRemaining` is in minutes. Dividing by 1440 gives days. It is 0 for a permanent activation such as MAK, retail or OEM.

### Step 4: The assessment rules

For a licensed KMS client, fewer than 150 days left is a warning and fewer than 30 is critical. The message estimates how many weekly renewals were missed, which tells you roughly when it broke.

An evaluation edition is always at least a warning, because the server starts shutting itself down once the evaluation expires. A grace period is a warning or critical depending on days left. Unlicensed and notification states are critical.

If no Windows licence with a key is found at all, the overall result is critical.

### Step 5: Reporting the KMS host

`kms_host` reports whether the host name was set by hand with `slmgr /skms` or discovered from the `_vlmcs._tcp` DNS record. When a client cannot renew, a manually set name that points at a retired server is the most common cause.

## Example output

The output below is from Ruby 3.3 on Linux using `--fixture`, with three saved sets of WMI answers: a healthy KMS client, a client that has stopped renewing, and an evaluation edition with an unactivated retail Office. The live `win32ole` path was not executed.

```text
$ ruby win_activation_audit.rb --fixture fixtures/healthy_kms.json
Activation audit for localhost (licensing service 10.0.20348.2700)
KMS host: kms01.corp.example.com (found via DNS)

PRODUCT  CHANNEL     LICENSE STATUS         DAYS LEFT  STATUS NAME
Windows  KMS client  Licensed                   177.0  OK     Windows(R), ServerStandard edition

Overall: OK
exit=0

$ ruby win_activation_audit.rb --fixture fixtures/stale_kms.json
Activation audit for localhost (licensing service 10.0.17763.6189)
KMS host: kms-old.corp.example.com (set manually)

PRODUCT  CHANNEL     LICENSE STATUS         DAYS LEFT  STATUS NAME
Windows  KMS client  Licensed                    22.0  CRIT   Windows(R), ServerDatacenter edition
  -> KMS activation lapses in 22.0 days - client is not reaching a KMS host
Office   KMS client  Licensed                   130.0  WARN   Office 21, Office21ProPlus2021VL_KMS_Client_AE edition
  -> KMS activation has 130.0 days left - about 7 weekly renewals missed

Overall: CRIT
exit=2

$ ruby win_activation_audit.rb --fixture fixtures/eval_and_notify.json
Activation audit for localhost (licensing service 10.0.26100.1742)
KMS host: none configured or discovered

PRODUCT  CHANNEL     LICENSE STATUS         DAYS LEFT  STATUS NAME
Windows  Evaluation  Licensed                     9.0  CRIT   Windows(R), ServerStandardEval edition
  -> evaluation edition, 9.0 days left - not for production
Office   Retail      Notification                   -  CRIT   Office 19, Office19ProPlus2019MSDNR_Retail edition
  -> not activated (Notification)

Overall: CRIT
exit=2
```

## Troubleshooting

- **Not run against live WMI**: the logic was verified on Linux with fixtures. The `win32ole` calls follow the documented API but were not executed during testing. On first use, compare the output with `slmgr /dlv`.
- **`win32ole is only available on Windows`**: you ran it on another OS without `--fixture`.
- **`WIN32OLERuntimeError` with access denied on `--host`**: your account is not an administrator on the target, or remote WMI is blocked. Test with `Get-CimInstance SoftwareLicensingService -ComputerName NAME`.
- **The query takes 10 to 30 seconds**: normal. The licensing service evaluates each product when queried.
- **Channel shows `Unknown`**: the `Description` text did not contain a known channel name. Run with `--json` and check the product name, then add the pattern to `channel_of`.
- **Azure virtual machines**: these activate against Azure's own KMS endpoint and appear as KMS clients, so the same thresholds apply. Guests using Automatic Virtual Machine Activation use a different channel and will show as `Unknown` until you add it to `channel_of`.

## Extending

- Loop over a list of host names and write one CSV row per licence.
- Test the KMS host directly with a TCP connection to port 1688 and report whether it is reachable.
- Add `EvaluationEndDate` to the query to print the exact expiry date of evaluation editions.
- Feed the JSON into the `alert-notifier` tool in the same repo.

## References

- [Microsoft Learn: SoftwareLicensingProduct class](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/sppwmi/softwarelicensingproduct)
- [Microsoft Learn: Slmgr.vbs options](https://learn.microsoft.com/en-us/windows-server/get-started/activation-slmgr-vbs-options)
- [Ruby docs: WIN32OLE](https://docs.ruby-lang.org/en/3.3/WIN32OLE.html)
- Full tutorial on [tha-shed.com](https://tha-shed.com/)

## License

MIT. See the repository [LICENSE](../LICENSE).
