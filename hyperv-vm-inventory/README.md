# hyperv-vm-inventory

Inventory Hyper-V VMs over WMI and flag stale checkpoints, long-off VMs, static memory and old config versions.

![Four Hyper-V WMI classes joined on the VM GUID, then hygiene rules applied](img/hyperv-wmi-join.png)

## The problem

Hyper-V hosts accumulate hygiene debt. Checkpoints left over from a "quick test" grow AVHDX differencing chains until the volume fills or merge times explode. Old VMs sit Off for months holding storage. VMs migrated from 2012 R2 still run config version 5.0 and miss newer features. `Get-VM` shows some of this, but only one host at a time and with no judgement about what's a problem.

**hyperv_vm_inventory.rb** talks to the `root\virtualization\v2` WMI namespace through Ruby's built-in `win32ole`, joins four classes on the VM's GUID, and applies simple rules: stale checkpoints, long-off VMs, static memory and old config versions. Output is a table, CSV or JSON, with exit code `1` when anything needs attention.

## Prerequisites

- Windows Server 2016+ or Windows 10/11 with the Hyper-V role.
- Ruby 3.x from [RubyInstaller](https://rubyinstaller.org/). `win32ole` ships with it; no gems needed.
- Membership in the local **Hyper-V Administrators** group (or Administrators). For `--host`, you need WMI/DCOM access to the remote host through its firewall.

## Usage

```bash
ruby hyperv_vm_inventory.rb
ruby hyperv_vm_inventory.rb --host HV01 --checkpoint-days 7
ruby hyperv_vm_inventory.rb --csv C:\reports\vms.csv
ruby hyperv_vm_inventory.rb --json
ruby test_with_stub.rb          # logic tests - runs on Linux/macOS too
```

## How it works

### Connecting to WMI from Ruby

`WIN32OLE.connect("winmgmts:{impersonationLevel=impersonate}!\\\\HOST\\root\\virtualization\\v2")` returns an SWbemServices object. `ExecQuery(wql)` returns a collection you iterate with `each`, and WMI properties are plain method calls (`vm.ElementName`). The connection lives in its own `connect` method, so tests can swap in a fake.

### Four classes, one GUID

`Msvm_ComputerSystem` has the VM's state and uptime, and its `Name` is the VM GUID. `Msvm_VirtualSystemSettingData` holds the configuration (generation, version). Its rows with `VirtualSystemType = 'Microsoft:Hyper-V:Snapshot:Realized'` *are* the checkpoints. `Msvm_MemorySettingData` and `Msvm_ProcessorSettingData` carry RAM and vCPUs, with InstanceIDs like `Microsoft:<GUID>\<sub-id>`.

### The snapshot trap

Every checkpoint has its *own* memory and processor settings rows. If you index by GUID naively, a checkpoint's old 8 GB value can overwrite the live 16 GB one. The script first collects the InstanceIDs of the **realized** configurations, then keeps only memory and CPU rows whose InstanceID starts with one of those. The stub test includes a snapshot memory row specifically to prove this.

### WMI type quirks

Through WIN32OLE, `uint64` properties such as `OnTimeInMilliseconds` arrive as *strings*, so `int()` normalises them. Timestamps use the CIM datetime format `20261201093000.000000-300`, where the suffix is the UTC offset in **minutes**. `parse_cim_time` applies that offset and returns a UTC `Time`. `EnabledState` is a number (2 Running, 3 Off, 6/32769 Saved), so it's mapped through a lookup table.

### Rules, not just data

Each VM becomes a `Struct` with a `findings` array. A checkpoint older than `--checkpoint-days` (default 14), Off or Saved longer than `--off-days` (30), static memory, and config versions 5.x to 8.x each add a finding. The rules are four short `if` statements, so they're easy to change for your environment.

## Example output

**Honest note:** `win32ole` and the Hyper-V WMI provider only exist on Windows, so the live WMI path couldn't be run in my Linux test sandbox. The logic was verified with `test_with_stub.rb`, a Minitest harness that imitates WIN32OLE: properties as method calls, uint64 values as strings, CIM datetime strings, and snapshot settings rows. All 6 tests and 21 assertions pass on Ruby 3.3.6. Run `ruby hyperv_vm_inventory.rb` on a real host to confirm the WMI connection itself.

```text
Run options: --seed 1

# Running:

.....
Hyper-V inventory for HV01 - 3 VMs, 2 running, 20.0 GB assigned to running VMs

VM         State    Gen  CfgVer  vCPU  MemMB  Dyn  Chkpt  Uptime(h)  Findings
---------  -------  ---  ------  ----  -----  ---  -----  ---------  -----------------------------------------
build-old  Off      1    8.0     1     2048   yes  0      0.0        off for 90d; config version 8.0
sql01      Running  2    10.0    8     16384  no   2      1000.0     checkpoint 54d old (> 14d); static memory
web01      Running  2    11.0    2     4096   yes  0      312.0      -

2 VM(s) with findings
.

Finished in 0.001529s, 3923.5612 runs/s, 13732.4641 assertions/s.

6 runs, 21 assertions, 0 failures, 0 errors, 0 skips
```

## Troubleshooting

- **`WMI query failed: Invalid namespace`:** the Hyper-V role or its management tools aren't installed. On a client, enable *Hyper-V Platform* and *Hyper-V Management Tools*.
- **`Access denied`:** add the account to *Hyper-V Administrators*, then sign out and back in so the token picks up the group.
- **Remote `--host` fails with `RPC server is unavailable`:** open the *Windows Management Instrumentation (WMI-In)* firewall rule on the target, and check that DCOM isn't blocked between the machines.
- **`win32ole is unavailable`:** you're not on Windows, or you're on a Ruby build without it. Use RubyInstaller's standard build.
- **Checkpoints counted but age is blank:** very old hosts may not populate `CreationTime` on snapshot settings. Check the VM's `Snapshots` folder dates instead.
- **Not tested live in this tutorial:** please run `--json` once on a real host and compare with `Get-VM | Select Name,State,MemoryAssigned` before relying on it.

## Extending

- Loop over a cluster's nodes (`Get-ClusterNode` names, or MSCluster WMI) with `--host` and merge the results.
- Add VHD sizes via `Msvm_StorageAllocationSettingData` plus `File.size` on each `HostResource` path.
- Check integration-services heartbeat health with `Msvm_HeartbeatComponent`.
- Schedule it with Task Scheduler and email the CSV weekly to the virtualization team.

## References

- [Hyper-V WMI provider (v2) classes](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/windows-virtualization-portal)
- [Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem)
- [Ruby WIN32OLE docs](https://ruby-doc.org/3.3/exts/win32ole/WIN32OLE.html)
- [CIM_DATETIME format](https://learn.microsoft.com/en-us/windows/win32/wmisdk/cim-datetime)
- Tutorial: *Ruby for DevOps: Inventory Hyper-V VMs and Flag Stale Checkpoints via WMI* on [tha-shed.com](https://tha-shed.com/)
