# cpu-vuln-mitigation-audit

Reports every CPU flaw the kernel knows about, whether it is mitigated, and any boot switch that turned a mitigation off.

**Platform:** Linux  
**Script:** [`cpu_vuln_audit.rb`](cpu_vuln_audit.rb)  
**Dependencies:** Ruby 2.7+ standard library only

![How cpu_vuln_audit.rb works](img/cpu-vuln-audit-flow.png)

## The problem

Since 2018 a steady stream of CPU flaws has needed kernel and microcode fixes: Meltdown, Spectre, MDS, Retbleed, Downfall and more. Each fix costs some performance, so each one also has a switch to turn it off.

That leaves you with three ways to be exposed without knowing it: a **boot parameter** that disables a mitigation, **old microcode** that the kernel cannot work around, or **SMT (hyper-threading)** left on where a mitigation only holds with it off.

The kernel reports all of this under `/sys/devices/system/cpu/vulnerabilities/`, one small file per flaw. The script turns that directory into a table, a JSON document and an exit code a cron job or CI step can act on.

## Prerequisites

- Ruby 2.7 or newer (tested on 3.3.6). Standard library only: `json` and `optparse`.
- Linux kernel 4.15 or newer, which is when the `vulnerabilities` directory appeared. Newer kernels simply list more files.
- No root needed. The files are world-readable.
- Inside some containers sysfs is masked. Run the script on the host, since containers share the host kernel anyway.

## Usage

```
# Audit this host
ruby cpu_vuln_audit.rb

# JSON for a collector, and fail on UNKNOWN results too
ruby cpu_vuln_audit.rb --json --strict

# Accept one known, documented exception
ruby cpu_vuln_audit.rb --allow retbleed

# Audit files copied from another machine
ruby cpu_vuln_audit.rb --cpu-root ./web01/cpu --cmdline ./web01/cmdline
```

## Design notes

- **Read the kernel's own verdict.** The script never guesses from the CPU model. Each sysfs file starts with `Not affected`, `Mitigation:` or `Vulnerable`, and `classify` maps that prefix to a severity.
- **A mitigation can still be a warning.** Lines such as `Mitigation: Clear CPU buffers; SMT vulnerable` mean the fix is on but a sub-item is not covered. Those become WARN instead of OK.
- **Boot switches are checked separately.** A regex table matches each word of `/proc/cmdline`, so `mitigations=off` is reported by name even on a CPU that happens to be unaffected today.
- **Paths are options.** `--cpu-root` and `--cmdline` point the script at a saved copy of another machine's files, which is also how the tests run.

## How it works

1. **The table of risky boot switches.** `RISKY_BOOT_PARAMS` is a Hash whose keys are regular expressions and whose values are plain-English reasons. `\A` and `\z` anchor each pattern to the whole word, so `mds=off` matches and `mds=full` does not. Adding a new switch later is a one-line change.
2. **A Struct for results.** `Finding = Struct.new(:name, :severity, :status, :detail, keyword_init: true)` creates a small class with four named fields. It is lighter than writing a full class and safer than passing bare Hashes around, because a misspelled field raises an error.
3. **classify: one status line to one severity.** The method strips an optional `KVM: ` prefix, then checks how the line starts. It returns two values as an Array, `[severity, detail]`, which the caller unpacks with `severity, detail = classify(status)`. Returning a pair like this is a common Ruby idiom.
4. **Reading sysfs safely.** `File.open(path, &:gets)` opens the file, reads the first line and closes it. The `rescue SystemCallError` clause covers both a missing file and a permission error, returning `nil` so the caller can decide what that means.
5. **Walking the directory.** `Dir.children(dir).sort.map` lists every file name, sorts it for stable output and builds one `Finding` per file. Because the script lists the directory instead of using a fixed list, a flaw added by next year's kernel shows up with no code change.
6. **Waivers.** `--allow NAME` can be given more than once. A waived item is forced to OK but its detail says `waived with --allow (was crit)`, so the exception stays visible in every report.
7. **Exit codes.** `exit_code` returns 2 for any CRIT, 1 for any WARN, and 0 otherwise. UNKNOWN only counts when you pass `--strict`, because some hypervisors legitimately hide the answer.
8. **The last line.** `exit(main(ARGV)) if $PROGRAM_NAME == __FILE__` runs `main` only when the file is executed directly. When a test file loads it with `load`, nothing runs, and every method can be tested on its own.

## Example output

The first run below is against a saved sysfs tree from a deliberately misconfigured host (fixture files). On the sandbox VM itself the live run returned 19 OK and exit code 0.

```
$ ruby cpu_vuln_audit.rb --cpu-root t/bad/cpu --cmdline t/bad/cmdline
RESULT   CHECK                KERNEL STATUS
CRIT     gather_data_sampling Vulnerable: No microcode
                                -> kernel reports this CPU as vulnerable
OK       itlb_multihit        KVM: Mitigation: Split huge pages
WARN     l1tf                 Mitigation: PTE Inversion; VMX: conditional cache flushes, SMT vulnerable
                                -> mitigated, but a sub-item is still vulnerable (often SMT)
WARN     mds                  Mitigation: Clear CPU buffers; SMT vulnerable
                                -> mitigated, but a sub-item is still vulnerable (often SMT)
OK       meltdown             Mitigation: PTI
CRIT     retbleed             Vulnerable
                                -> kernel reports this CPU as vulnerable
OK       spectre_v1           Mitigation: usercopy/swapgs barriers and __user pointer sanitization
CRIT     spectre_v2           Vulnerable; IBPB: disabled; STIBP: disabled; PBRSB-eIBRS: Not affected; BHI: Vulnerable
                                -> kernel reports this CPU as vulnerable
UNKNOWN  srbds                Unknown: Dependent on hypervisor status
                                -> kernel cannot determine status (check microcode / hypervisor)
OK       tsx_async_abort      Not affected
CRIT     boot-param           spectre_v2=off
                                -> disables Spectre v2 mitigations
CRIT     boot-param           retbleed=off
                                -> disables one specific mitigation

SMT: control=on active=1
Summary: 4 OK, 2 WARN, 5 CRIT, 1 UNKNOWN
exit code: 2

$ ruby cpu_vuln_audit.rb --cpu-root t/bad/cpu --cmdline t/bad/cmdline --allow retbleed --json | head -12
{
  "host": "vm",
  "smt": {
    "control": "on",
    "active": "1"
  },
  "exit_code": 2,
  "findings": [
    {
      "name": "gather_data_sampling",
      "severity": "crit",
      "status": "Vulnerable: No microcode",
```

## Troubleshooting

- **`vulnerabilities ... not found`**: The kernel is older than 4.15 or sysfs is masked in a container. Run on the host.
- **Everything says `Unknown: Dependent on hypervisor status`**: You are on a virtual machine and the hypervisor hides CPU details. The real fix lives on the hypervisor host. Use `--strict` only where you control that layer.
- **`Vulnerable: No microcode`**: The kernel is fine but the CPU firmware is old. Install the vendor microcode package (`intel-microcode` or `amd64-microcode` on Debian/Ubuntu, `microcode_ctl` or `linux-firmware` on RHEL-family) and reboot.
- **WARN with `SMT vulnerable`**: The mitigation is active but sibling hyper-threads can still leak to each other. On multi-tenant hosts consider `nosmt`. On a single-tenant box many teams accept this and record it with `--allow`.
- **A boot switch is reported but `/etc/default/grub` looks clean**: The script reads the running kernel's command line. Check `/etc/default/grub.d/`, cloud-init, and your image build, then regenerate the grub config and reboot.
- **How this was tested**: The script ran live on a Linux 6.x arm64 VM with Ruby 3.3.6, and against hand-built sysfs trees covering every status form. Five Minitest cases (14 assertions) pass. The fixture strings follow the kernel documentation; confirm against your own hardware.

## Extending

- Run it over SSH against a fleet and collect the `--json` output into one report.
- Write a Prometheus textfile metric per flaw (0 ok, 1 warn, 2 crit) for node_exporter.
- Compare the running microcode revision in `/proc/cpuinfo` with the newest packaged one.
- Add a baseline file per host class so a change from yesterday's state raises an alert.

## References

- [Linux kernel docs: hardware vulnerabilities](https://docs.kernel.org/admin-guide/hw-vuln/index.html)
- [Linux kernel docs: kernel parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html)
- [Ruby OptionParser](https://docs.ruby-lang.org/en/3.3/OptionParser.html)

Part of [ruby-devops-toolkit](https://github.com/jjam3774/ruby-devops-toolkit). MIT licensed.
