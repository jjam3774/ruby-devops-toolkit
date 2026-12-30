#!/usr/bin/env ruby
# frozen_string_literal: true

# cpu_vuln_audit.rb - audit CPU vulnerability mitigations on a Linux host.
#
# The kernel publishes one file per known CPU flaw (Meltdown, Spectre, MDS,
# Retbleed, Downfall, ...) under /sys/devices/system/cpu/vulnerabilities/.
# Each file holds a single status line. This script reads them all, checks
# the boot command line for switches that turn mitigations off, checks SMT,
# and exits non-zero when the host is exposed.
#
# Standard library only. Works on Ruby 2.7+.

require 'json'
require 'optparse'

# Boot parameters that weaken or disable mitigations. A pattern is matched
# against each whitespace-separated word of /proc/cmdline.
RISKY_BOOT_PARAMS = {
  /\Amitigations=off\z/                   => 'turns off every CPU mitigation at once',
  /\Anopti\z|\Apti=off\z|\Akpti=(0|off)\z/ => 'disables page table isolation (Meltdown)',
  /\Anospectre_v1\z/                      => 'disables Spectre v1 mitigations',
  /\Anospectre_v2\z|\Aspectre_v2=off\z/   => 'disables Spectre v2 mitigations',
  /\Aspectre_v2_user=off\z/               => 'disables Spectre v2 protection between user tasks',
  /\Anospec_store_bypass_disable\z|\Aspec_store_bypass_disable=off\z/ =>
    'disables Speculative Store Bypass mitigation',
  /\Anospectre_bhb\z|\Aspectre_bhi=off\z/ => 'disables Branch History Injection mitigation',
  /\A(l1tf|mds|tsx_async_abort|srbds|mmio_stale_data|retbleed|spec_rstack_overflow|gather_data_sampling|reg_file_data_sampling)=off\z/ =>
    'disables one specific mitigation'
}.freeze

Finding = Struct.new(:name, :severity, :status, :detail, keyword_init: true)

# Turn one sysfs status line into a severity.
#   :ok       - CPU not affected, or fully mitigated
#   :warn     - mitigated, but the kernel itself says part is still vulnerable
#   :crit     - vulnerable
#   :unknown  - kernel could not tell (old microcode, unusual hypervisor)
def classify(status)
  text = status.strip
  return [:unknown, 'empty status file'] if text.empty?
  return [:ok, nil] if text.start_with?('Not affected')

  # Several files (itlb_multihit, l1tf) prefix the line with "KVM: ".
  body = text.sub(/\AKVM: /, '')

  if body.start_with?('Vulnerable')
    [:crit, 'kernel reports this CPU as vulnerable']
  elsif body.start_with?('Mitigation')
    # e.g. "Mitigation: Clear CPU buffers; SMT vulnerable"
    if body =~ /SMT vulnerable|vulnerable/i
      [:warn, 'mitigated, but a sub-item is still vulnerable (often SMT)']
    else
      [:ok, nil]
    end
  elsif body.start_with?('Unknown')
    [:unknown, 'kernel cannot determine status (check microcode / hypervisor)']
  else
    [:unknown, 'unrecognised status text']
  end
end

def read_first_line(path)
  File.open(path, &:gets).to_s.strip
rescue SystemCallError
  nil
end

# Collect one Finding per vulnerability file.
def audit_vulnerabilities(cpu_root, waived)
  dir = File.join(cpu_root, 'vulnerabilities')
  unless Dir.exist?(dir)
    return [Finding.new(name: 'vulnerabilities', severity: :unknown, status: 'missing',
                        detail: "#{dir} not found (kernel older than 4.15, or sysfs hidden in this container)")]
  end

  Dir.children(dir).sort.map do |name|
    status = read_first_line(File.join(dir, name)) || 'unreadable'
    severity, detail = classify(status)
    if waived.include?(name) && severity != :ok
      detail = "waived with --allow (was #{severity})"
      severity = :ok
    end
    Finding.new(name: name, severity: severity, status: status, detail: detail)
  end
end

# Look for boot switches that disable mitigations.
def audit_cmdline(cmdline_path)
  line = read_first_line(cmdline_path)
  return [] if line.nil?

  line.split.flat_map do |word|
    RISKY_BOOT_PARAMS.select { |pattern, _| word.match?(pattern) }.map do |_, why|
      Finding.new(name: 'boot-param', severity: :crit, status: word, detail: why)
    end
  end
end

# SMT (hyper-threading) state matters because several mitigations only hold
# with SMT off. We report it; we only warn when a mitigation complained.
def smt_state(cpu_root)
  {
    'control' => read_first_line(File.join(cpu_root, 'smt', 'control')) || 'unknown',
    'active'  => read_first_line(File.join(cpu_root, 'smt', 'active')) || 'unknown'
  }
end

def exit_code(findings, strict)
  return 2 if findings.any? { |f| f.severity == :crit }
  return 1 if findings.any? { |f| f.severity == :warn }
  return 1 if strict && findings.any? { |f| f.severity == :unknown }

  0
end

LABELS = { ok: 'OK', warn: 'WARN', crit: 'CRIT', unknown: 'UNKNOWN' }.freeze

def print_table(findings, smt)
  width = [findings.map { |f| f.name.length }.max.to_i, 14].max
  puts format("%-8s %-#{width}s %s", 'RESULT', 'CHECK', 'KERNEL STATUS')
  findings.each do |f|
    puts format("%-8s %-#{width}s %s", LABELS[f.severity], f.name, f.status)
    puts format("%-8s %-#{width}s   -> %s", '', '', f.detail) if f.detail
  end
  puts
  puts "SMT: control=#{smt['control']} active=#{smt['active']}"
  counts = findings.group_by(&:severity).transform_values(&:size)
  puts "Summary: #{LABELS.map { |sev, label| "#{counts.fetch(sev, 0)} #{label}" }.join(', ')}"
end

def main(argv)
  opts = { cpu_root: '/sys/devices/system/cpu', cmdline: '/proc/cmdline',
           json: false, strict: false, waived: [] }
  OptionParser.new do |o|
    o.banner = 'Usage: cpu_vuln_audit.rb [options]'
    o.on('--cpu-root DIR', 'sysfs cpu directory (default /sys/devices/system/cpu)') { |v| opts[:cpu_root] = v }
    o.on('--cmdline FILE', 'kernel command line file (default /proc/cmdline)') { |v| opts[:cmdline] = v }
    o.on('--allow NAME', 'waive one vulnerability by file name (repeatable)') { |v| opts[:waived] << v }
    o.on('--strict', 'treat UNKNOWN results as a warning (exit 1)') { opts[:strict] = true }
    o.on('--json', 'print JSON instead of a table') { opts[:json] = true }
  end.parse!(argv)

  findings = audit_vulnerabilities(opts[:cpu_root], opts[:waived]) + audit_cmdline(opts[:cmdline])
  smt = smt_state(opts[:cpu_root])
  code = exit_code(findings, opts[:strict])

  if opts[:json]
    puts JSON.pretty_generate(
      'host' => (File.read('/proc/sys/kernel/hostname').strip rescue 'unknown'),
      'smt' => smt, 'exit_code' => code,
      'findings' => findings.map { |f| f.to_h.transform_keys(&:to_s).transform_values { |v| v.is_a?(Symbol) ? v.to_s : v } }
    )
  else
    print_table(findings, smt)
  end
  code
end

exit(main(ARGV)) if $PROGRAM_NAME == __FILE__
