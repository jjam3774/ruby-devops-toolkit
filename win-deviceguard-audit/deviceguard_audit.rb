#!/usr/bin/env ruby
# frozen_string_literal: true
#
# deviceguard_audit.rb - verify that Virtualization-Based Security (VBS),
# Credential Guard and Memory Integrity (HVCI) are actually RUNNING on a
# Windows host, not just "configured" in Group Policy.
#
# The gap between configured and running is the whole point: a GPO can enable
# Credential Guard on 500 machines, and the 40 without Secure Boot, a TPM or
# virtualization turned on in firmware will quietly keep running without it.
# The only place that tells the truth is the Win32_DeviceGuard WMI class in
# root\Microsoft\Windows\DeviceGuard (the same data msinfo32 shows).
#
# Ruby stdlib only (win32ole). Run from any user context; no admin required to
# read Win32_DeviceGuard on current Windows 10/11 and Server 2016+.
#
# Usage:
#   ruby deviceguard_audit.rb                      # audit this machine
#   ruby deviceguard_audit.rb --require cg,hvci    # baseline to enforce
#   ruby deviceguard_audit.rb --json
#   ruby deviceguard_audit.rb --fixture host.json  # replay saved data (any OS)
#
# Exit codes: 0 compliant, 1 baseline not met, 2 usage/WMI error.

require 'optparse'
require 'json'

module DeviceGuardAudit
  # Values documented for Win32_DeviceGuard on Microsoft Learn.
  VBS_STATUS = { 0 => 'not enabled', 1 => 'enabled, NOT running', 2 => 'running' }.freeze
  SERVICES = {
    1 => ['cg',   'Credential Guard'],
    2 => ['hvci', 'Memory Integrity (HVCI)'],
    3 => ['sgsl', 'System Guard Secure Launch'],
    4 => ['smm',  'SMM Firmware Measurement'],
    5 => ['kshs', 'Kernel-mode HW-enforced Stack Protection'],
    7 => ['hvpt', 'Hypervisor-Enforced Paging Translation']
  }.freeze
  PROPERTIES = {
    1 => 'Hypervisor support', 2 => 'Secure Boot', 3 => 'DMA protection',
    4 => 'Secure Memory Overwrite', 5 => 'NX protections', 6 => 'SMM mitigations',
    7 => 'MBEC/GMET', 8 => 'APIC virtualization'
  }.freeze
  CI_MODE = { 0 => 'off', 1 => 'audit', 2 => 'enforced' }.freeze

  # Reads the live machine through WMI. Kept tiny so tests can swap it out.
  class WmiSource
    def device_guard
      require 'win32ole'
      wmi = WIN32OLE.connect('winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\Microsoft\\Windows\\DeviceGuard')
      dg  = wmi.ExecQuery('SELECT * FROM Win32_DeviceGuard').each.first
      raise 'Win32_DeviceGuard returned no instance' unless dg

      %w[VirtualizationBasedSecurityStatus SecurityServicesConfigured SecurityServicesRunning
         AvailableSecurityProperties RequiredSecurityProperties
         CodeIntegrityPolicyEnforcementStatus UsermodeCodeIntegrityPolicyEnforcementStatus]
        .to_h { |prop| [prop, dg.invoke(prop)] }
        .merge('ComputerName' => ENV.fetch('COMPUTERNAME', 'localhost'))
    end
  end

  # Replays a JSON capture - for testing on Linux/macOS or auditing a fleet
  # from collected files.
  class FixtureSource
    def initialize(path) = @path = path
    def device_guard = JSON.parse(File.read(@path))
  end

  class Auditor
    def initialize(source, required: %w[cg hvci])
      @source   = source
      @required = required
    end

    def run
      raw = @source.device_guard
      arr = ->(k) { Array(raw[k]).compact.map(&:to_i) }   # WMI returns nil for empty arrays
      configured = arr.('SecurityServicesConfigured')
      running    = arr.('SecurityServicesRunning')
      available  = arr.('AvailableSecurityProperties')
      vbs        = raw['VirtualizationBasedSecurityStatus'].to_i

      services = SERVICES.map do |id, (short, name)|
        state = if running.include?(id) then 'running'
                elsif configured.include?(id) then 'configured, NOT running'
                else 'off'
                end
        { 'id' => short, 'name' => name, 'state' => state, 'required' => @required.include?(short) }
      end

      problems = []
      problems << "VBS is #{VBS_STATUS.fetch(vbs, vbs.to_s)}" unless vbs == 2
      services.select { |s| s['required'] && s['state'] != 'running' }.each do |s|
        problems << "#{s['name']} is #{s['state']}"
      end
      missing_hw = PROPERTIES.reject { |id, _| available.include?(id) }.values
      # Configured-but-not-running almost always traces back to missing hardware/firmware.
      hints = []
      hints << 'Secure Boot not available/enabled in firmware' unless available.include?(2)
      hints << 'Hypervisor support missing - enable VT-x/AMD-V in BIOS' unless available.include?(1)
      hints << 'Configured but not running usually means a reboot is pending' if services.any? { |s| s['state'].start_with?('configured') } && hints.empty?

      {
        'computer' => raw['ComputerName'],
        'vbs' => VBS_STATUS.fetch(vbs, "unknown (#{vbs})"),
        'services' => services,
        'hardware_available' => available.filter_map { |id| PROPERTIES[id] },
        'hardware_missing' => missing_hw,
        'kernel_ci' => CI_MODE.fetch(raw['CodeIntegrityPolicyEnforcementStatus'].to_i, 'unknown'),
        'usermode_ci' => CI_MODE.fetch(raw['UsermodeCodeIntegrityPolicyEnforcementStatus'].to_i, 'unknown'),
        'compliant' => problems.empty?,
        'problems' => problems,
        'hints' => hints
      }
    end
  end

  def self.print_text(r)
    mark = ->(state) { { 'running' => '[ OK ]', 'off' => '[ -- ]' }.fetch(state, '[WARN]') }
    puts "Device Guard audit: #{r['computer']}"
    puts "  VBS status ............ #{r['vbs']}"
    puts "  Kernel code integrity . #{r['kernel_ci']}   User-mode CI: #{r['usermode_ci']}"
    puts
    r['services'].each do |s|
      req = s['required'] ? '*' : ' '
      puts format('  %s %s %-42s %s', mark.(s['state']), req, s['name'], s['state'])
    end
    puts '    (* = required by baseline)'
    puts
    puts "  Hardware available: #{r['hardware_available'].join(', ')}"
    puts "  Hardware missing:   #{r['hardware_missing'].empty? ? 'none' : r['hardware_missing'].join(', ')}"
    puts
    if r['compliant']
      puts 'RESULT: COMPLIANT'
    else
      puts 'RESULT: NOT COMPLIANT'
      r['problems'].each { |p| puts "  - #{p}" }
      r['hints'].each { |h| puts "  hint: #{h}" }
    end
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { required: %w[cg hvci], json: false, fixture: nil }
  valid = DeviceGuardAudit::SERVICES.values.map(&:first)
  begin
    OptionParser.new do |o|
      o.banner = 'Usage: deviceguard_audit.rb [options]'
      o.on('--require LIST', Array, "Services that must be running (#{valid.join(',')}; default cg,hvci)") do |v|
        bad = v - valid
        raise OptionParser::InvalidArgument, bad.join(',') unless bad.empty?
        opts[:required] = v
      end
      o.on('--fixture FILE', 'Read a saved JSON capture instead of WMI') { |v| opts[:fixture] = v }
      o.on('--json', 'Emit JSON') { opts[:json] = true }
    end.parse!
  rescue OptionParser::ParseError => e
    warn e.message
    exit 2
  end

  source = opts[:fixture] ? DeviceGuardAudit::FixtureSource.new(opts[:fixture]) : DeviceGuardAudit::WmiSource.new
  begin
    report = DeviceGuardAudit::Auditor.new(source, required: opts[:required]).run
  rescue LoadError
    warn 'error: win32ole not available - run on Windows, or use --fixture'
    exit 2
  rescue StandardError => e
    warn "error: #{e.class}: #{e.message}"
    exit 2
  end
  opts[:json] ? puts(JSON.pretty_generate(report)) : DeviceGuardAudit.print_text(report)
  exit(report['compliant'] ? 0 : 1)
end
