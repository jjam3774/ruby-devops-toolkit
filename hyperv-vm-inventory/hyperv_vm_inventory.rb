#!/usr/bin/env ruby
# frozen_string_literal: true
#
# hyperv_vm_inventory.rb - Inventory every Hyper-V virtual machine on a host via WMI
# (root\virtualization\v2) and flag common hygiene problems:
#   * stale checkpoints (snapshots older than N days - they silently grow AVHDX chains)
#   * VMs left Off/Saved for a long time
#   * static memory VMs on an overcommitted host
#   * old configuration versions (VM never upgraded after a host OS upgrade)
#
# Runs on Windows with Ruby (RubyInstaller) as a member of "Hyper-V Administrators".
# Uses only win32ole from the standard library - no gems, no PowerShell needed.
#
# Usage:
#   ruby hyperv_vm_inventory.rb
#   ruby hyperv_vm_inventory.rb --host HV01 --checkpoint-days 7 --csv vms.csv
#   ruby hyperv_vm_inventory.rb --json
#
# Exit codes: 0 = no findings, 1 = findings present, 2 = WMI/connection error
#
require 'optparse'
require 'json'
require 'csv'
require 'time'

module HypervInventory
  # Msvm_ComputerSystem.EnabledState values (CIM_EnabledLogicalElement)
  STATES = {
    2 => 'Running', 3 => 'Off', 6 => 'Saved', 9 => 'Paused', 10 => 'Starting',
    32_768 => 'Paused', 32_769 => 'Saved', 32_770 => 'Starting', 32_773 => 'Saving',
    32_774 => 'Stopping', 32_776 => 'Pausing', 32_777 => 'Resuming'
  }.freeze

  REALIZED = 'Microsoft:Hyper-V:System:Realized'
  SNAPSHOT = 'Microsoft:Hyper-V:Snapshot:Realized'

  VM = Struct.new(:name, :id, :state, :uptime_hours, :generation, :config_version,
                  :vcpus, :memory_mb, :dynamic_memory, :checkpoints, :oldest_checkpoint_days,
                  :findings, keyword_init: true)

  # WMI returns CIM datetimes as "20261201093000.000000-000" (yyyymmddHHMMSS.micro+offset-minutes)
  def self.parse_cim_time(s)
    m = s.to_s.match(/\A(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)\.\d+([+-])(\d{3})\z/)
    return nil unless m

    offset_min = m[8].to_i * (m[7] == '-' ? -1 : 1)
    Time.utc(*m[1..6].map(&:to_i)) - (offset_min * 60)
  end

  # WMI hands uint64 values to WIN32OLE as Strings ("123456"); normalise to Integer.
  def self.int(v)
    Integer(v.to_s, 10)
  rescue ArgumentError, TypeError
    0
  end

  # Settings-data InstanceIDs look like "Microsoft:<VM-GUID>\<sub-id>" - extract the GUID.
  def self.guid_from_instance(instance_id)
    instance_id.to_s[/\AMicrosoft:([0-9A-Fa-f-]{36})/, 1]&.upcase
  end

  # Connect to the WMI namespace. Kept separate so tests can inject a fake service object.
  def self.connect(host)
    require 'win32ole'
    WIN32OLE.connect("winmgmts:{impersonationLevel=impersonate}!\\\\#{host}\\root\\virtualization\\v2")
  end

  def self.query(wmi, wql)
    rows = []
    wmi.ExecQuery(wql).each { |o| rows << o }
    rows
  end

  def self.collect(wmi, now: Time.now.utc, checkpoint_days: 14, off_days: 30)
    vms      = query(wmi, "SELECT * FROM Msvm_ComputerSystem WHERE Caption = 'Virtual Machine'")
    settings = query(wmi, 'SELECT * FROM Msvm_VirtualSystemSettingData')
    memory   = query(wmi, 'SELECT * FROM Msvm_MemorySettingData')
    cpus     = query(wmi, 'SELECT * FROM Msvm_ProcessorSettingData')

    # Index everything by VM GUID. Snapshots also have their own memory/CPU settings rows,
    # so only keep rows that belong to the *realized* (live) configuration.
    live_cfg = settings.select { |s| s.VirtualSystemType == REALIZED }
                       .to_h { |s| [s.VirtualSystemIdentifier.to_s.upcase, s] }
    live_cfg_ids = live_cfg.values.map { |s| s.InstanceID.to_s }
    snaps = settings.select { |s| s.VirtualSystemType == SNAPSHOT }
                    .group_by { |s| s.VirtualSystemIdentifier.to_s.upcase }
    mem = memory.select { |m| live_cfg_ids.any? { |id| m.InstanceID.to_s.start_with?("#{id}\\") } }
                .to_h { |m| [guid_from_instance(m.InstanceID), m] }
    cpu = cpus.select { |c| live_cfg_ids.any? { |id| c.InstanceID.to_s.start_with?("#{id}\\") } }
              .to_h { |c| [guid_from_instance(c.InstanceID), c] }

    vms.map do |vm|
      guid  = vm.Name.to_s.upcase
      cfg   = live_cfg[guid]
      m     = mem[guid]
      c     = cpu[guid]
      cps   = snaps.fetch(guid, [])
      ages  = cps.filter_map { |s| (t = parse_cim_time(s.CreationTime)) ? ((now - t) / 86_400).floor : nil }
      state = STATES.fetch(int(vm.EnabledState), "Unknown(#{vm.EnabledState})")
      last_change = parse_cim_time(vm.TimeOfLastStateChange)

      v = VM.new(
        name: vm.ElementName.to_s, id: guid, state: state,
        uptime_hours: (int(vm.OnTimeInMilliseconds) / 3_600_000.0).round(1),
        generation: cfg ? cfg.VirtualSystemSubType.to_s[/(\d)\z/, 1].to_i : nil,
        config_version: cfg&.Version.to_s,
        vcpus: c ? int(c.VirtualQuantity) : nil,
        memory_mb: m ? int(m.VirtualQuantity) : nil,
        dynamic_memory: m ? m.DynamicMemoryEnabled == true : nil,
        checkpoints: cps.size, oldest_checkpoint_days: ages.max, findings: []
      )

      if v.oldest_checkpoint_days && v.oldest_checkpoint_days > checkpoint_days
        v.findings << "checkpoint #{v.oldest_checkpoint_days}d old (> #{checkpoint_days}d)"
      end
      if %w[Off Saved].include?(state) && last_change && (now - last_change) / 86_400 > off_days
        v.findings << "#{state.downcase} for #{((now - last_change) / 86_400).floor}d"
      end
      v.findings << 'static memory' if v.dynamic_memory == false
      v.findings << "config version #{v.config_version}" if v.config_version.to_s =~ /\A[5-8]\./
      v
    end.sort_by(&:name)
  end

  def self.render(vms, host)
    head = %w[VM State Gen CfgVer vCPU MemMB Dyn Chkpt Uptime(h) Findings]
    rows = vms.map do |v|
      [v.name, v.state, v.generation, v.config_version, v.vcpus, v.memory_mb,
       v.dynamic_memory ? 'yes' : 'no', v.checkpoints, v.uptime_hours,
       v.findings.empty? ? '-' : v.findings.join('; ')]
    end
    widths = head.each_index.map { |i| ([head[i]] + rows.map { |r| r[i] }).map { |x| x.to_s.size }.max }
    line = ->(r) { r.each_with_index.map { |x, i| x.to_s.ljust(widths[i]) }.join('  ').rstrip }
    total_mem = vms.select { |v| v.state == 'Running' }.sum { |v| v.memory_mb.to_i }
    [
      "Hyper-V inventory for #{host} - #{vms.size} VMs, " \
      "#{vms.count { |v| v.state == 'Running' }} running, #{(total_mem / 1024.0).round(1)} GB assigned to running VMs",
      '', line.(head), line.(widths.map { |w| '-' * w }), *rows.map(&line), '',
      "#{vms.count { |v| v.findings.any? }} VM(s) with findings"
    ].join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { host: '.', checkpoint_days: 14, off_days: 30, json: false, csv: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: hyperv_vm_inventory.rb [options]'
    o.on('--host NAME', 'Hyper-V host (default: local)') { |v| opts[:host] = v }
    o.on('--checkpoint-days N', Integer, 'Flag checkpoints older than N days (14)') { |v| opts[:checkpoint_days] = v }
    o.on('--off-days N', Integer, 'Flag VMs Off/Saved longer than N days (30)') { |v| opts[:off_days] = v }
    o.on('--csv FILE', 'Also write the inventory to a CSV file') { |v| opts[:csv] = v }
    o.on('--json', 'JSON output') { opts[:json] = true }
  end.parse!

  begin
    wmi = HypervInventory.connect(opts[:host])
    vms = HypervInventory.collect(wmi, checkpoint_days: opts[:checkpoint_days], off_days: opts[:off_days])
  rescue LoadError
    warn 'hyperv_vm_inventory: win32ole is unavailable - run this on Windows with RubyInstaller'
    exit 2
  rescue StandardError => e
    warn "hyperv_vm_inventory: WMI query failed: #{e.message}"
    warn '  (is the Hyper-V role installed, and are you in "Hyper-V Administrators"?)'
    exit 2
  end

  if opts[:csv]
    CSV.open(opts[:csv], 'w') do |csv|
      csv << HypervInventory::VM.members
      vms.each { |v| csv << v.to_a.map { |x| x.is_a?(Array) ? x.join('; ') : x } }
    end
  end
  puts opts[:json] ? JSON.pretty_generate(vms.map(&:to_h)) : HypervInventory.render(vms, opts[:host])
  exit(vms.any? { |v| v.findings.any? } ? 1 : 0)
end
