#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_ps_logging_audit.rb -- PowerShell logging posture audit for Windows
#
# When an attacker lands on a Windows box, PowerShell is usually the first
# tool they reach for, and PowerShell's own logs are usually the best record
# of what they did -- IF logging was turned on before they arrived. Out of
# the box most of it is off. This script reads the registry (the same values
# Group Policy writes) and answers, per host:
#
#   1. Script Block Logging   (event 4104: the de-obfuscated code that ran)
#   2. Module Logging         (event 4103: pipeline execution detail, ModuleNames = *)
#   3. Transcription          (full input/output text files, ideally to a UNC share)
#   4. PowerShell 7 coverage  (pwsh has its OWN policy key -- easy to miss)
#   5. PowerShell 2.0 engine  (`powershell -version 2` bypasses ALL of the above)
#   6. Operational log size   (a 15 MB default log rolls over in hours on a busy host)
#
# Every check reads HKLM through the 64-bit registry view, so a 32-bit Ruby
# does not get silently redirected to WOW6432Node and report the wrong thing.
#
# Usage (elevated prompt not required -- these keys are world-readable):
#   ruby win_ps_logging_audit.rb
#   ruby win_ps_logging_audit.rb --json
#   ruby win_ps_logging_audit.rb --min-log-mb 512
#
# Exit codes: 0 all PASS, 1 any WARN, 2 any FAIL, 3 not running on Windows.
# Pure stdlib: win32/registry (ships with RubyInstaller), optparse, json.

require 'optparse'
require 'json'

module PsLoggingAudit
  POL_WINPS  = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell'
  POL_PWSH   = 'SOFTWARE\Policies\Microsoft\PowerShellCore'
  PWSH_INST  = 'SOFTWARE\Microsoft\PowerShellCore\InstalledVersions'
  PS2_ENGINE = 'SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine'
  OPER_CHAN  = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational'

  Check = Struct.new(:id, :status, :title, :detail, :fix) do
    def to_h = super.transform_keys(&:to_s)
  end

  # Thin adapter over Win32::Registry so the audit logic can be tested on
  # Linux/macOS with a Hash-backed fake (see test_win_ps_logging_audit.rb).
  class Registry
    KEY_WOW64_64KEY = 0x0100

    def initialize
      require 'win32/registry'
    end

    # Returns the value, or nil if the key or value does not exist.
    def read(path, name)
      Win32::Registry::HKEY_LOCAL_MACHINE.open(path, Win32::Registry::KEY_READ | KEY_WOW64_64KEY) do |k|
        k[name]
      end
    rescue Win32::Registry::Error
      nil
    end

    def key?(path)
      Win32::Registry::HKEY_LOCAL_MACHINE.open(path, Win32::Registry::KEY_READ | KEY_WOW64_64KEY) { true }
    rescue Win32::Registry::Error
      false
    end

    # Value names under a key (used for ModuleNames, where names ARE the data).
    def value_names(path)
      names = []
      Win32::Registry::HKEY_LOCAL_MACHINE.open(path, Win32::Registry::KEY_READ | KEY_WOW64_64KEY) do |k|
        k.each_value { |n, _t, _d| names << n }
      end
      names
    rescue Win32::Registry::Error
      []
    end
  end

  def self.on?(v) = v.to_i == 1

  def self.check_scriptblock(reg)
    base = "#{POL_WINPS}\\ScriptBlockLogging"
    if on?(reg.read(base, 'EnableScriptBlockLogging'))
      inv = on?(reg.read(base, 'EnableScriptBlockInvocationLogging')) ? ' (+ invocation start/stop events)' : ''
      Check.new('scriptblock', 'PASS', 'Script Block Logging', "enabled -> event 4104#{inv}", nil)
    else
      Check.new('scriptblock', 'FAIL', 'Script Block Logging', 'not enabled by policy',
                'GPO: Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging')
    end
  end

  def self.check_module(reg)
    base = "#{POL_WINPS}\\ModuleLogging"
    return Check.new('module', 'WARN', 'Module Logging', 'not enabled by policy',
                     'GPO: Turn on Module Logging, Module Names = *') unless on?(reg.read(base, 'EnableModuleLogging'))

    names = reg.value_names("#{base}\\ModuleNames")
    if names.include?('*')
      Check.new('module', 'PASS', 'Module Logging', 'enabled for all modules (*) -> event 4103', nil)
    elsif names.empty?
      Check.new('module', 'WARN', 'Module Logging', 'enabled but ModuleNames is empty: nothing is logged',
                'Add "*" to Module Names')
    else
      Check.new('module', 'WARN', 'Module Logging', "enabled only for: #{names.join(', ')}", 'Use "*" so new modules are covered')
    end
  end

  def self.check_transcription(reg)
    base = "#{POL_WINPS}\\Transcription"
    unless on?(reg.read(base, 'EnableTranscripting'))
      return Check.new('transcription', 'WARN', 'Transcription', 'not enabled by policy',
                       'GPO: Turn on PowerShell Transcription, output to a write-only UNC share')
    end

    dir = reg.read(base, 'OutputDirectory').to_s
    hdr = on?(reg.read(base, 'EnableInvocationHeader'))
    problems = []
    problems << 'OutputDirectory empty (defaults to each user\'s Documents folder, which the user can delete)' if dir.empty?
    problems << 'invocation headers (timestamps per command) off' unless hdr
    if problems.empty?
      remote = dir.start_with?('\\\\') ? ' (UNC share: good)' : ' (local path: an admin attacker can wipe it)'
      Check.new('transcription', 'PASS', 'Transcription', "to #{dir}#{remote}", nil)
    else
      Check.new('transcription', 'WARN', 'Transcription', "enabled, but #{problems.join('; ')}", 'Set OutputDirectory and EnableInvocationHeader=1')
    end
  end

  # PowerShell 7 (pwsh.exe) ignores the Windows PowerShell policy key unless
  # told to reuse it with UseWindowsPowerShellPolicySetting=1.
  def self.check_pwsh(reg)
    return Check.new('pwsh7', 'PASS', 'PowerShell 7 coverage', 'PowerShell 7 not installed', nil) unless reg.key?(PWSH_INST)

    base = "#{POL_PWSH}\\ScriptBlockLogging"
    if on?(reg.read(base, 'EnableScriptBlockLogging'))
      Check.new('pwsh7', 'PASS', 'PowerShell 7 coverage', 'pwsh has its own Script Block Logging policy (events in PowerShellCore/Operational)', nil)
    elsif on?(reg.read(base, 'UseWindowsPowerShellPolicySetting'))
      Check.new('pwsh7', 'PASS', 'PowerShell 7 coverage', 'pwsh inherits the Windows PowerShell policy (events in PowerShellCore/Operational)', nil)
    else
      Check.new('pwsh7', 'FAIL', 'PowerShell 7 coverage', 'pwsh is installed but has NO script block logging policy',
                'Run $PSHOME\\InstallPSCorePolicyDefinitions.ps1, then enable Administrative Templates > PowerShell Core > Turn on PowerShell Script Block Logging (or tick "Use Windows PowerShell Policy setting")')
    end
  end

  def self.check_ps2(reg)
    ver = reg.read(PS2_ENGINE, 'PowerShellVersion').to_s
    if ver.start_with?('2')
      Check.new('ps2', 'FAIL', 'PowerShell 2.0 engine', "installed (PowerShellVersion=#{ver}): `powershell -version 2` skips 4104/4103/AMSI",
                'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root')
    else
      Check.new('ps2', 'PASS', 'PowerShell 2.0 engine', 'not present', nil)
    end
  end

  def self.check_log_size(reg, min_mb)
    size = reg.read(OPER_CHAN, 'MaxSize')
    enabled = reg.read(OPER_CHAN, 'Enabled')
    if !enabled.nil? && enabled.to_i.zero?
      return Check.new('logsize', 'FAIL', 'Operational log', 'Microsoft-Windows-PowerShell/Operational is DISABLED',
                       'wevtutil sl Microsoft-Windows-PowerShell/Operational /e:true')
    end

    mb = size ? (size.to_i / 1024.0 / 1024).round : 15 # 15 MB is the Windows default
    src = size ? '' : ' (default)'
    if mb >= min_mb
      Check.new('logsize', 'PASS', 'Operational log', "#{mb} MB#{src}", nil)
    else
      Check.new('logsize', 'WARN', 'Operational log', "#{mb} MB#{src} < #{min_mb} MB: 4104 events roll over fast",
                "wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:#{min_mb * 1024 * 1024}")
    end
  end

  def self.run(reg, min_log_mb: 256)
    [check_scriptblock(reg), check_module(reg), check_transcription(reg),
     check_pwsh(reg), check_ps2(reg), check_log_size(reg, min_log_mb)]
  end

  def self.exit_code(checks)
    return 2 if checks.any? { |c| c.status == 'FAIL' }
    return 1 if checks.any? { |c| c.status == 'WARN' }

    0
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { json: false, min_log_mb: 256, fixture: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: win_ps_logging_audit.rb [--json] [--min-log-mb N]'
    o.on('--json', 'JSON output') { opts[:json] = true }
    o.on('--min-log-mb N', Integer, 'Minimum Operational log size (default 256)') { |v| opts[:min_log_mb] = v }
    o.on('--fixture FILE', 'Read registry values from a JSON file instead (testing on any OS)') { |v| opts[:fixture] = v }
  end.parse!

  if opts[:fixture]
    # JSON shape: { "KEY\\PATH": { "ValueName": value } } -- same as the test suite's fake.
    data = JSON.parse(File.read(opts[:fixture]))
    reg = Object.new
    reg.define_singleton_method(:read) { |path, name| data.fetch(path, {})[name] }
    reg.define_singleton_method(:key?) { |path| data.key?(path) }
    reg.define_singleton_method(:value_names) { |path| data.fetch(path, {}).keys }
  elsif !Gem.win_platform?
    warn 'win_ps_logging_audit: this script reads the Windows registry; run it on Windows.'
    exit 3
  end

  reg ||= PsLoggingAudit::Registry.new
  checks = PsLoggingAudit.run(reg, min_log_mb: opts[:min_log_mb])
  if opts[:json]
    puts JSON.pretty_generate('host' => ENV['COMPUTERNAME'], 'checks' => checks.map(&:to_h))
  else
    puts "PowerShell logging audit -- #{ENV.fetch('COMPUTERNAME', 'fixture')}"
    checks.each do |c|
      puts format('  [%-4s] %-22s %s', c.status, c.title, c.detail)
      puts "         fix: #{c.fix}" if c.fix
    end
  end
  exit PsLoggingAudit.exit_code(checks)
end
