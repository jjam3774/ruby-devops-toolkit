#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_smb_signing_audit.rb - audit SMB signing, SMB1 and guest-logon posture
# on a Windows host straight from the registry.
#
# Unsigned SMB is what makes NTLM relay attacks work: an attacker who can sit
# in the middle of an SMB session can relay or tamper with it unless both
# sides insist on signing. This script reads the registry values behind the
# "Digitally sign communications (always)" policies and a few neighbours, and
# grades each one PASS / WARN / FAIL with the PowerShell command to fix it.
#
# Checks
#   server_signing   LanmanServer\Parameters      RequireSecuritySignature
#   client_signing   LanmanWorkstation\Parameters RequireSecuritySignature
#   smb1_server      LanmanServer\Parameters      SMB1
#   smb1_client      Services\mrxsmb10            Start (4 = disabled; key absent = not installed)
#   guest_logons     LanmanWorkstation\Parameters AllowInsecureGuestAuth (policy key wins)
#   server_encrypt   LanmanServer\Parameters      EncryptData          (informational)
#   client_encrypt   LanmanWorkstation\Parameters RequireEncryption    (informational)
#
# When a value is not set, Windows uses its built-in default, and that default
# changed: Microsoft documents that Windows 11 24H2 and Windows Server 2025
# (build 26100) require signing by default, while older builds only require it
# on domain controllers. So "not set" is graded by OS build: WARN on 26100+
# (secure, but implicit - pin it), FAIL on older builds.
#
# Exit codes: 0 = all PASS/INFO, 1 = at least one WARN, 2 = at least one FAIL, 3 = error.
#
# Usage (on Windows, elevated not required - these keys are readable by users):
#   ruby win_smb_signing_audit.rb
#   ruby win_smb_signing_audit.rb --json
#   ruby win_smb_signing_audit.rb --fixture host01.json   # offline / any OS
#
# Stdlib only: win32/registry on Windows, json/optparse everywhere. Ruby 3.x.

require 'json'
require 'optparse'

module SmbSigningAudit
  SERVER = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
  CLIENT = 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
  MRXSMB10 = 'SYSTEM\CurrentControlSet\Services\mrxsmb10'
  CLIENT_POLICY = 'SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
  NT_VERSION = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  SECURE_DEFAULT_BUILD = 26_100

  MISSING_KEY = :missing_key
  MISSING_VALUE = :missing_value

  # Reads HKLM through Ruby's bundled win32/registry. KEY_WOW64_64KEY (0x100)
  # makes a 32-bit Ruby see the real 64-bit hive instead of WOW6432Node.
  class WindowsRegistry
    def initialize
      require 'win32/registry'
    end

    def read(path, name)
      access = Win32::Registry::KEY_READ | 0x100
      Win32::Registry::HKEY_LOCAL_MACHINE.open(path, access) do |key|
        key.read(name)[1]
      rescue Win32::Registry::Error
        MISSING_VALUE
      end
    rescue Win32::Registry::Error
      MISSING_KEY
    end
  end

  # Same interface backed by a JSON file: { "KEY\\PATH": { "Value": data } }.
  # A key present with {} means "key exists, value absent".
  class FixtureRegistry
    def initialize(data)
      @data = data
    end

    def read(path, name)
      key = @data[path]
      return MISSING_KEY if key.nil?

      key.key?(name) ? key[name] : MISSING_VALUE
    end
  end

  Result = Struct.new(:id, :title, :level, :detail, :fix, keyword_init: true)

  module_function

  def set?(value)
    value != MISSING_KEY && value != MISSING_VALUE
  end

  def build_number(reg)
    v = reg.read(NT_VERSION, 'CurrentBuildNumber')
    set?(v) ? v.to_i : 0
  end

  # Grade a "must be 1" DWORD whose unset default depends on the OS build.
  def grade_required(value, build, what)
    if value == 1
      ['PASS', "#{what} required (explicitly set to 1)"]
    elsif set?(value)
      ['FAIL', "#{what} NOT required (set to #{value})"]
    elsif build >= SECURE_DEFAULT_BUILD
      ['WARN', "#{what} not set; build #{build} requires it by default - pin it so policy drift can't undo it"]
    else
      ['FAIL', "#{what} not set; build #{build} does not require it by default"]
    end
  end

  def audit(reg)
    build = build_number(reg)
    results = []

    level, detail = grade_required(reg.read(SERVER, 'RequireSecuritySignature'), build, 'server signing')
    results << Result.new(id: 'server_signing', title: 'SMB server requires signing', level: level, detail: detail,
                          fix: 'Set-SmbServerConfiguration -RequireSecuritySignature $true -Force')

    level, detail = grade_required(reg.read(CLIENT, 'RequireSecuritySignature'), build, 'client signing')
    results << Result.new(id: 'client_signing', title: 'SMB client requires signing', level: level, detail: detail,
                          fix: 'Set-SmbClientConfiguration -RequireSecuritySignature $true -Force')

    smb1 = reg.read(SERVER, 'SMB1')
    level, detail =
      if smb1 == 0 then ['PASS', 'SMB1 server disabled (SMB1=0)']
      elsif set?(smb1) then ['FAIL', "SMB1 server enabled (SMB1=#{smb1})"]
      else ['WARN', 'SMB1 value not set; confirm with Get-SmbServerConfiguration | Select EnableSMB1Protocol']
      end
    results << Result.new(id: 'smb1_server', title: 'SMB1 server protocol off', level: level, detail: detail,
                          fix: 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force')

    start = reg.read(MRXSMB10, 'Start')
    level, detail =
      if start == MISSING_KEY then ['PASS', 'mrxsmb10 driver not installed (SMB1 client feature removed)']
      elsif start == 4 then ['PASS', 'mrxsmb10 driver disabled (Start=4)']
      else ['FAIL', "SMB1 client driver mrxsmb10 can load (Start=#{set?(start) ? start : 'unset'})"]
      end
    results << Result.new(id: 'smb1_client', title: 'SMB1 client driver off', level: level, detail: detail,
                          fix: 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart')

    # Group Policy writes AllowInsecureGuestAuth under Policies, which overrides
    # the service parameter, so check the policy first.
    guest = reg.read(CLIENT_POLICY, 'AllowInsecureGuestAuth')
    source = 'policy'
    unless set?(guest)
      guest = reg.read(CLIENT, 'AllowInsecureGuestAuth')
      source = 'service parameter'
    end
    level, detail =
      if guest == 0 then ['PASS', "insecure guest logons blocked (#{source})"]
      elsif set?(guest) then ['FAIL', "insecure guest logons ALLOWED via #{source} (=#{guest}); guest sessions cannot be signed"]
      else ['WARN', 'AllowInsecureGuestAuth not set; default depends on edition/build - set it to 0 explicitly']
      end
    results << Result.new(id: 'guest_logons', title: 'Insecure guest logons blocked', level: level, detail: detail,
                          fix: 'Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force')

    enc = reg.read(SERVER, 'EncryptData')
    results << Result.new(id: 'server_encrypt', title: 'SMB server encryption', level: 'INFO',
                          detail: enc == 1 ? 'EncryptData=1 (all shares encrypted)' : 'not enforced server-wide (optional; per-share encryption may still be set)',
                          fix: 'Set-SmbServerConfiguration -EncryptData $true -Force   # optional')
    cenc = reg.read(CLIENT, 'RequireEncryption')
    results << Result.new(id: 'client_encrypt', title: 'SMB client requires encryption', level: 'INFO',
                          detail: cenc == 1 ? 'RequireEncryption=1' : 'not required (optional hardening)',
                          fix: 'Set-SmbClientConfiguration -RequireEncryption $true -Force   # optional, newer builds')

    { build: build, results: results.map(&:to_h), status: overall(results) }
  end

  def overall(results)
    levels = results.map(&:level)
    return 'FAIL' if levels.include?('FAIL')
    return 'WARN' if levels.include?('WARN')

    'PASS'
  end

  def render_text(rep, host)
    out = ["SMB signing audit - #{host} (build #{rep[:build].zero? ? 'unknown' : rep[:build]})", '']
    rep[:results].each do |r|
      out << format('[%-4s] %-32s %s', r[:level], r[:title], r[:detail])
    end
    fixes = rep[:results].select { |r| %w[FAIL WARN].include?(r[:level]) }.map { |r| r[:fix] }
    out << '' << "Overall: #{rep[:status]}"
    unless fixes.empty?
      out << '' << 'Remediation (elevated PowerShell; test on one host first):'
      fixes.uniq.each { |f| out << "  #{f}" }
    end
    out.join("\n")
  end
end

# ---------------------------------------------------------------- CLI ----
if $PROGRAM_NAME == __FILE__
  opts = { json: false, fixture: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: win_smb_signing_audit.rb [--json] [--fixture FILE]'
    o.on('-j', '--json', 'Emit JSON') { opts[:json] = true }
    o.on('-f', '--fixture FILE', 'Read registry values from a JSON fixture instead of HKLM') { |v| opts[:fixture] = v }
  end.parse!

  begin
    reg, host =
      if opts[:fixture]
        [SmbSigningAudit::FixtureRegistry.new(JSON.parse(File.read(opts[:fixture]))), File.basename(opts[:fixture], '.json')]
      elsif Gem.win_platform?
        [SmbSigningAudit::WindowsRegistry.new, ENV.fetch('COMPUTERNAME', 'localhost')]
      else
        warn 'Not on Windows: pass --fixture FILE to audit saved registry values.'
        exit 3
      end
    rep = SmbSigningAudit.audit(reg)
  rescue SystemCallError, JSON::ParserError => e
    warn "error: #{e.message}"
    exit 3
  end

  puts opts[:json] ? JSON.pretty_generate(rep.merge(host: host)) : SmbSigningAudit.render_text(rep, host)
  exit({ 'PASS' => 0, 'WARN' => 1, 'FAIL' => 2 }.fetch(rep[:status]))
end
