#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_laps_audit.rb - audit Windows LAPS (Local Administrator Password Solution) policy
#
# Windows LAPS rotates the local admin password and backs it up to Active
# Directory or Microsoft Entra ID. It is built into Windows since the April
# 2023 cumulative updates, but "built in" is not "configured": with no policy
# applied, BackupDirectory defaults to 0 (disabled) and nothing is rotated.
#
# Windows LAPS reads policy from up to four registry roots and uses the FIRST
# root that has any explicit setting - settings are never merged across roots:
#
#   1. LAPS CSP (Intune/MDM)   HKLM\Software\Microsoft\Policies\LAPS
#   2. LAPS Group Policy       HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS
#   3. LAPS Local Config       HKLM\Software\Microsoft\Windows\CurrentVersion\LAPS\Config
#   4. Legacy Microsoft LAPS   HKLM\Software\Policies\Microsoft Services\AdmPwd
#
# This script finds the effective root, fills in documented defaults for
# anything not set, and checks the result against a hardening baseline.
#
# Usage (elevated PowerShell or cmd):
#   ruby win_laps_audit.rb
#   ruby win_laps_audit.rb --json
#   ruby win_laps_audit.rb --max-age 30 --min-length 15
#   ruby win_laps_audit.rb --fixture sample.json   # offline / CI, any OS
#
# Exit codes: 0 = compliant, 1 = findings, 2 = error / LAPS not configured.
# Requires: Ruby 3.0+ on Windows (RubyInstaller); win32/registry ships with it.

require 'optparse'
require 'json'

module WinLapsAudit
  ROOTS = [
    ['LAPS CSP',          'Software\\Microsoft\\Policies\\LAPS'],
    ['LAPS Group Policy', 'Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS'],
    ['LAPS Local Config', 'Software\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config'],
    ['Legacy LAPS',       'Software\\Policies\\Microsoft Services\\AdmPwd']
  ].freeze

  # Defaults from Microsoft's "Configure policy settings for Windows LAPS".
  DEFAULTS = {
    'BackupDirectory' => 0, 'PasswordAgeDays' => 30, 'PasswordLength' => 14,
    'PasswordComplexity' => 4, 'ADPasswordEncryptionEnabled' => 1,
    'PostAuthenticationActions' => 3, 'PostAuthenticationResetDelay' => 24,
    'PasswordExpirationProtectionEnabled' => 1, 'AdministratorAccountName' => nil
  }.freeze

  # Legacy LAPS uses different value names; map them onto the modern ones.
  LEGACY_MAP = {
    'AdmPwdEnabled' => 'BackupDirectory', # 1 -> backs up to AD (2)
    'PasswordAgeDays' => 'PasswordAgeDays', 'PasswordLength' => 'PasswordLength',
    'PasswordComplexity' => 'PasswordComplexity', 'AdminAccountName' => 'AdministratorAccountName',
    'PwdExpirationProtectionEnabled' => 'PasswordExpirationProtectionEnabled'
  }.freeze

  BACKUP = { 0 => 'Disabled', 1 => 'Microsoft Entra ID', 2 => 'Active Directory' }.freeze
  COMPLEXITY = {
    1 => 'upper only', 2 => 'upper+lower', 3 => 'upper+lower+digits',
    4 => 'upper+lower+digits+special', 5 => 'improved readability',
    6 => 'passphrase (long words)', 7 => 'passphrase (short words)', 8 => 'passphrase (short words, unique prefix)'
  }.freeze
  POST_AUTH = { 1 => 'reset password', 3 => 'reset + sign out', 5 => 'reset + reboot',
                11 => 'reset + sign out + terminate processes' }.freeze

  Finding = Struct.new(:severity, :setting, :value, :message, keyword_init: true)

  # --- registry sources ----------------------------------------------------
  # Real Windows registry. Only loaded on Windows so the module still runs
  # (with --fixture) on Linux/macOS CI.
  class RegistrySource
    def initialize
      require 'win32/registry'
    end

    # Returns {value_name => data} or nil if the key does not exist.
    def read(subkey)
      values = {}
      # KEY_WOW64_64KEY: read the 64-bit view even from a 32-bit Ruby.
      access = Win32::Registry::KEY_READ | 0x0100
      Win32::Registry::HKEY_LOCAL_MACHINE.open(subkey, access) do |k|
        k.each_value { |name, _type, data| values[name] = data }
      end
      values
    rescue Win32::Registry::Error
      nil
    end
  end

  # JSON fixture: {"<subkey>": {"Value": data, ...}, ...}. Used for tests,
  # and for auditing exports gathered from other machines.
  class FixtureSource
    def initialize(path)
      @data = JSON.parse(File.read(path))
    end

    def read(subkey)
      @data[subkey]
    end
  end

  # --- policy resolution --------------------------------------------------
  # Mirrors Windows LAPS: first root with at least one value wins outright.
  def self.effective_policy(source)
    ROOTS.each do |label, subkey|
      raw = source.read(subkey)
      next if raw.nil? || raw.empty?

      settings = label == 'Legacy LAPS' ? normalize_legacy(raw) : raw.dup
      explicit = settings.keys
      merged = DEFAULTS.merge(settings)
      if label == 'Legacy LAPS' && !explicit.include?('PasswordExpirationProtectionEnabled')
        merged['PasswordExpirationProtectionEnabled'] = 0 # legacy-mode default
      end
      return { root: label, key: "HKLM\\#{subkey}", explicit: explicit, settings: merged }
    end
    nil
  end

  def self.normalize_legacy(raw)
    raw.each_with_object({}) do |(name, data), out|
      modern = LEGACY_MAP[name] or next
      out[modern] = name == 'AdmPwdEnabled' ? (data.to_i == 1 ? 2 : 0) : data
    end
  end

  # --- baseline checks ----------------------------------------------------
  def self.check(policy, max_age:, min_length:)
    s = policy[:settings]
    f = []
    backup = s['BackupDirectory'].to_i
    f << Finding.new(severity: 'CRIT', setting: 'BackupDirectory', value: BACKUP.fetch(backup, backup),
                     message: 'password is never backed up, so LAPS is not rotating anything') if backup.zero?

    age = s['PasswordAgeDays'].to_i
    f << Finding.new(severity: 'WARN', setting: 'PasswordAgeDays', value: age,
                     message: "rotation every #{age} days exceeds baseline of #{max_age}") if age > max_age
    if backup == 1 && age < 7
      f << Finding.new(severity: 'WARN', setting: 'PasswordAgeDays', value: age,
                       message: 'Entra backup requires at least 7 days; Windows will clamp it')
    end

    cx = s['PasswordComplexity'].to_i
    passphrase = cx >= 6
    if !passphrase && s['PasswordLength'].to_i < min_length
      f << Finding.new(severity: 'WARN', setting: 'PasswordLength', value: s['PasswordLength'],
                       message: "length below baseline of #{min_length}")
    end
    if cx.between?(1, 3)
      f << Finding.new(severity: 'WARN', setting: 'PasswordComplexity', value: "#{cx} (#{COMPLEXITY[cx]})",
                       message: 'legacy-compat complexity; use 4 or a passphrase option')
    end

    if backup == 2 && s['ADPasswordEncryptionEnabled'].to_i.zero?
      f << Finding.new(severity: 'CRIT', setting: 'ADPasswordEncryptionEnabled', value: 0,
                       message: 'AD backup stored in clear text (readable by anyone with attribute read)')
    end
    if policy[:root] == 'Legacy LAPS'
      f << Finding.new(severity: 'WARN', setting: 'policy root', value: 'Legacy LAPS',
                       message: 'legacy AdmPwd policy: no encryption, history or post-auth actions; migrate to Windows LAPS')
    end
    if s['PasswordExpirationProtectionEnabled'].to_i.zero?
      f << Finding.new(severity: 'WARN', setting: 'PasswordExpirationProtectionEnabled', value: 0,
                       message: 'expiration may be set longer than policy allows')
    end
    if s['PostAuthenticationResetDelay'].to_i.zero? && policy[:root] != 'Legacy LAPS'
      f << Finding.new(severity: 'WARN', setting: 'PostAuthenticationResetDelay', value: 0,
                       message: 'post-authentication actions disabled; a used password stays valid until normal expiry')
    end
    f
  end

  def self.describe(policy)
    s = policy[:settings]
    mark = ->(k) { policy[:explicit].include?(k) ? '' : ' (default)' }
    cx = s['PasswordComplexity'].to_i
    legacy = policy[:root] == 'Legacy LAPS'
    [
      "Effective root : #{policy[:root]}",
      "Registry key   : #{policy[:key]}",
      "Backup         : #{BACKUP.fetch(s['BackupDirectory'].to_i, s['BackupDirectory'])}#{mark.call('BackupDirectory')}",
      "Rotation       : every #{s['PasswordAgeDays']} days#{mark.call('PasswordAgeDays')}",
      "Length         : #{cx >= 6 ? 'n/a (passphrase)' : s['PasswordLength']}#{mark.call('PasswordLength')}",
      "Complexity     : #{cx} - #{COMPLEXITY.fetch(cx, 'unknown')}#{mark.call('PasswordComplexity')}",
      "AD encryption  : #{legacy ? 'n/a (legacy LAPS has none)' : (s['ADPasswordEncryptionEnabled'].to_i == 1 ? 'on' : 'OFF') + mark.call('ADPasswordEncryptionEnabled')}",
      "Post-auth      : #{legacy ? 'n/a (legacy LAPS)' : "#{POST_AUTH.fetch(s['PostAuthenticationActions'].to_i, s['PostAuthenticationActions'])}#{mark.call('PostAuthenticationActions')}, " \
                                                         "delay #{s['PostAuthenticationResetDelay']}h#{mark.call('PostAuthenticationResetDelay')}"}",
      "Managed account: #{s['AdministratorAccountName'] || 'built-in Administrator (RID 500)'}"
    ]
  end

  def self.run(argv)
    opts = { json: false, fixture: nil, max_age: 30, min_length: 14 }
    OptionParser.new do |o|
      o.banner = 'Usage: win_laps_audit.rb [options]'
      o.on('--json', 'Emit JSON') { opts[:json] = true }
      o.on('--fixture FILE', 'Read registry values from a JSON fixture instead of the registry') { |v| opts[:fixture] = v }
      o.on('--max-age DAYS', Integer, 'Max PasswordAgeDays (default 30)') { |v| opts[:max_age] = v }
      o.on('--min-length N', Integer, 'Min PasswordLength (default 14)') { |v| opts[:min_length] = v }
    end.parse!(argv)

    source = opts[:fixture] ? FixtureSource.new(opts[:fixture]) : RegistrySource.new
    policy = effective_policy(source)
    if policy.nil?
      msg = 'No LAPS policy found in any of the 4 registry roots - LAPS is not configured on this machine.'
      opts[:json] ? puts(JSON.pretty_generate(configured: false, message: msg)) : warn("[CRIT] #{msg}")
      return 2
    end

    findings = check(policy, max_age: opts[:max_age], min_length: opts[:min_length])
    if opts[:json]
      puts JSON.pretty_generate(configured: true, root: policy[:root], key: policy[:key],
                                explicit: policy[:explicit], settings: policy[:settings],
                                findings: findings.map(&:to_h))
    else
      puts describe(policy)
      puts
      if findings.empty?
        puts 'PASS - LAPS policy meets baseline.'
      else
        findings.each { |x| puts format('[%-4s] %-36s %s', x.severity, "#{x.setting}=#{x.value}", x.message) }
      end
    end
    findings.empty? ? 0 : 1
  rescue LoadError
    warn 'error: win32/registry not available - run on Windows, or pass --fixture FILE'
    2
  rescue OptionParser::ParseError, JSON::ParserError, SystemCallError => e
    warn "error: #{e.message}"
    2
  end
end

exit WinLapsAudit.run(ARGV) if $PROGRAM_NAME == __FILE__
