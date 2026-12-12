#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_schannel_protocol_audit.rb -- audit which SSL/TLS protocol versions and
# weak ciphers Windows SChannel will actually negotiate, straight from the
# registry, and (optionally) emit a .reg file that fixes the drift.
#
# SChannel is the TLS stack behind IIS, RDP, WinRM over HTTPS, SQL Server,
# LDAPS, and every .NET/PowerShell Invoke-WebRequest call. Its protocol
# switches live under:
#   HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<proto>\{Server,Client}
#     Enabled            DWORD  0 = off, non-zero = on
#     DisabledByDefault  DWORD  1 = only used if an app explicitly asks for it
# A missing key means "OS default", which differs by Windows build -- exactly
# why "we disabled TLS 1.0 years ago" is so often untrue on half a fleet.
#
# Usage (Windows, elevated or not -- HKLM read is allowed for normal users):
#   ruby win_schannel_protocol_audit.rb
#   ruby win_schannel_protocol_audit.rb --json
#   ruby win_schannel_protocol_audit.rb --emit-reg fix_schannel.reg   # writes, never applies
# Replay on any OS from a captured snapshot (see README for the PowerShell export):
#   ruby win_schannel_protocol_audit.rb --snapshot server01.json
#
# Exit codes: 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN

require 'json'
require 'optparse'

module SchannelAudit
  BASE = 'SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL'
  LEGACY = ['SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1'].freeze
  MODERN = ['TLS 1.2', 'TLS 1.3'].freeze
  ROLES = %w[Server Client].freeze
  WEAK_CIPHERS = ['RC4 128/128', 'RC4 64/128', 'RC4 40/128', 'Triple DES 168', 'NULL'].freeze
  NET_KEYS = ['SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319',
              'SOFTWARE\\WOW6432Node\\Microsoft\\.NETFramework\\v4.0.30319'].freeze

  # --- registry readers ------------------------------------------------------
  # Both readers answer one question: value(path, name) -> Integer or nil.

  # Live reader for Windows. KEY_WOW64_64KEY (0x100) makes a 32-bit Ruby see
  # the real 64-bit hive instead of being silently redirected to WOW6432Node.
  class WinRegistryReader
    def initialize
      require 'win32/registry'
      @hklm = Win32::Registry::HKEY_LOCAL_MACHINE
      @access = Win32::Registry::KEY_READ | 0x100
    end

    def value(path, name)
      @hklm.open(path, @access) { |k| k[name] }
    rescue Win32::Registry::Error
      nil # key or value not present -> "not configured"
    end
  end

  # Snapshot reader: a flat JSON object of "HKLM path\\ValueName" => integer.
  class SnapshotReader
    def initialize(hash)
      @data = hash.transform_keys(&:downcase)
    end

    def value(path, name)
      v = @data["#{path}\\#{name}".downcase]
      v.nil? ? nil : Integer(v)
    end
  end

  # Windows build numbers where TLS 1.3 is on by default (Server 2022 = 20348,
  # Windows 11 = 22000+). Older builds have no TLS 1.3 server support at all.
  def self.tls13_default?(build)
    build.to_i >= 20_348
  end

  # Resolve one protocol/role to :enabled / :disabled / :default, plus raw values.
  def self.protocol_state(reader, proto, role)
    path = "#{BASE}\\Protocols\\#{proto}\\#{role}"
    enabled = reader.value(path, 'Enabled')
    dbd = reader.value(path, 'DisabledByDefault')
    state = if enabled.nil? then :default
            elsif enabled.zero? then :disabled
            else :enabled
            end
    { proto: proto, role: role, state: state, enabled: enabled, disabled_by_default: dbd }
  end

  def self.audit(reader, build: nil)
    rows = (LEGACY + MODERN).product(ROLES).map { |p, r| protocol_state(reader, p, r) }
    findings = []

    rows.each do |row|
      label = "#{row[:proto]} #{row[:role]}"
      if LEGACY.include?(row[:proto])
        case row[:state]
        when :enabled
          sev = row[:disabled_by_default] == 1 ? :warn : :crit
          note = row[:disabled_by_default] == 1 ? ' (DisabledByDefault=1, apps can still opt in)' : ''
          findings << [sev, "#{label} explicitly ENABLED#{note}"]
        when :default
          findings << [:warn, "#{label} not configured -- relying on the OS default"]
        end
      elsif row[:proto] == 'TLS 1.2' && row[:state] == :disabled
        findings << [:crit, "#{label} is DISABLED -- modern clients will fail to connect"]
      elsif row[:proto] == 'TLS 1.3' && row[:state] == :disabled && tls13_default?(build)
        findings << [:warn, "#{label} disabled on a build (#{build}) that supports it"]
      end
    end

    ciphers = WEAK_CIPHERS.map do |c|
      en = reader.value("#{BASE}\\Ciphers\\#{c}", 'Enabled')
      findings << [:warn, "cipher #{c} not explicitly disabled"] unless en&.zero?
      { cipher: c, enabled: en }
    end

    # .NET Framework 4.x apps default to old protocols unless told to use the OS settings.
    dotnet = NET_KEYS.map do |k|
      strong = reader.value(k, 'SchUseStrongCrypto')
      sysdef = reader.value(k, 'SystemDefaultTlsVersions')
      findings << [:warn, ".NET #{k.include?('WOW6432') ? '32-bit' : '64-bit'}: SchUseStrongCrypto != 1"] unless strong == 1
      findings << [:warn, ".NET #{k.include?('WOW6432') ? '32-bit' : '64-bit'}: SystemDefaultTlsVersions != 1"] unless sysdef == 1
      { key: k, sch_use_strong_crypto: strong, system_default_tls_versions: sysdef }
    end

    status = if findings.any? { |s, _| s == :crit } then 'CRIT'
             elsif findings.any? { |s, _| s == :warn } then 'WARN'
             else 'OK'
             end
    { status: status, build: build, protocols: rows, ciphers: ciphers, dotnet: dotnet,
      findings: findings.map { |s, m| { severity: s, message: m } } }
  end

  # Build a .reg file that brings the box to the baseline. It is only written
  # to disk -- review it, then import with `reg import` in a change window.
  def self.reg_fix(result)
    lines = ['Windows Registry Editor Version 5.00', '']
    result[:protocols].each do |row|
      if LEGACY.include?(row[:proto]) && row[:state] != :disabled
        lines << "[HKEY_LOCAL_MACHINE\\#{BASE}\\Protocols\\#{row[:proto]}\\#{row[:role]}]"
        lines << '"Enabled"=dword:00000000' << '"DisabledByDefault"=dword:00000001' << ''
      elsif row[:proto] == 'TLS 1.2' && row[:state] == :disabled
        lines << "[HKEY_LOCAL_MACHINE\\#{BASE}\\Protocols\\#{row[:proto]}\\#{row[:role]}]"
        lines << '"Enabled"=dword:00000001' << '"DisabledByDefault"=dword:00000000' << ''
      end
    end
    result[:ciphers].each do |c|
      next if c[:enabled]&.zero?
      lines << "[HKEY_LOCAL_MACHINE\\#{BASE}\\Ciphers\\#{c[:cipher]}]" << '"Enabled"=dword:00000000' << ''
    end
    result[:dotnet].each do |d|
      next if d[:sch_use_strong_crypto] == 1 && d[:system_default_tls_versions] == 1
      lines << "[HKEY_LOCAL_MACHINE\\#{d[:key]}]"
      lines << '"SchUseStrongCrypto"=dword:00000001' << '"SystemDefaultTlsVersions"=dword:00000001' << ''
    end
    lines.join("\r\n") + "\r\n"
  end

  def self.render(result)
    out = ["SChannel audit: #{result[:status]}#{result[:build] ? " (build #{result[:build]})" : ''}", '']
    out << format('  %-9s %-10s %-10s', 'PROTOCOL', 'SERVER', 'CLIENT')
    result[:protocols].group_by { |r| r[:proto] }.each do |proto, rows|
      s = rows.find { |r| r[:role] == 'Server' }[:state]
      c = rows.find { |r| r[:role] == 'Client' }[:state]
      out << format('  %-9s %-10s %-10s', proto, s, c)
    end
    out << ''
    result[:findings].each { |f| out << "  #{f[:severity].to_s.upcase.ljust(4)} #{f[:message]}" }
    out << '  no findings -- matches baseline' if result[:findings].empty?
    out.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { json: false, snapshot: nil, emit_reg: nil, build: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: win_schannel_protocol_audit.rb [--json] [--snapshot FILE] [--emit-reg FILE]'
    o.on('--json', 'JSON output') { opts[:json] = true }
    o.on('--snapshot FILE', 'Audit a captured JSON snapshot instead of the live registry') { |v| opts[:snapshot] = v }
    o.on('--emit-reg FILE', 'Write a remediation .reg file (not applied)') { |v| opts[:emit_reg] = v }
    o.on('--build N', Integer, 'Override Windows build number') { |v| opts[:build] = v }
  end.parse!

  begin
    if opts[:snapshot]
      data = JSON.parse(File.read(opts[:snapshot]))
      build = opts[:build] || data.delete('_build')
      reader = SchannelAudit::SnapshotReader.new(data)
    else
      reader = SchannelAudit::WinRegistryReader.new
      build = opts[:build] || reader.value('SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'CurrentBuildNumber')
    end
    result = SchannelAudit.audit(reader, build: build.to_s.empty? ? nil : build.to_i)
    if opts[:emit_reg]
      File.binwrite(opts[:emit_reg], SchannelAudit.reg_fix(result))
      warn "wrote #{opts[:emit_reg]} (review, then: reg import #{opts[:emit_reg]})"
    end
    puts opts[:json] ? JSON.pretty_generate(result) : SchannelAudit.render(result)
    exit({ 'OK' => 0, 'WARN' => 1, 'CRIT' => 2 }[result[:status]])
  rescue LoadError
    warn 'SChannel UNKNOWN: win32/registry unavailable -- use --snapshot on non-Windows hosts'
    exit 3
  rescue StandardError => e
    warn "SChannel UNKNOWN: #{e.class}: #{e.message}"
    exit 3
  end
end
