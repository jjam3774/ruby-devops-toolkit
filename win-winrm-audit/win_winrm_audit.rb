#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_winrm_audit.rb - audit WinRM / PowerShell Remoting on a Windows host:
#   * is the WinRM service running, and which listeners exist (HTTP 5985 /
#     HTTPS 5986, bound to which addresses)
#   * service-side Basic auth, AllowUnencrypted, CredSSP
#   * client-side TrustedHosts (a "*" means "send credentials anywhere")
#   * HTTPS listeners with a missing or soon-expiring certificate
#
# Collects everything with ONE PowerShell call (the WSMan: drive) that emits
# JSON, then applies the rules in Ruby so they are easy to read, test and
# change. Run from an elevated prompt: the WSMan: provider needs admin.
#
# Usage:
#   ruby win_winrm_audit.rb [--json] [--cert-days N]
#   ruby win_winrm_audit.rb --input snapshot.json     # replay a saved snapshot
#   ruby win_winrm_audit.rb --dump > snapshot.json    # save one for later
# Exit: 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN
require 'json'
require 'open3'
require 'optparse'
require 'time'

PS_COLLECT = <<~'PS'
  $ErrorActionPreference = 'Stop'
  function V($p) { try { (Get-Item -Path $p).Value } catch { $null } }
  $svc = Get-Service -Name WinRM
  $listeners = @()
  if ($svc.Status -eq 'Running') {
    foreach ($l in Get-ChildItem WSMan:\localhost\Listener) {
      $h = @{}
      foreach ($i in Get-ChildItem $l.PSPath) { $h[$i.Name] = "$($i.Value)" }
      $listeners += $h
    }
  }
  $certs = @{}
  foreach ($l in $listeners) {
    if ($l.CertificateThumbprint) {
      $c = Get-ChildItem Cert:\LocalMachine\My | Where-Object Thumbprint -eq $l.CertificateThumbprint
      if ($c) { $certs[$l.CertificateThumbprint] = @{ subject = $c.Subject; not_after = $c.NotAfter.ToUniversalTime().ToString('o') } }
    }
  }
  [ordered]@{
    host = $env:COMPUTERNAME
    service = @{ status = "$($svc.Status)"; start_type = "$($svc.StartType)" }
    listeners = $listeners
    certs = $certs
    server = @{
      allow_unencrypted = V 'WSMan:\localhost\Service\AllowUnencrypted'
      basic = V 'WSMan:\localhost\Service\Auth\Basic'
      credssp = V 'WSMan:\localhost\Service\Auth\CredSSP'
      kerberos = V 'WSMan:\localhost\Service\Auth\Kerberos'
    }
    client = @{
      allow_unencrypted = V 'WSMan:\localhost\Client\AllowUnencrypted'
      basic = V 'WSMan:\localhost\Client\Auth\Basic'
      trusted_hosts = V 'WSMan:\localhost\Client\TrustedHosts'
    }
  } | ConvertTo-Json -Depth 5
PS

def collect
  out, err, st = Open3.capture3('powershell.exe', '-NoProfile', '-NonInteractive',
                                '-ExecutionPolicy', 'Bypass', '-Command', PS_COLLECT)
  raise "PowerShell failed (run elevated?): #{err.strip}" unless st.success?

  JSON.parse(out)
rescue Errno::ENOENT
  warn 'UNKNOWN: powershell.exe not found - this script must run on Windows'
  exit 3
end

# WSMan returns strings like "true"/"false"; normalize to booleans.
def truthy?(v)
  v.to_s.strip.casecmp('true').zero?
end

def audit(snap, cert_days:, now: Time.now.utc)
  f = []
  add = ->(lvl, msg) { f << { level: lvl, msg: msg } }
  svc = snap['service'] || {}
  listeners = Array(snap['listeners'])

  if svc['status'] != 'Running'
    add.call(:info, "WinRM service is #{svc['status']} (start type #{svc['start_type']}) - remoting is off")
    return f
  end

  if listeners.empty?
    add.call(:warn, 'WinRM is running but has no listeners - stop the service or add an HTTPS listener')
  end
  listeners.each do |l|
    where = "#{l['Transport']} #{l['Address']}:#{l['Port']}"
    add.call(:info, "listener #{where}#{l['Enabled'].to_s.casecmp('false').zero? ? ' (disabled)' : ''}")
    next unless l['Transport'].to_s.casecmp('HTTPS').zero?

    thumb = l['CertificateThumbprint'].to_s
    cert = snap.dig('certs', thumb)
    if thumb.empty? || cert.nil?
      add.call(:crit, "#{where}: certificate #{thumb.empty? ? '(none)' : thumb[0, 8]} not found in LocalMachine\\My")
      next
    end
    days = ((Time.parse(cert['not_after']) - now) / 86_400).floor
    if days.negative?
      add.call(:crit, "#{where}: certificate #{cert['subject']} EXPIRED #{-days} days ago")
    elsif days < cert_days
      add.call(:warn, "#{where}: certificate #{cert['subject']} expires in #{days} days")
    end
  end

  srv = snap['server'] || {}
  cli = snap['client'] || {}
  https = listeners.any? { |l| l['Transport'].to_s.casecmp('HTTPS').zero? }

  if truthy?(srv['allow_unencrypted'])
    add.call(:crit, 'Service AllowUnencrypted=true - message bodies can cross the wire in clear text')
  end
  if truthy?(srv['basic'])
    lvl = truthy?(srv['allow_unencrypted']) || !https ? :crit : :warn
    add.call(lvl, "Service Auth\\Basic=true - passwords are only base64-encoded#{https ? ' (HTTPS listener present)' : ' and there is NO HTTPS listener'}")
  end
  add.call(:warn, 'Service Auth\\CredSSP=true - delegates full credentials to this host; disable unless needed') if truthy?(srv['credssp'])
  add.call(:warn, 'Client AllowUnencrypted=true') if truthy?(cli['allow_unencrypted'])
  add.call(:warn, 'Client Auth\\Basic=true') if truthy?(cli['basic'])

  th = cli['trusted_hosts'].to_s.split(',').map(&:strip).reject(&:empty?)
  if th.include?('*')
    add.call(:crit, 'Client TrustedHosts="*" - this machine will authenticate (NTLM) to ANY host without verifying who it is')
  elsif th.any? { |h| h.include?('*') }
    add.call(:warn, "Client TrustedHosts has wildcards: #{th.select { |h| h.include?('*') }.join(', ')}")
  end
  f
end

opts = { json: false, cert_days: 30 }
OptionParser.new do |o|
  o.on('--json') { opts[:json] = true }
  o.on('--cert-days N', Integer, 'warn when an HTTPS cert expires sooner (30)') { |v| opts[:cert_days] = v }
  o.on('--input FILE', 'audit a saved snapshot instead of this host') { |v| opts[:input] = v }
  o.on('--dump', 'print the raw snapshot JSON and exit') { opts[:dump] = true }
  o.on('--now TIME', 'pretend the current time is TIME (testing)') { |v| opts[:now] = Time.parse(v).utc }
end.parse!

snap = opts[:input] ? JSON.parse(File.read(opts[:input])) : collect
if opts[:dump]
  puts JSON.pretty_generate(snap)
  exit 0
end

findings = audit(snap, cert_days: opts[:cert_days], now: opts[:now] || Time.now.utc)
worst = if findings.any? { |x| x[:level] == :crit } then 2
        elsif findings.any? { |x| x[:level] == :warn } then 1
        else 0
        end
status = %w[OK WARN CRIT][worst]

if opts[:json]
  puts JSON.pretty_generate(host: snap['host'], status: status, findings: findings)
else
  puts "WinRM audit for #{snap['host']}"
  findings.each { |x| puts "  [#{x[:level].to_s.upcase.ljust(4)}] #{x[:msg]}" }
  puts "status: #{status}"
end
exit worst
