#!/usr/bin/env ruby
# frozen_string_literal: true

# win_activation_audit.rb - Report Windows (and Office) activation state from
# WMI: is each installed licence activated, through which channel, how long
# until it lapses, and is a KMS client actually managing to renew?
#
# It reads the same data as `slmgr /dlv`, but as one row per licence with an
# exit code, so you can run it across a fleet and sort the results.
#
# Standard library only (win32ole ships with Ruby on Windows). Read-only.
#
# Exit codes: 0 = healthy, 1 = warnings, 2 = critical, 3 = usage/runtime error

require 'json'
require 'optparse'

SEVERITY = { 'OK' => 0, 'WARN' => 1, 'CRIT' => 2 }.freeze

# SoftwareLicensingProduct.LicenseStatus values.
LICENSE_STATUS = {
  0 => 'Unlicensed', 1 => 'Licensed', 2 => 'Initial grace (OOB)',
  3 => 'Additional grace (OOT)', 4 => 'Non-genuine grace',
  5 => 'Notification', 6 => 'Extended grace'
}.freeze

# ApplicationID tells Windows licences apart from Office ones.
APPLICATIONS = {
  '55c92734-d682-4d71-983e-d6ec3f16059f' => 'Windows',
  '0ff1ce15-a989-479d-af46-f275c6370663' => 'Office',
  '59a52881-a989-479d-af46-f275c6370663' => 'Office'
}.freeze

PRODUCT_QUERY = 'SELECT Name, Description, ApplicationID, LicenseStatus, ' \
                'GracePeriodRemaining, PartialProductKey ' \
                'FROM SoftwareLicensingProduct WHERE PartialProductKey IS NOT NULL'
SERVICE_QUERY = 'SELECT Version, KeyManagementServiceMachine, ' \
                'DiscoveredKeyManagementServiceMachineName, VLRenewalInterval ' \
                'FROM SoftwareLicensingService'

# Talks to the real machine. Only this class needs Windows.
class WmiSource
  def initialize(host = '.')
    require 'win32ole'
    @wmi = WIN32OLE.connect("winmgmts:{impersonationLevel=impersonate}!\\\\#{host}\\root\\cimv2")
  end

  # Run a WQL query and return an array of plain hashes.
  def query(wql, fields)
    rows = []
    @wmi.ExecQuery(wql).each do |obj|
      rows << fields.to_h { |f| [f, obj.send(f)] }
    end
    rows
  end
end

# Replays answers saved in a JSON file, so the rest of the script can be run
# and tested on any operating system.
class FixtureSource
  def initialize(path)
    @data = JSON.parse(File.read(path))
  end

  def query(wql, fields)
    key = wql.include?('SoftwareLicensingService') ? 'service' : 'products'
    @data.fetch(key, []).map { |row| fields.to_h { |f| [f, row[f]] } }
  end
end

# The channel is only exposed inside the Description text, for example
# "Windows(R) Operating System, VOLUME_KMSCLIENT channel".
def channel_of(description)
  case description.to_s
  when /VOLUME_KMSCLIENT/ then 'KMS client'
  when /VOLUME_KMS/ then 'KMS host'
  when /VOLUME_MAK/ then 'MAK'
  when /TIMEBASED_EVAL/ then 'Evaluation'
  when /OEM/ then 'OEM'
  when /RETAIL/ then 'Retail'
  else 'Unknown'
  end
end

def assess(row, opts)
  status = row['LicenseStatus'].to_i
  channel = channel_of(row['Description'])
  # GracePeriodRemaining is in minutes; 0 on a permanent activation.
  days = (row['GracePeriodRemaining'].to_i / 1440.0).round(1)
  notes = []
  level = 'OK'
  bump = lambda do |l, note|
    level = l if SEVERITY[l] > SEVERITY[level]
    notes << note
  end

  case status
  when 1
    if channel == 'KMS client'
      # A KMS activation lasts 180 days and the client tries to renew every
      # 7 days. On a healthy client the countdown never gets far below 173.
      # A low number means renewals have been failing for weeks.
      if days < opts[:kms_crit_days]
        bump.call('CRIT', "KMS activation lapses in #{days} days - client is not reaching a KMS host")
      elsif days < opts[:kms_warn_days]
        missed = ((180 - days) / 7).floor
        bump.call('WARN', "KMS activation has #{days} days left - about #{missed} weekly renewals missed")
      end
    elsif channel == 'Evaluation'
      bump.call(days < opts[:eval_crit_days] ? 'CRIT' : 'WARN',
                "evaluation edition, #{days} days left - not for production")
    end
  when 2, 3, 6
    bump.call(days < opts[:grace_crit_days] ? 'CRIT' : 'WARN',
              "not activated, in grace period with #{days} days left")
  else
    bump.call('CRIT', "not activated (#{LICENSE_STATUS.fetch(status, "status #{status}")})")
  end

  {
    'product' => APPLICATIONS.fetch(row['ApplicationID'].to_s.downcase, 'Other'),
    'name' => row['Name'], 'channel' => channel,
    'license_status' => LICENSE_STATUS.fetch(status, "Unknown (#{status})"),
    'days_remaining' => days, 'key_suffix' => row['PartialProductKey'],
    'status' => level, 'notes' => notes
  }
end

def kms_host(service)
  svc = service.first || {}
  manual = svc['KeyManagementServiceMachine'].to_s
  found = svc['DiscoveredKeyManagementServiceMachineName'].to_s
  return "#{manual} (set manually)" unless manual.empty?
  return "#{found} (found via DNS)" unless found.empty?

  'none configured or discovered'
end

def print_report(host, licences, kms, version)
  puts "Activation audit for #{host} (licensing service #{version || 'unknown'})"
  puts "KMS host: #{kms}"
  puts
  puts format('%-8s %-11s %-22s %9s  %-6s %s', 'PRODUCT', 'CHANNEL', 'LICENSE STATUS', 'DAYS LEFT', 'STATUS', 'NAME')
  licences.each do |l|
    days = l['days_remaining'].to_s
    days = (l['license_status'] == 'Licensed' ? 'permanent' : '-') if l['days_remaining'].zero?
    puts format('%-8s %-11s %-22s %9s  %-6s %s', l['product'], l['channel'], l['license_status'], days, l['status'], l['name'])
    l['notes'].each { |n| puts "  -> #{n}" }
  end
end

opts = { host: '.', json: false, kms_warn_days: 150, kms_crit_days: 30,
         grace_crit_days: 7, eval_crit_days: 14, windows_only: false }
OptionParser.new do |o|
  o.banner = 'Usage: win_activation_audit.rb [options]'
  o.on('--host NAME', 'Remote computer to query (default: this one)') { |v| opts[:host] = v }
  o.on('--kms-warn-days N', Integer, 'Warn when a KMS client has fewer days left (default 150)') { |v| opts[:kms_warn_days] = v }
  o.on('--kms-crit-days N', Integer, 'Critical when a KMS client has fewer days left (default 30)') { |v| opts[:kms_crit_days] = v }
  o.on('--windows-only', 'Ignore Office and other licences') { opts[:windows_only] = true }
  o.on('--json', 'Emit JSON instead of a table') { opts[:json] = true }
  o.on('--fixture FILE', 'Read saved WMI answers from a JSON file (any OS)') { |v| opts[:fixture] = v }
end.parse!

begin
  source = opts[:fixture] ? FixtureSource.new(opts[:fixture]) : WmiSource.new(opts[:host])
  products = source.query(PRODUCT_QUERY, %w[Name Description ApplicationID LicenseStatus GracePeriodRemaining PartialProductKey])
  service = source.query(SERVICE_QUERY, %w[Version KeyManagementServiceMachine DiscoveredKeyManagementServiceMachineName VLRenewalInterval])

  licences = products.map { |row| assess(row, opts) }
  licences.select! { |l| l['product'] == 'Windows' } if opts[:windows_only]

  overall = licences.map { |l| l['status'] }.max_by { |s| SEVERITY[s] } || 'OK'
  # No Windows licence with a key installed at all is itself a finding.
  no_windows = licences.none? { |l| l['product'] == 'Windows' }
  overall = 'CRIT' if no_windows

  kms = kms_host(service)
  host = opts[:host] == '.' ? 'localhost' : opts[:host]
  if opts[:json]
    puts JSON.pretty_generate('host' => host, 'status' => overall, 'kms_host' => kms, 'licences' => licences)
  else
    print_report(host, licences, kms, service.dig(0, 'Version'))
    puts '  -> no Windows licence with a product key is installed' if no_windows
    puts
    puts "Overall: #{overall}"
  end
  exit SEVERITY[overall]
rescue LoadError
  warn 'error: win32ole is only available on Windows. Use --fixture FILE to run elsewhere.'
  exit 3
rescue StandardError => e
  warn "error: #{e.class}: #{e.message}"
  exit 3
end
