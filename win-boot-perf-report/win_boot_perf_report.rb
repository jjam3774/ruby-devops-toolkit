#!/usr/bin/env ruby
# frozen_string_literal: true
#
# win_boot_perf_report.rb
# ---------------------------------------------------------------------------
# Report Windows boot times and the apps/drivers/services that slowed them,
# using the events Windows already records in the
# "Microsoft-Windows-Diagnostics-Performance/Operational" event log:
#
#   Event ID 100 - one per boot: BootTime (ms), MainPathBootTime,
#                  BootPostBootTime, BootIsDegradation, ...
#   Event ID 101 - an application slowed the boot
#   Event ID 102 - a driver slowed the boot
#   Event ID 103 - a service slowed the boot
#   (IDs 104-110 cover other degradation causes and are counted generically)
#
# The script shells out to PowerShell's Get-WinEvent, asks for each event as
# raw XML (so no PowerShell object formatting gets in the way), and parses the
# <EventData> fields with Ruby's REXML. It then prints recent boots, a
# trend/summary, and the top offenders aggregated across all boots.
#
# Usage (elevated prompt - the log needs Administrator rights to read):
#   ruby win_boot_perf_report.rb
#   ruby win_boot_perf_report.rb --max-events 500 --boots 10
#   ruby win_boot_perf_report.rb --warn-sec 60 --json
#   ruby win_boot_perf_report.rb --xml-file events.xml   # offline / testing
#
# To capture an XML file for offline analysis on another machine:
#   powershell -NoProfile -Command "Get-WinEvent -LogName 'Microsoft-Windows-Diagnostics-Performance/Operational' |
#     ForEach-Object { $_.ToXml() } | Out-File -Encoding utf8 events.xml"
#
# Exit codes: 0 = OK, 1 = WARN (latest boot slower than --warn-sec or flagged
# as degraded), 2 = CRIT (slower than --crit-sec), 3 = error.
# ---------------------------------------------------------------------------
require 'optparse'
require 'json'
require 'rexml/document'
require 'time'

LOG_NAME = 'Microsoft-Windows-Diagnostics-Performance/Operational'
DEGRADER_KIND = { 101 => 'app', 102 => 'driver', 103 => 'service' }.freeze

module BootPerf
  module_function

  # Pull events from the local machine as one XML string. Each event's
  # ToXml() is a standalone <Event> document, so we wrap them in a root.
  def fetch_xml(max_events)
    ps = "Get-WinEvent -LogName '#{LOG_NAME}' -MaxEvents #{Integer(max_events)} -ErrorAction Stop | " \
         'ForEach-Object { $_.ToXml() }'
    out = IO.popen(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps], err: %i[child out], &:read)
    unless $?.success?
      raise "Get-WinEvent failed (run from an elevated prompt?): #{out.to_s.strip.lines.last}"
    end
    out
  end

  # Parse a blob of concatenated <Event> XML documents into hashes.
  def parse_events(xml_blob)
    body = xml_blob.sub(/\A\uFEFF/, '').gsub(/<\?xml[^>]*\?>/, '')
    doc = REXML::Document.new("<Events>#{body}</Events>")
    events = []
    doc.root.each_element('Event') do |ev|
      sys = ev.elements['System']
      next unless sys
      id = sys.elements['EventID']&.text.to_i
      created = sys.elements['TimeCreated']&.attributes&.[]('SystemTime')
      data = {}
      ev.each_element('EventData/Data') { |d| data[d.attributes['Name']] = d.text.to_s }
      events << { id: id, time: created ? Time.parse(created).utc : nil, data: data }
    end
    events
  end

  def boots(events)
    events.select { |e| e[:id] == 100 }.map do |e|
      d = e[:data]
      {
        time: e[:time],
        boot_ms: d['BootTime'].to_i,                 # total, incl. post-boot settle
        main_path_ms: d['MainPathBootTime'].to_i,    # power-on to desktop shown
        post_boot_ms: d['BootPostBootTime'].to_i,    # desktop shown to system idle
        startup_apps: d['BootNumStartupApps'].to_i,
        degraded: d['BootIsDegradation'].to_s.casecmp('true').zero?,
        after_update: d['BootIsRebootAfterInstall'].to_s.casecmp('true').zero?
      }
    end.sort_by { |b| b[:time] || Time.at(0) }
  end

  # Aggregate events 101/102/103 by component name.
  def offenders(events)
    agg = Hash.new { |h, k| h[k] = { kind: nil, name: k, friendly: nil, hits: 0, total_ms: 0, degradation_ms: 0 } }
    events.each do |e|
      kind = DEGRADER_KIND[e[:id]]
      next unless kind
      d = e[:data]
      key = d['Name'].to_s.empty? ? '(unnamed)' : d['Name']
      row = agg["#{kind}:#{key}"]
      row[:kind] = kind
      row[:name] = key
      row[:friendly] ||= d['FriendlyName']
      row[:hits] += 1
      row[:total_ms] += d['TotalTime'].to_i
      row[:degradation_ms] += d['DegradationTime'].to_i
    end
    agg.values.sort_by { |r| -r[:degradation_ms] }
  end

  def median(nums)
    return 0 if nums.empty?
    s = nums.sort
    s.size.odd? ? s[s.size / 2] : (s[s.size / 2 - 1] + s[s.size / 2]) / 2.0
  end

  def sec(ms)
    format('%.1fs', ms / 1000.0)
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { max_events: 300, boots: 8, top: 8, warn_sec: 90.0, crit_sec: 180.0, json: false, xml_file: nil }
  OptionParser.new do |o|
    o.banner = 'Usage: win_boot_perf_report.rb [options]'
    o.on('--max-events N', Integer, 'Newest N events to read (default 300)') { |v| opts[:max_events] = v }
    o.on('--boots N', Integer, 'Show the last N boots (default 8)') { |v| opts[:boots] = v }
    o.on('--top N', Integer, 'Show the top N offenders (default 8)') { |v| opts[:top] = v }
    o.on('--warn-sec S', Float, 'WARN when latest main-path boot > S seconds (default 90)') { |v| opts[:warn_sec] = v }
    o.on('--crit-sec S', Float, 'CRIT when latest main-path boot > S seconds (default 180)') { |v| opts[:crit_sec] = v }
    o.on('--xml-file FILE', 'Parse a saved XML dump instead of calling Get-WinEvent') { |v| opts[:xml_file] = v }
    o.on('--json', 'Emit JSON') { opts[:json] = true }
  end.parse!

  begin
    xml = if opts[:xml_file]
            File.read(opts[:xml_file], encoding: 'bom|utf-8')
          else
            raise 'not running on Windows - use --xml-file for offline analysis' unless Gem.win_platform?
            BootPerf.fetch_xml(opts[:max_events])
          end
    events = BootPerf.parse_events(xml)
    boots = BootPerf.boots(events)
    raise 'no Event ID 100 (boot) records found in the log' if boots.empty?

    offenders = BootPerf.offenders(events)
    latest = boots.last
    main_paths = boots.map { |b| b[:main_path_ms] }
    med = BootPerf.median(main_paths)

    status = if latest[:main_path_ms] > opts[:crit_sec] * 1000 then 2
             elsif latest[:main_path_ms] > opts[:warn_sec] * 1000 || latest[:degraded] then 1
             else 0
             end

    if opts[:json]
      puts JSON.pretty_generate(
        boots: boots.last(opts[:boots]).map { |b| b.merge(time: b[:time]&.iso8601) },
        summary: { boots_seen: boots.size, median_main_path_ms: med, worst_main_path_ms: main_paths.max,
                   degraded_boots: boots.count { |b| b[:degraded] } },
        top_offenders: offenders.first(opts[:top]),
        status: %w[OK WARN CRIT][status]
      )
    else
      puts format('%-20s %9s %9s %9s %5s  %s', 'BOOT (UTC)', 'MAIN', 'POST', 'TOTAL', 'APPS', 'FLAGS')
      boots.last(opts[:boots]).each do |b|
        flags = []
        flags << 'DEGRADED' if b[:degraded]
        flags << 'after-update' if b[:after_update]
        flags << format('+%.0f%% vs median', 100.0 * (b[:main_path_ms] - med) / med) if med.positive? && b[:main_path_ms] > med * 1.25
        puts format('%-20s %9s %9s %9s %5d  %s', b[:time]&.strftime('%Y-%m-%d %H:%M'), BootPerf.sec(b[:main_path_ms]),
                    BootPerf.sec(b[:post_boot_ms]), BootPerf.sec(b[:boot_ms]), b[:startup_apps], flags.join(' '))
      end
      puts
      puts format('boots in log: %d   median main-path: %s   worst: %s   degraded: %d',
                  boots.size, BootPerf.sec(med), BootPerf.sec(main_paths.max), boots.count { |b| b[:degraded] })
      puts
      if offenders.empty?
        puts 'no app/driver/service degradation events (101-103) recorded'
      else
        puts 'top boot offenders (summed degradation time across all boots):'
        puts format('  %-8s %-28s %5s %11s  %s', 'KIND', 'NAME', 'HITS', 'DEGRADED', 'FRIENDLY NAME')
        offenders.first(opts[:top]).each do |r|
          puts format('  %-8s %-28s %5d %11s  %s', r[:kind], r[:name][0, 28], r[:hits], BootPerf.sec(r[:degradation_ms]), r[:friendly])
        end
      end
      puts
      puts "STATUS: #{%w[OK WARN CRIT][status]} (latest main-path boot #{BootPerf.sec(latest[:main_path_ms])})"
    end
    exit status
  rescue StandardError => e
    warn "win_boot_perf_report: #{e.message}"
    exit 3
  end
end
