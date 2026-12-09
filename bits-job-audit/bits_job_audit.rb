#!/usr/bin/env ruby
# frozen_string_literal: true
#
# bits_job_audit.rb - hunt for abused BITS (Background Intelligent Transfer
# Service) jobs on Windows.
#
# BITS is the service Windows Update uses to trickle files down in the
# background. Attackers like it for the same reasons (MITRE ATT&CK T1197):
# jobs survive reboots, run as the owning user, can linger for up to 90 days by default, and a
# job can carry a "notification command line" that BITS itself launches when
# the transfer finishes - a persistence mechanism that never touches Run keys,
# services or scheduled tasks.
#
# This script parses `bitsadmin /list /allusers /verbose` and flags:
#   CRIT  any job with a notification command line (classic T1197 persistence)
#   HIGH  executable/script payloads landing in user-writable paths
#   HIGH  UPLOAD jobs to hosts outside the allow-list (data exfiltration)
#   MED   downloads from hosts outside the allow-list, raw-IP or plain-http URLs
#   LOW   jobs stuck in ERROR/SUSPENDED/TRANSIENT_ERROR for more than N days
#
# Exit codes: 0 clean, 1 MED/LOW findings, 2 HIGH/CRIT findings, 3 error.
#
# Usage (elevated prompt - /allusers needs admin):
#   ruby bits_job_audit.rb
#   ruby bits_job_audit.rb --allow corp-cdn.example.com --json
#   ruby bits_job_audit.rb --input saved_bitsadmin_output.txt
#   ruby bits_job_audit.rb --self-test       # runs anywhere, no Windows needed

require "json"
require "open3"
require "optparse"
require "time"
require "uri"

module BitsJobAudit
  SEVERITY = { "CRIT" => 4, "HIGH" => 3, "MED" => 2, "LOW" => 1 }.freeze

  # Hosts Windows itself legitimately pulls BITS content from (suffix match).
  DEFAULT_ALLOW = %w[
    windowsupdate.com update.microsoft.com delivery.mp.microsoft.com
    download.microsoft.com dl.delivery.mp.microsoft.com msedge.net
    officecdn.microsoft.com download.windowsupdate.com
  ].freeze

  EXEC_EXT = %w[.exe .dll .scr .ps1 .bat .cmd .vbs .js .jse .hta .msi .lnk .com .cpl].freeze
  USER_WRITABLE = [
    /\\users\\[^\\]+\\appdata\\/i, /\\windows\\temp\\/i, /\\users\\public\\/i,
    /\\programdata\\/i, /\\users\\[^\\]+\\downloads\\/i, /\\temp\\/i
  ].freeze
  STUCK_STATES = %w[ERROR SUSPENDED TRANSIENT_ERROR].freeze
  KEYS = ["TYPE", "STATE", "OWNER", "PRIORITY", "FILES", "BYTES", "CREATION TIME", "MODIFICATION TIME",
          "COMPLETION TIME", "ACL FLAGS", "NOTIFY INTERFACE", "NOTIFICATION FLAGS", "RETRY DELAY",
          "NO PROGRESS TIMEOUT", "ERROR COUNT", "PROXY USAGE", "PROXY LIST", "PROXY BYPASS LIST", "DESCRIPTION"].freeze
  KEY_SPLIT = /(?:^|\s+)(#{KEYS.sort_by { |k| -k.size }.map { |k| Regexp.escape(k) }.join('|')}):/

  # --- parsing ---------------------------------------------------------------
  # Each job in /verbose output starts with "GUID: {...} DISPLAY: '...'" and its
  # files are listed under "JOB FILES:" as "<done> / <total> <STATE> <remote> -> <local>".
  def self.parse(text)
    jobs = []
    job = nil
    in_files = false
    text.each_line do |raw|
      line = raw.rstrip
      if (m = line.match(/^GUID:\s*(\{[0-9A-F-]+\})\s+DISPLAY:\s*'?(.*?)'?\s*$/i))
        job = { "guid" => m[1], "display" => m[2], "files" => [], "notify_cmd" => nil }
        jobs << job
        in_files = false
        next
      end
      next unless job

      if line =~ /^JOB FILES:/i
        in_files = true
      elsif (m = line.match(/^NOTIFICATION COMMAND LINE:\s*(.*)$/i))
        in_files = false
        cmd = m[1].strip
        job["notify_cmd"] = cmd unless cmd.empty? || cmd.casecmp?("none")
      elsif in_files && (m = line.match(/^\s*\S+\s*\/\s*\S+\s+\S+\s+(\S+)\s+->\s+(.+)$/))
        job["files"] << { "remote" => m[1], "local" => m[2].strip }
      else
        in_files = false if line =~ /^[A-Z]/
        # Several "KEY: value" pairs share one line; split on the known key names
        # so values containing spaces ("12/8/2026 2:14:05 AM") stay intact.
        parts = line.split(KEY_SPLIT)
        parts.shift
        parts.each_slice(2) do |k, v|
          job[k.downcase.tr(" ", "_")] ||= v.to_s.strip
        end
      end
    end
    jobs
  end

  # --- rules ------------------------------------------------------------------
  def self.allowed_host?(host, allow)
    return false if host.nil? || host.empty?
    h = host.downcase
    allow.any? { |a| h == a || h.end_with?(".#{a}") }
  end

  def self.parse_time(str)
    Time.strptime(str, "%m/%d/%Y %I:%M:%S %p")
  rescue ArgumentError, TypeError
    (Time.parse(str) rescue nil)
  end

  def self.audit(jobs, allow: DEFAULT_ALLOW, stuck_days: 7, now: Time.now)
    findings = []
    jobs.each do |job|
      add = ->(sev, why) { findings << { "severity" => sev, "guid" => job["guid"], "display" => job["display"],
                                         "owner" => job["owner"], "reason" => why } }

      add.("CRIT", "notification command line set: #{job['notify_cmd']}") if job["notify_cmd"]

      job["files"].each do |f|
        uri  = (URI.parse(f["remote"]) rescue nil)
        host = uri&.host
        ext  = File.extname(f["local"].to_s.tr("\\", "/")).downcase
        trusted = allowed_host?(host, allow)

        if job["type"].to_s.upcase == "UPLOAD" && !trusted
          add.("HIGH", "UPLOAD of #{f['local']} to untrusted host #{host || f['remote']}")
          next
        end
        if EXEC_EXT.include?(ext) && USER_WRITABLE.any? { |re| f["local"] =~ re } && !trusted
          add.("HIGH", "executable payload #{File.basename(f['local'].tr('\\', '/'))} from #{host} " \
                       "dropped into user-writable path #{f['local']}")
        elsif !trusted
          add.("MED", "download from non-allow-listed host #{host || f['remote']}")
        end
        add.("MED", "raw IP address in URL #{f['remote']}") if host =~ /\A\d{1,3}(\.\d{1,3}){3}\z/
        add.("MED", "plain-http transfer of executable #{f['remote']}") if uri&.scheme == "http" && EXEC_EXT.include?(ext) && !trusted
      end

      state = job["state"].to_s.upcase
      created = parse_time(job["creation_time"].to_s)
      if STUCK_STATES.include?(state) && created && (now - created) > stuck_days * 86_400
        add.("LOW", "stuck in #{state} for #{((now - created) / 86_400).floor} days (BITS default job inactivity timeout is 90 days)")
      end
    end
    findings.sort_by { |f| [-SEVERITY[f["severity"]], f["guid"].to_s] }
  end

  def self.exit_code(findings)
    worst = findings.map { |f| SEVERITY[f["severity"]] }.max.to_i
    worst >= 3 ? 2 : worst >= 1 ? 1 : 0
  end

  def self.render(jobs, findings)
    out = ["BITS JOB AUDIT - #{jobs.size} job(s), #{findings.size} finding(s)", ""]
    jobs.each do |j|
      out << format("  %-38s %-8s %-15s %s  '%s'", j["guid"], j["type"], j["state"], j["owner"], j["display"])
    end
    out << ""
    if findings.empty?
      out << "No suspicious BITS jobs found."
    else
      findings.each { |f| out << format("[%-4s] %s (%s)\n       %s", f["severity"], f["display"], f["owner"], f["reason"]) }
    end
    out.join("\n")
  end

  def self.collect(bitsadmin: "bitsadmin")
    out, err, st = Open3.capture3(bitsadmin, "/list", "/allusers", "/verbose")
    raise "bitsadmin failed (run elevated?): #{err.strip.empty? ? out.strip : err.strip}" unless st.success?
    out
  end

  # --- self-test: representative bitsadmin /verbose output, no Windows needed ---
  FIXTURE = <<~TXT
    BITSADMIN version 3.0
    BITS administration utility.
    (C) Copyright Microsoft Corp.

    GUID: {6F1A0B2C-1111-4C1D-9E2F-0A1B2C3D4E5F} DISPLAY: 'Microsoft Edge Update'
    TYPE: DOWNLOAD STATE: TRANSFERRED OWNER: NT AUTHORITY\\SYSTEM
    PRIORITY: NORMAL FILES: 1 / 1 BYTES: 1048576 / 1048576
    CREATION TIME: 12/8/2026 2:14:05 AM MODIFICATION TIME: 12/8/2026 2:15:40 AM
    COMPLETION TIME: 12/8/2026 2:15:40 AM ACL FLAGS:
    NOTIFY INTERFACE: UNREGISTERED NOTIFICATION FLAGS: 3
    RETRY DELAY: 600 NO PROGRESS TIMEOUT: 1209600 ERROR COUNT: 0
    PROXY USAGE: PRECONFIG PROXY LIST: NULL PROXY BYPASS LIST: NULL
    DESCRIPTION:
    JOB FILES:
            1048576 / 1048576 WORKING http://msedge.b.tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/abc -> C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Download\\abc.cab
    NOTIFICATION COMMAND LINE: none
    owner MIC integrity level: SYSTEM
    owner elevated ?           true

    GUID: {A7C3D9E1-2222-4B8A-8F00-112233445566} DISPLAY: 'Font Cache Refresh'
    TYPE: DOWNLOAD STATE: TRANSFERRED OWNER: CORP\\jdoe
    PRIORITY: FOREGROUND FILES: 1 / 1 BYTES: 73728 / 73728
    CREATION TIME: 12/1/2026 9:02:11 PM MODIFICATION TIME: 12/9/2026 9:02:11 PM
    COMPLETION TIME: 12/1/2026 9:02:13 PM ACL FLAGS:
    NOTIFY INTERFACE: UNREGISTERED NOTIFICATION FLAGS: 1
    RETRY DELAY: 60 NO PROGRESS TIMEOUT: 7776000 ERROR COUNT: 0
    PROXY USAGE: PRECONFIG PROXY LIST: NULL PROXY BYPASS LIST: NULL
    DESCRIPTION:
    JOB FILES:
            73728 / 73728 WORKING http://198.51.100.23/f/svc.exe -> C:\\Users\\jdoe\\AppData\\Local\\Temp\\fontcache.exe
    NOTIFICATION COMMAND LINE: 'C:\\Users\\jdoe\\AppData\\Local\\Temp\\fontcache.exe' NULL
    owner MIC integrity level: MEDIUM
    owner elevated ?           false

    GUID: {0B9E8D7C-3333-4F21-A0B1-C2D3E4F50617} DISPLAY: 'sync'
    TYPE: UPLOAD STATE: TRANSIENT_ERROR OWNER: CORP\\svc_backup
    PRIORITY: LOW FILES: 0 / 1 BYTES: 0 / 52428800
    CREATION TIME: 11/20/2026 3:00:00 AM MODIFICATION TIME: 12/9/2026 3:00:00 AM
    COMPLETION TIME: UNKNOWN ACL FLAGS:
    NOTIFY INTERFACE: UNREGISTERED NOTIFICATION FLAGS: 3
    RETRY DELAY: 600 NO PROGRESS TIMEOUT: 7776000 ERROR COUNT: 41
    PROXY USAGE: PRECONFIG PROXY LIST: NULL PROXY BYPASS LIST: NULL
    DESCRIPTION:
    JOB FILES:
            0 / 52428800 WORKING https://files.paste-drop.example/u/8812 -> C:\\ProgramData\\backup\\hr_export.zip
    NOTIFICATION COMMAND LINE: none
    owner MIC integrity level: HIGH
    owner elevated ?           true

    Listed 3 job(s).
  TXT

  def self.self_test
    now = Time.new(2026, 12, 9, 12, 0, 0)
    jobs = parse(FIXTURE)
    findings = audit(jobs, now: now)
    checks = {
      "parses 3 jobs"                       => jobs.size == 3,
      "reads job TYPE/STATE/OWNER"          => jobs[2]["type"] == "UPLOAD" && jobs[2]["state"] == "TRANSIENT_ERROR" &&
                                               jobs[1]["owner"] == "CORP\\jdoe",
      "parses remote -> local file pairs"   => jobs[1]["files"].first["local"].end_with?("fontcache.exe"),
      "'none' notify cmd is ignored"        => jobs[0]["notify_cmd"].nil?,
      "Edge Update job raises nothing"      => findings.none? { |f| f["display"] == "Microsoft Edge Update" },
      "notify cmd line -> CRIT"             => findings.any? { |f| f["severity"] == "CRIT" && f["display"] == "Font Cache Refresh" },
      "exe into AppData\\Temp -> HIGH"       => findings.any? { |f| f["severity"] == "HIGH" && f["reason"].include?("fontcache.exe") },
      "raw IP URL -> MED"                   => findings.any? { |f| f["reason"].start_with?("raw IP") },
      "plain-http executable -> MED"        => findings.any? { |f| f["reason"].start_with?("plain-http") },
      "UPLOAD to untrusted host -> HIGH"    => findings.any? { |f| f["severity"] == "HIGH" && f["reason"].start_with?("UPLOAD") },
      "stuck TRANSIENT_ERROR job -> LOW"    => findings.any? { |f| f["severity"] == "LOW" && f["display"] == "sync" },
      "allow-list suffix match"             => allowed_host?("x.dl.delivery.mp.microsoft.com", DEFAULT_ALLOW) &&
                                               !allowed_host?("delivery.mp.microsoft.com.evil.example", DEFAULT_ALLOW),
      "exit code 2 on HIGH/CRIT"            => exit_code(findings) == 2,
      "exit code 0 when clean"              => exit_code(audit([jobs[0]], now: now)).zero?
    }
    checks.each { |name, ok| puts format("  %-4s %s", ok ? "PASS" : "FAIL", name) }
    failed = checks.values.count(false)
    puts "#{checks.size - failed}/#{checks.size} self-test checks passed"
    puts "", render(jobs, findings)
    failed.zero? ? 0 : 3
  end

  def self.run(argv)
    opts = { allow: DEFAULT_ALLOW.dup, stuck_days: 7, json: false }
    OptionParser.new do |o|
      o.banner = "Usage: bits_job_audit.rb [options]"
      o.on("--input FILE", "Parse saved bitsadmin /list /allusers /verbose output") { |v| opts[:input] = v }
      o.on("--allow HOST", "Extra trusted host suffix (repeatable)") { |v| opts[:allow] << v.downcase }
      o.on("--stuck-days N", Integer, "Age before an errored job is flagged (default 7)") { |v| opts[:stuck_days] = v }
      o.on("--json") { opts[:json] = true }
      o.on("--self-test", "Run the built-in fixture tests and exit") { return self_test }
    end.parse!(argv)

    text = opts[:input] ? File.read(opts[:input], encoding: "bom|utf-8") : collect
    jobs = parse(text)
    findings = audit(jobs, allow: opts[:allow], stuck_days: opts[:stuck_days])
    if opts[:json]
      puts JSON.pretty_generate(jobs: jobs, findings: findings)
    else
      puts render(jobs, findings)
    end
    exit_code(findings)
  rescue StandardError => e
    warn "BITS JOB AUDIT ERROR - #{e.message}"
    3
  end
end

exit BitsJobAudit.run(ARGV) if $PROGRAM_NAME == __FILE__
