#!/usr/bin/env ruby
# frozen_string_literal: true

# win_crashdump_audit.rb - make sure a Windows machine will actually leave a
# usable memory dump behind the next time it blue-screens, and report the
# dumps that are already sitting on disk.
#
# Reads the CrashControl registry key with the built-in `reg query` command,
# checks that a page file (or dedicated dump file) exists to carry the dump,
# and inventories MEMORY.DMP and the Minidump folder.
#
# Stdlib only. Ruby 2.7+. Windows 10/11, Server 2016+. No gems, no admin
# rights needed to read (admin is needed to list dump files on some builds).
#
# Usage:
#   ruby win_crashdump_audit.rb
#   ruby win_crashdump_audit.rb --expect kernel,automatic --recent-days 14
#   ruby win_crashdump_audit.rb --json
#
# Exit codes: 0 = OK, 1 = WARNING, 2 = CRITICAL, 3 = could not query registry.

require 'json'
require 'open3'
require 'optparse'

module WinCrashdumpAudit
  CRASH_KEY = 'HKLM\SYSTEM\CurrentControlSet\Control\CrashControl'
  MEMORY_KEY = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'

  # CrashDumpEnabled values, as documented by Microsoft.
  DUMP_TYPES = { 0 => 'none', 1 => 'complete', 2 => 'kernel',
                 3 => 'small', 7 => 'automatic' }.freeze

  # Runs `reg query` for real. Tests swap this for an object that returns
  # canned text, so the parsing and policy logic can be exercised anywhere.
  class RegReader
    def query(key)
      out, err, status = Open3.capture3('reg', 'query', key)
      raise "reg query failed for #{key}: #{err.strip}" unless status.success?

      out
    end
  end

  # Parse `reg query` output into { "ValueName" => parsed_value }.
  # Each value line looks like:  "    AutoReboot    REG_DWORD    0x1"
  def self.parse_reg(text)
    text.each_line.with_object({}) do |line, values|
      match = /\A\s{4}(.+?)\s{4}(REG_\w+)(?:\s{4}(.*))?\z/.match(line.chomp)
      next unless match

      name, type, raw = match.captures
      raw = raw.to_s.strip
      values[name] =
        case type
        when 'REG_DWORD', 'REG_QWORD' then raw.hex
        when 'REG_MULTI_SZ' then raw.split('\0').reject(&:empty?)
        else raw
        end
    end
  end

  # Expand %SystemRoot%-style variables. Lookup is case-insensitive because
  # Windows environment variable names are.
  def self.expand(path, env)
    upper = env.to_h { |k, v| [k.upcase, v] }
    path.gsub(/%([^%]+)%/) { upper.fetch(Regexp.last_match(1).upcase) { Regexp.last_match(0) } }
  end

  def self.finding(level, msg)
    { level: level, msg: msg }
  end

  # Policy checks on the registry values alone. Returns a list of findings.
  def self.check_settings(crash, memory, expect)
    findings = []
    type = DUMP_TYPES.fetch(crash['CrashDumpEnabled'], "unknown(#{crash['CrashDumpEnabled'].inspect})")

    if type == 'none'
      findings << finding(:critical, 'CrashDumpEnabled=0: no memory dump will be written on a bug check')
    elsif !expect.include?(type)
      findings << finding(:warning, "dump type is '#{type}', policy expects #{expect.join(' or ')}")
    end

    paging = Array(memory['PagingFiles'])
    dedicated = crash['DedicatedDumpFile'].to_s
    if type != 'none' && paging.empty? && dedicated.empty?
      findings << finding(:critical, 'no page file and no DedicatedDumpFile: the dump has nowhere to be staged')
    end

    findings << finding(:warning, 'AutoReboot=0: the server will sit on the blue screen until someone visits') if crash['AutoReboot'] == 0
    findings << finding(:warning, 'LogEvent=0: bug checks are not written to the System event log') if crash['LogEvent'] == 0
    if crash['Overwrite'] == 0 && %w[complete kernel automatic].include?(type)
      findings << finding(:warning, 'Overwrite=0: a second crash cannot replace the existing MEMORY.DMP')
    end
    findings
  end

  # List dump files on disk: the main dump plus everything in the Minidump dir.
  def self.inventory(crash, env, now)
    dump_file = expand(crash['DumpFile'] || '%SystemRoot%\MEMORY.DMP', env)
    mini_dir = expand(crash['MinidumpDir'] || '%SystemRoot%\Minidump', env)
    # Ruby's Dir.glob wants forward slashes, even on Windows.
    pattern = File.join(mini_dir.tr('\\', '/'), '*.dmp')
    paths = [dump_file.tr('\\', '/')] + Dir.glob(pattern, File::FNM_CASEFOLD)
    paths.select { |p| File.file?(p) }.map do |path|
      stat = File.stat(path)
      { path: path, bytes: stat.size, mtime: stat.mtime.utc.strftime('%Y-%m-%d %H:%M'),
        age_days: ((now - stat.mtime) / 86_400).floor }
    end.sort_by { |d| d[:age_days] }
  end

  def self.check_dumps(dumps, opts)
    findings = []
    recent = dumps.select { |d| d[:age_days] <= opts[:recent_days] }
    unless recent.empty?
      findings << finding(:warning, "#{recent.size} crash dump(s) written in the last #{opts[:recent_days]} days - newest #{recent.first[:mtime]} UTC")
    end
    total = dumps.sum { |d| d[:bytes] }
    if total > opts[:max_dump_gb] * 1024**3
      findings << finding(:warning, format('dump files use %<gb>.1f GiB (limit %<max>d GiB) - archive or delete old ones',
                                           gb: total.to_f / 1024**3, max: opts[:max_dump_gb]))
    end
    findings
  end

  def self.status(findings)
    return 'CRITICAL' if findings.any? { |f| f[:level] == :critical }

    findings.empty? ? 'OK' : 'WARNING'
  end

  def self.human(bytes)
    return format('%.1f GiB', bytes.to_f / 1024**3) if bytes >= 1024**3
    return format('%.1f MiB', bytes.to_f / 1024**2) if bytes >= 1024**2

    format('%.0f KiB', bytes.to_f / 1024)
  end

  def self.render(report)
    crash = report[:settings]
    out = ["crash dump audit - #{report[:host]}"]
    out << format('  %-22<k>s %<v>s', k: 'dump type', v: report[:dump_type])
    %w[DumpFile MinidumpDir AutoReboot LogEvent Overwrite AlwaysKeepMemoryDump DedicatedDumpFile].each do |name|
      out << format('  %-22<k>s %<v>s', k: name, v: crash.key?(name) ? crash[name] : '(not set)')
    end
    out << format('  %-22<k>s %<v>s', k: 'PagingFiles', v: report[:paging_files].empty? ? '(none)' : report[:paging_files].join('; '))
    out << "dump files on disk: #{report[:dumps].size}"
    report[:dumps].each do |d|
      out << format('  %<m>s  %9<s>s  %4<a>dd  %<p>s', m: d[:mtime], s: human(d[:bytes]), a: d[:age_days], p: d[:path])
    end
    report[:findings].each { |f| out << "[#{f[:level].to_s.upcase}] #{f[:msg]}" }
    out << "STATUS: #{report[:status]}"
    out.join("\n")
  end

  # The whole audit as a pure function of its inputs - easy to test.
  def self.audit(reader:, env:, opts:, now: Time.now)
    crash = parse_reg(reader.query(CRASH_KEY))
    memory = parse_reg(reader.query(MEMORY_KEY))
    dumps = inventory(crash, env, now)
    findings = check_settings(crash, memory, opts[:expect]) + check_dumps(dumps, opts)
    findings.sort_by! { |f| f[:level] == :critical ? 0 : 1 }
    { host: env['COMPUTERNAME'] || 'localhost',
      dump_type: DUMP_TYPES.fetch(crash['CrashDumpEnabled'], 'unknown'),
      settings: crash, paging_files: Array(memory['PagingFiles']),
      dumps: dumps, findings: findings, status: status(findings) }
  end

  def self.parse_options(argv)
    opts = { expect: %w[kernel automatic complete], recent_days: 30, max_dump_gb: 20, json: false }
    OptionParser.new do |o|
      o.banner = 'Usage: win_crashdump_audit.rb [options]'
      o.on('--expect LIST', Array, 'Acceptable dump types (default kernel,automatic,complete)') { |v| opts[:expect] = v }
      o.on('--recent-days N', Integer, 'Warn about dumps newer than N days (default 30)') { |v| opts[:recent_days] = v }
      o.on('--max-dump-gb N', Integer, 'Warn when dumps exceed N GiB in total (default 20)') { |v| opts[:max_dump_gb] = v }
      o.on('--json', 'Emit JSON instead of text') { opts[:json] = true }
    end.parse!(argv)
    opts
  end

  def self.run(argv, reader: RegReader.new, env: ENV.to_h)
    opts = parse_options(argv)
    report = audit(reader: reader, env: env, opts: opts)
    puts opts[:json] ? JSON.pretty_generate(report) : render(report)
    { 'OK' => 0, 'WARNING' => 1, 'CRITICAL' => 2 }.fetch(report[:status])
  rescue StandardError => e
    warn "win_crashdump_audit: #{e.message}"
    3
  end
end

exit WinCrashdumpAudit.run(ARGV) if $PROGRAM_NAME == __FILE__
