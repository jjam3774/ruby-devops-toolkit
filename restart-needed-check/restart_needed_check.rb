#!/usr/bin/env ruby
# frozen_string_literal: true
#
# restart_needed_check.rb - After patching, find processes that are STILL running
# old code: their executable or a shared library they mapped has been deleted/replaced
# on disk. Groups them by systemd unit so you know exactly what to restart.
#
# Why: `apt upgrade` / `dnf update` replaces libssl.so on disk, but every process that
# already loaded it keeps the old (vulnerable) copy in memory until it restarts.
# The kernel marks those mappings with " (deleted)" in /proc/<pid>/maps.
#
# Usage:
#   sudo ruby restart_needed_check.rb                 # human report
#   sudo ruby restart_needed_check.rb --json          # machine-readable
#   sudo ruby restart_needed_check.rb --units-only    # just unit names (pipe to xargs)
#   ruby restart_needed_check.rb --ignore '^/memfd:|/dev/shm/'
#   ruby restart_needed_check.rb --proc-root /tmp/fakeproc   # testing / forensic copy
#
# Exit codes: 0 = nothing needs a restart, 1 = restarts needed, 2 = error
#
require 'optparse'
require 'json'

module RestartNeededCheck
  # Mappings that show "(deleted)" but are NOT stale code - anonymous shared memory,
  # JIT buffers, etc. Users can add more with --ignore.
  DEFAULT_IGNORE = [
    %r{\A/memfd:}, %r{\A/dev/shm/}, %r{\A/SYSV}, %r{\A/(run|tmp)/.*\.(lock|pid)\z},
    %r{\A/\[aio\]}, %r{\A/drm mm object}, %r{\A/dev/zero}
  ].freeze

  # Only file types that are executable code are interesting.
  CODE_RE = /(\.so(\.[\d.]+)?\z|\.so\b|\/s?bin\/|\/libexec\/)/

  Finding = Struct.new(:pid, :comm, :unit, :exe_deleted, :libs, keyword_init: true)

  # Parse one /proc/<pid>/maps file. Lines look like:
  #   7f1c2a000000-7f1c2a1b6000 r-xp 00000000 fd:01 1312 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
  # We only care about the path column (6th field onward) when it ends with " (deleted)".
  def self.deleted_code_paths(maps_text, ignore)
    maps_text.each_line.filter_map do |line|
      fields = line.split(' ', 6)
      next unless fields.size == 6

      path = fields[5].chomp
      next unless path.end_with?(' (deleted)')

      path = path.delete_suffix(' (deleted)')
      next if ignore.any? { |re| re.match?(path) }
      next unless CODE_RE.match?(path)

      path
    end.uniq.sort
  end

  # The systemd unit owning a process, from /proc/<pid>/cgroup.
  # cgroup v2:  "0::/system.slice/nginx.service"
  # cgroup v1:  "1:name=systemd:/system.slice/nginx.service"
  # User sessions show up as user@1000.service / session-3.scope.
  def self.unit_for(cgroup_text)
    cgroup_text.each_line do |line|
      path = line.chomp.split(':', 3)[2].to_s
      unit = path.split('/').reverse.find { |seg| seg.end_with?('.service', '.scope') }
      return unit if unit
    end
    nil
  end

  def self.read(path)
    File.read(path)
  rescue Errno::ENOENT, Errno::ESRCH, Errno::EACCES, Errno::EPERM
    nil # process exited mid-scan, or we lack permission (run as root for full coverage)
  end

  def self.scan(proc_root: '/proc', ignore: DEFAULT_IGNORE)
    skipped = 0
    findings = Dir.children(proc_root).grep(/\A\d+\z/).filter_map do |pid|
      base = File.join(proc_root, pid)
      maps = read(File.join(base, 'maps'))
      if maps.nil?
        skipped += 1
        next
      end

      exe = begin
        File.readlink(File.join(base, 'exe'))
      rescue SystemCallError
        nil
      end
      exe_deleted = exe&.end_with?(' (deleted)') ? exe.delete_suffix(' (deleted)') : nil
      exe_deleted = nil if exe_deleted && ignore.any? { |re| re.match?(exe_deleted) }

      libs = deleted_code_paths(maps, ignore) - [exe_deleted]
      next if libs.empty? && exe_deleted.nil?

      Finding.new(pid: pid.to_i,
                  comm: read(File.join(base, 'comm')).to_s.strip,
                  unit: unit_for(read(File.join(base, 'cgroup')).to_s) || '(no unit)',
                  exe_deleted: exe_deleted, libs: libs)
    end
    [findings.sort_by(&:pid), skipped]
  end

  def self.by_unit(findings)
    findings.group_by(&:unit).sort.to_h
  end

  # Restart advice: never suggest restarting PID 1 or a login session blindly.
  def self.advice(unit)
    case unit
    when 'init.scope'           then 'systemctl daemon-reexec'
    when /\Asession-\d+\.scope/ then 'user must log out/in'
    when /\Auser@\d+\.service/  then 'user session restart (or log out)'
    when '(no unit)'            then 'restart process manually'
    else "systemctl restart #{unit}"
    end
  end

  def self.render(findings, skipped)
    return "No processes are running deleted code. Nothing to restart.\n" if findings.empty?

    out = +"#{findings.size} process(es) running replaced code, across #{by_unit(findings).size} unit(s):\n\n"
    by_unit(findings).each do |unit, procs|
      out << "#{unit}  ->  #{advice(unit)}\n"
      procs.each do |f|
        out << "    pid #{f.pid} (#{f.comm})\n"
        out << "      exe   #{f.exe_deleted}\n" if f.exe_deleted
        f.libs.each { |l| out << "      lib   #{l}\n" }
      end
    end
    out << "\n(#{skipped} process(es) unreadable - run as root for full coverage)\n" if skipped.positive?
    out
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { proc_root: '/proc', json: false, units_only: false, ignore: [] }
  OptionParser.new do |o|
    o.banner = 'Usage: restart_needed_check.rb [options]'
    o.on('--json', 'JSON output') { opts[:json] = true }
    o.on('--units-only', 'Print only systemd unit names needing restart') { opts[:units_only] = true }
    o.on('--ignore REGEX', 'Extra path regex to ignore (repeatable)') { |v| opts[:ignore] << Regexp.new(v) }
    o.on('--proc-root DIR', 'Alternate /proc (testing / forensic copy)') { |v| opts[:proc_root] = v }
  end.parse!

  begin
    findings, skipped = RestartNeededCheck.scan(
      proc_root: opts[:proc_root], ignore: RestartNeededCheck::DEFAULT_IGNORE + opts[:ignore]
    )
  rescue SystemCallError => e
    warn "restart_needed_check: #{e.message}"
    exit 2
  end

  if opts[:json]
    puts JSON.pretty_generate(
      units: RestartNeededCheck.by_unit(findings).transform_values { |ps| ps.map(&:to_h) },
      unreadable: skipped
    )
  elsif opts[:units_only]
    puts RestartNeededCheck.by_unit(findings).keys.select { |u| u.end_with?('.service') }
  else
    print RestartNeededCheck.render(findings, skipped)
  end
  exit(findings.empty? ? 0 : 1)
end
