#!/usr/bin/env ruby
# frozen_string_literal: true
#
# systemd_override_audit.rb - find every place a systemd unit has been changed
# away from what the package shipped: masked units, full unit-file overrides in
# /etc, and drop-in *.conf snippets - and flag the drop-ins that quietly weaken
# a service (reset ExecStart=, run as root, turn off sandboxing, disable restart).
#
# Pure Ruby stdlib, read-only. Works against the live system or a --root tree
# (a mounted image, a container rootfs, or a test fixture).
#
# Usage:
#   ruby systemd_override_audit.rb                 # audit /
#   ruby systemd_override_audit.rb --root /mnt/img # audit an offline image
#   ruby systemd_override_audit.rb --json          # machine-readable output
#   ruby systemd_override_audit.rb --fail-on warn  # exit 1 on warn or worse
#
# Exit codes: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage error.

require 'optparse'
require 'json'

module SystemdOverrideAudit
  # Highest priority first - the same order systemd itself searches.
  ADMIN_DIRS  = %w[etc/systemd/system run/systemd/system].freeze
  VENDOR_DIRS = %w[usr/local/lib/systemd/system usr/lib/systemd/system lib/systemd/system].freeze
  SEVERITY    = { 'info' => 0, 'warn' => 1, 'crit' => 2 }.freeze

  # Directive => lambda(value) returning [severity, reason] or nil.
  # These are the settings that most often turn a hardened vendor unit into
  # a soft target when someone "just needed it to work".
  RISKY = {
    'User'            => ->(v) { ['warn', 'service forced to run as root'] if %w[root 0].include?(v) },
    'NoNewPrivileges' => ->(v) { ['warn', 'privilege escalation re-enabled'] if %w[no false 0].include?(v) },
    'ProtectSystem'   => ->(v) { ['warn', 'filesystem protection disabled'] if %w[no false].include?(v) },
    'ProtectHome'     => ->(v) { ['warn', '/home exposed to the service'] if %w[no false].include?(v) },
    'PrivateTmp'      => ->(v) { ['info', 'shared /tmp with the host'] if %w[no false].include?(v) },
    'Restart'         => ->(v) { ['warn', 'automatic restart turned off'] if v == 'no' },
    'ExecStart'       => ->(v) { ['crit', 'ExecStart replaced - service now runs a different command'] if v.empty? },
    'CapabilityBoundingSet' => ->(v) { ['warn', 'capability bounding set cleared'] if v.empty? },
    'Environment'     => ->(v) { ['warn', 'secret-looking value in Environment='] if v =~ /(PASS|SECRET|TOKEN|KEY)\w*=/i }
  }.freeze

  Finding = Struct.new(:unit, :kind, :severity, :path, :detail, keyword_init: true) do
    def to_h = super.transform_keys(&:to_s)
  end

  class Auditor
    def initialize(root: '/')
      @root = root
    end

    def run
      findings = []
      findings.concat(masked_units)
      findings.concat(full_overrides)
      findings.concat(drop_ins)
      findings.sort_by { |f| [-SEVERITY[f.severity], f.unit] }
    end

    private

    def abs(rel) = File.join(@root, rel)

    # Vendor unit name => path, first match wins (VENDOR_DIRS is priority order).
    def vendor_units
      @vendor_units ||= VENDOR_DIRS.each_with_object({}) do |dir, acc|
        Dir.glob(File.join(abs(dir), '*')).each do |path|
          next if File.directory?(path)
          acc[File.basename(path)] ||= path
        end
      end
    end

    # A unit symlinked to /dev/null in an admin dir is masked: it cannot start.
    def masked_units
      ADMIN_DIRS.flat_map do |dir|
        Dir.glob(File.join(abs(dir), '*')).filter_map do |path|
          next unless File.symlink?(path) && File.readlink(path) == '/dev/null'
          Finding.new(unit: File.basename(path), kind: 'masked', severity: 'warn',
                      path: path, detail: 'symlinked to /dev/null - unit cannot be started')
        end
      end
    end

    # A real file in /etc with the same name as a vendor unit shadows it
    # completely: package updates to that unit are silently ignored.
    def full_overrides
      ADMIN_DIRS.flat_map do |dir|
        Dir.glob(File.join(abs(dir), '*')).filter_map do |path|
          name = File.basename(path)
          next if File.symlink?(path) || File.directory?(path)
          next unless vendor_units.key?(name)
          Finding.new(unit: name, kind: 'override', severity: 'warn', path: path,
                      detail: "shadows #{vendor_units[name].delete_prefix(@root.chomp('/'))} - vendor updates ignored")
        end
      end
    end

    # Every <unit>.d/*.conf in an admin dir. Each one is reported (info), and
    # risky directives inside it are reported at their own severity.
    def drop_ins
      ADMIN_DIRS.flat_map do |dir|
        Dir.glob(File.join(abs(dir), '*.d', '*.conf')).sort.flat_map do |conf|
          unit = File.basename(File.dirname(conf)).delete_suffix('.d')
          known = vendor_units.key?(unit) || File.exist?(File.join(abs(dir), unit))
          directives = parse_directives(conf)
          list = [Finding.new(unit: unit, kind: 'drop-in', severity: known ? 'info' : 'warn', path: conf,
                              detail: known ? "sets #{directives.map(&:first).uniq.join(', ')}"
                                            : 'drop-in for a unit that does not exist (orphan)')]
          list + risky_findings(unit, conf, directives)
        end
      end
    end

    # Returns [[key, value], ...] from the [Section] key=value lines.
    def parse_directives(path)
      File.readlines(path, chomp: true).filter_map do |line|
        line = line.strip
        next if line.empty? || line.start_with?('#', ';', '[')
        key, value = line.split('=', 2)
        next if value.nil?
        [key.strip, value.strip]
      end
    rescue Errno::EACCES => e
      warn "skip #{path}: #{e.message}"
      []
    end

    def risky_findings(unit, conf, directives)
      exec_starts = directives.select { |k, _| k == 'ExecStart' }
      directives.filter_map do |key, value|
        # "ExecStart=" followed by a new ExecStart= is the documented way to
        # replace the command; flag the pair once, on the empty reset line.
        next if key == 'ExecStart' && !value.empty?
        check = RISKY[key] or next
        sev, why = check.call(value)
        next unless sev
        why += " (new: #{exec_starts.last[1]})" if key == 'ExecStart' && exec_starts.size > 1
        shown = key == 'Environment' ? value.gsub(/=\S+/, '=****') : value # never echo secrets
        Finding.new(unit: unit, kind: 'risky', severity: sev, path: conf, detail: "#{key}=#{shown} -> #{why}")
      end
    end
  end

  def self.print_table(findings, root)
    if findings.empty?
      puts 'No masked units, overrides or drop-ins found.'
      return
    end
    w = [findings.map { |f| f.unit.size }.max, 28].min
    puts format("%-5s %-9s %-#{w}s %s", 'SEV', 'KIND', 'UNIT', 'DETAIL')
    findings.each do |f|
      puts format("%-5s %-9s %-#{w}s %s", f.severity.upcase, f.kind, f.unit[0, w], f.detail)
      puts format("%-16s %s", '', f.path.delete_prefix(root.chomp('/')))
    end
    counts = findings.group_by(&:severity).transform_values(&:size)
    puts "\n#{findings.size} findings: " + SEVERITY.keys.reverse.map { |s| "#{counts.fetch(s, 0)} #{s}" }.join(', ')
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { root: '/', json: false, fail_on: 'crit' }
  begin
    OptionParser.new do |o|
      o.banner = 'Usage: systemd_override_audit.rb [options]'
      o.on('--root DIR', 'Audit an alternate root (image/rootfs/fixture)') { |v| opts[:root] = v }
      o.on('--json', 'Emit JSON') { opts[:json] = true }
      o.on('--fail-on LEVEL', SystemdOverrideAudit::SEVERITY.keys, 'info|warn|crit (default crit)') { |v| opts[:fail_on] = v }
    end.parse!
  rescue OptionParser::ParseError => e
    warn e.message
    exit 2
  end

  findings = SystemdOverrideAudit::Auditor.new(root: opts[:root]).run
  if opts[:json]
    puts JSON.pretty_generate(findings.map(&:to_h))
  else
    SystemdOverrideAudit.print_table(findings, opts[:root])
  end
  limit = SystemdOverrideAudit::SEVERITY[opts[:fail_on]]
  exit(findings.any? { |f| SystemdOverrideAudit::SEVERITY[f.severity] >= limit } ? 1 : 0)
end
