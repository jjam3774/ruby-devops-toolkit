#!/usr/bin/env ruby
# frozen_string_literal: true
#
# cpu_governor_audit.rb - is this Linux box quietly running slower than you paid for?
#
# Reads the kernel's cpufreq and thermal_throttle sysfs files and reports:
#   * CPUs whose scaling governor isn't the one you expect (e.g. "powersave"
#     on a latency-sensitive database host),
#   * mixed governors across cores (half-applied tuning),
#   * frequency caps: scaling_max_freq below the hardware cpuinfo_max_freq,
#   * turbo/boost disabled,
#   * thermal throttling: core/package throttle counters that went UP since
#     the last run (needs a state file; first run just records a baseline).
#
# Exit codes (Nagios style): 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN.
#
# Usage:
#   ruby cpu_governor_audit.rb [--expect performance] [--json]
#        [--state /var/tmp/cpu_governor_audit.json] [--sysfs-root DIR]
#
# Stdlib only. Ruby 2.7+. No root needed (all files read are world-readable).

require 'json'
require 'optparse'
require 'time'

module CpuGovernorAudit
  OK = 0
  WARN = 1
  CRIT = 2
  UNKNOWN = 3
  LEVELS = { OK => 'OK', WARN => 'WARN', CRIT => 'CRIT', UNKNOWN => 'UNKNOWN' }.freeze

  # Read a sysfs file, stripping the trailing newline. nil if missing/unreadable.
  def self.read(path)
    File.read(path).strip
  rescue Errno::ENOENT, Errno::EACCES, Errno::EINVAL, Errno::ENODEV
    nil
  end

  def self.read_i(path)
    v = read(path)
    v && v =~ /\A\d+\z/ ? v.to_i : nil
  end

  # Collect one hash per logical CPU. root is "/" in production, a fixture dir in tests.
  def self.collect(root)
    cpu_dir = File.join(root, 'sys/devices/system/cpu')
    cpus = Dir.glob(File.join(cpu_dir, 'cpu[0-9]*')).sort_by { |p| p[/\d+\z/].to_i }
    cpus.map do |dir|
      f = File.join(dir, 'cpufreq')
      t = File.join(dir, 'thermal_throttle')
      {
        cpu: File.basename(dir),
        online: (read(File.join(dir, 'online')) || '1') == '1',  # cpu0 often has no "online" file
        driver: read(File.join(f, 'scaling_driver')),
        governor: read(File.join(f, 'scaling_governor')),
        epp: read(File.join(f, 'energy_performance_preference')),
        cur_khz: read_i(File.join(f, 'scaling_cur_freq')),
        max_khz: read_i(File.join(f, 'scaling_max_freq')),
        hw_max_khz: read_i(File.join(f, 'cpuinfo_max_freq')),
        core_throttles: read_i(File.join(t, 'core_throttle_count')),
        pkg_throttles: read_i(File.join(t, 'package_throttle_count'))
      }
    end
  end

  # Turbo/boost is exposed two different ways depending on the driver.
  def self.turbo_state(root)
    no_turbo = read(File.join(root, 'sys/devices/system/cpu/intel_pstate/no_turbo'))
    return(no_turbo == '1' ? :disabled : :enabled) if no_turbo

    boost = read(File.join(root, 'sys/devices/system/cpu/cpufreq/boost'))
    return(boost == '0' ? :disabled : :enabled) if boost

    :unknown
  end

  # Pure analysis: cpus + turbo + previous state -> findings. Easy to unit test.
  def self.analyze(cpus, turbo, prev, expect:)
    findings = []
    online = cpus.select { |c| c[:online] }
    with_freq = online.select { |c| c[:governor] }

    if with_freq.empty?
      findings << [UNKNOWN, 'no cpufreq data (VM without frequency scaling, or cpufreq driver not loaded)']
      return findings
    end

    # 1. Governor policy
    govs = with_freq.group_by { |c| c[:governor] }
    if govs.size > 1
      detail = govs.map { |g, cs| "#{g}=#{cs.size}" }.join(', ')
      findings << [WARN, "mixed governors across CPUs (#{detail})"]
    end
    if expect
      wrong = with_freq.reject { |c| c[:governor] == expect }
      unless wrong.empty?
        findings << [WARN, "#{wrong.size}/#{with_freq.size} CPUs not on '#{expect}' governor " \
                           "(#{wrong.map { |c| "#{c[:cpu]}:#{c[:governor]}" }.first(6).join(' ')}#{wrong.size > 6 ? ' ...' : ''})"]
      end
    end

    # 2. Frequency caps: someone (tuned profile, BIOS, thermald, a past incident) lowered the ceiling.
    capped = with_freq.select { |c| c[:max_khz] && c[:hw_max_khz] && c[:max_khz] < c[:hw_max_khz] }
    unless capped.empty?
      c = capped.first
      findings << [WARN, format('%d CPUs capped below hardware max (e.g. %s: %.2f GHz of %.2f GHz)',
                                capped.size, c[:cpu], c[:max_khz] / 1e6, c[:hw_max_khz] / 1e6)]
    end

    # 3. Turbo
    findings << [WARN, 'turbo/boost is disabled'] if turbo == :disabled

    # 4. Thermal throttling deltas since the last run
    if prev && prev['throttles']
      deltas = online.filter_map do |c|
        before = prev['throttles'][c[:cpu]]
        next unless before

        core = c[:core_throttles].to_i - before['core'].to_i
        pkg  = c[:pkg_throttles].to_i - before['pkg'].to_i
        # Counters reset on reboot; a negative delta means "new boot", not "negative throttling".
        next if core.negative? || pkg.negative?
        next if core.zero? && pkg.zero?

        [c[:cpu], core, pkg]
      end
      unless deltas.empty?
        # package_throttle_count is shared by every CPU in a socket, so summing it
        # per CPU would multiply it; report core events summed, package events as the max.
        core_total = deltas.sum { |_, core, _| core }
        pkg_max = deltas.map { |_, _, pkg| pkg }.max
        worst = deltas.max_by { |_, core, _| core }
        findings << [CRIT, "thermal throttling since last run on #{deltas.size} CPUs " \
                           "(core events +#{core_total}, package events +#{pkg_max}; worst #{worst[0]}: core +#{worst[1]})"]
      end
    end

    findings << [OK, "#{with_freq.size} CPUs on #{govs.keys.join('/')}, no caps, no new throttling"] if findings.empty?
    findings
  end

  def self.snapshot_state(cpus)
    {
      'saved_at' => Time.now.utc.iso8601,
      'throttles' => cpus.each_with_object({}) do |c, h|
        h[c[:cpu]] = { 'core' => c[:core_throttles], 'pkg' => c[:pkg_throttles] }
      end
    }
  end

  def self.load_state(path)
    return nil unless path && File.exist?(path)

    JSON.parse(File.read(path))
  rescue JSON::ParserError
    nil # a corrupt state file is treated as "first run", not a crash
  end

  def self.render(cpus, turbo, findings, status)
    out = ["CPU governor audit: #{LEVELS[status]}"]
    findings.each { |lvl, msg| out << "  [#{LEVELS[lvl]}] #{msg}" }
    out << ''
    out << format('  %-6s %-14s %-12s %-24s %9s %9s %9s %7s %7s',
                  'cpu', 'driver', 'governor', 'epp', 'cur MHz', 'max MHz', 'hw MHz', 'core_t', 'pkg_t')
    cpus.each do |c|
      mhz = ->(k) { k ? (k / 1000).to_s : '-' }
      out << format('  %-6s %-14s %-12s %-24s %9s %9s %9s %7s %7s',
                    c[:cpu] + (c[:online] ? '' : '*'), c[:driver] || '-', c[:governor] || '-', c[:epp] || '-',
                    mhz.call(c[:cur_khz]), mhz.call(c[:max_khz]), mhz.call(c[:hw_max_khz]),
                    c[:core_throttles] || '-', c[:pkg_throttles] || '-')
    end
    out << "  turbo/boost: #{turbo}"
    out.join("\n")
  end

  def self.main(argv)
    opts = { expect: 'performance', json: false, state: '/var/tmp/cpu_governor_audit.json', root: '/' }
    OptionParser.new do |o|
      o.banner = 'Usage: cpu_governor_audit.rb [options]'
      o.on('--expect GOV', 'Governor every CPU should use (default performance; "none" to skip)') { |v| opts[:expect] = v == 'none' ? nil : v }
      o.on('--state FILE', 'Throttle-counter state file') { |v| opts[:state] = v }
      o.on('--no-state', 'Do not read or write a state file') { opts[:state] = nil }
      o.on('--sysfs-root DIR', 'Read sys/ under DIR instead of / (for tests)') { |v| opts[:root] = v }
      o.on('--json', 'JSON output') { opts[:json] = true }
    end.parse!(argv)

    cpus = collect(opts[:root])
    if cpus.empty?
      puts 'CPU governor audit: UNKNOWN - no CPUs found under sys/devices/system/cpu'
      return UNKNOWN
    end
    turbo = turbo_state(opts[:root])
    prev = load_state(opts[:state])
    findings = analyze(cpus, turbo, prev, expect: opts[:expect])
    status = findings.map(&:first).max

    if opts[:state]
      begin
        File.write(opts[:state], JSON.pretty_generate(snapshot_state(cpus)))
      rescue SystemCallError => e
        findings << [WARN, "could not write state file #{opts[:state]}: #{e.message}"]
        status = [status, WARN].max
      end
    end

    if opts[:json]
      puts JSON.pretty_generate(status: LEVELS[status], turbo: turbo,
                                findings: findings.map { |l, m| { level: LEVELS[l], message: m } }, cpus: cpus)
    else
      puts render(cpus, turbo, findings, status)
    end
    status
  end
end

exit CpuGovernorAudit.main(ARGV) if $PROGRAM_NAME == __FILE__
