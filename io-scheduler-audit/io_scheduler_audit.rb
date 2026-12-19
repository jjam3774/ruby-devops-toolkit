#!/usr/bin/env ruby
# frozen_string_literal: true
#
# io_scheduler_audit.rb - audit Linux block-device I/O scheduler and read-ahead settings
#
# Every block device exposes its active I/O scheduler and read-ahead size under
# /sys/block/<dev>/queue/. Distros pick defaults by guesswork, cloud images get
# cloned from one template onto very different disks, and somebody's one-off
# `echo 8192 > read_ahead_kb` from a benchmark three years ago is still there.
# This script classifies each disk (NVMe, SSD, HDD, virtual), compares it to a
# simple policy, and prints findings plus ready-to-install udev rules that make
# the fix persistent across reboots.
#
# Usage:
#   ruby io_scheduler_audit.rb                       # audit, human-readable
#   ruby io_scheduler_audit.rb --json                # machine-readable
#   ruby io_scheduler_audit.rb --udev 60-io.rules    # also write udev rules for findings
#   ruby io_scheduler_audit.rb --policy policy.yml   # override the default policy
#
# Exit codes: 0 = all devices compliant, 1 = findings, 2 = usage/read error.
# Requires: Ruby 2.7+ (stdlib only), Linux with sysfs. Reading needs no root.

require 'optparse'
require 'json'
require 'yaml'

module IoSchedulerAudit
  # Default policy per device class. schedulers: acceptable choices, first one
  # is what we recommend. read_ahead_kb: acceptable [min, max] range.
  DEFAULT_POLICY = {
    'nvme'    => { 'schedulers' => %w[none mq-deadline],      'read_ahead_kb' => [64, 2048] },
    'ssd'     => { 'schedulers' => %w[mq-deadline none kyber], 'read_ahead_kb' => [64, 2048] },
    'hdd'     => { 'schedulers' => %w[mq-deadline bfq],        'read_ahead_kb' => [128, 8192] },
    'virtual' => { 'schedulers' => %w[none mq-deadline],      'read_ahead_kb' => [64, 2048] }
  }.freeze

  # Devices that are layers on top of other devices (or RAM) - their
  # scheduler is "none" by design and tuning happens on the members.
  SKIP_PATTERN = /\A(loop|ram|zram|dm-|md|sr|fd|nbd)/.freeze

  Device = Struct.new(:name, :klass, :scheduler, :available, :rotational,
                      :read_ahead_kb, :nr_requests, :model, keyword_init: true)

  Finding = Struct.new(:device, :setting, :current, :expected, :recommend, :severity, :message,
                       keyword_init: true)

  class SysfsReader
    def initialize(sys_root: '/sys')
      @block = File.join(sys_root, 'block')
    end

    def devices
      Dir.children(@block).sort.reject { |n| n.match?(SKIP_PATTERN) }.filter_map { |n| read(n) }
    end

    private

    def attr(dev, rel)
      File.read(File.join(@block, dev, rel)).strip
    rescue SystemCallError
      nil
    end

    # "none [mq-deadline] kyber" -> ["mq-deadline", ["none","mq-deadline","kyber"]]
    def parse_scheduler(raw)
      return [nil, []] if raw.nil? || raw.empty?

      tokens = raw.split
      active = tokens.find { |t| t.start_with?('[') }&.delete('[]')
      [active, tokens.map { |t| t.delete('[]') }]
    end

    def read(name)
      raw = attr(name, 'queue/scheduler')
      return nil if raw.nil? # not a request-queue device

      active, avail = parse_scheduler(raw)
      rot = attr(name, 'queue/rotational') == '1'
      Device.new(name: name, klass: classify(name, rot), scheduler: active, available: avail,
                 rotational: rot, read_ahead_kb: attr(name, 'queue/read_ahead_kb')&.to_i,
                 nr_requests: attr(name, 'queue/nr_requests')&.to_i,
                 model: attr(name, 'device/model') || '-')
    end

    # Virtio/Xen disks often claim rotational=1 regardless of what backs them,
    # so classify by name first and only trust the flag for real hardware.
    def classify(name, rotational)
      return 'nvme' if name.start_with?('nvme')
      return 'virtual' if name.match?(/\A(vd|xvd)/)

      rotational ? 'hdd' : 'ssd'
    end
  end

  class Auditor
    def initialize(policy)
      @policy = policy
    end

    def audit(dev)
      rule = @policy.fetch(dev.klass)
      findings = []
      wanted = rule['schedulers']
      unless wanted.include?(dev.scheduler)
        pick = wanted.find { |s| dev.available.include?(s) }
        findings << Finding.new(
          device: dev.name, setting: 'scheduler', current: dev.scheduler.to_s,
          expected: wanted.join('|'), recommend: pick,
          severity: pick ? 'WARN' : 'CRIT',
          message: pick ? "#{dev.klass} disk running #{dev.scheduler}; prefer #{pick}" :
                          "none of #{wanted.join('/')} available (kernel module missing?)"
        )
      end
      lo, hi = rule['read_ahead_kb']
      ra = dev.read_ahead_kb
      if ra && (ra < lo || ra > hi)
        target = ra < lo ? lo : hi
        findings << Finding.new(
          device: dev.name, setting: 'read_ahead_kb', current: ra.to_s,
          expected: "#{lo}-#{hi}", recommend: target.to_s, severity: 'WARN',
          message: ra > hi ? 'large read-ahead wastes page cache and I/O on random-read workloads' :
                             'tiny read-ahead hurts sequential throughput'
        )
      end
      findings
    end
  end

  # udev rules so fixes survive reboot. KERNEL== matches the device name;
  # ATTR{queue/...} writes the sysfs attribute when the device appears.
  def self.udev_rules(findings)
    lines = ['# Generated by io_scheduler_audit.rb - review before installing to /etc/udev/rules.d/',
             '# Apply now: sudo udevadm control --reload && sudo udevadm trigger --subsystem-match=block']
    findings.select(&:recommend).group_by(&:device).each do |dev, fs|
      attrs = fs.map { |f| %(ATTR{queue/#{f.setting}}="#{f.recommend}") }.join(', ')
      lines << %(ACTION=="add|change", KERNEL=="#{dev}", #{attrs})
    end
    lines.join("\n") + "\n"
  end

  def self.load_policy(path)
    return DEFAULT_POLICY unless path

    custom = YAML.safe_load(File.read(path))
    DEFAULT_POLICY.merge(custom) { |_k, base, over| base.merge(over) }
  end

  def self.run(argv)
    opts = { sys_root: '/sys', json: false, udev: nil, policy: nil }
    OptionParser.new do |o|
      o.banner = 'Usage: io_scheduler_audit.rb [options]'
      o.on('--json', 'Emit JSON') { opts[:json] = true }
      o.on('--udev FILE', 'Write udev rules for findings to FILE') { |v| opts[:udev] = v }
      o.on('--policy FILE', 'YAML policy overriding defaults per class') { |v| opts[:policy] = v }
      o.on('--sys-root DIR', 'Alternate /sys (for testing)') { |v| opts[:sys_root] = v }
    end.parse!(argv)

    devices = SysfsReader.new(sys_root: opts[:sys_root]).devices
    auditor = Auditor.new(load_policy(opts[:policy]))
    findings = devices.flat_map { |d| auditor.audit(d) }

    if opts[:json]
      puts JSON.pretty_generate(devices: devices.map(&:to_h), findings: findings.map(&:to_h))
    else
      puts format('%-9s %-8s %-13s %-27s %6s %6s', 'DEVICE', 'CLASS', 'SCHEDULER', 'AVAILABLE', 'RA_KB', 'NR_REQ')
      devices.each do |d|
        puts format('%-9s %-8s %-13s %-27s %6s %6s', d.name, d.klass, d.scheduler || '-',
                    d.available.join(' '), d.read_ahead_kb || '-', d.nr_requests || '-')
      end
      puts
      if findings.empty?
        puts 'All devices match policy.'
      else
        findings.each do |f|
          puts format('[%-4s] %-8s %-14s %s -> %s  (%s)', f.severity, f.device, f.setting,
                      f.current, f.recommend || '?', f.message)
        end
      end
      puts "\n#{devices.size} device(s) audited, #{findings.size} finding(s)."
    end

    if opts[:udev] && !findings.empty?
      File.write(opts[:udev], udev_rules(findings))
      warn "udev rules written to #{opts[:udev]}"
    end
    findings.empty? ? 0 : 1
  rescue OptionParser::ParseError, Errno::ENOENT, Psych::SyntaxError, KeyError => e
    warn "error: #{e.message}"
    2
  end
end

exit IoSchedulerAudit.run(ARGV) if $PROGRAM_NAME == __FILE__
