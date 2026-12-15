#!/usr/bin/env ruby
# frozen_string_literal: true
#
# linux_caps_audit.rb -- Linux capabilities auditor (files + running processes)
#
# SUID root is the famous way to hand a program root powers. File
# capabilities are the quiet way: `setcap cap_sys_admin+ep /some/bin` gives
# that binary most of root without a single "s" bit showing up in `ls -l`
# or in a classic SUID sweep. This script finds both halves:
#
#   1. FILES     -- runs `getcap -r` over the paths you give it, parses both
#                   the old ("path = cap_x+ep") and new ("path cap_x=ep")
#                   output formats, and rates each capability.
#   2. PROCESSES -- reads /proc/<pid>/status (CapEff, CapPrm, CapAmb,
#                   NoNewPrivs, Uid), decodes the hex bitmasks into names,
#                   and flags NON-root processes that hold dangerous caps.
#
# Findings are rated HIGH (root-equivalent: sys_admin, sys_module, setuid,
# dac_override, ...) or MEDIUM (powerful but bounded: net_raw, net_admin,
# sys_nice, ...). An allowlist suppresses the usual suspects (ping, mtr),
# and --baseline/--save-baseline turn the file scan into drift detection.
#
# Usage:
#   sudo ruby linux_caps_audit.rb                       # files under / + processes
#   sudo ruby linux_caps_audit.rb /usr /opt /srv        # limit the file scan
#   ruby linux_caps_audit.rb --no-procs /opt            # files only
#   ruby linux_caps_audit.rb --save-baseline caps.base  # record known-good state
#   ruby linux_caps_audit.rb --baseline caps.base       # report added/changed/removed
#   ruby linux_caps_audit.rb --json
#
# Exit codes: 0 clean, 1 MEDIUM only, 2 any HIGH or baseline drift, 3 getcap missing.
# Pure stdlib + the `getcap` binary (libcap2-bin on Debian/Ubuntu, libcap on RHEL).

require 'optparse'
require 'json'
require 'open3'

module CapsAudit
  # Kernel capability numbers -> names (include/uapi/linux/capability.h).
  CAP_NAMES = %w[
    chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap
    linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock
    ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin
    sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease
    audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm
    block_suspend audit_read perfmon bpf checkpoint_restore
  ].map { |n| "cap_#{n}" }.freeze

  # Any one of these is a short hop to full root.
  HIGH = %w[cap_sys_admin cap_sys_module cap_sys_rawio cap_sys_ptrace cap_dac_override
            cap_dac_read_search cap_setuid cap_setgid cap_setfcap cap_setpcap cap_fowner
            cap_chown cap_bpf cap_sys_boot cap_mac_admin cap_mac_override].freeze
  # Powerful, but scoped to one subsystem.
  MEDIUM = %w[cap_net_admin cap_net_raw cap_sys_nice cap_sys_resource cap_sys_time
              cap_perfmon cap_audit_control cap_kill cap_ipc_lock cap_syslog
              cap_sys_chroot cap_mknod cap_linux_immutable cap_checkpoint_restore].freeze

  # Expected file caps on common distros: path suffix => allowed caps.
  DEFAULT_ALLOW = {
    '/ping' => %w[cap_net_raw], '/ping6' => %w[cap_net_raw], '/arping' => %w[cap_net_raw],
    '/mtr-packet' => %w[cap_net_raw], '/clockdiff' => %w[cap_net_raw],
    '/gst-ptp-helper' => %w[cap_net_bind_service cap_net_admin cap_sys_nice],
    '/newuidmap' => %w[cap_setuid], '/newgidmap' => %w[cap_setgid],
    '/dumpcap' => %w[cap_net_admin cap_net_raw]
  }.freeze

  Finding = Struct.new(:kind, :subject, :caps, :severity, :note) do
    def to_h = super.transform_keys(&:to_s)
  end

  # ---- file capabilities ------------------------------------------------

  # Parse one getcap line in either format. Returns [path, caps_text] or nil.
  #   old libcap (< 2.40):  /usr/bin/ping = cap_net_raw+ep
  #   new libcap (>= 2.40): /usr/bin/ping cap_net_raw=ep
  def self.split_getcap_line(line)
    line = line.chomp
    return nil if line.strip.empty?
    return line.split(' = ', 2) if line.include?(' = ')

    m = line.match(/\A(.*?) ((?:cap_|=).*)\z/)
    m ? [m[1], m[2]] : nil
  end

  # "cap_a,cap_b=ep cap_c+i" -> ["cap_a","cap_b"] (only caps with e or p set).
  # A bare "=ep" means ALL capabilities -- the worst case.
  def self.parse_caps_text(text)
    caps = []
    text.split(/\s+/).each do |clause|
      clause.scan(/([a-z_,]*)([=+-])([eip]*)/) do |names, op, flags|
        list = names.empty? ? CAP_NAMES : names.split(',')
        if op == '-'
          caps -= list
        elsif flags.match?(/[ep]/)
          caps |= list
        end
      end
    end
    caps
  end

  def self.scan_files(paths, runner: ->(args) { Open3.capture3('getcap', '-r', *args) })
    out, _err, _st = runner.call(paths) # getcap prints permission errors on stderr; keep going
    out.each_line.filter_map do |line|
      path, text = split_getcap_line(line)
      next unless path

      [path, parse_caps_text(text).sort]
    end
  end

  def self.rate(caps)
    return :HIGH if caps.any? { |c| HIGH.include?(c) }
    return :MEDIUM if caps.any? { |c| MEDIUM.include?(c) }

    :LOW
  end

  def self.allowed?(path, caps, allow)
    allow.any? { |suffix, ok| path.end_with?(suffix) && (caps - ok).empty? }
  end

  def self.file_findings(entries, allow: DEFAULT_ALLOW)
    entries.filter_map do |path, caps|
      next if allowed?(path, caps, allow)

      sev = rate(caps)
      note = caps.size == CAP_NAMES.size ? 'ALL capabilities (=ep): effectively root' : nil
      Finding.new('file', path, caps, sev, note)
    end
  end

  # ---- baseline drift -----------------------------------------------------

  def self.load_baseline(file)
    File.readlines(file, chomp: true).reject { |l| l.empty? || l.start_with?('#') }.to_h do |l|
      path, caps = l.split("\t", 2)
      [path, (caps || '').split(',').sort]
    end
  end

  def self.save_baseline(file, entries)
    File.write(file, "# linux_caps_audit baseline: path<TAB>caps\n" +
                     entries.map { |p, c| "#{p}\t#{c.join(',')}\n" }.join)
  end

  def self.drift(baseline, entries)
    now = entries.to_h
    found = []
    now.each do |path, caps|
      if !baseline.key?(path)
        found << Finding.new('drift', path, caps, :HIGH, 'NEW capability not in baseline')
      elsif baseline[path] != caps
        found << Finding.new('drift', path, caps, :HIGH, "CHANGED (was #{baseline[path].join(',')})")
      end
    end
    (baseline.keys - now.keys).each do |path|
      found << Finding.new('drift', path, baseline[path], :MEDIUM, 'REMOVED since baseline')
    end
    found
  end

  # ---- process capabilities ----------------------------------------------

  def self.decode_mask(hex)
    bits = hex.to_i(16)
    CAP_NAMES.each_index.select { |i| bits[i] == 1 }.map { |i| CAP_NAMES[i] }
  end

  def self.parse_status(text)
    f = text.each_line.to_h { |l| k, v = l.split(':', 2); [k, v.to_s.strip] }
    {
      'name' => f['Name'], 'uid' => f['Uid'].to_s.split.first.to_i,
      'eff' => decode_mask(f['CapEff'].to_s), 'amb' => decode_mask(f['CapAmb'].to_s),
      'nnp' => f['NoNewPrivs'] == '1'
    }
  end

  # Root holding caps is normal. A NON-root process holding caps is the
  # interesting case: it was granted them on purpose (systemd
  # AmbientCapabilities=, a file cap, a container runtime) -- or by mistake.
  def self.proc_findings(proc_root = '/proc')
    Dir.glob(File.join(proc_root, '[0-9]*', 'status')).filter_map do |status|
      pid = File.basename(File.dirname(status))
      st = parse_status(File.read(status)) rescue next # process exited mid-scan
      next if st['uid'].zero? || st['eff'].empty?

      sev = rate(st['eff'])
      note = "uid=#{st['uid']}"
      note += ' ambient=' + st['amb'].join(',') unless st['amb'].empty?
      note += ' no_new_privs=0' unless st['nnp']
      Finding.new('process', "#{pid}/#{st['name']}", st['eff'], sev, note)
    end
  end
end

if $PROGRAM_NAME == __FILE__
  opts = { procs: true, json: false, baseline: nil, save: nil, proc_root: '/proc' }
  OptionParser.new do |o|
    o.banner = 'Usage: linux_caps_audit.rb [options] [PATH...]'
    o.on('--no-procs', 'Skip the running-process scan') { opts[:procs] = false }
    o.on('--baseline FILE', 'Compare file caps against FILE') { |v| opts[:baseline] = v }
    o.on('--save-baseline FILE', 'Write current file caps to FILE and exit') { |v| opts[:save] = v }
    o.on('--proc-root DIR', 'Alternate /proc (testing)') { |v| opts[:proc_root] = v }
    o.on('--json', 'JSON output') { opts[:json] = true }
  end.parse!
  paths = ARGV.empty? ? ['/'] : ARGV

  begin
    # Pruning /proc and /sys keeps a full-root scan fast and quiet.
    targets = paths == ['/'] ? Dir.children('/').reject { |d| %w[proc sys dev run].include?(d) }.map { |d| "/#{d}" } : paths
    entries = CapsAudit.scan_files(targets)
  rescue Errno::ENOENT
    warn 'linux_caps_audit: `getcap` not found (install libcap2-bin / libcap)'
    exit 3
  end

  if opts[:save]
    CapsAudit.save_baseline(opts[:save], entries)
    puts "saved #{entries.size} file capability entries to #{opts[:save]}"
    exit 0
  end

  findings = CapsAudit.file_findings(entries)
  findings += CapsAudit.drift(CapsAudit.load_baseline(opts[:baseline]), entries) if opts[:baseline]
  findings += CapsAudit.proc_findings(opts[:proc_root]) if opts[:procs]
  order = { HIGH: 0, MEDIUM: 1, LOW: 2 }
  findings.sort_by! { |f| [order[f.severity], f.kind, f.subject] }

  if opts[:json]
    puts JSON.pretty_generate('files_with_caps' => entries.size, 'findings' => findings.map(&:to_h))
  else
    puts "linux_caps_audit: #{entries.size} file(s) carry capabilities, #{findings.size} finding(s)"
    findings.each do |f|
      puts format('  %-6s %-7s %s', f.severity, f.kind, f.subject)
      puts "         caps: #{f.caps.size > 6 ? "#{f.caps.first(6).join(',')} (+#{f.caps.size - 6} more)" : f.caps.join(',')}"
      puts "         note: #{f.note}" if f.note
    end
    puts '  (nothing to report)' if findings.empty?
  end
  exit 2 if findings.any? { |f| f.severity == :HIGH }
  exit 1 if findings.any? { |f| f.severity == :MEDIUM }
  exit 0
end
