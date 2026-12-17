#!/usr/bin/env ruby
# frozen_string_literal: true
#
# pid_exhaustion_monitor.rb - warn before a Linux box (or a container) runs
# out of PIDs and every fork() starts failing with EAGAIN.
#
# Linux has several independent ceilings on how many tasks (processes AND
# threads) can exist. Hitting any one of them produces the same symptom:
# "fork: retry: Resource temporarily unavailable" / "can't create thread".
# This script measures how close you are to each of them:
#
#   1. kernel.pid_max            /proc/sys/kernel/pid_max      (PID number space)
#   2. kernel.threads-max        /proc/sys/kernel/threads-max  (global task cap)
#   3. cgroup pids controller    pids.current / pids.max       (per container/service)
#   4. RLIMIT_NPROC per user     ulimit -u, approximated from this process's limit
#
# It also lists the processes holding the most threads and the users owning
# the most tasks, because "who is eating PIDs" is the next question anyone asks.
#
# Exit codes: 0 = OK, 1 = WARN, 2 = CRIT, 3 = usage/read error.
#
# Usage:
#   ruby pid_exhaustion_monitor.rb
#   ruby pid_exhaustion_monitor.rb --warn 70 --crit 90 --top 5
#   ruby pid_exhaustion_monitor.rb --json
#   ruby pid_exhaustion_monitor.rb --proc-root fixtures/proc --cgroup-root fixtures/cgroup
#
# Stdlib only (etc, json, optparse). Linux only. Tested on Ruby 3.3.

require 'optparse'
require 'json'
require 'etc'

module PidExhaustion
  module_function

  def read_int(path)
    Integer(File.read(path).strip)
  rescue SystemCallError, ArgumentError
    nil
  end

  # Walk /proc/<pid>/status once and collect what we need per process.
  # Every field can vanish between readdir and read (processes exit), so each
  # read is wrapped and a missing process is simply skipped.
  def scan_tasks(proc_root)
    Dir.children(proc_root).grep(/\A\d+\z/).filter_map do |pid|
      status = File.read(File.join(proc_root, pid, 'status'))
      fields = status.lines.to_h { |l| k, v = l.split(':', 2); [k, v.to_s.strip] }
      {
        pid: pid.to_i,
        name: fields['Name'],
        uid: fields['Uid'].to_s.split.first.to_i,
        threads: fields['Threads'].to_i.clamp(1, Float::INFINITY).to_i
      }
    rescue SystemCallError
      nil
    end
  end

  def username(uid)
    Etc.getpwuid(uid).name
  rescue ArgumentError
    uid.to_s
  end

  # Find every pids.max under the given cgroup roots. Works for cgroup v2
  # (/sys/fs/cgroup/**/pids.max) and the v1 pids hierarchy
  # (/sys/fs/cgroup/pids/**/pids.max). "max" means unlimited and is skipped.
  def cgroup_limits(roots, max_depth: 6)
    seen = {}
    roots.flat_map do |root|
      next [] unless File.directory?(root)

      walk(root, max_depth).filter_map do |dir|
        # /sys/fs/cgroup and /sys/fs/cgroup/pids overlap on v1 hosts; count each dir once.
        next if seen[File.realpath(dir)]

        seen[File.realpath(dir)] = true
        limit_raw = File.read(File.join(dir, 'pids.max')).strip
        next if limit_raw == 'max'

        current = read_int(File.join(dir, 'pids.current')) || 0
        events = File.read(File.join(dir, 'pids.events')).scan(/max (\d+)/).flatten.first.to_i rescue 0
        { cgroup: dir.delete_prefix(root).then { |p| p.empty? ? '/' : p },
          root: root, current: current, max: Integer(limit_raw), denied_forks: events }
      rescue SystemCallError, ArgumentError
        nil
      end
    end
  end

  def walk(dir, depth)
    found = File.exist?(File.join(dir, 'pids.max')) ? [dir] : []
    return found if depth.zero?

    Dir.children(dir).each do |child|
      path = File.join(dir, child)
      next if File.symlink?(path) || !File.directory?(path)

      found.concat(walk(path, depth - 1))
    end
    found
  rescue SystemCallError
    found
  end

  def level(pct, warn, crit)
    return 'CRIT' if pct >= crit
    return 'WARN' if pct >= warn

    'OK'
  end

  def analyze(proc_root:, cgroup_roots:, warn:, crit:, top:, nproc_limit:)
    tasks = scan_tasks(proc_root)
    total_threads = tasks.sum { |t| t[:threads] }
    pid_max = read_int(File.join(proc_root, 'sys/kernel/pid_max'))
    threads_max = read_int(File.join(proc_root, 'sys/kernel/threads-max'))
    raise ArgumentError, "cannot read #{proc_root}/sys/kernel/pid_max" unless pid_max

    checks = []
    checks << { name: 'kernel.pid_max', used: total_threads, limit: pid_max }
    checks << { name: 'kernel.threads-max', used: total_threads, limit: threads_max } if threads_max

    by_user = tasks.group_by { |t| t[:uid] }
                   .map { |uid, ts| { user: username(uid), uid: uid, processes: ts.size, tasks: ts.sum { |t| t[:threads] } } }
                   .sort_by { |u| -u[:tasks] }
    # RLIMIT_NPROC counts tasks per real UID. We can only see *our* limit, so
    # it is applied to every non-root user as an approximation (root ignores it).
    if nproc_limit
      by_user.reject { |u| u[:uid].zero? }.first(3).each do |u|
        checks << { name: "RLIMIT_NPROC (#{u[:user]})", used: u[:tasks], limit: nproc_limit }
      end
    end

    cgroup_limits(cgroup_roots).each do |cg|
      checks << { name: "cgroup #{cg[:cgroup]}", used: cg[:current], limit: cg[:max],
                  denied_forks: cg[:denied_forks] }
    end

    checks.each do |c|
      c[:pct] = c[:limit].to_i.positive? ? (c[:used] * 100.0 / c[:limit]).round(1) : 0.0
      c[:level] = level(c[:pct], warn, crit)
      # pids.events "max N" counts forks the cgroup already refused. Any
      # non-zero value means users have *already* seen failures.
      c[:level] = 'CRIT' if c[:denied_forks].to_i.positive?
      c[:headroom] = c[:limit] - c[:used]
    end
    checks.sort_by! { |c| -c[:pct] }

    order = %w[OK WARN CRIT]
    worst = checks.map { |c| c[:level] }.max_by { |l| order.index(l) } || 'OK'
    {
      processes: tasks.size,
      tasks: total_threads,
      checks: checks,
      top_threads: tasks.sort_by { |t| -t[:threads] }.first(top),
      top_users: by_user.first(top),
      status: worst
    }
  end

  def render_text(rep)
    out = []
    out << "PID exhaustion check: #{rep[:processes]} processes, #{rep[:tasks]} tasks (threads) - status #{rep[:status]}"
    out << ''
    out << format('%-5s %-44s %9s %10s %7s %10s', 'LEVEL', 'limit', 'used', 'max', 'used%', 'headroom')
    rep[:checks].each do |c|
      note = c[:denied_forks].to_i.positive? ? "  (#{c[:denied_forks]} forks already refused)" : ''
      out << format('%-5s %-44s %9d %10d %6.1f%% %10d%s',
                    c[:level], c[:name][0, 44], c[:used], c[:limit], c[:pct], c[:headroom], note)
    end
    out << ''
    out << 'Most threads per process:'
    rep[:top_threads].each { |t| out << format('  %7d  %-20s %6d threads', t[:pid], t[:name], t[:threads]) }
    out << ''
    out << 'Most tasks per user:'
    rep[:top_users].each { |u| out << format('  %-16s %6d processes %7d tasks', u[:user], u[:processes], u[:tasks]) }
    out.join("\n")
  end
end

# ---------------------------------------------------------------- CLI ----
if $PROGRAM_NAME == __FILE__
  opts = { warn: 75.0, crit: 90.0, top: 5, json: false, proc_root: '/proc',
           cgroup_roots: ['/sys/fs/cgroup', '/sys/fs/cgroup/pids'] }
  OptionParser.new do |o|
    o.banner = 'Usage: pid_exhaustion_monitor.rb [options]'
    o.on('-w', '--warn PCT', Float, 'Warn at PCT% of any limit (default 75)') { |v| opts[:warn] = v }
    o.on('-c', '--crit PCT', Float, 'Critical at PCT% of any limit (default 90)') { |v| opts[:crit] = v }
    o.on('-t', '--top N', Integer, 'Rows in the top-N tables (default 5)') { |v| opts[:top] = v }
    o.on('--proc-root DIR', 'Alternate procfs root') { |v| opts[:proc_root] = v }
    custom_roots = []
    o.on('--cgroup-root DIR', 'cgroup root(s) to scan (repeatable)') do |v|
      custom_roots << v
      opts[:cgroup_roots] = custom_roots
    end
    o.on('-j', '--json', 'Emit JSON') { opts[:json] = true }
  end.parse!

  nproc = Process.getrlimit(Process::RLIMIT_NPROC).first
  nproc = nil if nproc == Process::RLIM_INFINITY

  begin
    rep = PidExhaustion.analyze(proc_root: opts[:proc_root], cgroup_roots: opts[:cgroup_roots].uniq,
                                warn: opts[:warn], crit: opts[:crit], top: opts[:top], nproc_limit: nproc)
  rescue SystemCallError, ArgumentError => e
    warn "error: #{e.message}"
    exit 3
  end
  puts opts[:json] ? JSON.pretty_generate(rep) : PidExhaustion.render_text(rep)
  exit({ 'OK' => 0, 'WARN' => 1, 'CRIT' => 2 }.fetch(rep[:status]))
end
