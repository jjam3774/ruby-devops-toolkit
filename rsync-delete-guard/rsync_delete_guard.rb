#!/usr/bin/env ruby
# frozen_string_literal: true
#
# rsync_delete_guard.rb - run `rsync --delete` safely.
#
# Problem: `rsync -a --delete SRC/ DST/` mirrors SRC into DST, including
# deletions. If SRC is suddenly empty (an NFS mount that didn't come up, a
# typo'd path, a wiped volume), rsync faithfully deletes your entire mirror or
# backup. rsync's own --max-delete=N only stops *after* N files are gone and
# leaves DST half-pruned (exit code 25).
#
# This wrapper:
#   1. takes an exclusive lock so two runs never overlap (cron pile-ups),
#   2. sanity-checks the source (exists, non-empty, optionally a mountpoint),
#   3. does a --dry-run with --itemize-changes --stats and parses the plan,
#   4. aborts BEFORE touching anything if deletions exceed a count or percent,
#   5. otherwise runs the real sync and writes a JSON summary.
#
# Exit codes: 0 synced (or plan-only OK), 1 guard tripped (nothing changed),
#             2 rsync/source error, 3 another run holds the lock.
#
# Usage:
#   ruby rsync_delete_guard.rb SRC/ DST/ [--max-delete-count 50]
#        [--max-delete-percent 10] [--require-mount] [--plan-only]
#        [--exclude PATTERN]... [--json] [--summary FILE] [--lock FILE]
#
# Stdlib only. Ruby 2.7+. Needs rsync 3.1+ on PATH.

require 'open3'
require 'optparse'
require 'json'
require 'time'

module RsyncDeleteGuard
  EXIT_OK      = 0
  EXIT_GUARD   = 1
  EXIT_ERROR   = 2
  EXIT_LOCKED  = 3

  # One parsed line of `rsync --itemize-changes` output.
  Change = Struct.new(:action, :type, :path, keyword_init: true)

  # Parse itemized output into Change records.
  #
  # Formats we care about (see `man rsync`, --itemize-changes):
  #   "*deleting   old/file.log"   -> a deletion (file OR directory)
  #   ">f+++++++++ new.txt"        -> new file sent
  #   ">f.st...... changed.txt"    -> existing file updated
  #   "cd+++++++++ newdir/"        -> new directory created
  #   ".d..t...... dir/"           -> attribute-only change (ignored)
  def self.parse_itemized(text)
    changes = []
    text.each_line do |raw|
      line = raw.chomp
      next if line.empty?

      if line.start_with?('*deleting')
        path = line.sub(/\A\*deleting\s+/, '')
        changes << Change.new(action: :delete, type: path.end_with?('/') ? :dir : :file, path: path)
      elsif line =~ /\A([<>ch.])([fdLDS])([.+cstpoguax ]{9,10})\s(.+)\z/
        update, ftype, flags, path = Regexp.last_match.captures
        type = { 'f' => :file, 'd' => :dir, 'L' => :symlink }.fetch(ftype, :other)
        action =
          if flags.start_with?('+')        then :create
          elsif update == '.'              then :attr   # metadata only
          else                                  :update
          end
        changes << Change.new(action: action, type: type, path: path)
      end
      # Anything else (stats block, blank lines, "sending incremental file list") is skipped.
    end
    changes
  end

  # Parse the `--stats` block. Numbers can contain commas ("1,234").
  def self.parse_stats(text)
    num = ->(label) do
      m = text.match(/^#{Regexp.escape(label)}:\s*([\d,]+)/)
      m ? m[1].delete(',').to_i : nil
    end
    {
      files_total:        num.call('Number of files'),
      files_created:      num.call('Number of created files'),
      files_deleted:      num.call('Number of deleted files'),
      files_transferred:  num.call('Number of regular files transferred'),
      bytes_total:        num.call('Total file size'),
      bytes_transferred:  num.call('Total transferred file size')
    }
  end

  # Count regular files already at the destination; the denominator for "percent deleted".
  def self.count_dest_files(dst)
    return 0 unless File.directory?(dst)

    Dir.glob(File.join(dst, '**', '*'), File::FNM_DOTMATCH).count { |p| File.file?(p) }
  end

  # Decide whether the dry-run plan is safe to execute. Pure function: easy to test.
  def self.evaluate(plan_changes, dest_file_count, max_count:, max_percent:)
    deletes = plan_changes.select { |c| c.action == :delete }
    file_deletes = deletes.count { |c| c.type == :file }
    pct = dest_file_count.zero? ? 0.0 : (file_deletes * 100.0 / dest_file_count).round(1)

    reasons = []
    reasons << "#{deletes.size} deletions exceed --max-delete-count #{max_count}" if max_count && deletes.size > max_count
    reasons << "#{pct}% of destination files would be deleted (limit #{max_percent}%)" if max_percent && pct > max_percent
    {
      deletes: deletes.size,
      file_deletes: file_deletes,
      creates: plan_changes.count { |c| c.action == :create },
      updates: plan_changes.count { |c| c.action == :update },
      dest_files: dest_file_count,
      delete_percent: pct,
      sample_deletes: deletes.first(10).map(&:path),
      ok: reasons.empty?,
      reasons: reasons
    }
  end

  # Source sanity checks that catch the classic "empty source" disaster before rsync runs.
  def self.check_source(src, require_mount: false)
    path = src.sub(%r{/+\z}, '')
    path = '/' if path.empty?
    return "source #{src} does not exist or is not a directory" unless File.directory?(path)
    return "source #{src} is empty - refusing to mirror an empty tree with --delete" if Dir.empty?(path)
    if require_mount && !mountpoint?(path)
      return "source #{src} is not a mountpoint (--require-mount) - is the share mounted?"
    end

    nil
  end

  # A directory is a mountpoint if it's on a different device than its parent (or is /).
  def self.mountpoint?(path)
    real = File.realpath(path)
    return true if real == '/'

    File.stat(real).dev != File.stat(File.dirname(real)).dev
  end

  def self.rsync_args(src, dst, excludes:, dry_run:)
    args = ['rsync', '-a', '--delete', '--itemize-changes', '--stats']
    args << '--dry-run' if dry_run
    excludes.each { |e| args << "--exclude=#{e}" }
    args + [src, dst]
  end

  # Runner is injectable so tests can fake rsync. Must return [stdout, stderr, status].
  DEFAULT_RUNNER = ->(argv) { Open3.capture3(*argv) }

  def self.run(opts, runner: DEFAULT_RUNNER, out: $stdout)
    summary = { started_at: Time.now.utc.iso8601, src: opts[:src], dst: opts[:dst] }

    File.open(opts[:lock], File::RDWR | File::CREAT, 0o644) do |lock|
      # LOCK_NB: fail immediately instead of queueing behind a stuck run.
      unless lock.flock(File::LOCK_EX | File::LOCK_NB)
        return finish(summary.merge(result: 'locked', message: "another run holds #{opts[:lock]}"), EXIT_LOCKED, opts, out)
      end

      if (err = check_source(opts[:src], require_mount: opts[:require_mount]))
        return finish(summary.merge(result: 'source_error', message: err), EXIT_ERROR, opts, out)
      end

      # --- Phase 1: dry run -------------------------------------------------
      stdout, stderr, status = runner.call(rsync_args(opts[:src], opts[:dst], excludes: opts[:excludes], dry_run: true))
      unless status.success?
        return finish(summary.merge(result: 'rsync_error', phase: 'dry_run', exit: status.exitstatus,
                                    message: stderr.strip.lines.last.to_s.strip), EXIT_ERROR, opts, out)
      end

      plan = evaluate(parse_itemized(stdout), count_dest_files(opts[:dst]),
                      max_count: opts[:max_count], max_percent: opts[:max_percent])
      summary[:plan] = plan

      unless plan[:ok]
        return finish(summary.merge(result: 'guard_tripped', message: plan[:reasons].join('; ')), EXIT_GUARD, opts, out)
      end
      return finish(summary.merge(result: 'plan_ok'), EXIT_OK, opts, out) if opts[:plan_only]

      # --- Phase 2: the real sync --------------------------------------------
      stdout, stderr, status = runner.call(rsync_args(opts[:src], opts[:dst], excludes: opts[:excludes], dry_run: false))
      unless status.success?
        return finish(summary.merge(result: 'rsync_error', phase: 'sync', exit: status.exitstatus,
                                    message: stderr.strip.lines.last.to_s.strip), EXIT_ERROR, opts, out)
      end
      summary[:stats] = parse_stats(stdout)
      finish(summary.merge(result: 'synced'), EXIT_OK, opts, out)
    end
  end

  def self.finish(summary, code, opts, out)
    summary[:finished_at] = Time.now.utc.iso8601
    summary[:exit_code] = code
    File.write(opts[:summary], JSON.pretty_generate(summary) + "\n") if opts[:summary]
    out.puts(opts[:json] ? JSON.pretty_generate(summary) : render(summary))
    code
  end

  def self.render(s)
    tag = { 'synced' => 'OK', 'plan_ok' => 'OK', 'guard_tripped' => 'ABORT',
            'locked' => 'SKIP', 'source_error' => 'ERROR', 'rsync_error' => 'ERROR' }.fetch(s[:result], '?')
    lines = ["[#{tag}] rsync #{s[:src]} -> #{s[:dst]}  (#{s[:result]})"]
    if (p = s[:plan])
      lines << format('  plan: %d create, %d update, %d delete (%d files = %.1f%% of %d at destination)',
                      p[:creates], p[:updates], p[:deletes], p[:file_deletes], p[:delete_percent], p[:dest_files])
      unless p[:sample_deletes].empty?
        lines << '  first deletions:'
        p[:sample_deletes].each { |d| lines << "    - #{d}" }
      end
    end
    if (st = s[:stats])
      lines << format('  synced: %d files transferred, %d bytes sent, %d deleted',
                      st[:files_transferred].to_i, st[:bytes_transferred].to_i, st[:files_deleted].to_i)
    end
    lines << "  reason: #{s[:message]}" if s[:message]
    lines.join("\n")
  end

  def self.parse_options(argv)
    opts = { max_count: 100, max_percent: 10.0, excludes: [], require_mount: false,
             plan_only: false, json: false, summary: nil, lock: '/tmp/rsync_delete_guard.lock' }
    parser = OptionParser.new do |o|
      o.banner = 'Usage: rsync_delete_guard.rb SRC/ DST/ [options]'
      o.on('--max-delete-count N', Integer, 'Abort if the plan deletes more than N entries (default 100)') { |v| opts[:max_count] = v }
      o.on('--max-delete-percent P', Float, 'Abort if more than P% of destination files would go (default 10)') { |v| opts[:max_percent] = v }
      o.on('--exclude PATTERN', 'Passed through to rsync (repeatable)') { |v| opts[:excludes] << v }
      o.on('--require-mount', 'Refuse to run unless SRC is a mountpoint') { opts[:require_mount] = true }
      o.on('--plan-only', 'Dry run + guard only; never change DST') { opts[:plan_only] = true }
      o.on('--json', 'JSON output') { opts[:json] = true }
      o.on('--summary FILE', 'Also write the JSON summary to FILE') { |v| opts[:summary] = v }
      o.on('--lock FILE', 'Lock file (default /tmp/rsync_delete_guard.lock)') { |v| opts[:lock] = v }
    end
    rest = parser.parse(argv)
    abort(parser.banner) unless rest.size == 2
    opts[:src], opts[:dst] = rest
    opts
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    exit RsyncDeleteGuard.run(RsyncDeleteGuard.parse_options(ARGV))
  rescue Errno::ENOENT => e
    warn "[ERROR] #{e.message} (is rsync installed?)"
    exit RsyncDeleteGuard::EXIT_ERROR
  end
end
