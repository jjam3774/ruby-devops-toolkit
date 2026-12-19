#!/usr/bin/env ruby
# frozen_string_literal: true
#
# deleted_open_files.rb - find disk space held hostage by deleted-but-still-open files
#
# The classic "df says 98% full, du says 40%" mystery: a process (usually a
# long-running daemon or a log writer that missed a logrotate signal) still has
# a file descriptor open on a file that was rm'd. The directory entry is gone,
# so `du` can't see it, but the inode and its blocks stay allocated until the
# last descriptor closes.
#
# This script walks /proc/<pid>/fd/*, finds descriptors whose link target ends
# in " (deleted)", stats the descriptor itself (which still reaches the live
# inode), and reports who is holding how much space.
#
# Usage:
#   sudo ruby deleted_open_files.rb                 # table, all holders
#   sudo ruby deleted_open_files.rb --min-size 10M  # ignore small fry
#   sudo ruby deleted_open_files.rb --json          # machine-readable
#   sudo ruby deleted_open_files.rb --warn 1G       # exit 1 if total >= 1 GiB
#
# Exit codes: 0 = under threshold, 1 = threshold reached, 2 = usage error.
#
# Requires: Ruby 2.7+, Linux with /proc. Run as root to see every process
# (non-root only sees its own processes' descriptors).

require 'optparse'
require 'json'
require 'etc'

module DeletedOpenFiles
  UNITS = { '' => 1, 'K' => 1024, 'M' => 1024**2, 'G' => 1024**3, 'T' => 1024**4 }.freeze

  # "10M" -> 10485760. Accepts plain bytes too.
  def self.parse_size(str)
    m = str.to_s.strip.upcase.match(/\A(\d+(?:\.\d+)?)\s*([KMGT]?)I?B?\z/)
    raise ArgumentError, "bad size: #{str.inspect}" unless m

    (m[1].to_f * UNITS.fetch(m[2])).to_i
  end

  def self.human(bytes)
    return "#{bytes} B" if bytes < 1024

    units = %w[K M G T]
    val = bytes.to_f
    unit = ''
    units.each do |u|
      break if val < 1024

      val /= 1024
      unit = u
    end
    format('%.1f %siB', val, unit)
  end

  # One open descriptor pointing at a deleted file.
  Holder = Struct.new(:pid, :fd, :comm, :user, :path, :size, :inode, :dev, keyword_init: true) do
    # (device, inode) uniquely identifies a file across mounted filesystems.
    def key
      [dev, inode]
    end

    def to_h_json
      { pid: pid, fd: fd, comm: comm, user: user, path: path, size_bytes: size, inode: inode }
    end
  end

  class Scanner
    DELETED_SUFFIX = ' (deleted)'

    def initialize(proc_root: '/proc')
      @proc_root = proc_root
    end

    # Returns [holders, skipped_pids]. skipped_pids are processes we could not
    # read (permission denied, or they exited mid-scan) - reported, not fatal.
    def scan
      holders = []
      skipped = 0
      pid_dirs.each do |pid|
        fd_dir = File.join(@proc_root, pid.to_s, 'fd')
        begin
          entries = Dir.children(fd_dir)
        rescue Errno::EACCES, Errno::ENOENT, Errno::ESRCH
          skipped += 1
          next
        end
        comm = read_comm(pid)
        user = read_user(pid)
        entries.each do |fd|
          h = inspect_fd(pid, fd, fd_dir, comm, user)
          holders << h if h
        end
      end
      [holders, skipped]
    end

    private

    def pid_dirs
      Dir.children(@proc_root).grep(/\A\d+\z/).map(&:to_i).sort
    end

    def inspect_fd(pid, fd, fd_dir, comm, user)
      link = File.join(fd_dir, fd)
      target = File.readlink(link)
      return nil unless target.end_with?(DELETED_SUFFIX)
      # memfd:, anon_inode:, /dev/shm segments etc. are not regular disk files.
      return nil if target.start_with?('/memfd:', 'memfd:', 'anon_inode:')

      st = File.stat(link) # follows the magic link to the still-live inode
      return nil unless st.file?

      Holder.new(pid: pid, fd: fd.to_i, comm: comm, user: user,
                 path: target.delete_suffix(DELETED_SUFFIX),
                 size: st.size, inode: st.ino, dev: st.dev)
    rescue Errno::ENOENT, Errno::EACCES, Errno::ESRCH
      nil # descriptor closed or process exited between listing and stat
    end

    def read_comm(pid)
      File.read(File.join(@proc_root, pid.to_s, 'comm')).strip
    rescue SystemCallError
      '?'
    end

    def read_user(pid)
      status = File.read(File.join(@proc_root, pid.to_s, 'status'))
      uid = status[/^Uid:\s+(\d+)/, 1].to_i
      begin
        Etc.getpwuid(uid).name
      rescue ArgumentError
        uid.to_s
      end
    rescue SystemCallError
      '?'
    end
  end

  # Several descriptors (dup'd fds, forked workers) can point at the SAME
  # inode - count its space once, not once per descriptor.
  def self.unique_bytes(holders)
    holders.uniq(&:key).sum(&:size)
  end

  def self.report_text(holders, skipped, min_size, warn_bytes)
    shown = holders.select { |h| h.size >= min_size }.sort_by { |h| -h.size }
    total = unique_bytes(holders)
    out = []
    out << format('%-7s %-4s %-16s %-10s %10s  %s', 'PID', 'FD', 'COMMAND', 'USER', 'SIZE', 'DELETED PATH')
    shown.each do |h|
      out << format('%-7d %-4d %-16s %-10s %10s  %s', h.pid, h.fd, h.comm[0, 16], h.user[0, 10], human(h.size), h.path)
    end
    by_proc = holders.group_by { |h| [h.pid, h.comm] }
                     .map { |(pid, comm), hs| [pid, comm, unique_bytes(hs)] }
                     .sort_by { |r| -r[2] }
    unless by_proc.empty?
      out << '' << 'Per process (deduplicated):'
      by_proc.first(10).each { |pid, comm, bytes| out << format('  %-7d %-16s %10s', pid, comm[0, 16], human(bytes)) }
    end
    out << '' << "descriptors on deleted files : #{holders.size}"
    out << "unique inodes                : #{holders.map(&:key).uniq.size}"
    out << "space held (deduplicated)    : #{human(total)}"
    out << "processes not readable       : #{skipped} (run as root to see all)" if skipped.positive?
    if warn_bytes
      flag = total >= warn_bytes ? 'WARN' : 'OK'
      out << format("%-29s: %s", "threshold #{human(warn_bytes)}", flag)
    end
    unless shown.empty?
      out << '' << 'Reclaim without a restart (truncates the deleted file in place):'
      shown.uniq(&:key).first(5).each do |h|
        out << "  : > /proc/#{h.pid}/fd/#{h.fd}    # #{h.comm} #{h.path}"
      end
      out << 'Better long-term fix: restart/reload the service, or fix its logrotate postrotate signal.'
    end
    out.join("\n")
  end

  def self.run(argv)
    opts = { min_size: 0, json: false, warn: nil, proc_root: '/proc' }
    OptionParser.new do |o|
      o.banner = 'Usage: deleted_open_files.rb [options]'
      o.on('--min-size SIZE', 'Hide holders smaller than SIZE (e.g. 10M)') { |v| opts[:min_size] = parse_size(v) }
      o.on('--warn SIZE', 'Exit 1 if total held space >= SIZE (e.g. 1G)') { |v| opts[:warn] = parse_size(v) }
      o.on('--json', 'Emit JSON') { opts[:json] = true }
      o.on('--proc-root DIR', 'Alternate /proc (for testing)') { |v| opts[:proc_root] = v }
    end.parse!(argv)

    holders, skipped = Scanner.new(proc_root: opts[:proc_root]).scan
    total = unique_bytes(holders)

    if opts[:json]
      puts JSON.pretty_generate(
        total_bytes: total, skipped_pids: skipped,
        holders: holders.select { |h| h.size >= opts[:min_size] }.sort_by { |h| -h.size }.map(&:to_h_json)
      )
    else
      puts report_text(holders, skipped, opts[:min_size], opts[:warn])
    end
    opts[:warn] && total >= opts[:warn] ? 1 : 0
  rescue OptionParser::ParseError, ArgumentError => e
    warn "error: #{e.message}"
    2
  end
end

exit DeletedOpenFiles.run(ARGV) if $PROGRAM_NAME == __FILE__
