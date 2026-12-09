#!/usr/bin/env ruby
# frozen_string_literal: true
#
# redis_health_check.rb - zero-gem Redis health check for cron / Nagios.
#
# Speaks the Redis wire protocol (RESP) directly over a TCPSocket, runs INFO,
# and turns ~150 raw fields into the handful of verdicts that matter:
#
#   memory      used_memory vs maxmemory, and "no maxmemory set at all"
#   eviction    keys evicted since the last run (needs --state)
#   frag        mem_fragmentation_ratio too high (wasted RAM) or < 1 (swapping)
#   persistence last RDB bgsave / AOF write failed, or no save for too long
#   replication replica whose link to the master is down
#   clients     connected_clients near maxclients, rejected connections
#
# Exit codes: 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN (cannot connect / auth failure).
#
# Usage:
#   ruby redis_health_check.rb                          # 127.0.0.1:6379
#   REDISCLI_AUTH=secret ruby redis_health_check.rb --host cache01 --port 6380
#   ruby redis_health_check.rb --state /var/tmp/redis-6379.json --json

require "json"
require "optparse"
require "socket"
require "timeout"

module RedisHealthCheck
  OK, WARN, CRIT, UNKNOWN = 0, 1, 2, 3
  LABELS = %w[OK WARN CRIT UNKNOWN].freeze

  class ProtocolError < StandardError; end

  # Minimal RESP2 client: enough for AUTH, INFO and CONFIG GET.
  class Client
    def initialize(host, port, timeout: 3)
      @timeout = timeout
      @sock = Timeout.timeout(timeout) { TCPSocket.new(host, port) }
    end

    def call(*args)
      payload = +"*#{args.size}\r\n"
      args.each { |a| s = a.to_s; payload << "$#{s.bytesize}\r\n#{s}\r\n" }
      Timeout.timeout(@timeout) do
        @sock.write(payload)
        read_reply
      end
    end

    def close
      @sock&.close
    end

    private

    def read_reply
      line = @sock.gets("\r\n") or raise ProtocolError, "connection closed by server"
      type, body = line[0], line[1..].chomp
      case type
      when "+" then body
      when "-" then raise ProtocolError, body
      when ":" then body.to_i
      when "$"
        len = body.to_i
        return nil if len.negative?
        data = @sock.read(len + 2)
        data[0, len]
      when "*"
        n = body.to_i
        n.negative? ? nil : Array.new(n) { read_reply }
      else raise ProtocolError, "unexpected reply type #{type.inspect}"
      end
    end
  end

  # INFO text -> { "used_memory" => "1234", ... } (section headers dropped)
  def self.parse_info(text)
    text.each_line.with_object({}) do |line, h|
      line = line.strip
      next if line.empty? || line.start_with?("#")
      k, v = line.split(":", 2)
      h[k] = v if v
    end
  end

  def self.human_bytes(n)
    n = n.to_f
    %w[B KB MB GB TB].each { |u| return format("%.1f%s", n, u) if n < 1024 || u == "TB"; n /= 1024 }
  end

  # Pure function: INFO hash (+ previous state, + maxclients) -> list of checks.
  # Each check is { name:, status:, detail: }.
  def self.evaluate(info, opts, prev: nil, maxclients: nil, now: Time.now.to_i)
    checks = []
    add = ->(name, status, detail) { checks << { name: name, status: status, detail: detail } }
    i = ->(k) { info[k].to_i }
    f = ->(k) { info[k].to_f }

    # --- memory ---------------------------------------------------------
    used, max = i.("used_memory"), i.("maxmemory")
    if max.zero?
      add.("memory", WARN, "maxmemory not set - Redis will grow until the OOM killer steps in " \
                           "(used #{human_bytes(used)})")
    else
      pct = (used * 100.0 / max).round(1)
      st = pct >= opts[:mem_crit] ? CRIT : pct >= opts[:mem_warn] ? WARN : OK
      add.("memory", st, "#{pct}% of maxmemory (#{human_bytes(used)} / #{human_bytes(max)}, " \
                         "policy #{info['maxmemory_policy']})")
    end

    # --- evictions (delta needs a previous sample) ----------------------
    evicted = i.("evicted_keys")
    if prev && prev["evicted_keys"] && evicted >= prev["evicted_keys"].to_i
      delta = evicted - prev["evicted_keys"].to_i
      add.("evictions", delta.positive? ? WARN : OK,
           "#{delta} key(s) evicted since last run #{now - prev['ts'].to_i}s ago")
    else
      add.("evictions", OK, "#{evicted} evicted since start (run with --state for per-interval deltas)")
    end

    # --- fragmentation (only meaningful once the dataset is non-trivial) -
    frag = f.("mem_fragmentation_ratio")
    if used < opts[:frag_min_bytes]
      add.("fragmentation", OK, "ratio #{frag} (ignored: dataset < #{human_bytes(opts[:frag_min_bytes])})")
    elsif frag < 1.0
      add.("fragmentation", CRIT, "ratio #{frag} < 1.0 - part of Redis is swapped out to disk")
    elsif frag > opts[:frag_warn]
      add.("fragmentation", WARN, "ratio #{frag} - RSS #{human_bytes(i.('used_memory_rss'))} vs " \
                                  "used #{human_bytes(used)}; consider activedefrag")
    else
      add.("fragmentation", OK, "ratio #{frag}")
    end

    # --- persistence ----------------------------------------------------
    if info["rdb_last_bgsave_status"] && info["rdb_last_bgsave_status"] != "ok"
      add.("rdb", CRIT, "last BGSAVE failed - with stop-writes-on-bgsave-error Redis refuses writes")
    else
      age = now - i.("rdb_last_save_time")
      changes = i.("rdb_changes_since_last_save")
      st = changes.positive? && age > opts[:save_age] ? WARN : OK
      add.("rdb", st, "last save #{age}s ago, #{changes} unsaved change(s)")
    end
    if info["aof_enabled"] == "1"
      st = info["aof_last_write_status"] == "ok" ? OK : CRIT
      add.("aof", st, "AOF enabled, last write #{info['aof_last_write_status']}")
    end

    # --- replication ----------------------------------------------------
    if info["role"] == "slave"
      if info["master_link_status"] == "up"
        lag = i.("master_last_io_seconds_ago")
        add.("replication", lag > opts[:repl_lag] ? WARN : OK,
             "replica of #{info['master_host']}:#{info['master_port']}, last I/O #{lag}s ago")
      else
        down = info["master_link_down_since_seconds"].to_i # -1 = never connected since start
        since = down.negative? ? " (never synced since startup)" : " for #{down}s"
        add.("replication", CRIT, "replica link to #{info['master_host']}:#{info['master_port']} is DOWN#{since}")
      end
    else
      add.("replication", OK, "master with #{i.('connected_slaves')} connected replica(s)")
    end

    # --- clients --------------------------------------------------------
    clients = i.("connected_clients")
    if maxclients&.positive?
      pct = (clients * 100.0 / maxclients).round(1)
      add.("clients", pct >= opts[:clients_warn] ? WARN : OK, "#{clients}/#{maxclients} clients (#{pct}%)")
    else
      add.("clients", OK, "#{clients} connected (maxclients unknown)")
    end
    if prev && prev["rejected_connections"]
      rej = i.("rejected_connections") - prev["rejected_connections"].to_i
      add.("rejected", CRIT, "#{rej} connection(s) rejected since last run (maxclients hit)") if rej.positive?
    end

    checks
  end

  def self.overall(checks)
    checks.map { |c| c[:status] }.max || OK
  end

  def self.run(argv)
    opts = { host: "127.0.0.1", port: 6379, timeout: 3, state: nil, json: false,
             mem_warn: 80.0, mem_crit: 90.0, frag_warn: 1.5, frag_min_bytes: 100 * 1024 * 1024,
             save_age: 3600, repl_lag: 30, clients_warn: 80.0 }
    OptionParser.new do |o|
      o.banner = "Usage: redis_health_check.rb [options]  (password via REDISCLI_AUTH env var)"
      o.on("--host HOST") { |v| opts[:host] = v }
      o.on("--port PORT", Integer) { |v| opts[:port] = v }
      o.on("--user USER", "ACL username (Redis 6+)") { |v| opts[:user] = v }
      o.on("--timeout SECS", Float) { |v| opts[:timeout] = v }
      o.on("--state FILE", "Persist counters between runs for eviction/rejection deltas") { |v| opts[:state] = v }
      o.on("--mem-warn PCT", Float) { |v| opts[:mem_warn] = v }
      o.on("--mem-crit PCT", Float) { |v| opts[:mem_crit] = v }
      o.on("--frag-warn RATIO", Float) { |v| opts[:frag_warn] = v }
      o.on("--frag-min-mb MB", Integer, "Ignore fragmentation below this dataset size") { |v| opts[:frag_min_bytes] = v * 1024 * 1024 }
      o.on("--save-age SECS", Integer, "Warn if unsaved changes older than this") { |v| opts[:save_age] = v }
      o.on("--json") { opts[:json] = true }
    end.parse!(argv)

    client = Client.new(opts[:host], opts[:port], timeout: opts[:timeout])
    if (pw = ENV["REDISCLI_AUTH"]) && !pw.empty?
      opts[:user] ? client.call("AUTH", opts[:user], pw) : client.call("AUTH", pw)
    end
    info = parse_info(client.call("INFO", "all"))
    maxclients = begin
      client.call("CONFIG", "GET", "maxclients")&.last.to_i # often renamed/disabled on managed Redis
    rescue ProtocolError
      nil
    end
    client.close

    prev = nil
    if opts[:state] && File.exist?(opts[:state])
      prev = JSON.parse(File.read(opts[:state])) rescue nil
    end
    checks = evaluate(info, opts, prev: prev, maxclients: maxclients)
    if opts[:state]
      File.write(opts[:state], JSON.generate("ts" => Time.now.to_i,
                                             "evicted_keys" => info["evicted_keys"].to_i,
                                             "rejected_connections" => info["rejected_connections"].to_i))
    end

    status = overall(checks)
    target = "#{opts[:host]}:#{opts[:port]}"
    if opts[:json]
      puts JSON.pretty_generate(target: target, status: LABELS[status], version: info["redis_version"],
                                checks: checks.map { |c| c.merge(status: LABELS[c[:status]]) })
    else
      puts "REDIS #{LABELS[status]} - #{target} (redis #{info['redis_version']}, role #{info['role']}, " \
           "up #{info['uptime_in_seconds']}s)"
      checks.each { |c| puts format("  [%-4s] %-13s %s", LABELS[c[:status]], c[:name], c[:detail]) }
    end
    status
  rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, SocketError, Timeout::Error, ProtocolError => e
    puts "REDIS UNKNOWN - #{opts[:host]}:#{opts[:port]}: #{e.class.name.split('::').last}: #{e.message}"
    UNKNOWN
  end
end

exit RedisHealthCheck.run(ARGV) if $PROGRAM_NAME == __FILE__
