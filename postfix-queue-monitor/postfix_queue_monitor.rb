#!/usr/bin/env ruby
# frozen_string_literal: true
#
# postfix_queue_monitor.rb - Postfix mail-queue health check for cron/Nagios.
#
# Reads `postqueue -j` (Postfix >= 3.1 JSON output, one message per line) and
# answers the questions you actually get paged about:
#   * How many messages are sitting in each queue (active/deferred/hold/...)?
#   * How old is the oldest stuck message?
#   * WHY are messages deferred? (delay reasons normalised + grouped)
#   * Which recipient domains / senders are piling up?
#
# Exit codes (Nagios style): 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN.
#
# Usage:
#   sudo ruby postfix_queue_monitor.rb
#   ruby postfix_queue_monitor.rb --input queue.jsonl --json
#   ruby postfix_queue_monitor.rb --warn-deferred 20 --crit-deferred 100 --warn-age 30m
#
# Only the Ruby standard library is used.

require "json"
require "open3"
require "optparse"

module PostfixQueueMonitor
  OK, WARN, CRIT, UNKNOWN = 0, 1, 2, 3
  LABELS = { OK => "OK", WARN => "WARN", CRIT => "CRIT", UNKNOWN => "UNKNOWN" }.freeze

  # "30m" / "4h" / "2d" / "900" -> seconds
  def self.parse_duration(str)
    m = str.to_s.strip.match(/\A(\d+)\s*([smhd]?)\z/i) or raise ArgumentError, "bad duration: #{str}"
    m[1].to_i * { "" => 1, "s" => 1, "m" => 60, "h" => 3600, "d" => 86_400 }[m[2].downcase]
  end

  def self.human_age(secs)
    return "-" if secs.nil?
    return "#{secs}s" if secs < 120
    return "#{secs / 60}m" if secs < 7200
    return "#{(secs / 3600.0).round(1)}h" if secs < 172_800
    "#{(secs / 86_400.0).round(1)}d"
  end

  # Collapse the variable parts of a delay reason so identical problems group
  # together: IPs, [bracketed] hosts, numbers and queue IDs become placeholders.
  def self.normalize_reason(reason)
    r = reason.to_s.strip
    r = r.gsub(/\b\d{1,3}(?:\.\d{1,3}){3}\b/, "<ip>")   # bare IPv4
    r = r.gsub(/\b[0-9a-f]{4,}(?::[0-9a-f]{0,4}){2,}\b/i, "<ip6>")
    r = r.gsub(/\b(connect to|host) [^\s\[]+(?=\[)/, '\\1 <host>') # "host mx1.example.com[...]"
    r = r.gsub(/\[[^\]]+\]/, "[*]")                    # [203.0.113.5] / [mx.example.com]
    r = r.gsub(/\b[0-9A-F]{10,}\b/, "<qid>")            # embedded queue ids
    r = r.gsub(/\s+/, " ")
    r.length > 140 ? "#{r[0, 137]}..." : r
  end

  # Fetch the queue as an array of message hashes.
  def self.load_queue(input: nil, postqueue: "postqueue")
    raw = if input
            input == "-" ? $stdin.read : File.read(input)
          else
            out, err, status = Open3.capture3(postqueue, "-j")
            raise "#{postqueue} -j failed: #{err.strip}" unless status.success?
            out
          end
    raw.each_line.map(&:strip).reject(&:empty?).map { |l| JSON.parse(l) }
  end

  # Turn the message list into a summary hash. `now` is injectable for tests.
  def self.summarize(messages, now: Time.now.to_i, top: 5)
    queues  = Hash.new { |h, k| h[k] = { "count" => 0, "bytes" => 0, "oldest_age" => nil } }
    reasons = Hash.new(0)
    domains = Hash.new(0)
    senders = Hash.new(0)

    messages.each do |m|
      q   = queues[m["queue_name"].to_s]
      age = [now - m["arrival_time"].to_i, 0].max
      q["count"] += 1
      q["bytes"] += m["message_size"].to_i
      q["oldest_age"] = age if q["oldest_age"].nil? || age > q["oldest_age"]
      next if m["queue_name"] == "active" # active mail is in flight, not stuck

      senders[m["sender"].to_s.empty? ? "<>" : m["sender"]] += 1
      Array(m["recipients"]).each do |rcpt|
        domains[rcpt["address"].to_s.split("@", 2).last.to_s.downcase] += 1
        reasons[normalize_reason(rcpt["delay_reason"])] += 1 if rcpt["delay_reason"]
      end
    end

    rank = ->(h) { h.sort_by { |k, v| [-v, k] }.first(top) }
    {
      "total"        => messages.size,
      "queues"       => queues,
      "top_reasons"  => rank.call(reasons),
      "top_domains"  => rank.call(domains),
      "top_senders"  => rank.call(senders)
    }
  end

  # Apply thresholds; returns [status, [messages...]]
  def self.evaluate(summary, opts)
    status = OK
    notes  = []
    bump = lambda do |level, msg|
      status = level if level > status
      notes << "#{LABELS[level]}: #{msg}"
    end

    deferred = summary["queues"].fetch("deferred", {})["count"].to_i
    hold     = summary["queues"].fetch("hold", {})["count"].to_i
    stuck_age = %w[deferred hold incoming maildrop]
                .map { |q| summary["queues"].fetch(q, {})["oldest_age"] }.compact.max

    if deferred >= opts[:crit_deferred]    then bump.call(CRIT, "#{deferred} deferred (>= #{opts[:crit_deferred]})")
    elsif deferred >= opts[:warn_deferred] then bump.call(WARN, "#{deferred} deferred (>= #{opts[:warn_deferred]})")
    end

    if stuck_age
      if stuck_age >= opts[:crit_age]    then bump.call(CRIT, "oldest stuck message #{human_age(stuck_age)} old")
      elsif stuck_age >= opts[:warn_age] then bump.call(WARN, "oldest stuck message #{human_age(stuck_age)} old")
      end
    end

    bump.call(WARN, "#{hold} message(s) on hold - someone must release or delete them") if hold >= opts[:warn_hold]
    [status, notes]
  end

  def self.render_text(summary, status, notes)
    out = []
    out << "POSTFIX QUEUE #{LABELS[status]} - #{summary['total']} message(s) queued"
    out << ""
    out << format("%-10s %7s %10s %10s", "QUEUE", "MSGS", "KBYTES", "OLDEST")
    summary["queues"].sort.each do |name, q|
      out << format("%-10s %7d %10.1f %10s", name, q["count"], q["bytes"] / 1024.0, human_age(q["oldest_age"]))
    end
    { "Top delay reasons" => "top_reasons", "Top recipient domains" => "top_domains",
      "Top senders" => "top_senders" }.each do |title, key|
      next if summary[key].empty?
      out << "" << "#{title}:"
      summary[key].each { |k, v| out << format("  %5d  %s", v, k) }
    end
    out << "" << (notes.empty? ? "No thresholds breached." : notes.join("\n"))
    out.join("\n")
  end

  def self.run(argv)
    opts = { warn_deferred: 50, crit_deferred: 200, warn_age: 3600, crit_age: 14_400,
             warn_hold: 1, top: 5, json: false, input: nil, postqueue: "postqueue" }
    OptionParser.new do |o|
      o.banner = "Usage: postfix_queue_monitor.rb [options]"
      o.on("--input FILE", "Read postqueue -j output from FILE ('-' = stdin)") { |v| opts[:input] = v }
      o.on("--postqueue PATH", "Path to postqueue binary") { |v| opts[:postqueue] = v }
      o.on("--warn-deferred N", Integer) { |v| opts[:warn_deferred] = v }
      o.on("--crit-deferred N", Integer) { |v| opts[:crit_deferred] = v }
      o.on("--warn-age DUR", "e.g. 30m, 2h") { |v| opts[:warn_age] = parse_duration(v) }
      o.on("--crit-age DUR") { |v| opts[:crit_age] = parse_duration(v) }
      o.on("--warn-hold N", Integer, "Warn when hold queue >= N (default 1)") { |v| opts[:warn_hold] = v }
      o.on("--top N", Integer) { |v| opts[:top] = v }
      o.on("--json", "Machine-readable output") { opts[:json] = true }
    end.parse!(argv)

    summary = summarize(load_queue(input: opts[:input], postqueue: opts[:postqueue]), top: opts[:top])
    status, notes = evaluate(summary, opts)
    if opts[:json]
      puts JSON.pretty_generate(summary.merge("status" => LABELS[status], "notes" => notes))
    else
      puts render_text(summary, status, notes)
    end
    status
  rescue StandardError => e
    warn "POSTFIX QUEUE UNKNOWN - #{e.message}"
    UNKNOWN
  end
end

exit PostfixQueueMonitor.run(ARGV) if $PROGRAM_NAME == __FILE__
