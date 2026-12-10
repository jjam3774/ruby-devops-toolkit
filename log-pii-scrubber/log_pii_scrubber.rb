#!/usr/bin/env ruby
# frozen_string_literal: true
#
# log_pii_scrubber.rb - redact or pseudonymize PII and secrets in log files
# before you attach them to a ticket, ship them to a vendor, or paste them
# into a chat. Stdlib only (OpenSSL, OptionParser, JSON).
#
# Usage:
#   ruby log_pii_scrubber.rb [options] FILE [FILE...]
#   cat app.log | ruby log_pii_scrubber.rb -
#
#   -o, --out-dir DIR     write <name>.scrubbed next to DIR instead of stdout
#   -m, --mode MODE       redact (default) | pseudo  (stable HMAC tokens)
#   -k, --key-env VAR     env var holding the HMAC key for pseudo mode
#                         (default LOG_SCRUB_KEY)
#       --keep-subnet     keep the first 3 octets of IPv4 (10.1.2.x)
#       --report FILE     write a JSON summary of what was found
#       --only LIST       comma list of rule names to apply
require 'optparse'
require 'openssl'
require 'json'

# Luhn checksum - stops us from "redacting" every 16-digit order id.
def luhn_valid?(digits)
  sum = 0
  digits.reverse.each_char.with_index do |ch, i|
    d = ch.to_i
    if i.odd?
      d *= 2
      d -= 9 if d > 9
    end
    sum += d
  end
  (sum % 10).zero?
end

# \K (Onigmo's "keep") drops everything matched so far from the match,
# so 'password=' stays in the output and only the value is replaced.
# Each rule: name, regex, and an optional validator. Order matters: the
# more specific patterns (JWT, keys) run before the generic ones (IPs).
RULES = [
  { name: 'jwt',     re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { name: 'aws_key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { name: 'bearer',  re: /\bBearer \K[A-Za-z0-9._~+\/-]{16,}=*/i },
  { name: 'secret_kv', re: /\b(?:password|passwd|pwd|secret|api_key|apikey|token)=\K[^\s&"',;]+/i },
  { name: 'email',   re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { name: 'card',    re: /\b\d(?:[ -]?\d){12,18}\b/,
    valid: ->(m) { d = m.gsub(/\D/, ''); d.length.between?(13, 19) && luhn_valid?(d) } },
  { name: 'ipv4',    re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/ },
  { name: 'ipv6',    re: /\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}\b/i }
].freeze

class Scrubber
  attr_reader :counts

  def initialize(mode:, key:, keep_subnet:, only: nil)
    @mode = mode
    @key = key
    @keep_subnet = keep_subnet
    @rules = only ? RULES.select { |r| only.include?(r[:name]) } : RULES
    @counts = Hash.new(0)
  end

  # Stable pseudonym: same input + same key => same token, so you can still
  # follow one user/IP through the log without seeing who it is.
  def token_for(rule, value)
    return "[#{rule.upcase}]" unless @mode == 'pseudo'

    digest = OpenSSL::HMAC.hexdigest('SHA256', @key, "#{rule}:#{value}")
    "[#{rule.upcase}:#{digest[0, 10]}]"
  end

  def replace(rule, value)
    if rule == 'ipv4' && @keep_subnet
      prefix = value.split('.')[0, 3].join('.')
      return "#{prefix}.x"
    end
    token_for(rule, value)
  end

  def scrub_line(line)
    @rules.each do |rule|
      line = line.gsub(rule[:re]) do |m|
        next m if rule[:valid] && !rule[:valid].call(m)

        @counts[rule[:name]] += 1
        replace(rule[:name], m)
      end
    end
    line
  end
end

opts = { mode: 'redact', key_env: 'LOG_SCRUB_KEY', keep_subnet: false }
OptionParser.new do |o|
  o.banner = 'Usage: log_pii_scrubber.rb [options] FILE... (or - for stdin)'
  o.on('-o', '--out-dir DIR') { |v| opts[:out_dir] = v }
  o.on('-m', '--mode MODE', %w[redact pseudo]) { |v| opts[:mode] = v }
  o.on('-k', '--key-env VAR') { |v| opts[:key_env] = v }
  o.on('--keep-subnet') { opts[:keep_subnet] = true }
  o.on('--report FILE') { |v| opts[:report] = v }
  o.on('--only LIST') { |v| opts[:only] = v.split(',').map(&:strip) }
end.parse!

abort 'error: give at least one FILE or - for stdin' if ARGV.empty?

key = ENV[opts[:key_env]].to_s
if opts[:mode] == 'pseudo' && key.length < 16
  abort "error: pseudo mode needs a key of 16+ chars in $#{opts[:key_env]}"
end

scrubber = Scrubber.new(mode: opts[:mode], key: key,
                        keep_subnet: opts[:keep_subnet], only: opts[:only])
files_done = []

ARGV.each do |path|
  input = path == '-' ? $stdin : File.open(path, 'r:UTF-8', invalid: :replace)
  out =
    if opts[:out_dir] && path != '-'
      Dir.mkdir(opts[:out_dir]) unless Dir.exist?(opts[:out_dir])
      File.open(File.join(opts[:out_dir], "#{File.basename(path)}.scrubbed"), 'w')
    else
      $stdout
    end
  lines = 0
  input.each_line do |line|
    out.write(scrubber.scrub_line(line))
    lines += 1
  end
  files_done << { file: path, lines: lines, output: out == $stdout ? 'stdout' : out.path }
  out.close unless out == $stdout
  input.close unless input == $stdin
end

summary = { mode: opts[:mode], files: files_done, redactions: scrubber.counts,
            total: scrubber.counts.values.sum }
File.write(opts[:report], JSON.pretty_generate(summary)) if opts[:report]
$stdout.flush
warn "scrubbed #{files_done.sum { |f| f[:lines] }} lines in #{files_done.size} file(s): " \
     + (summary[:total].zero? ? 'nothing found' : scrubber.counts.map { |k, v| "#{k}=#{v}" }.join(' '))
