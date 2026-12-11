# frozen_string_literal: true
# Minitest suite for cpu_governor_audit.rb. Builds throwaway fake sysfs trees,
# so it runs anywhere (including VMs/containers with no cpufreq at all).
#   ruby test_cpu_governor_audit.rb
require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require_relative 'cpu_governor_audit'

class TestCpuGovernorAudit < Minitest::Test
  A = CpuGovernorAudit

  def build(root, cpus:, governors:, max: 3_600_000, hw: 3_600_000, throttles: [0, 0], no_turbo: '0', offline: [])
    cpus.times do |i|
      d = File.join(root, "sys/devices/system/cpu/cpu#{i}")
      f = File.join(d, 'cpufreq')
      t = File.join(d, 'thermal_throttle')
      FileUtils.mkdir_p([f, t])
      File.write(File.join(d, 'online'), offline.include?(i) ? "0\n" : "1\n") unless i.zero?
      File.write(File.join(f, 'scaling_driver'), "intel_pstate\n")
      File.write(File.join(f, 'scaling_governor'), "#{governors[i % governors.size]}\n")
      File.write(File.join(f, 'energy_performance_preference'), "balance_performance\n")
      File.write(File.join(f, 'scaling_cur_freq'), "#{max - 100_000}\n")
      File.write(File.join(f, 'scaling_max_freq'), "#{max}\n")
      File.write(File.join(f, 'cpuinfo_max_freq'), "#{hw}\n")
      File.write(File.join(t, 'core_throttle_count'), "#{throttles[0]}\n")
      File.write(File.join(t, 'package_throttle_count'), "#{throttles[1]}\n")
    end
    pst = File.join(root, 'sys/devices/system/cpu/intel_pstate')
    FileUtils.mkdir_p(pst)
    File.write(File.join(pst, 'no_turbo'), "#{no_turbo}\n")
  end

  def levels(findings) = findings.map(&:first)

  def test_healthy_box_is_ok
    Dir.mktmpdir do |r|
      build(r, cpus: 4, governors: ['performance'])
      f = A.analyze(A.collect(r), A.turbo_state(r), nil, expect: 'performance')
      assert_equal [A::OK], levels(f)
    end
  end

  def test_powersave_and_mixed_governors_warn
    Dir.mktmpdir do |r|
      build(r, cpus: 4, governors: %w[performance powersave])
      f = A.analyze(A.collect(r), :enabled, nil, expect: 'performance')
      msgs = f.map(&:last).join("\n")
      assert_includes msgs, 'mixed governors'
      assert_includes msgs, "2/4 CPUs not on 'performance'"
      assert_equal A::WARN, levels(f).max
    end
  end

  def test_frequency_cap_and_turbo_off
    Dir.mktmpdir do |r|
      build(r, cpus: 2, governors: ['performance'], max: 2_000_000, hw: 3_600_000, no_turbo: '1')
      f = A.analyze(A.collect(r), A.turbo_state(r), nil, expect: 'performance')
      msgs = f.map(&:last).join("\n")
      assert_match(/2 CPUs capped below hardware max \(e.g. cpu0: 2.00 GHz of 3.60 GHz\)/, msgs)
      assert_includes msgs, 'turbo/boost is disabled'
    end
  end

  def test_throttle_delta_is_crit_and_reboot_reset_is_ignored
    Dir.mktmpdir do |r|
      build(r, cpus: 2, governors: ['performance'], throttles: [10, 4])
      cpus = A.collect(r)
      prev = { 'throttles' => { 'cpu0' => { 'core' => 3, 'pkg' => 1 }, 'cpu1' => { 'core' => 50, 'pkg' => 9 } } }
      f = A.analyze(cpus, :enabled, prev, expect: 'performance')
      assert_equal A::CRIT, levels(f).max
      assert_includes f.map(&:last).join, 'on 1 CPUs (core events +7, package events +3; worst cpu0: core +7)'
    end
  end

  def test_offline_cpus_skipped
    Dir.mktmpdir do |r|
      build(r, cpus: 4, governors: %w[performance performance performance powersave], offline: [3])
      f = A.analyze(A.collect(r), :enabled, nil, expect: 'performance')
      assert_equal [A::OK], levels(f)
    end
  end

  def test_vm_without_cpufreq_is_unknown
    Dir.mktmpdir do |r|
      FileUtils.mkdir_p(File.join(r, 'sys/devices/system/cpu/cpu0'))
      f = A.analyze(A.collect(r), A.turbo_state(r), nil, expect: 'performance')
      assert_equal [A::UNKNOWN], levels(f)
      assert_equal :unknown, A.turbo_state(r)
    end
  end

  def test_main_round_trip_with_state_file
    Dir.mktmpdir do |r|
      build(r, cpus: 2, governors: ['performance'], throttles: [5, 5])
      state = File.join(r, 'state.json')
      out = capture_io { assert_equal A::OK, A.main(['--sysfs-root', r, '--state', state]) }.first
      assert_includes out, 'CPU governor audit: OK'
      File.write(File.join(r, 'sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count'), "12\n")
      out = capture_io { assert_equal A::CRIT, A.main(['--sysfs-root', r, '--state', state]) }.first
      assert_includes out, 'core +7'
    end
  end
end
