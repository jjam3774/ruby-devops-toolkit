# test_with_stub.rb - exercises hyperv_vm_inventory.rb's logic on Linux/macOS by
# replacing the WMI service with a stub that returns the same shapes WIN32OLE does
# (property access via method calls, uint64 values as Strings, CIM datetime strings).
require 'minitest/autorun'
require_relative 'hyperv_vm_inventory'

class FakeObj
  def initialize(**props) = @p = props
  def method_missing(name, *) = @p.key?(name) ? @p[name] : super
  def respond_to_missing?(name, priv = false) = @p.key?(name) || super
end

class FakeWMI
  def initialize(tables) = @t = tables
  def ExecQuery(wql) = @t.fetch(wql[/FROM (\w+)/, 1])
end

G1 = '1A2B3C4D-0000-4000-8000-000000000001' # web01 - healthy
G2 = '1A2B3C4D-0000-4000-8000-000000000002' # sql01 - old checkpoint, static mem
G3 = '1A2B3C4D-0000-4000-8000-000000000003' # build-old - off 90 days, cfg 8.0
NOW = Time.utc(2026, 12, 13, 12, 0, 0)

def cfg(g, ver, sub = 'Microsoft:Hyper-V:SubType:2')
  FakeObj.new(VirtualSystemType: HypervInventory::REALIZED, VirtualSystemIdentifier: g.downcase,
              InstanceID: "Microsoft:#{g}", Version: ver, VirtualSystemSubType: sub, CreationTime: nil)
end

def snap(g, sid, created)
  FakeObj.new(VirtualSystemType: HypervInventory::SNAPSHOT, VirtualSystemIdentifier: g,
              InstanceID: "Microsoft:#{sid}", Version: '11.0', VirtualSystemSubType: '', CreationTime: created)
end

TABLES = {
  'Msvm_ComputerSystem' => [
    FakeObj.new(ElementName: 'web01', Name: G1, EnabledState: 2, OnTimeInMilliseconds: '1123200000',
                TimeOfLastStateChange: '20261130000000.000000-000'),
    FakeObj.new(ElementName: 'sql01', Name: G2, EnabledState: 2, OnTimeInMilliseconds: '3600000000',
                TimeOfLastStateChange: '20261101000000.000000-000'),
    FakeObj.new(ElementName: 'build-old', Name: G3, EnabledState: 3, OnTimeInMilliseconds: '0',
                TimeOfLastStateChange: '20260914120000.000000-000')
  ],
  'Msvm_VirtualSystemSettingData' => [
    cfg(G1, '11.0'), cfg(G2, '10.0'), cfg(G3, '8.0', 'Microsoft:Hyper-V:SubType:1'),
    snap(G2, 'AAAAAAAA-0000-4000-8000-0000000000AA', '20261020083000.000000-000'),
    snap(G2, 'BBBBBBBB-0000-4000-8000-0000000000BB', '20261210083000.000000-000')
  ],
  'Msvm_MemorySettingData' => [
    FakeObj.new(InstanceID: "Microsoft:#{G1}\\4764334d-e001-4176-82ee-5594ec9b530e", VirtualQuantity: '4096', DynamicMemoryEnabled: true),
    FakeObj.new(InstanceID: "Microsoft:#{G2}\\4764334d-e001-4176-82ee-5594ec9b530e", VirtualQuantity: '16384', DynamicMemoryEnabled: false),
    FakeObj.new(InstanceID: "Microsoft:#{G3}\\4764334d-e001-4176-82ee-5594ec9b530e", VirtualQuantity: '2048', DynamicMemoryEnabled: true),
    # snapshot copy of sql01's memory settings - must NOT override the live row
    FakeObj.new(InstanceID: "Microsoft:AAAAAAAA-0000-4000-8000-0000000000AA\\4764334d", VirtualQuantity: '8192', DynamicMemoryEnabled: true)
  ],
  'Msvm_ProcessorSettingData' => [
    FakeObj.new(InstanceID: "Microsoft:#{G1}\\b637f346-6a0e-4dec-af52-bd70cb80a21d\\0", VirtualQuantity: '2'),
    FakeObj.new(InstanceID: "Microsoft:#{G2}\\b637f346-6a0e-4dec-af52-bd70cb80a21d\\0", VirtualQuantity: '8'),
    FakeObj.new(InstanceID: "Microsoft:#{G3}\\b637f346-6a0e-4dec-af52-bd70cb80a21d\\0", VirtualQuantity: '1')
  ]
}.freeze

class TestInventory < Minitest::Test
  def vms = @vms ||= HypervInventory.collect(FakeWMI.new(TABLES), now: NOW).to_h { |v| [v.name, v] }

  def test_cim_time_parsing_with_offset
    assert_equal Time.utc(2026, 12, 1, 9, 30), HypervInventory.parse_cim_time('20261201093000.000000-000')
    assert_equal Time.utc(2026, 12, 1, 14, 30), HypervInventory.parse_cim_time('20261201093000.000000-300')
    assert_nil HypervInventory.parse_cim_time(nil)
  end

  def test_healthy_vm_has_no_findings
    v = vms['web01']
    assert_equal ['Running', 2, 2, 4096, true, 0], [v.state, v.generation, v.vcpus, v.memory_mb, v.dynamic_memory, v.checkpoints]
    assert_in_delta 312.0, v.uptime_hours
    assert_empty v.findings
  end

  def test_live_memory_row_wins_over_snapshot_copy
    assert_equal 16_384, vms['sql01'].memory_mb
  end

  def test_old_checkpoint_and_static_memory_flagged
    v = vms['sql01']
    assert_equal 2, v.checkpoints
    assert_equal 54, v.oldest_checkpoint_days
    assert_includes v.findings, 'checkpoint 54d old (> 14d)'
    assert_includes v.findings, 'static memory'
  end

  def test_long_off_vm_and_old_config_flagged
    v = vms['build-old']
    assert_equal ['Off', 1], [v.state, v.generation]
    assert_includes v.findings, 'off for 90d'
    assert_includes v.findings, 'config version 8.0'
  end

  def test_render
    out = HypervInventory.render(vms.values.sort_by(&:name), 'HV01')
    puts "\n" + out
    assert_match(/3 VMs, 2 running, 20.0 GB/, out)
  end
end
