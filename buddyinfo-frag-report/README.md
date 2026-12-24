# buddyinfo-frag-report

**Measure Memory Fragmentation When Free RAM Isn't Usable (a /proc/buddyinfo Report)**

`buddyinfo_frag_report.rb` | Platform: Linux | Ruby 2.7+ | stdlib only

`free -m` says there are gigabytes available, and the kernel log says *page allocation failure: order:4*. Both are telling the truth. The memory is free, but it is in pieces too small to use. This Ruby script reads the allocator's own free lists and puts a number on it.

![Two bar charts of free memory by buddy allocator block order, a freshly booted host with free memory in large blocks and a fragmented host with free memory only in small blocks, feeding an unusable index calculation](img/buddyinfo-frag-flow.png)

## The problem

Linux hands out physical memory with the **buddy allocator**. Free memory is kept in lists of blocks, one list per *order*: an order-0 block is one page (4 KiB on x86-64), order 1 is two pages, and so on up to order 10, which is 4 MiB. A request for 64 KiB of contiguous memory needs a free block of order 4 or larger. A transparent huge page needs order 9.

On a long-running host, big blocks get split and the pieces are freed in a different order than they were taken. After a few weeks a machine can have plenty of free memory that is almost entirely single pages and pairs. Small allocations work. Large ones stall while the kernel tries to compact memory, or fail outright. The visible symptoms are network drivers logging allocation failures, huge pages silently falling back to 4 KiB pages, and latency spikes with no obvious cause.

`/proc/buddyinfo` shows the free lists directly, one line per memory zone, eleven numbers per line. It is exact, and nearly unreadable by eye. The script here turns each line into one percentage: **how much of this zone's free memory is useless for a request of a given size**.

## Prerequisites

- **Ruby 2.7 or newer** (tested on 3.3.6). Standard library only: `json` and `optparse`.
- **Linux** with `/proc/buddyinfo`, which every mainstream kernel provides. `/proc/vmstat` is optional; the report still works without it.
- **No root needed** to read. Triggering compaction afterwards does need root.
- `getconf` on the PATH to detect the page size. If it is missing the script assumes 4096, or you can pass `--page-size` (ARM64 and POWER hosts often use 64 KiB pages).

## Usage

```bash
ruby buddyinfo_frag_report.rb                 # judge 2 MiB blocks (order 9)
ruby buddyinfo_frag_report.rb --order 4       # judge 64 KiB blocks
ruby buddyinfo_frag_report.rb --warn 0.7 --crit 0.9
ruby buddyinfo_frag_report.rb --json | jq '.zones[] | select(.level != "ok")'
```

Exit codes: `0` OK, `1` WARNING, `2` CRITICAL, `3` could not read the data source.

## How it works

### Step 1: turn a line into a Zone

A line looks like `Node 0, zone   Normal   15  137  89 ...`. One regular expression, `LINE`, captures the node number, the zone name and the rest. `parse` uses `filter_map` to skip anything that does not match and builds a `Zone` with `keyword_init: true`, so the fields are named at the call site.

`Struct.new` takes a block, and methods defined inside it become instance methods of the new class. That is where the arithmetic lives, next to the data it works on.

### Step 2: count pages with a bit shift

`counts[3]` is the number of free order-3 blocks, each 2^3 = 8 pages. `blocks << order` is the same as `blocks * 2**order` and reads naturally once you know the idiom. `free_pages` sums that over all orders using `each_with_index.sum`. `usable_pages(order)` does the same but only counts orders at or above the one requested.

### Step 3: the unusable index

`unusable_index(order)` is `(free - usable) / free`. At 0.0 every free page is part of a block big enough for the request. At 1.0 none is. This is the same quantity the kernel exposes as `unusable_index` under debugfs, computed here from a file any user can read.

An empty zone would divide by zero, so the method returns 0.0 early when there are no free pages. `largest_free_order` uses `rindex` to find the highest order with at least one block, which the report prints as a human-readable size.

### Step 4: grade, and skip what would mislead

`evaluate` builds one row per zone. Zones named in `--ignore-zones` (DMA by default) and zones with less than `--min-free-mb` free get the level `:skipped`. They still appear in the table, but they cannot raise the alarm. Without this, the 16 MiB DMA zone would turn every report red.

Everything else is compared with `--warn` (0.80) and `--crit` (0.95). The overall status is the worst level found.

### Step 5: ask vmstat whether it matters

A high index is a risk. Failed compactions are damage already done. `parse_vmstat` reads the whole file into a hash and keeps five counters. `vmstat_notes` adds a note when at least half of all direct compaction attempts failed, and another when huge-page faults have fallen back to small pages. These counters are totals since boot, so treat them as context for the index above them.

### Step 6: render

`human` converts bytes to KiB, MiB or GiB. `render` lays the rows out with named `format` references such as `%-16<z>s`, which keeps long format strings readable. If the status is not OK, two next steps are printed: trigger a manual compaction, and for huge pages reserve them at boot before memory has a chance to fragment.

## Example output

The first command ran against this sandbox's real `/proc/buddyinfo` (a fresh VM, so memory is still in large blocks). The other two replay a fixture through `--proc`, modelled on a two-node database host after weeks of uptime, because fragmentation cannot be produced on demand in a short-lived sandbox.

```text
$ ruby buddyinfo_frag_report.rb
memory fragmentation report - target order 9 (2.0 MiB contiguous)
ZONE                   FREE   BLOCKS  LARGEST  UNUSABLE  STATE
node0/DMA          15.0 MiB        7  4.0 MiB      6.7%  SKIPPED
node0/DMA32         2.9 GiB     1508  4.0 MiB      0.1%  OK
node0/Normal        259 MiB      122  4.0 MiB      5.7%  OK
vmstat: compact_stall=0  compact_fail=0  compact_success=0  thp_fault_alloc=0  thp_fault_fallback=0
STATUS: OK
(exit 0)

$ ruby buddyinfo_frag_report.rb   # fixture: 2-node database host, 41 days uptime
memory fragmentation report - target order 9 (2.0 MiB contiguous)
ZONE                   FREE   BLOCKS  LARGEST  UNUSABLE  STATE
node0/DMA          15.0 MiB        7  4.0 MiB      6.7%  SKIPPED
node0/DMA32         268 MiB        1  2.0 MiB     99.3%  CRITICAL
node0/Normal        712 MiB        0  256 KiB    100.0%  CRITICAL
node1/Normal        2.7 GiB      907  4.0 MiB     34.4%  OK
vmstat: compact_stall=18422  compact_fail=16903  compact_success=1519  thp_fault_alloc=90211  thp_fault_fallback=44780
[NOTE] direct compaction failed 16903 of 18422 times since boot
[NOTE] 44780 huge-page faults fell back to 4 KiB pages since boot
  -> try a manual compaction: echo 1 > /proc/sys/vm/compact_memory (root)
  -> for huge pages, reserve them at boot (hugepages=N) before memory fragments
STATUS: CRITICAL
(exit 2)

$ ruby buddyinfo_frag_report.rb --order 4   # same fixture, 64 KiB blocks
memory fragmentation report - target order 4 (64.0 KiB contiguous)
ZONE                   FREE   BLOCKS  LARGEST  UNUSABLE  STATE
node0/DMA          15.0 MiB      240  4.0 MiB      0.0%  SKIPPED
node0/DMA32         268 MiB     1439  2.0 MiB     66.4%  OK
node0/Normal        712 MiB      488  256 KiB     95.7%  CRITICAL
node1/Normal        2.7 GiB    42732  4.0 MiB      3.4%  OK
vmstat: compact_stall=18422  compact_fail=16903  compact_success=1519  thp_fault_alloc=90211  thp_fault_fallback=44780
[NOTE] direct compaction failed 16903 of 18422 times since boot
[NOTE] 44780 huge-page faults fell back to 4 KiB pages since boot
  -> try a manual compaction: echo 1 > /proc/sys/vm/compact_memory (root)
  -> for huge pages, reserve them at boot (hugepages=N) before memory fragments
STATUS: CRITICAL
(exit 2)
```

## Troubleshooting

- **DMA32 or Normal shows CRITICAL right after boot.** Check `--order`. Order 9 assumes 4 KiB pages; on a 64 KiB-page kernel order 9 is 32 MiB, which is rarely free anywhere. Pass a smaller order.
- **`order must be 0..10`.** Your kernel exposes 11 orders. Some newer or custom kernels have a different maximum; the script reads the limit from the file and tells you the valid range.
- **High index but no symptoms.** Fragmentation only hurts when something asks for a large block. If nothing on the host uses huge pages or jumbo frames, lower the order to match what your workload really requests.
- **Manual compaction did not help.** Unmovable kernel allocations pin blocks in place. Compaction can only move user pages. In that case the durable fix is reserving huge pages at boot, or a planned restart of the workload.
- **Numbers change between two runs.** They should. The allocator is live. Run it a few times, or schedule it and watch the trend.

## Extending

- Write the index to a state file each run and alert on the trend, so you hear about a zone heading for 0.95 a week early.
- Add a `--compact` flag that writes to `/proc/sys/vm/compact_memory` when run as root, then re-reads and reports before and after.
- Read `/proc/pagetypeinfo` (root only) to split the free lists by migrate type and show how much is pinned by unmovable allocations.
- Emit Prometheus gauges per zone and order for the node_exporter textfile collector.

## References

- [Linux kernel docs: the /proc filesystem (buddyinfo)](https://www.kernel.org/doc/html/latest/filesystems/proc.html)
- [Linux kernel docs: vm sysctls (compact_memory, extfrag_threshold)](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/vm.html)
- [Linux kernel docs: Transparent Hugepage Support](https://www.kernel.org/doc/html/latest/admin-guide/mm/transhuge.html)
- [Ruby docs: Struct](https://docs.ruby-lang.org/en/master/Struct.html)

## License

MIT, see the repository root.
