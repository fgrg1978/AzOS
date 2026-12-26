# Memory objects: page index, object table, block classes, transfers, SECRET

> **Status:** draft
> **Supersedes:** none
> **Superseded by:** none

## Summary

A memory object (`MemObj`, named by a `Cap<Shm>`) is limited today by the shape
of its bookkeeping: per-page state is a set of 64-entry arrays and 64-bit
masks, the object table is a fixed array, and an object has no notion of the
block size it is mapped with. This note fixes the shape of the pieces that
lift those limits so that the later changes agree with each other and with the
ABI before it is frozen:

1. a single page index, `PageMap`, that owns all per-page state, inline up to
   64 blocks and a radix of small nodes above that;
2. an object table that grows in segments, bounded by a build ceiling and a
   per-Domain quota;
3. an object with a block class (`Span`): the unit of allocation, indexing and
   mapping is a block of 4 KiB, 64 KiB, 2 MiB or 1 GiB;
4. the memory cost of MOVE, a memory loan and SHARE, stated as terms to measure, not as
   a constant;
5. `SECRET` objects: frames taken from a pool that is outside the kernel's
   direct map;
6. the NUMA node of a frame, and the hardware dirty bit, as contracts.

It also lists the ABI bits these pieces need, so the ABI freeze can reserve
them. It contains no code.

Source: `crates/core/mm/src/memobj.rs`, `crates/core/mm/src/slot.rs`,
`crates/core/abi/src/syscall_nr.rs`, `Documentation/memory.md`,
`Documentation/design/page-size.md`.

## Contents

1. Starting point
2. The block: unit of an object
3. `PageMap`: the page index
4. The object table
5. MOVE, memory loan and SHARE: what memory pays
6. `SECRET` objects
7. The NUMA node of a frame
8. The hardware dirty bit
9. ABI bits
10. Failure modes
11. Configuration
12. Drawbacks
13. Rationale and alternatives
14. Prior art
15. Unresolved questions

## 1. Starting point

What the code does today, so that each later section can say what changes.

- **Per-page state is in one type.** `MemObj` holds a `PageMap` (section 3).
  An Anon or Contig object has up to `MM_MEMOBJ_MAX_PAGES` pages; a Paged
  object is a file, filled sparsely.
- **The table grows by segments** (section 4). `MAX_MEMOBJS`, a Kconfig value
  from 4 to 4096, is its ceiling. A Domain may own `MAX_MEMOBJS / 2`; the
  kernel owner has no quota. The last `MEMOBJ_RESERVED_SLOTS` places are for a
  Domain that owns none, so Domains that fill their halves leave room for it.
- **A `Cap<Shm>` packs an index and a generation.** `azos_common::slot_ref::SHM`
  is `Layout::fixed(12)`: 12 index bits, the rest generation. That is why
  `MAX_MEMOBJS` stops at 4096, and `memobj.rs` asserts it.
- **Metadata is charged to a Domain.** `memobj_create_spec` charges
  `size_of::<MemObj>()` bytes to `meta_key` (class `MemObjMeta` of the
  `KmemBudget`) before it takes the frames, and the last release gives both
  back. `meta_key` is the frames' payer, until that Domain ends or a receiver takes the object.
- **The page cache is one object per file.** A larger file than an object may be
  has one per window of `MM_MEMOBJ_MAX_PAGES` pages. At most `MAX_MEMOBJS / 2`
  objects are the file layer's.
- **The block size is not a property of an object.** Large leaves are chosen
  by the mapper when frames happen to be aligned and consecutive
  (`vmm::map_contig_range`), or by a 2 MiB reservation that is promoted
  (`resv.rs`); a `Contig` object is one physical run but has no block class.
- **`ATTR_NO_KERNEL_MAP` is a rule, not a barrier.** The kernel does not read
  such an object on purpose, but its frames are in the direct map
  (`addr::phys_to_virt`), which `uaccess` and the other readers use.
- **The frame descriptor has no node.** `FrameDesc` is 32 bytes with no room
  for one, and `pmm::alloc(order, colour_mask, node)` ignores `node`. Frame
  flags use bits 0 to 4 and 6; bit 5 is free.
- **The architecture contract has no dirty bit.** `Mmu` has
  `pte_accessed_bit` and no reader or cleaner of a dirty bit. A page under a
  writable mapping is treated as dirty.

Source: `crates/core/mm/src/memobj.rs` (`MemObj`, `PagedState`,
`memobj_create_spec`, `memobj_move`),
`crates/core/common/src/slot_ref.rs`, `crates/core/mm/src/frame.rs`,
`crates/core/mm/src/pmm.rs`, `crates/core/mm/src/addr.rs`,
`crates/core/syscall/src/file_map.rs`, `arch/api/src/lib.rs`.

## 2. The block: unit of an object

An object is a sequence of **blocks**. The block is the unit of allocation, of
the index of section 3, of the frame the object hands out, and of the largest
single leaf a mapper may write for it. Today every object has the base page as
its block; this section adds the other sizes.

The block class is a size in bytes, the same on every ISA and granule, so one
call means one thing everywhere. What changes per ISA is how a block is mapped.

| Class | Bytes | riscv64 (4 KiB page) | x86_64 (4 KiB page) | aarch64 4 KiB | aarch64 16 KiB | aarch64 64 KiB |
|---|---|---|---|---|---|---|
| base | one page | 4 KiB leaf | 4 KiB leaf | 4 KiB leaf | 16 KiB leaf | 64 KiB leaf |
| 64 KiB | 65536 | Svnapot run | none (16 leaves) | contiguous run | 4 leaves | one leaf |
| 2 MiB | 2097152 | level-1 leaf | level-1 leaf | level-1 leaf | contiguous run | contiguous run |
| 1 GiB | 1073741824 | level-2 leaf | level-2 leaf, if CPUID reports 1 GiB pages | level-2 leaf | contiguous run of level-1 blocks | two level-1 blocks |

Facts behind the table: aarch64 block and contiguous sizes per granule are
those of the Linux arm64 huge-page documentation (4 KiB: 64 KiB contiguous,
2 MiB block, 32 MiB contiguous, 1 GiB block; 16 KiB: 2 MiB contiguous, 32 MiB
block, 1 GiB contiguous; 64 KiB: 2 MiB contiguous, 512 MiB block, 16 GiB
contiguous). Svnapot covers one size, 64 KiB, in this tree
(`arch/api/src/contig.rs`). x86_64 reports 1 GiB pages in
`CPUID.80000001H:EDX[26]`. The table says what is possible; the choice is
made by detection, never by a constant (`Mmu::pte_make_contig_leaf`,
`contig_run_pages`, the `RV_SVNAPOT_*` and `A64_CONTIG_HINT` options).

**Mapping rule.** For each block, in order: the largest leaf size the ISA
and the build support that the block's virtual and physical addresses are
aligned to, that fits the remaining length, and for which every word would
carry the same attributes; otherwise the next smaller. A contiguous run is a
hint the hardware may ignore, so the guarantee of a class is the **physical
contiguity and alignment of the block**, never a TLB gain. Where the ISA has
no leaf of a block's size the block maps with smaller leaves and is still
physically one block.

**What a class needs from the allocator.** A block of class `C` is one buddy
block of order `log2(C / PAGE_SIZE)`. A class larger than the buddy's largest
block (`PMM_MAX_ORDER`; the default of 14 gives 64 MiB at a 4 KiB page, so a
1 GiB block needs 18) cannot be served by that build and is refused as
`Invalid`, which tells it apart from `NoMem` (not enough memory now). A block
that has to be zeroed is zeroed when it is allocated, whole, outside the table
lock and never in the fault path.

**Creation word.** `SYS_MO_CREATE` keeps `a0` as a count of base pages; with a
class it must be a multiple of the block, otherwise `Invalid`. The class is a
3-bit field at bits 27:25 of the creation word (used today: bits 1:0 mode,
15:8 kind, 23:16 attributes, 24 clone, 31:28 mobility class; bits 27:25 are
unused and refused as unknown). 0 is the base
page; 1, 2 and 3 are 64 KiB, 2 MiB and 1 GiB; 4 to 7 are reserved and answer
`Invalid`. The kind stays `Anon` or `Contig`; the class is a second property.
With `SHM_CREATE_CLONE` the class field must be 0 or equal to the source's
class, otherwise `Invalid`: the clone takes the source's class and is never
re-blocked, and a field that is ignored on one path could never gain a meaning.

**Breaking a block.** A leaf larger than the base page is split before part of
it is unmapped, re-protected or revoked, exactly as a promoted 2 MiB leaf and a
contiguous run are today (`split_user_mega`, `break_contig_run`, with the
break-before-make gate of `page-size.md`). Splitting changes the mapping, not
the object: the frames stay one block.

Source: `crates/core/mm/src/vmm_walk.rs` (`map_user_mega_range`,
`map_contig_range`), `arch/api/src/contig.rs`, `arch/api/src/lib.rs`,
`crates/core/mm/src/buddy.rs`, `config/limits/Kconfig.limits`
(`PMM_MAX_ORDER`), `crates/core/abi/src/syscall_nr.rs` (`SYS_MO_CREATE`),
`crates/core/abi/src/mobility.rs`.

## 3. `PageMap`: the page index

`PageMap` is the one type that holds the per-block state of an object. No
other field of `MemObj` or `PagedState` carries per-block state, and no code
outside it indexes a block.

**State per block.** The slot word of `crate::slot` (a frame, a marker for a
compressed or swapped block, or empty) and the flags `cow_shared`, `out`,
`transit`, `dirty` and `flushing`, plus the count of fault installs in flight.
The flags keep the meanings they have today, so a change to move them is a
refactor with unchanged behaviour. Every method answers for one block, a run
or a range of blocks.

**Two shapes behind one API.**

- *Inline*, the first 64 blocks of every object: in the header, no
  allocation.
- *Tree*, above 64 blocks: runs of **64 blocks** under nodes of 64 children.
  A run holds the slot words, one word of bits per flag and the fault-install
  counts, 696 bytes; a node is 1024. One level of nodes covers 4096 blocks
  (16 MiB at 4 KiB), two cover 262144 (1 GiB), three 64 GiB. The depth is
  fixed at creation from the block count, because an object never resizes.
  Runs and nodes are boxed values of the kernel heap: the tree has no unsafe
  code, and dropping a map frees it.

The run is 64 blocks because that is what a word of bits covers, and what the
hooks of the architecture answer for at a time (the accessed, dirty and written
state of a range of leaves). A flag of 64 blocks is read, set and tested as one
word, and a count per flag answers "any?" for the whole object without a walk.
Larger leaves with the flags in the slot words, eight bytes a block instead of
eleven, were considered: every range test would read a word per block under the
table lock.

**Range API.** The operations that matter are over ranges: `runs(from, to)`
gives each run with the bits of its blocks in the range, and `any_in`, `all_in`,
`add` and `clear` work on those. Per-block `frame`, `has` and `put` exist for
the fault path.

**Allocation and the lock.** Nodes are allocated and freed outside the
`MEMOBJS` lock. The lock only links a finished node into its parent and
unlinks one, as today's frame fill is made outside it and installed under it.

- An Anon or Contig object is fully populated at creation: it builds its whole
  `PageMap` before it takes a table slot, and a failure anywhere is `NoMem`
  with everything given back (frames, nodes, the metadata charge).
- A Paged object is sparse: a leaf is allocated when the first block in its
  range is filled. A failed node allocation is a **fault error** to the thread
  that faulted (`NoMem`), never a panic in the fault path and never a
  half-linked node. An emptied run keeps its place until the file is cut before it
  or the object ends.

**Charge.** Each node's bytes are charged to the object's `meta_key` as
`MemObjMeta`, all or nothing, and given back with the node. For a kernel-owned
Paged object no Domain pays; the page-cache limit counts node bytes with its
frames so the cache cannot grow past its bound through metadata. A run and its
share of a node cost about 11 bytes per block, 1/370 of a 4 KiB block.

**Clone.** A clone gets its own `PageMap`, filled by copying the source's slot
words and marking the copied blocks `cow_shared` on both sides; the frames are
shared through `FrameDesc::refcount`, as now. Nodes are never shared between
two objects. The cost is linear in the number of blocks, not constant; a
clone of a Span with 2 MiB blocks copies 512 times fewer words than one of
4 KiB blocks for the same bytes.

**Source of an index.** A `Cap<Shm>` and the holder's recorded window
(`map_off`, `map_pages`) are in blocks; a window is checked at map and at
fault (`maps_page`).

Source: `crates/core/mm/src/memobj.rs`, `crates/core/mm/src/slot.rs`,
`crates/core/mm/src/memobj/page_map.rs`, `crates/core/mm/src/memobj/holder.rs`,
`config/limits/Kconfig.limits` (`MM_MEMOBJ_MAX_PAGES`), `crates/core/mm/src/budget.rs`.

## 4. The object table

**Segments.** The table is a list of segments of 64 objects, allocated on
demand from the kernel heap. An object's index is `segment * 64 + slot`.
A segment is never returned once allocated: its per-slot generation counters
must outlive its objects, so that a capability to a freed object never
resolves to a later object at the same index. A generation never restarts
because the table grew. One word per slot names its owner, 0 for a free slot:
a search for a free slot and a Domain's count read those words, never the
headers.

**Index width.** A `Cap<Shm>` packs `(index, generation)` into the 32-bit
resource word of the capability slot with `Layout::fixed(12)`: 12 index bits and
20 generation bits, above the 16 every packed kind keeps (`MIN_GEN_BITS`). The packed
resource is a kernel-internal field of the capability slot: slot words, the
handle generation, seal masks and topology rows do not carry it. Two edges are
visible and are not new: `SYS_CAP_INFO` accepts a resource from user space,
and with a 12/20 split a packed value can equal a kernel-region key (the
`0x5354_xxxx` keys) after about 341 thousand reuses of one slot; the lookup
only finds capabilities the caller holds, so it is not an escalation. The
flight recorder logs the raw value.

**Generation wrap.** The generation of an object index has its own wrap rule,
not the one of the capability-table handle generation. When a slot's
generation passes its maximum, `take_slot_gen` answers `Wrap` and the index is
swept (`sweep_index`, `revoke_index_in_every_table`): every capability
to that index is revoked in every table before the slot is used again. A
stale capability therefore never resolves to a later object at any width. The
sweep runs in the context of the creating caller and takes the table locks one
at a time. One Domain can force at most one sweep per million create and release
cycles of one slot, and each cycle costs it a system call and a charge. The
sweep bitmap has 512 bytes for the 4096 indexes.

**Ceiling and quota.**

- The global ceiling is `MAX_MEMOBJS`, with a default per hardware class (8, 128,
  512 and 2048).
- A Domain's quota is a fraction of the ceiling and applies to every object
  made for the Domain, **including objects the kernel owns on its behalf**
  (file windows, mapped files, pipes). The kernel owner's exemption covers
  only the objects the kernel makes for itself at boot. A Domain that maps many
  files fills its own quota and is refused (`NoMem`); it cannot fill the global
  table.
- The memory of a segment is the kernel's; each live object pays
  `size_of::<MemObj>()` and its nodes to its `meta_key`, so what a Domain can
  cause the table to hold is bounded by its quota times that cost.

**A Paged object per file.** A file's cache is one Paged object, a tree of runs
filled sparsely. A range of
the file is mapped through the holder window, so the capability needs no new
caveat kind: the window bounds every map and every fault, and it is checked at
both. Residency of a cached page is not observable from another Domain: no
call reports it, and the time a fault takes is the only channel left. Pages
are charged to the Domain whose access brings them in, up to a per-Domain
share of the cache. A Domain that the topology marks as isolated uses the
shared page too: a copy of its own needs a rule for writes, which is not
written (section 15).

Source: `crates/core/mm/src/memobj/table.rs`, `crates/core/mm/src/memobj.rs` (`MemObjTable`,
`next_gen`), `crates/core/common/src/slot_ref.rs`,
`crates/core/caps/src/objref.rs`, `config/limits/Kconfig.limits`
(`MAX_MEMOBJS`), `crates/core/syscall/src/file_map.rs`.

## 5. MOVE, memory loan and SHARE: what memory pays

This section states the memory cost of three ways to give an object to
another Domain. An IPC transfer today is `CAP_MODE_MOVE` (MOVE) or
`CAP_MODE_DUP` (SHARE). A memory loan is not an IPC mode and is not the
priority or budget lending of a call; whether the IPC design adopts it, and
the rights it carries, is that design's to decide.

| Term | MOVE (`memobj_move`) | SHARE (duplicate, receiver maps) | Memory loan with a mapping, taken back |
|---|---|---|---|
| Sender leaves | cleared: one per leaf of the sender's mapping | none | none |
| Shootdown | the sender's space, over its mapped range, on the CPUs that ran it | none | the receiver's space, over its mapped range |
| Receiver leaves | written at its `SYS_MO_MAP` | written at its `SYS_MO_MAP` | written at its `SYS_MO_MAP` |
| Charge | none; when the receiver takes the object it borrows it, and the sender's charge goes back | frames stay with the owner, and the receiver borrows them | frames stay with the lender, and the receiver borrows them |
| Holder row | one moved or merged | one added | one added, one removed |
| Copy of data | none | none | none |

Statements this note makes about cost:

- Leaves written and cleared are proportional to the number of **leaves**, so
  an object mapped with 2 MiB leaves needs fewer than one mapped with 4 KiB
  leaves. That is a count, not a time.
- A shootdown is one per gathered batch of pages (`UNMAP_GATHER_PAGES`), and
  above `TLB_FLUSH_CEILING_PAGES` a flush of the whole address space. How a
  range becomes invalidations belongs to the ISA: a loop of per-page
  operations, a ranged operation, or a flush of the whole space. The cost of
  moving a 1 GiB block is therefore **not** the cost of moving a page, and
  this note makes no claim that a block moves at the price of one entry. The
  size at which a larger block starts to pay is a measurement; the benchmark
  for it reports that size.
- MOVE takes the sender's mapping and clears its leaves with the table lock
  held (`take_mapping_root_locked`, `unmap_range`), as `memobj_move` does today.
  The time held grows with the range, so a MOVE of a large object is two steps,
  the way `munmap` of a mapped region is (`memobj_unmap_begin_ref`,
  `memobj_unmap_end_ref`). The first step marks the sender's row as in flight
  and takes the mapping under the lock; the leaves are cleared and the
  shootdown runs outside it. Row, ownership and charge pass to the receiver
  only in the second step, after the shootdown has returned on every CPU that
  ran the space. Until then the receiver's `SYS_MO_MAP` and the sender's own
  map answer `Busy`.
- Order: the capability reaches the receiver's table before the move hook
  runs, so the guarantee is made by the second step and not by the first: the
  sender's translations are gone on every CPU that could hold them before the
  receiver can map the object, and the IPC message is posted only after that
  step. A MOVE that posts before its shootdown is not allowed. The cost of
  the shootdown lands on the transferring caller and its deadline.
- A memory loan whose receiver never maps the object (it reads and writes
  through the kernel's bounded calls) has nothing to invalidate when taken
  back, which would remove the shootdown from the path of a real-time
  revoker. That holds only with a fence the memory side does not have yet.
  `memobj_with_span_ref` is keyed by object and checks no holder row, so a
  borrower that resolved its capability before the revoke could still copy
  after it. The primitive to build is a holder-checked bounded copy: the
  borrower's row (key, references, loan generation) is checked in the same
  table hold as the copy, each hold copies at most a fixed number of bytes,
  and the revoker waits for at most one such copy. It serves only objects
  that are contiguous, read-write, not `NO_KERNEL_MAP` and not shared by COW
  (the span call does today); a non-contiguous, `NO_KERNEL_MAP` or `SECRET`
  object cannot be lent unmapped.

Source: `crates/core/mm/src/memobj.rs` (`memobj_move`, `memobj_clone`,
`memobj_warrant_swept`, `memobj_with_span_ref`, `memobj_unmap_begin_ref`),
`crates/core/mm/src/vmm_walk.rs`.

## 6. `SECRET` objects

A `SECRET` object holds data the kernel never reads and that no frame of the
direct map aliases: key material, tokens. It is an opt-in attribute of a
`SYS_MO_CREATE` object, in the attribute byte at bit 3 (value 8; 1, 2 and 4
are `SWAPPABLE`, `NO_KERNEL_MAP` and `VOLATILE`).

**The pool.** SECRET frames come from one pool: a single, physically
contiguous region taken from the page allocator once, at boot, and removed
from the kernel's direct map on the boot CPU, before the secondary CPUs start
and before any user root exists. Its size is a fraction of RAM with a Kconfig
ceiling (section 11); the size is zero on builds that cannot afford it (micro,
hard real time). No object takes memory from the page
allocator at run time to make a SECRET object, so a user cannot fragment the
direct map by creating one: the direct map is changed once, by the kernel,
before user code runs.

- *4 KiB granule (all ISAs):* the region is a whole number of 2 MiB level-1
  leaves, removed from the direct map as leaves. Nothing is split, provided no
  leaf larger than that covers the region: a larger leaf over it (a 1 GiB leaf
  where an ISA builds one) is split at boot, as the end blocks below are.
- *aarch64 16 KiB and 64 KiB:* there is no 2 MiB leaf (a level-1 block is
  32 MiB or 512 MiB). The region is rounded to the granule's base page. The
  level-1 blocks it covers are removed whole; the block at each end that it
  only partly covers is split into base-page leaves once, at boot, with the
  break-before-make sequence on the boot CPU. The rule is the same for every ISA: a direct-map leaf larger than the unit
  of removal is split once, at boot, on the boot CPU. At most the blocks at
  the two ends, and any larger leaf over the region, are ever split.
- A removed leaf is set to zero, the whole word: never "valid bit cleared,
  frame number left". A not-present entry that still holds a frame number is
  readable speculatively on x86 (L1TF, CVE-2018-3620; Linux inverts such
  entries). The same holds for the window entry below.
- If a leaf of the region cannot be removed, the pool is empty and the event
  is recorded; the system continues without SECRET objects. It never serves a
  SECRET object from a frame that is still in the direct map.

**The frame.** A frame flag in bit 5 of `FrameDesc::flags` (free today) marks pool
frames. `pmm::free` and `pmm::claim` refuse a frame that carries it, and a pool
frame never passes through `zero_new_page` or the page allocator's free path.
The pool has its own free list.

**One question, one place.** `is_secret_pa(pa)` is a range test against the
pool region (two comparisons, constant false when the pool is 0). Every
reader of a user frame through `phys_to_virt` goes through one checked
accessor that answers `None` for a SECRET frame: `uaccess` (the copy readers and the futex word reader, `cas_u32`), the
compressed pool and swap writers, compaction, memory scrubbing, the gdbstub and
inspect readers, and the core and crash dumps. The check is on the translated
physical address, at the point where `phys_to_virt` is used today, never on
the virtual address before the walk. A kernel copy to or from a SECRET page is
refused with the fault status of a bad user address, not with a kernel fault.
A system call that takes a buffer in SECRET memory therefore fails; a service
that needs to hand secret bytes to the kernel copies them to ordinary memory
first. The accessor is what makes a new reader's missing check a refusal and
not a crash or a leak.

**Zeroing.** The pool is zeroed when carved and every frame is zeroed when it
is released, not when it is allocated, so data does not stay in RAM beyond its
use. The order is fixed:

1. the last holder's mappings of the frame are cleared and their shootdown has
   completed on every CPU (a stale user entry could otherwise write after the
   zero, or read the next owner's data);
2. the kernel maps the frame at a window slot, zeroes it, and clears the slot
   to zero;
3. the frame waits in a quarantine list until a **broadcast** invalidation of
   the window (aarch64 `TLBI` inner-shareable, riscv remote `sfence.vma`, x86
   IPI) has completed on every CPU;
4. only then does it join the free list.

Invalidations are batched over the quarantine, not issued per frame.

The window is an exposure and is bounded, not absent: while a frame is in a
slot, another CPU can fill that translation speculatively before the zero
completes, and the secret is still there. There is one slot per CPU, never
shared, interrupts are off while it is mapped, and the slot is used for
nothing else. Where the last holder still maps the frame at release, the
frame is zeroed through that user mapping before it is cleared and the kernel
alias is skipped. The design is stronger than a pool that restores the direct
map and then zeroes, but it does not claim that no alias ever exists.

**Object rules.** A SECRET object is Anon only and:

- implies `ATTR_NO_KERNEL_MAP`; with `SWAPPABLE`, `VOLATILE`, `Contig`, a
  device-visible mapping or `SHM_CREATE_CLONE` it is `Invalid`;
- is never compressed, swapped, migrated, scrubbed or dumped;
- is never copied by COW: a fork child gets no mapping of it (`memobj_inherit_ref`
  refuses to inherit it); sharing is an explicit capability transfer, and an
  unmapped memory loan (section 5) cannot carry it, because the kernel copy
  is refused;
- has a per-Domain quota of pool frames, charged like other memory, so a Domain
  cannot drain the pool for the others. A quota is a ceiling, not a
  reservation: Domains at their quotas can still exhaust the pool together,
  and a Domain that needs a guarantee takes a reserved share through the
  topology. An empty pool or an exhausted quota is `NoMem`, with no fallback
  to ordinary frames;
- may be created by any Domain within its quota in the General posture and
  only by a Domain the topology grants in the Hardened posture (a field of the
  topology format, not a syscall bit).

**Proof obligation.** A change that builds the pool carries a test that walks
the **whole kernel half** of the kernel root and of a fresh user root (the
direct map, any boot identity or higher-half leftovers, the image map; on x86
also the root the entry trampoline uses) and finds no translation that
overlaps the pool. The walk tests the range of each leaf for overlap with the
pool, not equality with a pool frame, so a 1 GiB or a 32 or 512 MiB block over
the pool is found. It runs on all three ISAs and on the aarch64 16 KiB and
64 KiB granules, after the secondary CPUs are up and after a first release
(window cleared). Mutations that turn it red: skip one leaf removal; skip the
split of an end block; leave the window entry after a zero; leave a frame
number in a cleared word. The tests `uaccess_refuses_secret` and
`fork_never_copies_a_secret_page` are part of the same change.

**Limit.** The pool is hidden from the CPU's kernel mappings, not from a device
that can DMA to any physical address. The pin, DMA-map and IOMMU-map paths
refuse a pool frame, and a SECRET object is refused as device-visible at
create. An IOMMU domain in pass-through (identity) mode reaches the pool, so
the Hardened posture grants SECRET only where devices are in translated
domains. Without an IOMMU a device can read the pool. A SECRET object is also
refused as guest RAM of a hypervisor: stage-2 tables are outside the kernel
half the walk covers.

Zeroing on release does not cover a warm reset, kexec or a panic: the pool's
contents survive them. The panic path never dumps the pool or the window
slots; an orderly reboot or kexec zeroes the pool frames still in use through
the window; on UEFI the platform-reset-attack mitigation of the TCG (the MOR
variable) is set while the pool holds data.

Source: `crates/core/mm/src/frame.rs`, `crates/core/mm/src/pmm.rs`,
`crates/core/mm/src/vmm_boot.rs` (`split_mega_range`),
`crates/core/mm/src/vmm_walk.rs` (`unmap_kernel_range`),
`crates/core/mm/src/uaccess.rs`, `crates/core/mm/src/addr.rs`,
`crates/core/mm/src/memobj.rs` (`memobj_inherit_ref`, `ATTR_NO_KERNEL_MAP`).

## 7. The NUMA node of a frame

The node is derived from the physical address, not stored: a table of
`(first frame, last frame, node)` ranges built at boot from firmware (ACPI
SRAT and SLIT where ACPI is used; the `numa-node-id` and `distance-map`
properties of the device tree otherwise), and `node_of(pfn)` is a search in it.
A build or machine with one node has one range and a constant answer, so it
pays nothing, and `FrameDesc` does not grow. A buddy block never crosses a node
boundary, so a block, and therefore a Span block, is in one node.

An allocation names a node (`pmm::alloc` already has the parameter) and falls
back to the nearest node by the distance table. A frame's node is a property
of the physical frame; `PageMap` stores none. The topology format already has
`[numa.NAME]` rows (a node id up to `NUMA_NODE_MAX` and its CPUs). The SECRET
pool is one region on the boot CPU's node. Per-node reclaim and a home node
for a Domain are not part of this note.

Source: `crates/core/mm/src/pmm.rs` (`alloc`, `ANY_NODE`),
`crates/core/mm/src/frame.rs`, `crates/core/topology/src/types.rs`
(`NumaSpec`, `NUMA_NODE_MAX`).

## 8. The hardware dirty bit

A page under a writable mapping is dirty today, because nothing can ask the
hardware. `msync` of a large file with one touched page writes all of it.
The contract adds two methods to `Mmu`:

- `pte_hw_dirty(word) -> bool`: the leaf records a write since it was last
  cleaned;
- `pte_make_clean(word) -> u64`: the word with the record cleared.

The default implementation is software: `pte_hw_dirty` is always true and
`pte_make_clean` returns the word unchanged, which is today's behaviour. Each
ISA overrides it where the hardware helps.

| ISA | Hardware dirty | Software fallback |
|---|---|---|
| x86_64 | the D bit of the entry | none needed |
| aarch64 | FEAT_HAFDBS dirty state: `TCR_EL1.HD` set, leaf with `DBM` (bit 51) and `AP[2]` clear means dirty, `AP[2]` set means clean-writable; today only `HA` is enabled | a clean leaf is mapped read-only and the write fault marks it dirty |
| riscv64 | the D bit with Svadu, when firmware has set `menvcfg.ADUE` (detected from the ISA string and the firmware's answer) | Svade: the first store to a page with D clear faults and the kernel sets D |

Rules that make it correct:

- **Cleaning needs a shootdown before the write-back copies.** A TLB entry that
  still holds the page as dirty lets a store go through without writing the
  entry. Write-back clears D through the object's mappings (the holder
  records), shoots down, and only then reads the page; a store after that sets
  D again and the page stays dirty (the `flushing` rule is unchanged).
- **A frame a device can write is never cleaned.** A `device_visible` or pinned
  frame is always dirty: a device write does not set the leaf's bit, and a page
  cleaned under a DMA is the corruption pinned pages already cause elsewhere.
- **No `DBM` on a copy-on-write leaf or on a leaf that is read-only by policy**,
  and `pte_perms().write` treats a leaf with `DBM` as writable, so a store
  never bypasses the COW fault.
- **aarch64 CPUs with the DBM erratum** (Cortex-A55 and Kryo4xx Silver, both listed
  for erratum 1024718 in the Linux arm64 errata table) do not use hardware dirty:
  it is chosen by CPU identification at boot, like the break-before-make
  level, and the weakest CPU counts.

Source: `arch/api/src/lib.rs` (`Mmu`, `pte_accessed_bit`),
`arch/aarch64/src/mmu/setup.rs`, `arch/aarch64/src/cpu/features.rs`,
`crates/core/mm/src/memobj.rs` (`PagedState`, `memobj_paged_writeback_ref`).

## 9. ABI bits

Every bit this note needs from the ABI, so the reservation is made together
before the surface freezes. A value reserved and not yet served answers
`Invalid` and creates nothing.

| Surface | Reservation | Used by |
|---|---|---|
| `SYS_MO_CREATE` attributes, bits 23:16 | the SECRET attribute, value 8 | section 6 |
| `SYS_MO_CREATE` word, bits 27:25 | block class: 0 base, 1 64 KiB, 2 2 MiB, 3 1 GiB, 4 to 7 refused; with `SHM_CREATE_CLONE` the class must be 0 or the source's, else `Invalid` | section 2 |
| `SYS_MO_CREATE` `a0` | stays a count of base pages; a multiple of the block when a class is set | section 2 |
| `PORT_EVENT_PRESSURE` | the layout does not change (16 bytes, `code` as a 16-bit field at offset 10), the meaning of `code` does: it is defined per source type, and for this event it is the stall in per-mille over the measured window that ended at the event; `source_id` keeps the frame-budget level 0, 1 or 2; the event fires on a change of level, as today, not once per window; it is not a coalesced kind; further events (memory-full, CPU-some) take the next free `PORT_EVENT_*` numbers, 13 and 14 (12 is held) | pressure service |
| `SYS_MO_MAP` | one flag bit reserved for a tagged mapping, refused outside aarch64 MTE, with the rule that user addresses are untagged once at the boundary | memory tagging |

No new caveat kind is needed for a file range: it is the holder window. The
SECRET grant is a topology format field. The `Cap<Shm>` index width is internal
to the capability slot (section 4).

Source: `crates/core/abi/src/syscall_nr.rs` (`SYS_MO_CREATE`, `SHM_ATTR_*`,
`SHM_CREATE_CLONE`, `PORT_EVENT_PRESSURE`), `crates/core/abi/src/mobility.rs`.

## 10. Failure modes

| Case | Result |
|---|---|
| Count not a multiple of the block, class 4 to 7, class larger than the build's largest buddy block, `SECRET` with a refused attribute | `Invalid`, nothing created |
| No aligned block free, pool empty, quota reached, table at its ceiling, metadata charge refused | `NoMem`, everything given back |
| Radix node allocation fails at create | `NoMem`, nothing created |
| Radix node allocation fails in a fault on a sparse object | the faulting thread gets a fault error; no panic, no partial node |
| Kernel read or write of a SECRET page | refused as a bad user address |
| Clean of a frame a device may write | not done; the page stays dirty |
| Capability from before a table growth | still resolves only while index and generation match |

## 11. Configuration

| Symbol | Meaning |
|---|---|
| `MAX_MEMOBJS` | becomes the table ceiling; range widened with the `Cap<Shm>` layout |
| `PMM_MAX_ORDER` | largest buddy block, which bounds the block class a build serves |
| `RV_SVNAPOT_*`, `A64_CONTIG_HINT` | detection of the 64 KiB run (unchanged) |
| `KHEAP_SLAB_MAX_CLASS` | must be at least the node size for a build that has the radix |

Two symbols are new, and their names are proposals until a change adds them:

```
MM_MEMOBJ_MAX_PAGES   largest object in base pages; default by RAM class;
                      64 or less compiles the radix out
MM_SECRET_POOL_MIB    SECRET pool size; 0 removes SECRET and its code paths
```

The SECRET frame flag and the SECRET attribute value (8) are named in
sections 6 and 9 and are likewise introduced by the change that implements them.

Source: `config/limits/Kconfig.limits`, `crates/core/mm/Kconfig.mm`,
`config/arch/Kconfig.isa-aarch64`.

## 12. Drawbacks

- A block class makes an object less flexible: a 2 MiB block is wholly
  resident, wholly charged and wholly one node. A 1 GiB class fails with
  `NoMem` on a fragmented machine.
- The radix adds a descent to the fault path of a large object and a second
  structure to keep consistent with the frame table; the inline shape keeps
  today's cost for a small one.
- A SECRET pool is memory other uses cannot have, and a kernel call cannot take
  a buffer in it.
- A table that never shrinks holds the memory of its highest use.
- Cleaning a dirty bit needs a shootdown per write-back batch.

## 13. Rationale and alternatives

- *A larger fixed array in `MemObj`.* Rejected: its size multiplies by the
  table size and by the 64 now in every object, for objects that are
  mostly small.
- *A hash table of pages.* Rejected: no ordered range walk, which is the
  operation that matters (map, drop, write-back).
- *Nodes of 512 slots.* A node of 4096 bytes is not a slab class of the
  default list and is a whole page on a 16 KiB granule; 256 slots fit the
  largest default class and cost one more level only above 256 MiB at 4 KiB,
  which a block class avoids for the objects that are that large.
- *COW trees shared between clones.* Rejected: a long chain makes every walk
  and every release pay for its history; a clone copies its index once.
- *A SECRET pool per object, taken from the page allocator.* Rejected: it lets
  a user fragment the direct map at run time. The pool is fixed once, at boot.
- *Removing every secret frame from the direct map one page at a time.*
  Rejected for the same reason, and for the TLB cost of a map of 4 KiB leaves.
- *The kernel zeroing a SECRET frame through a normal mapping.* Not possible:
  the frame has none.

## 14. Prior art

- Linux XArray: 64-slot nodes and a range iterator (`xas_for_each`) that
  replaces an index-at-a-time walk
  (https://docs.kernel.org/core-api/xarray.html). This design takes the range
  iterator and uses wider nodes.
- Zircon VMO clones with a hidden parent: per-page "already copied" bits on
  the hidden node, merging when a child is removed, and a recursion risk in
  long chains, in the kernel's own comments
  (`zircon/kernel/vm/vm_cow_pages.cc`, `fuchsia.googlesource.com`). This
  design has no hidden node.
- Linux `memfd_secret`: secret pages leave the direct map; when it was merged
  (5.14) it was disabled unless `secretmem_enable=` was given
  (https://lwn.net/Articles/865256/). This design differs in taking the pages
  from a pool fixed at boot.
- Linux arm64 huge pages per granule
  (https://docs.kernel.org/arch/arm64/hugetlbpage.html), the Linux errata
  table for 1024718 (https://docs.kernel.org/arch/arm64/silicon-errata.html).
- Linux write-back and pinned pages: LWN, "The trouble with get_user_pages()"
  (https://lwn.net/Articles/753027/).
- RISC-V Svadu and Svade: the privileged specification chapter
  (https://docs.riscv.org/reference/isa/v20240411/priv/svadu.html).
- Linux device-tree NUMA binding, `numa-node-id` and `numa-distance-map-v1`
  (now a schema in dt-schema).
- Navarro, Iyer, Druschel, Cox, "Practical, transparent operating system
  support for superpages", OSDI 2002, for reservations.

## 15. Unresolved questions

- The file cache of an isolated Domain. A copy of its own hides from it what
  others have cached, and from them what it has; a file it writes, or one written
  while it reads, then has two copies that must agree. Until that rule is
  written every Domain shares one copy of a page.
- The name of the transferable block as a user-visible type is not chosen;
  the class field and the `Span` name above are the mechanism.
- Whether a loan is mapped or unmapped, and its rights, is the IPC design's.
- How a hypervisor guest's RAM is expressed as blocks of 2 MiB is a decision
  of the hypervisor area when it adopts the class.
- Whether a SECRET pool can be larger than one region (several nodes) is left
  until a build needs it.
