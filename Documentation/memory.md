# Memory management

This page describes how the kernel manages physical memory, how that memory is
named and shared as objects, how it is mapped into address spaces, how it is
charged to Domains, and how it is taken back under pressure. Storage-side use
of the same machinery (the file page cache) is covered again from the
filesystem side in [storage.md](storage.md).

Most of the code lives in the `azos_mm` crate (`crates/core/mm`). The object
table lives in `azos_ipc` (`crates/core/mm/src/memobj.rs`) because it is also
a capability type. Page-table words are built by the per-ISA crates behind the
`Mmu` trait (`arch/api/src/lib.rs`).

Contents:

1. [Physical allocator and frame descriptors](#physical-allocator-and-frame-descriptors)
2. [MemObj kinds](#memobj-kinds)
3. [Object rmap](#object-rmap)
4. [Page cache as a Paged MemObj](#page-cache-as-a-paged-memobj)
5. [File-backed mmap](#file-backed-mmap)
6. [Anonymous objects and slots](#anonymous-objects-and-slots)
7. [2 MiB reservations and contiguous leaves](#2-mib-reservations-and-contiguous-leaves)
8. [User stacks](#user-stacks)
9. [Copies of user memory](#copies-of-user-memory)
10. [Kept image frames](#kept-image-frames)
11. [Kernel heap](#kernel-heap)
12. [Kernel image permissions (W^X)](#kernel-image-permissions-wx)
13. [Kernel memory charged to the Domain](#kernel-memory-charged-to-the-domain)
14. [Reclaim order](#reclaim-order)
15. [Page markers](#page-markers)
16. [TLB invalidation per ISA](#tlb-invalidation-per-isa)

## Physical allocator and frame descriptors

Every frame of RAM that firmware reported has one 32-byte descriptor,
`FrameDesc`, indexed by frame number (`Pfn`, absolute from physical address 0).
`pmm::init` places the descriptor array in RAM just above the kernel image and
marks it reserved. Colour and memory node are not stored: colour is
`pfn & (colours - 1)` and the node is a function of the address.

The claim is vetted before `pmm::init` sizes the array from it (`pmm::vet_range`,
`boot/early.rs`): Kconfig `FW_MEM_CEILING_MIB` cuts a claim longer than the
board's RAM, and `FW_MEM_VET` cuts device-tree device windows (`reg` of device
nodes, PCI ECAM and `ranges`) out of it, away from the kernel image, and halts
on a claim that does not hold the image or a window that covers it.

A device window's record is held before the window is mapped, so no new task's
table misses it, and answers another caller of the same window only once the map
ended (`window_records.rs`): one that asks earlier maps the window too.

The opposite direction is one check, `vmm::check_device_window`, on every map
of a device window: the kernel's (`vmm::map_mmio_region`, which every driver,
the hardware bus, PCI BARs and host-bridge ranges reach), the framebuffer
(`vmm::map_framebuffer`) and a task's uncached grant (`phys_map::map_user`). It
refuses a window of no length, one whose end or last page or block passes the
top of the address space, one larger than Kconfig `MM_DEVICE_WINDOW_MAX_MIB`,
and one over a frame the allocator describes as free, cached or allocated. A
register window may lie only over reserved frames, and not over those the
kernel uses itself: the boot records its image, the frame descriptors, the
panic record, the device tree and, where there is one, the sanitizer's shadow,
the AP trampoline and the kept microcode (`vmm::note_kernel_span`). A
framebuffer the firmware placed is held to the same rule; one the kernel gives
a display (`WindowKind::Pixels`) may lie in its image or over allocated frames.
Other reserved frames pass, because a driver reads firmware tables there.

A kernel window is checked over the whole 2 MiB blocks a task's table replays
it in where the kernel has a root of its own (aarch64 at a 4 KiB granule), and
over its pages elsewhere (`vmm::replayed_unit`). Its page tables are made before
its first page is mapped, so a window is mapped whole or not at all.

The hardware bus asks the same check (`WindowKind::Task`) before it offers ring
3 a window: it is refused over any memory the firmware names, whoever has it,
and over registers the firmware keeps; when one of those ranges could not be
recorded (`HWBUS_PROTECTED_RANGES`), every window is. The bus refuses every
window until the boot has given it this check. A range of the kernel's own
memory that finds no entry is still refused to every register window, as part
of one range that spans all that were lost (`vmm::lost_kernel_span`), and the
boot names that range.

| `FrameDesc` field | Meaning |
|-------------------|---------|
| `refcount` | Copy-on-write share count. `0` means untracked (a single holder). An atomic updated only by compare-and-swap. |
| `flags` | The state bits below. |
| `order` | On the head frame of a free block, the block's order; `NOT_HEAD` otherwise. |
| `next`, `prev` | Free-list (and per-hart cache) links, as table indexes. |
| `zone` | The type zone the frame belongs to (`0` = none). |
| `owner` | The key of the Domain that allocated the frame, `0` for none; kept after a free as its last owner. Written only with `PMM_PAGE_OWNER`. |
| `rmap` | What holds the frame, for a walk from the frame to the records of its mappings: `0` none, else `kind << 28 \| index`; kind 1 is a page of the MemObj in table slot `index`, found in its page map. It is `0` in every frame: no holder writes it, and compaction carries it to the new frame. |

The descriptor is 32 bytes in every build (a compile-time assertion): six words
of allocator state and the two owner words. The allocating call site is not in
it. With `PMM_PAGE_OWNER` the array is followed by one `u32` site hash per
frame, sized by `frame::table_bytes`, so a build without the option carries no
site storage. Compaction, memory-error retirement and the owner record read the
same two fields; a new per-frame fact goes in a side table of its own, not in the
descriptor.
| State bit | Meaning |
|-----------|---------|
| `F_FREE` | In the buddy lists, owned by nobody. |
| `F_ALLOCATED` | Handed out by the allocator. |
| `F_RESERVED` | Never allocatable: kernel image, the descriptor array, memory-map holes. `free` refuses it; only `release_reserved` gives back frames taken with `reserve_range`, never the descriptor array's. |
| `F_PINNED` | Modifier: not to be freed or moved while set. `free` refuses a pinned frame. |
| `F_COMPRESSED` | Modifier: the contents are held compressed. |
| `F_FILE` | Modifier: the file page cache names the frame, from its fill to its drop. `free` refuses it; the cache's own drop clears it first. |
| `F_CACHED` | Free, but held in a hart's page cache: counted free, not in a buddy list. |

Allocation is a buddy allocator (`buddy.rs`). A free block of order `k` is
`2^k` frames starting at a frame number divisible by `2^k`; only its first
frame is linked into a list, but every frame of it has `F_FREE`. Orders run
`0..=PMM_MAX_ORDER` (Kconfig, `config/limits/Kconfig.limits`). Because frame numbers
are absolute, a buddy block of the right order is also aligned in physical
address space, which is what a 2 MiB leaf needs.

In every build a block leaves its free list only if
both neighbours link back to it and its descriptor still names the list's
order; a damaged list panics with the addresses. With `ALLOC_RANDOM` (default
y, n on certifiable and static-separation builds) a freed block may go to the
tail of its list instead of the head, by placement bits drawn from a seed the
entropy pool stirs in (`buddy::stir`); before the first seed every list is
plain LIFO.

The API in `pmm.rs` has three groups of calls:

| Layer | Functions |
|-------|-----------|
| Blocks by frame number, contents unspecified | `pmm::alloc(order, colour_mask, node)`, `pmm::free(pfn, order)`. `colour_mask` is accepted and ignored. `node` names the node to take from (`ANY_NODE`: the calling CPU's node, then the nearest that has frames); see Memory nodes below. |
| Physical addresses, zeroed | `alloc_page`, `alloc_contiguous`, `alloc_contiguous_aligned`, `alloc_contiguous_below(n, top)` (a run whose last byte is at or below `top`, from the node that starts lowest first), `free_page`, `free_run`, `reserve_range`, `release_reserved`, `reserve_dma_pool`. |
| Caller promises to overwrite | `alloc_page_uninit`, `alloc_contiguous_aligned_uninit` (both `unsafe`). |
| Frames their owner alone reaches | `NewFrames::one`, `run` (contents unspecified), `zeroed`, `copy_of`. `bytes` and `words` lend the contents; `hand_over` answers the address once something else maps or frees the frames, `leak` the bytes until `free_bytes`. Dropped before either, the frames go back. |

`free`, `free_page` and `free_run` take back only allocated, unpinned frames
and return nothing. A refused free (already free, pinned, reserved, a frame the
page cache names (`F_FILE`, from its fill to its drop), a page of the kernel
half's table pool, not managed) is a corrupt owner or descriptor, as
Linux `bad_page` treats it: the frames stay out of the lists, `pmm::bad_frees()`
counts it and keeps the address. Kconfig `PMM_BAD_FREE_HALT` (default on
for every SECURITY posture but general) then stops whose books were wrong: the caller of `free_page_of` names them
(`pmm::Books`), and a page of an address space a program ran in or of a memory object a Domain owns ends that Domain
(`domain_end`; nothing is left to end when it is already gone). The names go down the teardown: the running Domain for
a munmap, for the pages of a module that is refused and for the old space of an exec, its own for an exit. Every other frame is the kernel's and panics, one of a
space no program ran in too (the undo of a spawn, an exec or a fork). `try_free`, `try_free_page` and
`try_free_run` answer the refusal instead, for a caller that expects one. A user
address space's teardown frees only the leaves whose frame `pmm::is_freeable`
says a free takes, so a device, reserved or pinned frame mapped into ring 3 is
never offered. A page-cache frame under a leaf no record names is offered,
refused and recorded: that leaf is a fault of the kernel's books.

With Kconfig `PMM_PAGE_OWNER` every allocator entry point is `#[track_caller]` and
the descriptor's padding keeps two words: the hash of the call site that asked
for the frame (file, line and column; the same on every boot) and the key of the
Domain the calling task belonged to (the site in the side table, the Domain in
the descriptor). A free leaves both: `pmm::frame_owner`
answers for a free frame with `live` false, its last owner, so a double free
names who held the frame before. A refused free names the owner in the `PMM_BAD_FREE_HALT` panic message (file and line) and in
the `bad-free` decision record, whose subject is the Domain and whose second
number carries the site hash in its high half and a last-owner bit; the record
holds no address.
Off, nothing is stored, the side table is not reserved and the entry points take
no extra argument.

The kernel heap counts the pages it holds against its ceiling
(`kheap_pages.rs`) and gives them back only when the allocator accepted the
free: a refused free leaves the frames out of the lists, and they stay in the
count.

`free` may give a block back one frame at a time; the frames merge as they
arrive. A run from `alloc_contiguous` is a buddy block of the order that holds
the request, with the tail pages returned straight away, so it is aligned to a
power of two and at most `2^PMM_MAX_ORDER` pages.

**Per-hart caches.** Once `pmm::enable_cpu_caches` has run (late boot), a
single-frame allocation or free touches only the calling hart's cache, with
interrupts masked. A hart takes `PMM_PCP_BATCH` frames
from the buddy lists when its cache is empty and returns that many when it
holds `PMM_PCP_HIGH`; that is the only time the buddy lock is taken. Free
counts include cached frames, so an exhausted allocator can refuse while up to
`NR_CPUS * PMM_PCP_HIGH` frames are counted free in other harts' caches.

**Type zones** (Kconfig `PMM_TYPE_ZONES`, `zone.rs`). A frame allocated for a
zone is tagged in `FrameDesc::zone` and never leaves its type: `pmm::free` of a
tagged frame puts it on that zone's own free list instead of the cache or the
buddy lists, and only a zoned allocation of the same zone takes it back.

| `Zone` | Holds |
|--------|-------|
| `Zone::PageTable` | Page-table pages of every level. |
| `Zone::Ring` | io_ring pages. |

A zone owns at most its share of the frames the machine has (`pmm::zone_bound`:
Kconfig `PMM_ZONE_PAGE_TABLE_PCT`, 25 %, and `PMM_ZONE_RING_PCT`, 10 %), or
`PMM_ZONE_MAX_PAGES` frames when that is not `0`. At the bound a request no free
run of the zone holds is refused with `OutOfMemory`; nothing else is.
`alloc_page_zone` is the zoned allocator of one frame and `alloc_run_zone` of a
contiguous run (an io_ring over more than one page); with the option off they
are `alloc_page` and `alloc_contiguous`. `free_run` of a zoned run gives it back to the pool of its
zone, where it joins the free runs next to it. An allocation is cut from a
pooled run that holds it and the rest stays pooled; the zone grows only when
no pooled run does.

A zone keeps its frames when nothing in it is in use. Erasing a frame before
giving it to another type would hide its old bytes, but a stale kernel pointer
or table entry could still write into the new owner's data. A
zone's free frames are counted free, and apart in
`metrics/memory/zones/{pagetable,ring}_{free,total,max}`: what it holds idle,
what it owns and its bound.

**Retired frames** (`retire.rs`, state bit `F_RETIRED`). A frame taken out of
service (an error source named it, the patrol found an error, or an immutable
frame no longer matches its hash) never returns to the allocator. A free frame
leaves the lists at once and is parked as reserved. A held frame stays its
holder's, with `F_ALLOCATED | F_RETIRED`: `claim` refuses a retired frame, and
the holder's free (`try_free`, `free_run`) parks it as `F_RESERVED | F_RETIRED`
and frees the rest of a block one frame at a time. Retirements stop at
`MM_RETIRE_MAX`: the next is refused and the first refusal is recorded as an
alarm. A frame found in a CPU's cache or moving answers `Busy`, is remembered
(a table of 16) and asked again at each reclaim poll (`retire::retry_pending`),
so a frame in a stopped CPU's cache is retired once `cpu_cache_stop` gave it back.
Every retirement is the `frame-retired` decision record, with the
holder's Domain as subject (the Domain key `PMM_PAGE_OWNER` kept, 0 without it)
and the frame as an offset from the RAM base, never an address. Unmapping a
retired frame from its holder, and ending a holder that cannot go on, wait for
the frame-to-mapping reference (`FrameDesc::rmap`).

**Scrub** (`scrub.rs`, run by the reclaim task on a CPU that is not real-time,
`MM_SCRUB_FRAMES` frames a poll). The pages of a kept program image
(`image_frames.rs`) never change after the load that verified them, so each is
registered with its hash when the image is kept (up to `MM_IMMUTABLE_MAX` pages;
the rest are kept without the check) and forgotten before its frame is given
back. The scrub holds a reference to the frame while it hashes. A page that
differs is retired and its image is not served again: the next start of that
program reads and verifies the file. A task that already runs keeps the page.
This needs no ECC. The
patrol reads every managed frame once per period so an ECC controller reports
errors, and does nothing until an architecture's error source calls
`set_error_source`.

Source: `crates/core/mm/src/frame.rs`, `crates/core/mm/src/buddy.rs`,
`crates/core/mm/src/pmm.rs`, `crates/core/mm/src/zone.rs`,
`crates/core/mm/src/retire.rs`, `crates/core/mm/src/scrub.rs`,
`config/limits/Kconfig.limits`.

## Memory nodes

The free lists are kept per node (`PMM_MAX_NODES`). The node of a frame is not
stored: `numa::NodeMap` holds the ranges the firmware gave (SRAT, device tree
`numa-node-id`) and the distances between nodes, and a frame outside every range
is on node 0. `pmm::set_numa` takes the map before `pmm::init`; after it the
call is refused, since the lists were cut by the map they had. A block is wholly
on one node: `release_range` cuts at a node's edge and a block does not merge
with a buddy of another node. `pmm::alloc(order, _, node)` takes from `node`, and
when its lists have no block that size, from the nearest node that has one, ties
by node number; `ANY_NODE` starts at the calling CPU's node (`pmm::set_cpu_node`; node 0 until the platform sets it), and a node no range names starts at node 0. A per-hart cache refill and a contiguous run start there too. A request
that names a node skips the per-hart cache, whose frames are on no node in
particular. A node number the firmware gives that is not below `PMM_MAX_NODES` is
node 0. Each node has its own lists and its own lock, and a block is wholly on one
node, so an allocation or a free takes one lock. The exact total of free frames
raises a freeze only while it holds node 0's lock; an operation on another node
that meets the freeze takes node 0's lock first and keeps it while it works, so
no operation holds more than two locks and the number of nodes is not bounded by
the lock depth lockdep tracks. A CPU that stops calls `pmm::cpu_cache_stop` on
itself: its frame cache goes back to the lists and stays out of use until
`pmm::cpu_cache_start`, so no frame waits where no CPU takes it. At boot,
`pmm::alloc_contiguous_at` takes a run at a start picked among every start of
every node's free blocks. `pmm::free_pages_hint` sums the lists and the
per-hart caches without a lock, for a caller that compares with a threshold. Which node a Domain prefers, and what to do
with a remote frame, are not decided here.

The boot reads the firmware before `pmm::init`. On x86_64 it is ACPI's SRAT (the
enabled memory ranges) and SLIT; on riscv64 and aarch64 the `numa-node-id` of
every memory node and `/distance-map`. The firmware's domain numbers may be
sparse, so a domain is the node whose number is its place in the order the
domains appear; one that appears after the lists are used up is node 0. A frame
is on a node only when it lies wholly inside the range. A SRAT or SLIT that is not
read whole (a structure whose length is under 2 or runs past the table, a short
memory structure, a locality count whose square does not fit the table), a
device tree whose memory nodes do not all name a node, and a `reg` or matrix that
ends inside an entry each leave the machine as one node. On a device tree the RAM
claim becomes the span of every memory node, and the frames between the nodes are
reserved after `pmm::init`; a tree that names no node keeps the claim it had.

The same tables place the CPUs: the SRAT's LAPIC and x2APIC structures (by APIC
id) and each device tree `/cpus` child's `numa-node-id` (by `reg`: the hart id on
riscv64, the MPIDR on aarch64, read with the `/cpus` `#address-cells`). The boot
looks each CPU's firmware id up through the table of dense CPU numbers and gives
the CPU the node of its domain, once, for the allocator's home node
(`pmm::set_cpu_node`) and for the scheduler's topology node field. A CPU the
firmware does not place, or whose domain holds no memory, stays on node 0; the
boot says how many once, and says nothing on a one-node machine.

## MemObj kinds

A MemObj is the kernel object for memory that is named, charged, transferred or
shared. It is named by a `Cap<Shm>`. The object table makes its
headers 64 at a time, up to `MAX_MEMOBJS` slots, each with up to `MM_MEMOBJ_MAX_PAGES` (Kconfig) pages and a
holder table of at most `MAX_MEMOBJ_HOLDERS` (Kconfig) tasks.

| `MemKind` | Frames | Charged to a Domain | Frames freed with the object | Created by |
|-----------|--------|---------------------|------------------------------|------------|
| `Anon` (0) | One frame per page, zeroed at create. | Yes | Yes | `memobj_create_spec` (ring 3 creates this kind and `Contig`) |
| `Contig` (2) | One physically contiguous, zeroed run. | Yes | Yes | `memobj_create_spec` (ring 3 asks for it with `SHM_KIND_CONTIG`: a stream's or a surface's memory a device reads or writes; no swappable, volatile or clone) and `memobj_create_kernel` |
| `Paged` (3) | File pages, filled on demand, droppable. | No (kernel-owned) | Yes, once clean or flushed | `memobj_create_paged` (kernel only) |

Attributes in `MemSpec::attrs`:

| Attribute | Meaning |
|-----------|---------|
| `ATTR_SWAPPABLE` | The object's opt-in for the Domain storm (*Swappable objects* below): its pages may be compressed, swapped and restored by the fault of any mapper. Anon only, never with `ATTR_VOLATILE`. The kernel does not address its frames (its word, span and frame calls answer as for `ATTR_NO_KERNEL_MAP`; a futex word of a mapped page still works; a kernel ring over it is refused, below), and a guest's RAM, a display and a sound buffer refuse it. |
| `ATTR_NO_KERNEL_MAP` | The kernel never reads the object through the direct map; `memobj_with_word_ref` refuses it, and a reclaimer of MemObj frames would have to leave it alone. |
| `ATTR_VOLATILE` | Purgeable (Anon only). The owner marks the object droppable with `MemCtl::set_volatile` (kernel-hosted endpoint `memctl`, `WRITE`) and in use again with `set_nonvolatile`, which answers whether the object was purged. While volatile, the first stage of the reclaim pass (`memobj_purge_volatile`), and a Domain's storm before it compresses or writes out any of its pages (`memobj_purge_volatile_of`, the Domain's own objects only), may take its frames whole: every holder's mapping is unmapped, the frames and the charge go back, nothing is written, one `Rule::Purge` record is made. Purged is final: `SYS_MO_MAP` and a clone answer `-EPURGED`, and the holder creates a new object. Stage 0 runs only with `MM_RECLAIM_COMPRESS`: on a `MM_RECLAIM_OFF` image a volatile object is never purged (`set_nonvolatile` always answers `false`). `infsrv` (the inference service) keeps its blob arena in one: droppable between calls, held during a call, rebuilt from the signed bundles when it finds the object purged. Never purged: an object in use, one the kernel holds a reference to (a guest's RAM), one a clone shares frames with, one with a pinned holder, one charged to a `mem = "locked"` Domain. |

An anonymous mapping used by one task does not need a table slot at all: a
private `mmap` is a mapping of an *unnamed* anonymous object of the address
space (see *Anonymous objects and slots* below): no capability, no table slot,
no frame until the first touch, and no lock on the fault but the address
space's own. That is Kconfig `MM_DEMAND_PAGING`
(default y; n on industrial and automotive): the reservation is charged to
the page budget when it is made, so a fault never refuses on quota. A mapping
with `MapFlags::POPULATE` or `LOCKED`, every mapping of a `mem = "locked"` row,
and with `MM_PRECOMMIT_RT` every mapping of a real-time-class task are
committed at map time; with the option off, every mapping is. A shared Anon
object has its frames at create, because every mapper needs the same frames.

Operations on an object, in `memobj.rs` and `memobj/`:

| Operation | Functions |
|-----------|-----------|
| Map/unmap | The mapping a task made is recorded on its holder record (`MemHolder::map_va`, `map_space`, `map_pages`, `map_write`). `memobj_resolve_map` bounds a map by the capability's rights; `memobj_protect_ref` changes access within what the map was allowed. |
| Revoke | A share is taken back with the warrant it derived from: the sweep of `SYS_CAP_REVOKE` hands each swept `Cap<Shm>` to `memobj_warrant_swept_keeping` (the `SweptHook` of `cap_store.rs`, registered at boot) with the rights the Domain still holds over the object by other `Cap<Shm>` slots (`SweptSet::note_held`, asked under the table's lock). A holder whose mapping, write access or reference those rights do not cover is unmapped on every hart and gives back its references; a read-only mapping they do cover stays and loses the write access `DOMAIN_MPROTECT` could raise it to. Other Domains' holders are untouched. A map or restore rechecks its capability after taking its reference, so a revoke between the capability's resolution and the reference leaves no mapping. A fault that looked before the revoke publishes no leaf: the holder's record is checked and the leaf written in one `MEMOBJS` section (`memobj_publish_leaf_ref`), so the revoke ends before it (no leaf) or after it (it finds the leaf and unmaps it). There is no resize operation: an object's page count is fixed at creation, and reclaim takes frames only from a volatile object (`ATTR_VOLATILE`). |
| Clone | `memobj_clone`: frames are shared through `FrameDesc::refcount` until a write mapping or `memobj_cow_break` gives the clone its own. Of two breaks of one page the later finds it private and answers success. A source with a writable holder, a pipe region or a Contig source is copied at once; the copy holds a kernel reference on the source, so reclaim leaves it in place until the copy ends. A clone does 64 pages in one hold of the table's lock: a page shared so far cannot be broken until the last one is (`Busy`), so nobody maps the object writable half way, and one whose source ends meanwhile is refused: with the Domain that clones it, or with the Domain that pays for it if nobody took it. Who gets that `Busy` for a write map or a break sleeps and asks again, it does not spin: the clone needs a CPU to end. The reference a clone holds on its source is kept as a registered buffer's is: a release, a MOVE or a revoke leaves it, and nothing is mapped by it. A Domain that gave its other references away by a MOVE pays with the kept one, and then until a receiver takes the object or the Domain ends. A source whose clone is gone has its shared marks cleared when a break, reclaim, a kernel pin or a protect next asks: the mark of a page and the share count of its frame go back in one hold of the table's lock, which a clone counts under (`share::take_back`), 64 pages a hold (`share::Settle`). |
| Kernel view | `memobj_create_kernel_view` is a second kernel object over frames of a kernel Contig object. The view owns no frame and holds a kernel reference on the object it views, so that object outlives it. |
| Kernel pin | `memobj_frames_pin` hands the kernel direct-map addresses of an Anon or Contig object's frames. It refuses (`Busy`) pages a clone shares and (`BadArg`) a page with no frame, and a Paged object. |
| Move | `memobj_move` hands a task's references to another task, which owns the object, if the sender did, once it takes it. |
| Share | The IPC transfer's duplicate entry derives an attenuated capability; the receiver's map is bounded by the rights it received. |

### MemObj and budget limits (contract)

Limits on the objects themselves (`memobj.rs`, Kconfig in
`config/limits/Kconfig.limits`):

| Limit | Value | Refused as |
|-------|-------|------------|
| Objects in the machine | `MAX_MEMOBJS` (Kconfig, 4 to 4096; 8 embedded, 128 SBC, 512 desktop, 2048 server). The table starts with one segment of 64 headers and makes another when the slots made are taken; a segment is never returned, so an index keeps its generation | `Full` (`TableFull`) at create and clone |
| Objects one Domain owns plus file windows it maps | `MAX_MEMOBJS_PER_DOMAIN` = `MAX_MEMOBJS / 2`, one share for both, and for a program and the copies its forks make until one execs another program. The share is a number (`domain::objects_of`) kept with each object and window, so an object counts in it after its Domain ended, a window counts once however many of the copies map it, and an exec of another program takes to its new share only what no other Domain holds; the kernel owner has none. Counted at create, clone, file mapping and when the receiver of a MOVE takes the object. A create that finds the table full first ends page-cache windows nobody uses | `Quota` at create and clone, and at the map or acquire of an object a MOVE brought |
| Places kept for a Domain that owns no object and maps no file window | the last `MEMOBJ_RESERVED_SLOTS` of the table (Kconfig; 1 embedded, 8 SBC, 16 desktop, 64 server). When only these are free, a Domain that has something gets no more, however far from its share, and the page cache gets none; the kernel's own objects may take them. Copies of one program count as one, and what a program owned before an exec still counts. An object in one of these places is not given to a Domain that has something while the places are needed | `Full` (`TableFull`) at create and clone; `Quota` at the map or acquire of an object a MOVE brought |
| Pages per object | `MM_MEMOBJ_MAX_PAGES` (Kconfig, from 64; 64 embedded, 256 MiB of 4 KiB pages on SBC, 1 GiB on desktop, 4 GiB on server), fixed at creation (no resize). Past 64 pages the page map is a tree on the kernel heap, charged to the creator as `MemObjMeta` | `BadArg`; `NoMem` when a node or a frame is missing, with everything given back |
| Holders per object | `MAX_MEMOBJ_HOLDERS` (Kconfig, 2 to 255, default 16, 8 embedded): one row per Domain holding a reference (one per mapping of a file's cache), each with at most one mapping record | a clone, acquire or MOVE that needs a new row is refused |

Charge rules for the Domain that pays (`PageBudget`, and `KmemBudget` class
`MemObjMeta`; `charge_region`, `memobj_move`, the release path):

- **Create and clone** charge the frames to the owner's Domain (`charge_key`)
  and `size_of::<MemObj>()` bytes to the same Domain's `MemObjMeta` (`meta_key`),
  all or nothing: if the second charge is refused the first goes back and the
  call answers `Quota`. `NoMem` (`NoMemory`) is the allocator's alone: no free
  frame, or no contiguous run. A kernel owner (key 0) and a Paged object are charged
  nothing.
- **Using another Domain's object** counts it in the user's own account of **borrowed memory** (`Borrowed`: its pages and
  its metadata rounded up), from the map or the `MEMOBJ_ACQUIRE` that chose it to the release, whether its maker lives or
  not. The account has its own ceiling: `MM_BORROW_PCT` percent of the row's `mem_pages`, and at least
  `MM_BORROW_MIN_KIB` (0 from the Separation level on). A map past it is refused at the door with `Quota`. Nothing else
  puts a page in the account, and no other request of the Domain is refused for it. A kernel-owned object (the page cache,
  a display, an introspection region) is nobody's loan. `MEMOBJ_DESCRIBE` tells the size and the cost before the choice.
  A buffer registered with a ring keeps its object in the accounts of who registered it until the ring gives it back, whatever
  the program unmaps, releases or moves before.
- **MOVE** in a call charges the receiver nothing: the capability is in its table before it accepted anything. In a reply the
  caller has accepted (`MsgDesc::reply_caps`): the object is taken for it at once, or the reply is refused to the server
  (`Quota`) with nothing changed. Who paid goes on paying
  until the receiver takes the object. A receiver of the owning reference then owns it and counts it in its share of
  objects (`Quota` when that is full), and its maker stops paying for the frames and the metadata; a maker that holds the
  object again by then stays its owner, and pays. A borrower that gives its reference away stops paying at once if another
  Domain pays, else when the receiver takes it. A reference the kernel holds meanwhile (a device, a clone being made) pays for
  nothing. If the borrower has the object again first, the loan counts once: it is its own again when nobody waits for the
  object, and otherwise stays for the receiver when the borrower lets go. The sender's mapping is gone with the MOVE. A MOVE is refused when there is no
  holder row for the receiver (`TableFull`) and for an object of the sender with a page out (swapped or in flight, `Busy`).
- **The payer's end.** When the Domain that made an object ends, its charge goes with it. Who took the object keeps it, in
  the account it was already in: the end of one Domain never charges another. What nobody took goes with its maker, a
  reference that a MOVE brought and nobody used included: its capability is then stale. An object the kernel holds (a pin,
  a guest's RAM) stays for it, charged to nobody, and a Domain that maps it borrows it. Pages in the compressed
  pool or on swap leave the ledgers of the Domain that stopped paying and come back uncharged.
- **The last release** gives the frames back to `charge_key` and the metadata to
  `meta_key`, from whichever task drops the last reference; pages that are out
  were given back when they left and are not given back twice. A **purge** of a
  volatile object gives the frames back at once and clears `charge_key`; the
  metadata stays until the object goes.
- **A restore** of a compressed or swapped page charges the page again to
  `charge_key` with `charge_restore`, which is never refused and may take the
  count past the limit; the next plain charge is refused until the overshoot is
  given back. The overshoot is at most the pages the Domain had out, and each
  restore at the limit waits one reclaim poll (`MM_RECLAIM_POLL_MS`), while the
  storm takes other pages of the Domain.
- **Not charged:** the copy a copy-on-write break makes (it cannot be refused;
  admission counts the copies), a Paged object's pages, and anything of a kernel
  owner. Mappings (`mmap`, `brk`, a module-window placement, a fork child's
  inherited reservation) charge the whole request before anything is made (`mmap` and a
  placement past the budget answer `Quota`) and
  `munmap` gives back what the range held, reserved or touched; a shrink of the
  break is not supported, so its charge stays until the address space is
  discarded. An address space counts what it holds of its Domain's frames and
  page-table bytes (`SpaceBill`), and the exit that ends it gives that much
  back, once, after its frames are free: a Domain that lives on, as one whose
  driver was replaced does, is charged for its other space only. When the
  teardown is refused, as a CPU still runs on the page table, the frames stay and
  so does their charge. A page the
  reclaimer stores leaves that count and a restore puts it back. The pages the
  successor of a live update had stored are the joined Domain's from the join
  on: the pool names the new payer at once and moves its ledgers a few entries
  per hold of its lock, and the slot of the Domain left is not given out before
  that ends. Its rings are charged to the joined Domain just before the join. A
  successor that is exiting, or has another member in its Domain, is not moved;
  an exit that begins during the join waits for it and leaves the joined one. An
  old server that exits before the join is certain takes its Domain down, and the
  join is refused. A
  ring's buffer page is charged to its creator's Domain and given
  back to it on teardown.
- **Exec** forgets the old address space's charge (only that space's, when
  another process shares the Domain) and keeps the frames the
  Domain's objects hold: the MemObj frames (`memobj_charged_pages`, the pages a
  release would give back) and the io_ring pages stay in the count, because
  their references outlive the image and their release lands later
  (`domain::RETAINED_HOOK`, registered by `azos_ipc`). Resetting to zero would let a
  later release discharge from the new image's count.
- **Arithmetic:** every charge is a compare-and-swap loop that saturates, a
  refusal changes no counter, a discharge floors at zero, and a Domain's death
  returns the growth it took from the growth pool. The host rows are in
  `tests/host/mm-tests/src/budget_stress.rs` (the ledgers) and
  `tests/host/syscall-tests/src/budget_sites.rs` (charge sites against their
  discharges).

Source: `crates/core/mm/src/memobj.rs`.

## Object rmap

A revoke, a page drop, or a purge needs every mapping of an object's frame without
scanning page tables. The object's holder table doubles as its mapping list:
each `MemHolder` records at most one mapping (page-table root, virtual address,
page count, writable or not). `MAX_MEMOBJ_HOLDERS` bounds the list.

A process maps an object once: a second `SYS_MO_MAP` of it answers `Busy`. The
one record is what a revoke, a purge, a MOVE and the futex lookup of a shared
word act on, so a second address would be one more thing each of them has to
find under the table lock, and it would give the process nothing: the first
mapping already reaches every page with all the access the capability allows. A
second view with other access would also let two parts of a program disagree on
whether a page is writable. A file is the exception, because its mappings are
ranges of it with an access each: its object has one holder row per mapping, and
the rows are bounded like any other's.

`memobj_warrant_swept`, `memobj_paged_drop_clean` and `memobj_purge_volatile`
are its readers: they walk the object's holder list, and remove the one PTE (a page drop) or the whole
recorded mapping (a revoke, a purge) each mapping has. The mapping records of a page
drop stay; a later touch of the hole is the pager's to resolve. A revoke clears
the record and leaves the window to its task to give back. A `pinned` holder (a
failed map may have left a PTE no record names) keeps its pinned reference
through a revoke and refuses a page drop.

A revoke of a `Cap<Shm>` with `WRITE` first looks for the other Domains whose
writable mapping it will take (`memobj_write_revoke_tell`; only those whose
capability the revoked one is above, `cap_store::held_below`). Each that
watches the object (`PORT_SRC_OBJECT`) has that watch ended with a source-gone
event, code `Revoked`, and the revoker sleeps until all of them unmapped by
their still working capability, it is asked to stop, or
`MM_WRITE_REVOKE_NOTICE_MS` passed. Then the revoke runs as before, so its
answer still means no access left. Nobody waits with the option 0 (the default
from the Separation level), while the writable shared mappings are contained,
or when the revoker is real-time; a Domain with no watch is not waited for.

There is no frame-to-object half: no reader needs to go from a frame to the
object that holds it (the anonymous reclaimer walks page tables, the page
cache's walks its objects).

The same `refcount` field is the copy-on-write share count used by
`pager::fork_clone`, `cow::fork_cow`, `page_addref` and `page_decref` (`crates/core/mm/src/cow.rs`,
`crates/core/mm/src/cow_table.rs`): a first `addref` takes an untracked page to
2, a `decref` from 1 or 0 means "free it", and counts saturate rather than wrap
(a saturated page leaks and is never freed). A caller that gives back a reference
while another holder keeps the frame uses `page_decref_kept` (`held_frame.rs`) and
says who that holder is; the host suites and debug builds stop if it was the last
reference after all.

Source: `crates/core/mm/src/frame.rs`, `crates/core/mm/src/pmm.rs`,
`crates/core/mm/src/cow.rs`, `crates/core/mm/src/cow_table.rs`,
`crates/core/mm/src/memobj.rs`.

## Page cache as a Paged MemObj

A `MemKind::Paged` object holds the pages of one file (of a window of
`MM_MEMOBJ_MAX_PAGES` of a larger one), and it **is** that file's page cache: a cached page is one of its frames
(`phys_pages[i] != 0`), the same frame a mapper maps and the kernel reads and
writes. There is no second cache to keep coherent.

* **Creation.** `memobj_create_paged(backing, key, first_page, pages,
  file_size, perms)`. Kernel-owned, charged to no Domain, no frame yet. Its page map
  is sparse: a run of 64 pages takes its place when the first of them is read. Pages
  are filled on first use, outside every lock, through a `PageBacking`
  (`crates/core/mm/src/page_backing.rs`): `read_page`/`write_page` over a
  `PageKey`. `azos_fs::FsPageBacking` implements it over a filesystem's
  positional `read_at`/`write_at` (`crates/fs/src/pagecache.rs`).
* **Reading and writing from the kernel.** `memobj_paged_read_ref`,
  `memobj_paged_write_ref`; a shared-mapping fault takes the frame through
  `memobj_paged_frame_mapped_ref`, which reads a page in only while a holder
  maps it.
* **Dirty state.** A page is dirty after a kernel write, after a `write`
  request of `memobj_paged_frame_mapped_ref`, when the dirty state of a leaf of
  a writable mapping says a store reached it (below; a CPU that keeps none,
  `MM_HW_DIRTY` off, a pinned map or a leaf with no state takes every page
  under a writable mapping to be writing), and when that mapping ends: every path that drops a writable holder's
  record (`munmap`, revoke, exec, exit) marks the pages its cleared leaves read as written, in the same
  `MEMOBJS` section as the clear where the table does it (`unmap_user_range_written`, a bitmap read from the
  word each leaf held when it was replaced) and at the take where a `munmap` swept the leaves before.
  A holder that is pinned or has leaves in flight, a CPU that keeps no state and a leaf with none mark the whole
  resident window; the exit of a space does too. A leaf that read dirty or a flush that cleared it and has not
  merged it yet (`Mark::Scanning`) carries every page a TLB entry could still store through, so a store made after
  a flush in flight copied the page is flushed, never dropped as clean. From the hold (`memobj_unmap_hold_ref`)
  to the take (`memobj_take_mapping_written_ref`) of a `munmap` the window counts as in flight, both under one hold of `mm_lock`.
  The marks of a page (resident, shared by a clone, out, in transit, dirty, being written back) are in
  one type, `PageMap` (`memobj/page_map.rs`); no other field of an object is per page.
* **Write-back.** `memobj_paged_writeback_ref` first reads the hardware dirty
  state of the writable mappings (below), then clears the dirty bit before each
  write, so a store that lands during it keeps the page dirty; a failed write
  makes the page dirty again. A page being written back is pinned by its
  `Mark::Flushing`, which every path that frees or rewrites a frame honours.
* **Hardware dirty state.** `Mmu::dirty_in_hardware` says the CPU records a
  store in the leaf itself: x86-64 always (D, bit 6), riscv64 with Svadu (D,
  bit 7; under Svade a leaf with D clear faults, so D tells nothing and the
  software rule stays), aarch64 with `TCR_EL1.HD` on a leaf that carries DBM
  (Kconfig `A64_HW_DIRTY`; AP[2] clear is dirty, set is clean). `Mmu::harvest_dirty`
  reads the state of up to 64 pages and clears the state of the pages it
  reports (`pte_hw_dirty`, `pte_clear_dirty`); a leaf with no state reads as
  dirty and is left alone. The memobj hook (`set_dirty_hook`) is set only with
  `MM_HW_DIRTY`. Never read or cleared: a page of an object with a pinned
  holder or a leaf in flight (a device writes without touching a leaf, and a
  leaf no record names may exist). DBM is never set on a COW leaf (`share_cow`
  clears it) and a leaf with DBM reads as writable whatever AP[2] says, so a
  protect or a fork never sees a clean leaf as read-only.
* **Dirty state by fault.** Where the CPU keeps no state, the handler can
  (`Mmu::dirty_by_fault`: Kconfig `RV_DIRTY_FAULT` on a hart without Svadu,
  `A64_DIRTY_FAULT` on a core where HD is off). A leaf the write-back cleaned
  is still writable by its permissions (riscv64: W set and D clear; aarch64: DBM
  with AP[2] set), so the next store faults. After COW and demand paging have
  declined it, a write fault asks `Mmu::resolve_dirty_fault` (`vmm::handle_dirty_fault`): a
  user leaf that reads clean, is writable and is no COW share gets its state (and A)
  set by a compare-and-swap that re-checks the word, this hart's entry is invalidated,
  and the store retries; anything else, including a leaf already dirty (a stale entry
  of another hart, answered by the spurious check), is not resolved and takes its
  other handling. A leaf cleaned this way is not a spurious fault
  (`access_allowed`). The cost is one fault for each page stored to after a
  write-back. `Mmu::store_marks_dirty` (the CPU's state or the handler's) is the one
  question the harvest and the kernel's own stores ask, so both read and write the same
  state on every ISA. Only leaves of a mapping the write-back harvests are ever cleaned: the
  other leaves of a space are born dirty and never reach the handler.

  The order of a write-back, the same on all three ISAs:
  1. Under the table lock, for each writable holder, clear the state of its
     leaves with a compare-and-swap loop that restarts when the walker sets
     the state meanwhile (x86-64 and riscv64 set D with an atomic
     read-modify-write; aarch64 updates AP[2] atomically on Inner Shareable
     table memory). A plain store of the old word minus the bit would lose
     a store the walker is recording.
  2. Unlock, then shoot the range down on every hart that may hold the
     translation (`ShootdownHook`: IPI and `invlpg` / `sfence.vma`, or
     `TLBI ... IS` and `DSB ISH` on aarch64). A hart that cached the leaf
     with the state set stores without touching the word, so until the
     shootdown completes a store can still land in the page and leave no
     mark; the dirty state read in 1 is then merged into the object's own
     bitmap only after the shootdown.
  3. Copy and write the pages the bitmap holds. Every store before step 2
     ended is in the copy. A store after it walks again, finds the state
     clear and sets it for the next write-back; a store during the copy
     does the same, so the page is written again later and is never lost.
  A second write-back that runs between 1 and 2 finds the state clear and the
  bitmap not yet merged: it writes nothing, so it must not answer for those
  pages. Step 1 puts what it cleared in `scanning` in the same hold, and
  `PagedInfo::in_flight` reports it with the pages being written: the caller
  that waits for `in_flight` to clear (`msync`, `fsync`) waits for the first
  write-back too. `scanning` is cleared when the last write-back between its
  scan and its merge ends.
  **A kernel store is marked, not read.** A store by the kernel into a mapped
  page goes through its own map of RAM, so no walker records it. Every such
  store (`read` into a mapping, a futex word, a ring completion) resolves the
  frame through `vmm::translate_user_writable_nofault`, which sets the leaf's
  state before the store when the CPU keeps one (`Mmu::mark_user_written`).
  The shootdown of step 2 waits for the kernel stores in flight
  (`vmm::shootdown_user_range`), so a store whose mark step 1 cleared is
  finished before step 3 copies, and one that starts later marks the leaf
  again. A caller that only asks whether a page is writable uses
  `vmm::user_page_writable`, which changes nothing. A kernel store that is
  not through a user leaf at all, the futex word of a file page
  (`memobj_with_mapped_word` with `write`), marks the page in the object
  (`dirty::kernel_store`) and the file layer counts it as it counts a write's
  (`PageBacking::note_dirty`), once for a page that was clean. A closure that
  only reads a word is handed a load-only view (`WordRead`), and no function
  of the table that hands out a kernel address of a frame is free of the rule
  that it refuses a file page or marks it (the rule is held by
  `tools/lint/memobj_addr_lint.py`).
  A page whose last writable mapping ends in between is marked dirty by
  the end of that mapping (`mark_window_locked`); one that is merely dropped waits, because a
  writable mapping keeps `must_flush` true.
* **Dropping.** `memobj_paged_drop_clean(max_pages)` unmaps a clean page from
  every address space through the object's mapping list, frees the frame, and
  leaves the next use to read it again. A dirty page, a page being written
  back, and any page of an object with a pinned holder are never dropped.
* **Size and shares.** The cache holds at most `MM_FILE_CACHE_PCT` of RAM, and
  the pages one Domain brought in at most `MM_FILE_CACHE_DOMAIN_PCT` of that
  (`memobj/cache_share.rs`). A page counts for the Domain whose access read it.
  A Domain at its share gives back clean pages of its own, of the same file
  first, before it brings another; with none clean it writes the file back
  first. The table of shares has a row for each Domain there can be: when none
  is free, the pages of Domains that ended stay cached and count for the kernel,
  in the limit of the whole cache alone, so a new reader always has a share. No call tells one Domain whether a page is cached: the time a read or a
  fault takes is the channel that is left.
* **Readahead.** A miss just after cached pages is a reader in order: one call to
  the file brings twice the pages behind it, up to `MM_READAHEAD_KIB`
  (`memobj/ahead.rs`). What is behind a miss is the only state, so readers of
  one file at different places keep windows of their own. The first use of a
  marked page of a window asks the kernel task `fs-ra` for the next one. A
  window stays inside the file and, for a shared mapping, inside what the holder
  maps. Pages evicted unused halve the windows of their file. A real-time Domain
  and one with locked memory read one page at a time. Bytes read before a cut or
  a new size of the file (`PagedState::cuts`) are not cached after it.
* **Pressure entry.** `memobj_paged_reclaim(max_pages)` writes back every Paged
  object's dirty pages and then drops up to `max_pages` clean ones, so a page
  that was dirty a moment ago can go in the same pass.
* **Length.** An object never changes the file's length: reads and write-backs
  clamp to the size it was attached at. `memobj_paged_set_size_ref` re-attaches
  it: it revokes writable mappings of the pages that go, writes back, and then
  drops the old-end page and after on a longer file and every page on a shorter
  one; `memobj_paged_forget_ref` forgets pages at or after an offset.
* **End of life.** `memobj_paged_close_ref` is the one way a dirty object ends:
  flush, then the kernel's reference goes and the frames with it.

A Paged object is never compressed or swapped: the compressed pool takes only
Anon objects, because the file already holds a copy. The kernel installs the
file layer's use of this cache at boot (`kernel/src/boot/pagecache.rs`); see
[storage.md](storage.md#the-page-cache-path) for that side.

Source: `crates/core/mm/src/memobj/paged.rs`, `crates/core/mm/src/memobj/cache_share.rs`,
`crates/core/mm/src/page_backing.rs`, `crates/fs/src/pagecache.rs`,
`kernel/src/boot/pagecache.rs`.

## File-backed mmap

`mmap` of a file does not commit frames. It records a `Mapping` with
`Backing::File` in the address space's `MapSet`
(`crates/core/mm/src/mapping.rs`), and the first touch of each page faults into
the pager (`crates/core/mm/src/pager.rs`), which supplies the page and installs
it with the mapping's exact permissions.

* **One object per file.** A file is cached in one Paged MemObj, or in one per
  aligned window of `MM_MEMOBJ_MAX_PAGES` pages when it is larger, and a mapping
  is cut into one piece (one `Region`) per object it touches, at most
  `MAX_PIECES` (8) per call (one mapping record each). A process may map several
  ranges of a file, each a holder row of the object with its own access. The registry in
  `crates/core/syscall/src/file_map.rs` names the object of each (file,
  window); the file is identified by the filesystem's own key under that
  filesystem's backing, so every mapper of the same file reaches the same
  object and the same frames.
* **`MapFlags::SHARED`** maps the cache's own frame, in a mapping placed in the mmap
  area: every mapper sees every store. The task books the mapping in
  the object (`memobj_note_mapping_at_ref`, which names the cache page the
  mapping starts at), so the cache can drop a page out of this address space,
  and a writable mapping makes the page dirty. The holder's record is the only
  thing that lets a fault install a leaf: the check and the publish of the leaf
  are one `MEMOBJS` section (`memobj_publish_leaf_ref`), so a fault after a revoke
  is the task's (`NotMapped`) and no leaf outlives its record. The pager clears the mapping's
  leaves when it ends, so the sweep that frees a space's own frames never meets
  one of the cache's (`pager::unmap_shared`). Pages go back to the file
  at `munmap`, at the file's sync, at task exit (`exit_writeback`), or at the
  flusher's pass.
* **Containment.** At the degrade level `CONTAINED` the writable shared file
  mappings stop storing. The setter only counts the edge (`contain_edge`); a
  worker in the stop class reads the level again and calls
  `memobj_contain_writable_shared`, one object per hold: the leaves of each
  writable window go in the first hold, the shootdown runs with no lock, and a
  second hold marks the window's pages dirty and ends the write half of the
  record, so a store that a stale translation still made is flushed, never lost.
  From then on a fault of such a mapping installs a read leaf, a store to it
  fails (`AlreadyMapped`), a kernel word write through the record is refused,
  and a mapping booked while contained is read-only. `contain_done_epoch` is the
  edge count the worker has settled: nothing stored after it reaches the
  volume; stores between the edge and the epoch may, bounded by one pass. The
  flusher goes on writing what the cache holds. Leaving containment gives each
  record back the write access its capability allowed and clears the read
  leaves, so the next fault installs a write leaf. A file mapping is never
  protected through a capability (`memobj_protect_ref` refuses it).
  A window that ends between the two holds counts as written whole: its leaves
  went in the first, and with them what they said (`mark_ended_locked`).
* **`MapFlags::PRIVATE`** is a region of the task's own, placed and charged like an
  anonymous mapping. Each page is a copy of the cache page taken at the first
  touch, so stores never reach the cache or the file.
* **Lease.** A file mapping is made under a lease: a slot in the mapping
  process's capability table, beside those the program may fill, derived from the `Cap<File>`, with one group per
  (process, file) that lists the cache objects the process maps shared through
  it (`file_lease.rs`). Revoking the file capability sweeps the slot and ends
  the group. For a shared mapping the sweep revokes the holders of the group's
  objects in the mapper's Domain that were booked under that lease
  (`MemHolder::map_lease`; the address alone may be another mapping's by then):
  their windows are unmapped on every hart,
  and a fault that looked before the revoke publishes no leaf, because the
  holder check and the leaf's publish are one `MEMOBJS` section, for the cache
  and for a shared memory object alike. A private mapping is not unmapped: its
  page is copied from the cache only while the group lives, checked after the
  cache is read, so a fault after the revoke gets `NotMapped` and never a copy;
  the pages already copied are the process's own memory and stay. A fork child
  holds its own lease slot for each group whose private mappings it inherited,
  one hold per mapping record, so a revoke ends the group for parent and child
  and the group outlives the owner's unmap or exit until its last record goes.
  When the owner's capability table goes with its exit the group is orphaned:
  nothing can revoke it and it ends with its last mapping. An exec empties the
  lists of the process (`image_replaced`) and ends the holder rows of its file
  mappings: both name addresses of a space that is gone. The machine has
  `FILE_LEASE_GROUPS` groups and a Domain at most `FILE_LEASE_DOMAIN_GROUPS`
  (Kconfig); a map past either is refused `NoMemory`. A Domain that has a
  quarter of its share gets no more once only `FILE_LEASE_RESERVE_PCT` percent
  of the table is free: those are for the Domains with fewer.
* **An address goes back last.** `mmap_unmapped` runs under `mm_lock`, when no
  leaf, translation, record, booking or lease entry names the range. `munmap`
  ends the booking, the reference and the lease entry of every shared window
  first (`unmap_forget`); the write-back runs after the lock is dropped and
  names objects, never addresses (`unmap_finish`). The release of a shared
  object takes `mm_lock` before it clears its booking, since a record without
  one is a sibling's to reap. A page that a reclaim or the containment pass took
  out of its leaf is shot down with no lock held, so an unmap that finds the
  leaf gone shoots the range down itself: `release_pass` for a slot in transit,
  `memobj_shots_owed` for a page of an object. An exit and an exec clear the
  leaves of the space's shared file mappings with their bookings, one mapping in
  each hold of the object table: the cache may drop a page nothing books, and the
  exit still runs on that root. On a `ktest-bench` boot, exit with one aligned,
  shared `MM_MEMOBJ_MAX_PAGES` file mapping still booked. The `[MM] exit`
  line gives the number of full windows, pages per window, longest object-table
  hold in ticks and tick frequency. The peak covers the exit scan, including
  pipe ends, and excludes time spent acquiring the table or between holds. The leaves of
  a shared memory object stay until the space ends, past the booking and the
  frame. Nothing reaches a frame through them: the last thread is the one that
  ends the process or changes its image, and it runs no user code on that root
  again; the kernel reads user memory only of the running task, and not after
  that point; a ring or a device holds the object, never an address; and
  `pager::forget` clears the leaves before the sweep that gives frames back.
* **Pager seam.** The page cache is `azos_mm::memobj`'s Paged objects, which the
  pager calls directly. A file object counts its users (`memobj_paged_users_*`),
  raised as regions are made or copied by a fork and dropped as they are removed;
  a cache entry nobody uses stays until a call needs room and reaps it.
* **Entry point.** `file_map::sys_file_mmap(cap, len, off, prot, flags)`;
  `SHARED = 1` and `PRIVATE = 2`.

Regions are never executable (`Prot` has no execute bit; any other bit is
`Invalid`) and a `Prot::NONE` file range is `Invalid`, not a region. A cut of a file region may only take
whole regions, because the cache counts regions.

A pager that cannot answer at once could return `Supply::Pending`; no
in-kernel pager does, and a `Pending` answer is treated as unresolved.

Source: `crates/core/syscall/src/file_map.rs`,
`crates/core/mm/src/pager.rs`, `crates/core/mm/src/mapping.rs`.

## The user ceiling of a Domain

A Domain's addresses end at `USER_STACK_TOP`, the board's ceiling. With Kconfig `X86_USER_HIGH_AREA` a native
program whose mappings no longer fit there gets a second area from 4 GiB up (`azos_mm::aspace::HIGH_FLOOR`),
filled top-down. It ends at 2^47: no program is given a wider address because the machine has five-level paging. An
image gets the whole user half when it carries the note `WIDE_VA_NOTE_TYPE` and its topology row says
`wide_va = true`; either one alone changes nothing. The end is the address space's own
(`SpaceRef::high_end`), a fork's child has its parent's, an exec opens a new one, and the per-task page publishes it
(`VTP_USER_VA_TOP`).

## Physical ranges

A range of physical memory the allocator does not hand out is lent to a task as
a `Backing::Phys` mapping (`crates/core/mm/src/mapping.rs`): a device's
register window (`DEVICE_MMIO_MAP`), a ring page (`SYS_RING_SETUP`), the
per-task vDSO page (`DOMAIN_VDSO_MAP`), the vDSO data page every space maps, a
locked row's region. It has no pages to supply, count or reclaim, so its object
is the record itself: `off` is the first frame number, the memory type (`WB`,
`WC`, `NC` or `Device`, in the leaf as PAT on x86_64, MAIR on aarch64 and
Svpbmt on riscv64) and whether a fork gives it to the child.

* **Placement and order.** `syscall::phys_map` places the range in the mmap area
  like a shared object, records it (`pager::reserve_phys`) and then maps its
  leaves (`vmm::map_phys`): a refusal after the record releases it, which takes
  the leaves done with it. Charged to nobody: the range is its owner's.
* **Never executable, never taken back by the task.** The record carries no
  execute bit and the exec flip (`vmm::set_user_range_exec`) refuses it; `munmap`
  and `mprotect` refuse it whole. Its owner ends it (`phys_map::unmap_user`, a
  ring's destroy) or the space does.
* **Torn down by its record.** `release_range` and the space's end clear its
  leaves (`vmm::unmap_user_range_keep`, level-1 leaves included) with the
  shootdown and free no frame; the sweep never meets one.
* **Fork.** The walk passes it; the child gets it only when the record says
  `inherit` (the vDSO data page), as a record and the same leaf with no
  reference counted. A device window, a ring page and the notify page are not
  inherited.

A ring keeps its address across an `exec` and its destroy releases a record
only when it is that ring's page; a pool slot's vDSO page leaves the group's
space when the thread that mapped it ends (`vdso_notify::release_task_page`),
before the slot is reissued. A forked child's runtime still holds the addresses
of the ranges it was not given; they lie above the cursor it copied, so nothing
it maps lands there.

The vDSO data page and a locked row's region are recorded by exec and spawn
(`process::map_vdso`, `install_locked_arena`) once the address space exists; the region's bytes are zeroed at the exec's commit, not at admission. The
riscv64 sigreturn trampoline stays a plain loader mapping: it is executable, which
a physical range never is.

Source: `crates/core/mm/src/mapping.rs`, `crates/core/mm/src/pager.rs`,
`crates/core/mm/src/vmm.rs`, `crates/core/syscall/src/phys_map.rs`,
`crates/core/sched/src/process.rs`.

## Anonymous objects and slots

A private anonymous `mmap` is a mapping of an anonymous object the address
space owns (`crates/core/mm/src/anon_obj.rs`). The object holds one 64-bit
**slot word** per page (`crates/core/mm/src/slot.rs`, the same encoding on every
ISA):

| Slot | Word | Meaning |
|------|------|---------|
| `Empty` | `0` | Never touched: a zero page. |
| `Frame(pa)` | `pa \| 1` | Resident in the frame at `pa`. |
| `Marker(kind, payload)` | `payload << 32 \| code << 1` | In transit, compressed or swapped (see *Page markers*). |

**The slot is the page's state; the leaf is a cache of it.** A fault reads the
slot, never the leaf (`slot::resolve`): `Empty` is supplied zero-filled (a leaf
over an empty slot is a stale cache word and is replaced), `Frame` whose leaf is
missing is installed again, `InTransit` is waited for, `Compressed`/`Swapped`
is restored. The install compares the slot and the leaf words it decided on and
writes both under the address space's lock, which is also the object's (the
object has one mapper). A leaf is written when a slot becomes `Frame` and
cleared when it stops being one; a copy-on-write break moves the leaf and the
slot together (`pager::cow_swap`). The leaf sweep of `munmap` and of the space's
end frees the frames, which a `Frame` slot and its leaf name alike.

**Pages are numbered by address**, as Linux numbers an anonymous VMA's: the page
an object maps at `va` is `va >> PAGE_SHIFT`. A new mapping next to one of the
object's (below or above it, same permission) is more pages of that object and
folds into its record, so a heap that grows up or down holds one record of
`MM_REGIONS_PER_SPACE`.

**The program break is such a heap** (`sys_brk`, the Linux personality's): a
growth reserves `[page_up(brk), page_up(addr))`, which folds into the mapping
below it, and is charged once for the whole growth before anything is made. A
growth that cannot be had in full (the budget, a range that is not vacant, no
memory) leaves the break where it was, as Linux's does. A task whose pages are
committed at map time (`mem = "locked"`, a real-time task with
`MM_PRECOMMIT_RT`, `MM_DEMAND_PAGING` off) gets the frames at once, as its
`mmap` does.

**Slot storage.** `MM_SLOTS_INLINE` (default 16) pages from the object's first
have their words inside the object. The others sit in 4 KiB chunks of 512 words:
the first four chunks from the object's first through pointers in the object,
the rest of a window of 512 chunks (1 GiB of address space, half below, half
above) through one directory page. Chunks and the directory are allocated on the
first touch of a page they hold and charged to the Domain as a first touch's page tables are, past its frame and
kernel-memory limits when it has no room: **a fault never refuses on quota**. With no walk holding a pin, a `munmap` that leaves none of a chunk's
pages mapped frees it, so the overshoot is at most one chunk per 2 MiB of the Domain's mapped pages and two per mapping
record, with a directory page per object, and while the ledger is past its limit it refuses every plain charge. A
mapping that would leave the window gets an object of its own. The lookup is a
binary search over the space's mapping records and one or two loads into the
object.

Fork and unmap pin each anonymous object they use after releasing the space
lock. Cuts of a running group serialize on its layout lock. If a walk still
holds a pin, the object's slot chunks stay charged until a later cut can
release them or the last reference drops. Split records in a fork reuse the
first child mapping's object by looking up its address in the child's records.

**Fork** clones the objects (flat copy-on-write, no shadow chains):
`pager::fork_clone` gives each parent object one child object and copies its
slot words in one pass. A `Frame` slot takes one more reference on its frame
(`FrameDesc::refcount`), taken before either leaf names it as shared; the
parent's leaf is made read-only (copy-on-write in a writable mapping) by
compare-and-swap, the child's leaf is the same word, and one shootdown of the
parent follows. A `Compressed` or `Swapped` slot is its marker word over a
share of the pool's entry (`Pool::dup_obj`): nothing is restored. The child's
slot and leaf come from one read of the parent's slot, so a page a sibling
thread commits during the fork is either shared (read after the commit) or a
zero page of the child's own (read before). A store by either side then breaks
the share through the slot (`cow::handle_cow_fault`, `pager::cow_swap`): a copy
while another holder is left, the frame itself once the count is down to one.
The break that copies holds a reference of its own on the old frame until its
swap is done (`HeldFrame`): no holder is the last one meanwhile, so nobody writes
the frame in place under the copy. The last holder takes its page or its block back
under the space's lock (`pager::cow_reuse`), the lock a clone counts frames under:
either the break sees the count and copies, or the clone sees a writable leaf, makes it
read-only and shoots it down. No thread stores to a frame a child already has. The
walk counts the pages outside anonymous mappings without that lock, so a break
of one of those waits until the fork is over. An unmap gives up its count of a frame after
the shootdown, never before.
The copy-on-write walk of `cow.rs` passes every leaf table an anonymous mapping
holds whole and every page one holds; it shares only the pages no anonymous
mapping holds (the image, the stack, the vDSO and trampoline, eager commits,
private file pages). The fork holds the parent (`pager::ForkHold`) from before
its walk until the clone is done: the reclaimer takes no page of it and its
faults restore none meanwhile, so no marker changes under the clone and none is
in transit. The child is charged its uncommitted reservation and the leaf tables
and slot chunks the clone built for it as one request, which may grow its limit
from the row's base: a parent that grew past its base can still fork. A clone
refused because the parent's records disagree (a resident page with no leaf)
is counted as `clone-invariant` and warned, not taken for memory pressure. A fork of a fully touched 64 MiB heap
copies no frame: it takes 69 pages (host suite), the child's root, its 32 leaf
tables and upper tables, and its 33 pages of slot words.

Source: `crates/core/mm/src/anon_obj.rs`, `crates/core/mm/src/slot.rs`,
`crates/core/mm/src/mapping.rs`, `crates/core/mm/src/pager.rs`.

## 2 MiB reservations and contiguous leaves

Two mechanisms reduce TLB reach cost for anonymous and shared memory; a third
maps boot-reserved regions with 2 MiB leaves directly.

### Reservations (Kconfig `MM_THP_RESV`)

Requires `MM_DEMAND_PAGING` and a 4 KiB base page; default n.
server, n otherwise. A task that commits at map time never reserves. The first fault in a
block-aligned part (`resv::BLOCK_SIZE` = one level-0 table's span, 2 MiB at
4 KiB pages) of an anonymous mapping that one mapping record covers whole, with
nothing mapped in it yet, takes a physically contiguous, aligned run
(`alloc_contiguous_aligned_uninit`). That fault and the following ones fill 4
KiB pages from the run, each zeroed when handed out. The fault that fills the
last page replaces the level-0 table with one level-1 leaf
(`vmm::promote_user_block`). A cut of the mapping (`munmap`, `mprotect`), a fork,
task exit, or an allocator that ran dry breaks the reservation, and frames not
yet handed out go back. A promoted leaf is split back to 4 KiB leaves
(`vmm::split_user_mega`) before part of it is unmapped or re-protected.

A promotion and the blank-table prune of a fork are the two ways a leaf table
leaves a space that runs. Both unhook it from its level-1 word, shoot the space
down, wait for the read sections open on every CPU (`uaccess::wait_readers`) and
only then free it. So whoever dereferences a leaf-table entry of a running space
does it in one of three ways: under the space's lock, which every promotion
holds, with the entry looked up again there if the walk came first
(`vmm::leaf0_again`: a fault's install, a break's swap); in a read section
(`uaccess::walking`: the Accessed and Dirty fault handlers, a copy-on-write break
in place, `vmm::fault_in_user`, `vmm::user_frame`, the fault's first look, the
search for a free range, the merge of a late device window); or through a
record that keeps the block from being promoted (a shared object's holder under
`MEMOBJS`, a pause of the space during `mprotect` or a fork). A section never
waits for a parked word, allocates, or shoots down.
`tools/lint/leaf_reads_lint.py` refuses a raw walk anywhere else, unless its
function has a row that says why nothing frees the table. The prune looks at the table
and unhooks it in one hold of `PT_META`, the lock every merge of the kernel's
half into a listed root runs under.

A fork shares a promoted block as it is (`pager_ops::clone_block`): one level-1
leaf in each space, read-only and marked copy-on-write, and one reference on each
of its frames. A store, by the task or by the kernel for it, splits the block of
the space that stores and copies the one page (`vmm::break_shared_block`); the
other space keeps its leaf. When a space is the last to hold every page of the
block its next store makes the block writable again, whole, with no copy, under the
space's lock as for a page. A block
that the mapping holds only in part, or that takes no part in the clone, is
split and shared page by page.

A frame of a private mapping is never held by a device or a ring: a store after
a fork moves the page, and the holder would keep the old frame. A device
(`memobj_dma_pin`), a registered ring buffer (`memobj_buffer_pin`), the screen
and sound hold a memory object, by its reference. A fork leaves an object's
pages where they are and writable: the child has them too, shared, or not at
all. The kernel's own copies end before a fork goes on (`uaccess::wait_readers`).
`tools/lint/leaf_reads_lint.py` refuses a function that takes, counts or pins a
program's frame, unless its row in `frame_holds.tsv` says why nothing keeps it.

The kernel's map of RAM is writable, so a store through a page asked for only to
read would go round copy-on-write, the program's rights and the dirty mark. The
kernel asks with write for every page it stores in (`uaccess::copy_out`,
`vmm::translate_user_writable_nofault`). Inside `uaccess` the right is a type: a
page asked for with `Read` has no address to store through. The same lint refuses a function that
asks without it and has no row in `user_reads.tsv`, and a listed reader that
stores.

A permission change of a user leaf, 4 KiB or promoted (`vmm::protect_user_range`,
`vmm::set_user_range_write`), is a compare-and-swap that starts again on the word
the entry holds when it loses: accessed and dirty bits the MMU set, a COW break
or reclaim in the meantime are kept or judged again (a word that never settles in 4096 tries
stops the kernel by name, `pt::pt_replace`), and a call that takes write
away does not return while the leaf can still be written.

`resv.rs` is the bookkeeping only. Each frame of a run is owned by exactly one
of: the reservation (never handed out), a faulting thread (handed out, not yet
installed), or the page table (installed, and from then on an ordinary frame).
Promotion happens only if the table holds exactly the run: every entry a valid
user leaf onto frame `i`, same permissions, not executable, not copy-on-write.

### Compaction and gathering (Kconfig `MM_COMPACT_BUDGET_PAGES`)

A reservation that was broken never comes back, and with the free frames
scattered no 2 MiB run is left to start a new one. The reclaim task, in a round
where the system is not low and the pass took nothing (`assist::upkeep_due`: a
Domain that stands over its own watermark with nothing to give does not count),
and at most every `MM_COMPACT_INTERVAL_MS`, does two things
with a budget of `MM_COMPACT_BUDGET_PAGES` copied pages per pass. It never runs
in a fault, on a real-time CPU, or for a Domain whose row is `mem = "locked"` or
that has a real-time task. The budget is 0 by default: nothing compacts or gathers until a build sets it.

*Compaction* (`compact.rs`, `pager_compact.rs`) starts when fewer than
`compact::SPARE_BLOCKS` whole blocks are free while the allocator holds the
frames for one more. It scans a window of aligned blocks, rotating through RAM,
and keeps those with the fewest used frames, none of which may be anything but a
bare allocation: a pinned, reserved, compressed or per-CPU-cached frame, a page
table, a Contig or device-visible frame, a frame of a reservation, a shared or
executable page, or a page inside a promoted leaf makes the block ineligible. The
holders of the used frames are found by walking the anonymous slots of the
unlocked Domains' spaces; a block whose every used frame has a holder is cleared:

1. The block's free frames leave the free lists (`pmm::isolate`), so nothing
   lands in it.
2. Per page: the slot becomes `InTransit` and the leaf is cleared by
   compare-and-swap, as for a store to the pool (`take_out_locked`); the space's
   fork and reclaim counters are held. The page's translation is shot down on
   every CPU and kernel user-copies are waited out (`vmm::user_shootdown`); only
   then is the page copied to a new frame outside the block, and the slot and
   leaf put back naming the new frame (`slot::put_back_page`). A fault on the page
   meanwhile waits like any fault on a page in transit.
3. When every frame of the block is the pass's own, the block goes back as one
   (`pmm::merge_held`): a frame counts only if the pass took it off the lists
   (`isolate` names them) or moved its page away and still holds the old frame.
   A frame that was freed meanwhile, or freed and given to another task, is
   neither: the block is refused and that frame is left alone. A refusal anywhere
   gives back what was taken and frees the old frames of the pages already moved.
   A page that was unmapped after its lift is shot down on every CPU before its
   frame is freed, on the way back as on the way forward.

The owner words of the descriptor follow the page to its new frame. Whether a
Domain's memory is pinned is asked again before every lift, so a Domain that
locks its memory during a pass loses no further page.

Limit: a block that holds a frame compaction does not move (a page table, kernel
data, any pinned, cached or compressed frame) is never cleared, and such a block
can stay among the least-used candidates. `compact::blocks_tried()` against
`compact::blocks_cleared()` is the number that shows it (`memory/blocks_cleared`
in the introspection tree, beside `memory/blocks_free`): a cleared count far
below the tried count means compaction spends its budget on blocks it cannot
finish, and the rotating scan start is the only thing that moves it on.

A page that belongs to a contiguous 64 KiB run of an anonymous region is moved
like any other: the lift splits the run to plain leaves under the space's lock,
after the space's checks have passed (as the reclaimer's take does), and every
CPU drops its translation of the whole run before the lift returns, whether the
page was taken or refused. The other members of the run stay where they are as
plain leaves; they are not rebuilt into a run.

A pass is charged for the pages it copied, whether or not the block they were
in went back whole: a block given up after most of its pages moved has spent
that much of the budget.

*Gathering* (`pager::collapse_pass`) turns a block of an anonymous region that
one record covers whole, fully resident in unshared pages, with no reservation
and not yet a leaf, into one level-1 leaf: in place (`vmm::promote_user_block`)
when its frames already are one aligned run, else after copying the pages into
a run from `alloc_contiguous_aligned` with the same lift, shoot-down, copy and
put-back order, 512 pages with one ranged shoot-down. The block is promoted only
if none of its 512 frames is shared by a fork when the promotion's hold begins.
A copy counts against the budget whether or not the block became a leaf.

### The break-before-make gate

Changing a table entry into a block (or back) at one level needs
break-before-make on some CPUs. `Mmu::block_change_needs_bbm` is the gate:

| ISA | Answer |
|-----|--------|
| aarch64 | `true` unless every CPU reports `ID_AA64MMFR2_EL1.BBM >= 2` (FEAT_BBM level 2). Each CPU notes its level as it comes up (`features::BbmSurvey`) and the weakest CPU's answer counts. |
| riscv64 | `false`. |
| x86_64 | `false`. |

`vmm::l1_replace` implements the change. Without the gate, one compare-and-swap
of the level-1 word, and the caller shoots the range down afterwards. With it,
with interrupts off on the one CPU doing the change:

1. **Break:** compare-and-swap the slot from the old word to
   `azos_arch_api::PTE_BBM_PARK` (bit 62: invalid on every ISA, not the empty
   word).
2. **Shoot down** the block's range (`Mmu::tlb_shootdown`).
3. **Make:** store the new word and publish it.

A software page-table walk that meets `PTE_BBM_PARK` waits for the make
(`vmm::l1_load`) instead of reading the slot as empty. A hardware fault on a
parked word waits in `wait_out_parked_fault` and the access retries.

### Contiguous runs of level-0 leaves

A run is `Mmu::contig_run_pages()` adjacent 4 KiB leaves that the hardware may
cache as one TLB entry; the first is aligned in both virtual and physical
address to the run size, the frames are consecutive, and every word carries one
set of attributes (`arch/api/src/contig.rs`: `is_run`, `step_pages`).

| ISA | Mechanism | Run size |
|-----|-----------|----------|
| aarch64 | Contiguous hint, descriptor bit 52 (Kconfig `A64_CONTIG_HINT`). Each member names its own frame. | 16 pages at a 4 KiB granule (64 KiB); 128 at 16 KiB; 32 at 64 KiB |
| riscv64 | Svnapot, every member the same NAPOT word (Kconfig choice, default `RV_SVNAPOT_PROBE`: used when cpu@0's `riscv,isa` names it). | 16 pages (64 KiB) |
| x86_64 | None below the 2 MiB leaf; `contig_run_pages()` is 0. | n/a |

`vmm::map_contig_range` is the writer: it maps consecutive pages of a user
table and writes a run wherever `contig::is_run` holds, a plain leaf elsewhere.
A run is written whole or not at all. Because a run is one TLB unit, every
per-page mutator breaks it first: `vmm::break_contig_run` rewrites each member
as a plain leaf (`Mmu::pte_contig_member`), through the same
break-before-make gate when it is required, and is called from the unmap,
protect and teardown paths. Readers that turn a leaf into a physical address
use `Mmu::pte_leaf0_span`, because a NAPOT word names the whole run.

#### Runs on a first touch of anonymous memory (Kconfig `MM_ANON_RUNS`)

Requires `MM_DEMAND_PAGING`, a 4 KiB base page and a CPU with a run (not
x86_64); default y on desktop and server. A first touch whose aligned run lies
wholly inside one anonymous mapping record, with every slot and leaf of the run
empty, and which finds no superpage reservation to take its frame from, takes
`contig_run_pages()` physically contiguous frames from the allocator (zeroed
there), and `vmm::map_empty_run` writes the whole run under the space's lock,
together with the slot words and the commit count. Any other state of the run
(a page already there, a record that ends inside it, a fork in progress, little
free memory, a frame the allocator cannot supply) maps the one page as before.
A task that commits at map time never faults, so it never takes a run.

A run is split back to plain leaves by `vmm::break_contig_run` before a single
page of it changes: `munmap`, `mprotect`, and the share a fork makes
(`vmm::split_contig_leaf`, called by the clone before each leaf is shared
copy-on-write). The teardown of a space frees each member's own frame
(`Mmu::pte_contig_member`; on riscv64 every member word names the run's base).
The reclaimer splits the run of a page it takes under the space's lock, once the space's checks (records, fork or pause in progress, the slot) have passed, and shoots the run down with the victim; the members are then taken one by one. A change that meets a member another CPU has parked (break-before-make) waits for it to return.

### Boot-reserved 2 MiB regions (Kconfig `LOCKED_HUGE_LEAVES`)

A topology row with `mem = "locked"` may declare `mem_huge_mib`.
`scheduler::row_arena_reserve` takes that much physically contiguous, 2 MiB-aligned RAM from the allocator
once, at boot, keyed by the row, and pins its frames (`F_PINNED`: the allocator refuses to free them); it is never given back, except that `scheduler::row_arena_release_all` undoes every reservation when boot admission refuses the topology they were reserved for. Exec records the region as a physical range of the new
address space and `vmm::map_user_mega_range`
maps it with level-1 leaves; it refuses unaligned or empty ranges, a slot whose
table is borrowed from the kernel, and any slot already mapped, before writing
anything. The record clears these leaves at the space's end.

Source: `crates/core/mm/src/resv.rs`, `crates/core/sched/src/scheduler/budget.rs`,
`crates/core/mm/src/vmm.rs`, `crates/core/mm/src/pager.rs`,
`arch/api/src/lib.rs`, `arch/api/src/contig.rs`,
`arch/aarch64/src/cpu/features.rs`,
`arch/aarch64/src/mmu/mod.rs`,
`arch/riscv/src/ext/napot.rs`,
`config/limits/Kconfig.limits`, `config/arch/Kconfig.isa`.

## A program's image

A page of a program's image that holds a byte of its file is taken and filled when the program starts, and so is a page
that mixes file bytes with zeros. The whole pages of a writable segment past its file bytes (`.bss`) are an anonymous
mapping of the address space instead, the same one an `mmap` makes: no frame until the first touch, each touch zeroes and
maps its page, and the page is never executable. `elf_bounds::zero_run` finds them and `process::back_zero_run` backs them, for a spawn, an
exec and a program started from kept frames alike. The longest run of such pages of an image is treated so; a page another
segment or the sealed RELRO range has a part in is taken at launch.

| What | Rule |
|------|------|
| The row's ceiling | The whole run is charged when the program starts, with the image. An image that does not fit is refused then, and no first touch is refused for the ceiling. |
| No free frame at a touch | The program waits, for `MM_OOM_WAIT_MS` at most before the kernel ends something for it (*No frame for a page a program may use*). In a build without `MM_RECLAIM_COMPRESS` the program ends with `ExitNote::Limit(LimitKind::Pages)` and a `MemKill` record. A kernel copy to such a page fails as for a bad address. |
| Taken whole at launch | `mem = "locked"` rows, rows of a real-time class with `MM_PRECOMMIT_RT`, and every image with `MM_DEMAND_PAGING` off (`pager::taken_whole`, the rule `mmap` follows too). |
| Kernel access | A system call, a futex or an exchange that names an untouched page brings it in as a store of the program would. |
| Fork | The child has the same promise and the same pages untouched. |
| Kept images | The frames kept of an image leave the run out; each launch backs its own. |

`DOMAIN_MEMORY` tells the two parts apart (*Kernel memory charged to the Domain*). `canary=image-rest-run` makes a kernel task print the
frames the images of `PKGD.ELF` and `COMPSRV.ELF` hold once both wait for work, against the limits in
`kernel/src/smokes/image_rest.rs`.

Source: `crates/core/image/src/elf_bounds.rs`, `crates/core/sched/src/process.rs`,
`crates/core/sched/src/spawn.rs`, `crates/core/mm/src/pager.rs`, `kernel/src/smokes/zero_run.rs`.

## User stacks

A user stack is never grown past what its image asked for. The size is the image's
own: the loader reads the `p_memsz` of its `PT_GNU_STACK` header, rounds it up to
a page and maps that many pages below `USER_STACK_TOP`; an image that asks for
nothing (`p_memsz == 0`, every Linux image) gets Kconfig `USER_STACK_SIZE_KB`
(16 KiB; 64 KiB with an aarch64 64 KiB granule). A request over
`USER_STACK_MAX_KB` (256 KiB) refuses the exec or the spawn
(`[LOAD] REFUSED: the image asks for a N KiB stack`). The pages are charged to
the task's row like the image's, so a row that runs a larger stack budgets for
it (`MLSRV.ELF`, whose image asks for 64 KiB: a small row's 64 pages plus 16,
`MLSRV_MEM_PAGES` in `crates/core/topology/src/builder.rs`). The cached image of a spawn keeps the
size with its entry and break.

With Kconfig `MM_STACK_ON_DEMAND` (on where `MM_DEMAND_PAGING` is) a program starts with the top page of its stack mapped;
the rest is reserved (`pager::reserve_stack`) and each page is taken at its first touch, already charged, so a touch is
never refused on quota and one that finds no frame ends the program as any demand page does. A startup block or a Linux
stack the kernel writes at a spawn takes its pages first (`pager::take_range`). Taken whole at launch: the stack of a
`mem = "locked"` row, of a row that starts in a real-time class (whatever `MM_PRECOMMIT_RT` says), and of a Linux
`execve`, whose stack the kernel builds. A program that enters a real-time class through `SYS_SCHEDCTL` has the rest of
its stack taken before the call returns (`pager::take_stack_whole`); if a page cannot be had the class change is undone
and refused with `NoMemory`.

With Kconfig `USER_ASLR` a native image's stack ends up to 128 MiB below `USER_STACK_TOP`, at a place drawn per spawn
([contracts/image-placement.md](contracts/image-placement.md)). Below the stack lies nothing mapped down to
`USER_STACK_FLOOR`, which is that span and `USER_STACK_MAX_KB` under `USER_STACK_TOP`: the locked rows' regions end there, so a stack that outgrows its request faults instead
of running into a mapping. The fault report says so (`stack: below the stack
this image asked for`). There is no growth past the request on purpose: a stack sized from the program is
deterministic where a grown one is not.

How an image asks: its crate's `build.rs` passes the linker `-z stack-size`
(e.g. `userspace/services/toolbox/build.rs`), which lld writes as the
`PT_GNU_STACK` header's `p_memsz`, on every ISA. The
size is read off the program, not guessed: `tools/lint/user_stacks.py` takes the
deepest static call chain of each image (`tools/lint/stack_chain.py`), adds 25% for
what a static chain does not see (indirect calls), and the gate rows
`ring-3 stacks` (every ISA's images) fail an image whose request is
smaller, and one nobody measured: an image goes to the volume without symbols,
the tool reads them from the `NAME.sym` left beside it, and an image with
neither passes only if it asks for its stack. The header sits in the
program header table, inside the first `HEAD_BYTES` of a streamed image.

Source: `crates/core/sched/src/process.rs`, `crates/core/image/src/elf_bounds.rs`,
`tools/lint/user_stacks.py`, `config/limits/Kconfig.limits`.

## Copies of user memory

`azos_mm::uaccess` holds every copy between the kernel and a program's memory.
`UserPtr`, `UserSlice` and `UserCStr` name an address of the running task; the
scheduler only says whose page table that is (`uaccess::RunningSpace`), so the
aliases `azos_sched::UserPtr` and its siblings are the same types with that
answer bound. A kernel task has no user table: it may name its own kernel memory
and nothing below `KERNEL_CTX_FLOOR`. A file or socket call copies for it the same way.

The kernel's end of a copy is a slice, so its length is the buffer's. The program's end is
resolved inside the read section it is used in. The loader fills and reads the pages
of an image nobody runs yet through `pmm::with_frame_bytes` and `with_frame_read`, which
refuse an address that is not a frame of the allocator in use (allocated, or reserved
since boot).

A copy that fails says why (`uaccess::UserError`), and a call answers the status
of that reason:

| `UserError` | Meaning | Status |
|---|---|---|
| `Fault` | The address is wrong: not mapped, not the program's, without the right, or the range wraps. | `Fault` |
| `NoMemory` | The address is good and there is no frame for its page. | `NoMemory` |
| `Io` | The page could not be read back from its file or from swap, or its memory is bad (Kconfig `RAS_USER_COPY`). | `Io` |
| `Interrupted` | The page went again as soon as it came in, and the task has a stop pending. | `Interrupted` |

A page that is taken back between its fault and the copy, or a copy-on-write
break that another thread wins, is none of these: `vmm::fault_in_user` starts
again, as the program's own access would. It looks for a pending stop before each new
try, so a page the reclaimer keeps taking cannot hold a stopped task in the kernel; no count
bounds the tries, since a bound would answer `Fault` for a good address. A string with no NUL in the space given
is `Ok(None)`, so a name that is too long is not taken for one that cannot be
read.

A caller under a spinlock uses the `*_resident` forms, which never fault a page
in: `None`, or a short count, means "not now". It drops its lock, brings the page in
(`read`, `UserPtr::fault_in`, `UserSlice::prepare_write`), learns the reason there
if it cannot, and tries again. The futex calls work this way
(`futex::Settle`, `futex::PiWord::fault_in`).

A call that consumes something before it writes the answer (a pipe, a datagram, a
port event) asks for `prepare_write` on the whole destination first. A later write
can still fail, since another thread may unmap the page. A write-back after the operation has
taken effect (an IPC answer, a taken call, a `SYS_INVOKE` reply, bytes taken off a socket or the console) answers `Fault` for every
reason: `NoMemory` there would ask the caller to run it again.

The Linux personality answers `EFAULT` for every reason, as Linux does
(`azos_linux_abi::copy_from_native`, `NameAndPath::copy_as`, `sys_file_read_as` and `sys_file_write_as`, and
the futex word's settle). A buffer of the kernel's that a limit refuses is no copy: it stays `ENOMEM`.

## Kept image frames

A spawn or exec by path hashes the whole image (SHA-256) to pick its profile
and topology row. The digest cache (`crates/core/syscall/src/image_cache.rs`,
16 entries, always on) remembers the digest of bytes it hashed, keyed by a
content stamp (the backend, its write epoch, the file's start cluster and
size). FAT32's epoch moves on every write of the volume, mount and unmount, so
an equal stamp means no byte changed; a backend without stamps (tmpfs)
is never cached.

With Kconfig `EXEC_IMAGE_CACHE_KB` nonzero (64 KiB embedded, 512 KiB edge,
4 MiB fleet; `0` = off) a spawn also keeps the image's frames under the same
stamp (`image_frames::capture`, run before the new task's first
instruction). An executable page, never writable, is kept by reference
(`cow_table`). With `USER_ASLR`, each native spawn maps those executable frames at its own
addresses and reloads and relocates its private data. With fixed placement, every other
page is copied into a kernel-owned template frame. The next fixed-placement spawn of the same stamp (`image_frames::map_into`) maps the
executable frames again read-execute, with one more reference each, and gives
every other page a fresh frame filled from its template, so it neither reads
nor hashes the file. Nothing it maps is both shared and writable: nothing adds
WRITE to an executable leaf, and the copy-on-write fault refuses an
executable entry. The image's zeroed pages are not kept (*A program's image*): the next spawn backs its own. Every kept page is
present when the task starts, so a `mem = "locked"` row stays committed. The least recently used images go
first; a frame a running task still maps outlives the eviction until that
task's teardown. One record frame holds `image_frames::MAX_PAGES` pages
(`PAGE_SIZE / 16`) per image.

Source: `crates/core/syscall/src/image_cache.rs`,
`crates/core/mm/src/image_frames.rs`, `config/limits/Kconfig.limits`.

## Addresses given back

The addresses a program unmaps (`munmap`, the release of a shared object, a
loan, a ring) come back to it, so one that maps and unmaps for ever runs out of
neither addresses nor page tables: the tables stay where they are and serve the
next mapping there. `va_reuse.rs` keeps them in the address space object, in two
fixed lists.

1. **Waiting.** A range waits until Kconfig `MM_VA_QUARANTINE_MIB` were given
   back behind it, oldest first. A stale pointer into it faults. The last range
   given back waits for the next, whatever its length. Neighbours given back in
   a row share an entry, up to an eighth of the quarantine; when all
   `MM_VA_QUARANTINE_RANGES` entries are taken the oldest leaves early.
2. **Ready.** The kernel places a mapping in the shortest ready range that holds
   it, before it uses fresh addresses. Ready neighbours join, and one that
   touches the break of a native task or the cursor of the mmap area goes back
   to it; one that lies across the point where the two have met goes back to
   both. Addresses a placement skipped in the mmap area are ready at once.
   There are `MM_REGIONS_PER_SPACE` entries; past them the shortest range
   is lost to the space.

When a map finds no room but in ranges that wait, Kconfig `MM_VA_EARLY_REUSE` decides: they
all become ready at once and the map is placed (`y`, General and Hardened), or the map is refused
and they wait on (`n`, from Separation). Both write an `address-reuse` decision record.

| Level | MiB | Ranges | Page tables that stay, at most | Lists in each space |
|---|---|---|---|---|
| General | 4 | 32 | 8 KiB | 256 B |
| Hardened | 16 | 128 | 32 KiB | 1 KiB |
| Separation static | 32 | 256 | 64 KiB | 2 KiB |
| Confidential | 64 | 256 | 128 KiB | 2 KiB |

The pages themselves are freed at the unmap. The ready list adds 8 bytes for each
mapping record. The table column is for 4 KiB pages, where a table maps 2 MiB,
and for ranges that fill it; tables are charged to the Domain.

A map or an unmap walks the lists under the space's lock with interrupts off, a
fixed number of times in one hold: an unmap over many ranges, and the early
release of all that waits, move one range per hold (`mm_lock` keeps the lists
still in between). The longest hold visits `3 * waiting + 5 * ready` entries of
8 bytes:

| Level | 42 mapping records | 256 (desktop, server) |
|---|---|---|
| General | 306 | 1376 |
| Hardened | 594 | 1664 |
| Separation static, Confidential | 978 | 2048 |

An address the program names (a Linux task's hint or `MAP_FIXED_NOREPLACE`) is
not held back, and `mprotect` opens no page that was given back. A map that finds
no other room gets what waits, early. A native task's addresses in a module
window are the module host's own and are not kept here. A fork's child inherits both lists.

The area above 4 GiB has no quarantine: it keeps one cursor, a range unmapped next
to the cursor is handed out again at once, and any other is lost to the space.

`MapFlags::GUARDS` makes the first and the last page of a mapping hold nothing:
they fault, are not charged, and are unmapped with the rest. Allocators and
thread stacks use it (`libsys::mem::map_guarded`), because two mappings made one
after the other need not be neighbours.

## Sealed ranges

A space can hold up to four sealed ranges (`pager::seal_range`, `mm::mapping::SealSet`). The
loader seals the RELRO range of a native image once the address space exists
(`Documentation/contracts/image-relro.md`). Sealing write-protects the leaves of the range and
records it; from then on `release_range`, `protect_range` and every `reserve*` call that overlaps
it answer `MapError::Sealed`, whatever the caller. A fork copies the set to the child
(`pager::fork_clone`); `open` and `close` of the space's record clear it, and a space is not
closed while it holds a seal (`Space::close_unused`).

## Kernel heap

The kernel's `GlobalAlloc` (`kheap.rs`) takes its pages from the page
allocator on demand and gives them back when freed. `KERNEL_HEAP_SIZE` KiB
(512 KiB embedded, 32 MiB edge, 256 MiB fleet) is a ceiling on the pages it
holds, not a region reserved at boot. The tables the Kconfig limits size are
static, not in the heap. Exhaustion, of the ceiling or of RAM, is a refusal
(a null pointer), never a panic.

A request that a size class covers (`KHEAP_SLAB_CLASSES`, default
`16 32 64 128 256 512 1024 2048`, up to `KHEAP_SLAB_MAX_CLASS`, alignment
permitting) goes to a magazine cache (`slab.rs`, after Bonwick's magazines
and Linux SLUB):

| Layer | What it is |
|-------|------------|
| Per-CPU magazines | Per CPU and class, a `loaded` and a `prev` stack of free objects (`KHEAP_SLAB_MAG_DEPTH`). Alloc pops, free pushes, with the CPU's interrupts masked and no lock. |
| Depot | Per class, under the class lock: full and empty magazines exchanged with a CPU (`KHEAP_SLAB_DEPOT_MAGS` full ones at most; past that a full magazine is flushed back to its slabs). |
| Slabs | Power-of-two blocks of the page allocator (`KHEAP_SLAB_BYTES`, at least a page), aligned to their size, with the header in the last bytes, so `ptr & !(slab_bytes - 1)` finds an object's slab. A slab whose last object comes back returns to the page allocator once its class keeps `KHEAP_SLAB_KEEP_EMPTY` empty ones. |

Larger requests are an exact run of pages (the tail past the last page goes
straight back), up to the largest block the page allocator forms
(`PMM_MAX_ORDER`). A refused request first has the cache give back what it
holds, then is retried once. A slab is taken with the caller's interrupt state
restored, so this layer never calls the page allocator masked, and the page
allocator masks interrupts itself, so an interrupt handler may allocate.

Hardening, in every build: a free object's link is stored as
`next ^ key ^ byteswap(address)` with a key per slab page, a pop checks the
decoded link names an object of the same slab, a free checks the pointer is
an object and not the one freed last, and the slab list unlinks only a slab
whose neighbours link back to it; a failure panics with the addresses. With
`ALLOC_RANDOM` a new slab hands out its objects from a random start in a
random step coprime with the object count. The key, start and step derive
from one generator word per slab, including in interrupt context. Before the
pool is seeded, this draw is weak. `KHEAP_SLAB_DEBUG` poisons freed objects
(`0x6b`) and red-zones the class slack (`0xbb`), and panics on a write after
free or an overrun.

### Memory tags on the heap (Kconfig `KHEAP_MTE_*`, aarch64)

On a CPU with FEAT_MTE2 every block of the global allocator carries a 4-bit
tag in bits 59:56 of its pointer and in the allocation tag of each 16-byte
granule it covers (`kheap_tags.rs`). The request is rounded to a granule so
two blocks never share one; the rounding is the same on the allocation and
the free, and it is paid in a build with either mode on a CPU without tags
too. A new block takes a random tag that is not the one its granules held
and not the tag of the block on either side inside the same page; a freed
block is retagged before the allocator may reuse it, so a pointer to it
fails its next access. A free whose pointer tag differs from the memory's is
a double or invalid free and panics. Tags 0 (untouched memory) and 15 (the
bits a kernel pointer has there, left unchecked by `TCR_EL1.TCMA1`, which is
how the slab's own links reach a free object) are never given out. A block
from before the tags came on has no tag of its own and is freed unchecked.

The arch crate maps RAM Tagged Normal (`MAIR_EL1` attribute `0xF0`) on the
CPUs that will check tags, one attribute for every CPU as the boot CPU
chose, sets `TCR_EL1.TBI1` and `TCMA1`, GCR_EL1 (random tags, 0 and 15
excluded), and `SCTLR_EL1.ATA` and `TCF`. A secondary CPU without FEAT_MTE2
is stopped with a line on the console when the boot CPU runs tags. Modes:
synchronous (the failing access traps on its instruction; the default of
every posture but General), asynchronous (the CPU notes the fault in
TFSR_EL1; the next free on that CPU and its next timer tick look for it; a CPU that reports checks only synchronously, ID
`MTE_frac` `0xF`, runs synchronously), and off (the default of a real-time
image or `A64_MTE` `n`). A heap pointer becomes a physical address only through
`virt_to_phys`, which drops the tag: the DMA maps of the virtio and PCI drivers
and the cache maintenance all go through it. The slab caches and the address
spaces do not come from the heap and carry no tag.

The tag is no boundary. A guess hits one time in fourteen, and speculative
gadgets read tags (TikTag, IEEE S&P 2025). It finds loads and stores through
stale or overrun pointers that the heap guard (a scan at free) and the slab
links cannot, and it replaces none of their checks. EL0 tag checks are off,
and a page that holds tags never goes to compression, swap, a copy-on-write
copy or a move: kernel heap frames are none of those.

Source: `crates/core/mm/src/kheap.rs`, `crates/core/mm/src/slab.rs`,
`crates/core/mm/src/kheap_tags.rs`, `arch/aarch64/src/mmu/mte.rs`,
`config/limits/Kconfig.limits`, `crates/core/topology/Kconfig.topology`.

## Ring-3 allocator

`azos_ualloc` serves the heap of native programs over `SYS_MO_MAP`. A request
up to 32 KiB (header included) takes a slot of one of 39 size classes, four
steps per doubling from 128 B; a larger one gets a mapping of its own. A class
takes a block of `USER_ALLOC_BLOCK_KB`, or of two slots when that is more, so a
32 KiB class costs 64 KiB at its first use. Every mapping, block or large, sits
between two unmapped guard pages.

A free is looked up in the table of the process's mappings before any byte of
the pointer's neighbourhood is read: a pointer outside every mapping is an
`InvalidFree` fault, and a header is trusted only after its keyed checksum
verifies. The table starts inside the program image with
`USER_ALLOC_MAX_MAPS` entries and moves to mappings of its own, doubling, when
it is full; it halves when a quarter full and returns inside the image when it
fits. Those mappings are not in the table: a free into them faults. The table
is a sorted array, so a lookup is a binary search and an insert or removal
moves the entries after it.

The heap is one object under one lock. The lock spins a bounded number of
steps while its holder runs, then sleeps on a futex word and is woken by the
unlock that finds it asleep: a holder the scheduler took off its CPU costs a
waiter a sleep, not its time slice, and an uncontended lock never enters the
kernel. The same lock serves `std::alloc::System` (`stdrt`) and the `no_std`
`UserAlloc`; a program with a seccomp profile that links the latter lists
`SYS_FUTEX_WAIT` and `SYS_FUTEX_WAKE`.

With `std`, each thread also keeps a cache of small chunks (slots up to 1 KiB),
so the common malloc and free take no lock. It holds two magazines per class:
chunks the heap handed over, and chunks the thread freed. A freed chunk never
feeds the first magazine; a full one returns to the heap in a batch and passes
the quarantine like any freed chunk, so the delay before reuse and the random
placement are unchanged. A chunk in either magazine has its own header state:
a second free of it, from any thread, is a double free, and a free whose
pointer lies outside the blocks the thread knows takes the lock, where the
mapping table decides. Header checksum, state, class and poison are checked
when a chunk leaves the first magazine. `USER_ALLOC_THREAD_CACHE_KB` bounds
the slot bytes a thread retains (0 turns the cache off), and a thread returns
everything to the heap when it exits. A thread the SDK did not start (one
made with a raw `SYS_THREAD_CREATE`, or running on a stack the runtime does
not know) has no cache and takes the lock on every call, as does a call made
before the runtime has adopted the main thread. The runtime finds the calling
thread from its thread pointer, which holds the address of the thread's own
cell (riscv64 `tp`, aarch64 `TPIDR_EL0`; on x86_64 the FS base, read with
`rdfsbase` only where `HWCAP_X86_FSGSBASE` is set, otherwise the stack pointer
is searched in the table of thread stacks). A thread pointer that is not one of
the runtime's cells is not believed. The `no_std` `UserAlloc` has no thread
state and always takes the lock.

Source: `userspace/lib/ualloc/src/engine.rs`, `userspace/lib/ualloc/src/tcache.rs`,
`crates/core/rt-core/src/lock.rs`, `config/kernel/Kconfig.hardening`.

## Kernel image permissions (W^X)

At boot, after paging is on, the megapages covering the kernel image are split
into 4 KiB leaves (`vmm::split_mega_range`) and each section is remapped:
`.text` read-execute, `.rodata` read-only, `.data`/`.bss` read-write and never
executable (`vmm::enforce_wx`). A page that `.text` shares with `.rodata`
stays read-execute, and `.rodata` and `.data` start after the previous
section's last page. The ranges are computed once (`wx::plan_with_ro`) and the
same output is applied and then read back from the page table
(`vmm::verify_wx`): the boot prints `[MM] W^X ok: N pages checked` only when
the readback is clean, and `[MM] W^X FAILED` with the count of W+X, wrongly
flagged, unmapped and unsplit pages otherwise.

Where the image is mapped apart from the RAM map (x86_64, and riscv64 and
aarch64 once KASLR slid it), the RAM map also holds the image's frames. Its
alias of `.text` and `.rodata` is remapped read-only and not executable. Its
alias of the writable sections (`_rodata_end` to `_kernel_end`:
`.data.ro_after_init`, `.data`, `.bss`, the boot stack) is unmapped, so in the
kernel page table kernel data has one address, the image's, once each CPU has
switched to it. On slid aarch64 every CPU that starts, resumes or is hot-plugged
enters `_aarch64_secondary_entry` and runs Rust with the boot identity tables in
`TTBR0_EL1`, which map RAM (the first `BOOT_WINDOW`, extended over all RAM
when the boot tables fit) at its physical address, read-write and executable
at EL1 (no `PXN`), until `aarch64_secondary_mmu_init` installs the kernel's
`TTBR0_EL1`. Both aliases are read back from the page
table. A failed read-back (W^X, the NX sweep outside the image, the read-only
alias, or a data-alias page still mapped) stops the boot: it writes a
`BootChain` refusal record and halts. Only the gate's runtime canary
`mm-fail-continue` lets the boot go on.

`.data.ro_after_init` holds every function-pointer hook (`ro_hook!`) and, on
x86_64, the IDT. It is mapped read-write with the rest of `.data` while the
boot installs them; once every installer has run, before any other CPU or user
task, `kernel/src/boot/seal.rs` seals the hooks (a later set panics) and
remaps the section read-only. The image mapping is its only one.

User mappings follow the same rule: a region is never executable, and nothing
adds WRITE to an executable user leaf.

Source: `crates/core/mm/src/wx.rs`, `crates/core/mm/src/vmm.rs`,
`kernel/src/boot/early.rs`, `kernel/src/boot/seal.rs`.

## Kernel memory charged to the Domain

A Domain is the unit that owns a capability table, a memory charge and a
security boundary (`crates/core/sched/src/domain.rs`). Four ledgers hang off it.

| Ledger | Unit | What it counts | Limit |
|--------|------|----------------|-------|
| `PageBudget` | Frames | Resident frames charged by `brk`, `mmap`, page tables, shm and fork, whichever thread of the Domain runs the call. | Frame limit from the topology row (`mem_pages`; `domain::set_limit`). `0` = unlimited. |
| Compressed pool ledger | Bytes | Compressed blobs stored for the Domain's pages (`zpool.rs`), and bytes of its segments on swap. | `MM_ZPOOL_DOMAIN_KIB`, `MM_SWAP_DOMAIN_KIB` |
| `KmemBudget` | Bytes | What the kernel keeps *for* the Domain, by class. | `kmem_kib` of the row. `0` = no ceiling. |
| `Borrowed` | Frames | Memory objects of other Domains it chose to use. | `MM_BORROW_PCT` of the frame limit, at least `MM_BORROW_MIN_KIB`. No ceiling without a frame limit. |

A request (`mmap`, a `brk` growth) is charged whole by
`PageBudget::charge_request`. Past the limit, a Domain that may grow (not
`mem = "locked"`, not real time) has its limit grown by exactly the request, up
to its ceiling, the row's `mem_pages_max` (CAPS.TOML, in 4 KiB pages,
set with the limit at exec and spawn). Admitted bases are guaranteed: admission
counts the bases (with their copy-on-write copies and the kernel reserve), and
what that leaves of the free pages is the **growth pool**
(`budget::set_growth_pool`). Every growth takes its pages from the pool
atomically and is refused when the pool cannot hold it, so no Domain's growth
can take a frame another Domain's base (a real-time row's precommitted maps
included) was promised; a new declaration of the limit (exec) or the Domain's death (its last
member leaving) gives the growth back. Admission refuses rows whose growth, `(ceiling -
base) × instances` over every row, does not fit the pool; a ceiling below the
base; and a ceiling on a locked, real-time or kernel row, where it would change
nothing. A package row's ceiling is bounded by its signer's `mem_pages_max`.

An exec that keeps its budget and a fork child start from the row's **base**
(`PageBudget::base`), not the grown limit, with the same ceiling: a growth is
the Domain's own and is never handed on as base. What a fork child holds past
its base (the reservation it inherits) is a growth of its own, from the pool.

Each growth, and each refusal at the ceiling or for want of pool, leaves a
`budget-grow` decision record (pages asked for, limit after, ceiling), and so
does a grant within the limit that takes the Domain past its base with its
stored pages counted (those in the high half of the first number), paced per
Domain like other caller-raised refusals; the growths are counted
(`memory/budget_growths` in the introspection tree, `grew=` beside `mem quota
refused=` in the census). Other charges stay within the limit as it is. A row
with no `mem_pages_max` never grows.

Rules shared by `PageBudget` and `KmemBudget` (`crates/core/mm/src/budget.rs`):
charges are atomic compare-and-swap loops, all-or-nothing (a charge that would
pass the limit charges nothing), and discharges saturate at zero. The frame
charge counts *resident* frames: a page the reclaimer compresses is discharged,
and the fault that restores it charges it again with
`PageBudget::charge_restore`, which cannot be refused (the access cannot be
undone).

Kernel-memory classes (`KmemClass`):

| Class | Charged | Charged to |
|-------|---------|------------|
| `CapTable` | The Domain's capability table, once, when the Domain first claims it. | The Domain |
| `EpQueue` | One endpoint's slot and call queue. | The Domain that creates (or first claims) the endpoint |
| `MemObjMeta` | One MemObj region's metadata (frame array, holder records). | The Domain that made the object, until it ends or a receiver takes the object. A purge gives back the frames' charge and leaves this one |
| `PageTable` | A page-table frame grown by the Domain's own mappings after its address space was installed. Also counted in the frame budget: two ledgers, two limits. | The task whose own root the table is under. The table or slot chunk a first touch of a reserved page needs is promised: its frame and these bytes are charged past the limit (`KmemBudget::charge_unrefused`), never refused. The overshoot is bounded by the tables of the Domain's reserved pages: at most one per distinct 2 MiB touched, so about `mem_pages` x 4 KiB in the sparse worst case (a table per page) and `mem_pages / 128` KiB when the pages are dense. It goes back with the table, at the exit or at a fork of a single-threaded process that finds the table blank: an unmap gives back the pages and keeps the table, so a program that walks its address space keeps one table per 2 MiB it touched. A plain table charge is refused while the ledger is past its limit |
| `IoRing` | One io_ring's table entry (`IoRingState`), while the ring lives; the ring's page is a frame of the budget. Both are charged to the calling process's Domain at create and given back by destroy, a release and the owner's exit. | The Domain of the creating process |
| `Port` | One event port's record (`Port`: sources, queue, waiters), until the port is destroyed or its owner exits. | The Domain of the creating task |
| `Bounce` | A block call's bounce buffer: `len` bytes (at most the ring's data window, `RING_DATA_BUF_SIZE`, 2048) of kernel heap, for as long as the call, or the queued request, holds it. Refused: the call answers `NoMemory`. An image read for a spawn or an exec is here too, up to `EXEC_BOUNCE_KB`, while its buffer is held; that buffer is lent from a fixed pool (`EXEC_BOUNCE_SLOTS`), so the limit neither refuses it nor counts it (`KmemBudget::lend`), and a Domain that holds one leaves the last free one to the others. | The Domain of the submitting task |
| `PathSpill` | One 4 KiB spill unit of the Domain's path reserve (below), from the moment it is made until the Domain is retired, and the bytes of a long path while a file system works on it. | The Domain whose task first needed it |

A row that declares no `kmem_kib` gets the preset's default: Kconfig
`KMEM_DEFAULT_KIB` (32 on embedded, 96 on SBC, 384 on desktop and server) plus
`mem_pages / KMEM_DEFAULT_PAGES_DIV` (64) KiB for its page tables, set where the
row's limits are installed (`domain::set_kmem_limit_kib`); `KMEM_DEFAULT_KIB = 0`
turns it off, and a row may declare more. The base is about the sum of the
per-task quotas of the class's own limits at their defaults.

`domain::kmem_charge` records a `Rule::KmemCharge` decision on refusal.
`kmem_charge_atomic` is for contexts that may hold a spinlock or have
interrupts off (the page-table hook of the mapping paths) and records the
refusal in the lock-free ring only. A key that names no live Domain (the
kernel's own objects) has nothing to bill: the charge succeeds and the matching
discharge is a no-op.

A program reads what its memory is made of with `DOMAIN_MEMORY`, and a parent its child's: a block of five words
(committed, resident, pinned, kernel, borrowed), each with its limit, and a mask of the ones the kernel counts. A word it
does not count reads all ones, never 0. Pinned memory is not told. Committed is what the row's ceiling counts: the pages in
frames and those promised that nobody touched. Resident is the first part alone, so their difference is what a program was
promised and does not use.

Anon and Contig MemObjs are charged to the Domain that made them (`MemObj::charge_key`); `charge_region` takes the frames and
the `MemObjMeta` bytes together and gives the frames back if the second charge
is refused. Paged objects are kernel-owned and charged to no Domain.

Source: `crates/core/mm/src/budget.rs`, `crates/core/sched/src/domain.rs`,
`crates/core/sched/src/scheduler/budget.rs`,
`crates/core/mm/src/memobj.rs`, `crates/core/caps/src/cap_store.rs`,
`kernel/src/boot/ipc/mod.rs`, `kernel/src/boot/caps/mod.rs`.

## Path reserve

A path that does not fit the small object the system-call layer keeps on its
stack is copied into 4 KiB **spill units** (`crates/core/mm/src/path_reserve.rs`).
Each Domain has a reserve of `MM_PATH_RESERVE_UNITS` units (at least 3, a rename of
two long paths: the name being copied and the two joined paths). The reserve and its units are made on the Domain's first
spill: a Domain that never spills holds nothing. A unit is made when a lease needs one
that does not exist, charged to the Domain's `KmemClass::PathSpill` at that moment, and kept on a
free list afterwards, so a lease of units that exist cannot fail for memory.

`lease(key, k)` takes all `k` units in one step or sleeps in line for them: asks are served
in the order they came, so a request for many units is not starved by requests for one, and
a task never holds some units while it waits for others. The sleep ends with `Interrupted`
(a signal, a kill or the task's deadline, read through a hook at least once per wait slice, `WAIT_SLICE_US`)
and takes nothing. A request for more than the reserve holds is `TooMany`. When a unit
cannot be made (the charge is refused or the heap is empty) the asker waits if some task
holds units, because they come back; with none held it gets `Unavailable`. A task must not
ask while it holds a lease.

A lease has one owner (task and lease number) and is not clonable. Dropping it zeroes
the bytes written (`prefix_mut` records how many) before the units go back to the free
list, so a path never reaches another task. `retire(key)` frees the idle units and gives their charge back
when the Domain dies; units still out go back the same way when their leases end. The hooks
(`set_hooks`: charge, discharge, stop request) are set at boot, since `mm` cannot name the scheduler.

**While a file system works.** Units serve the copy, the join and the checks of a path, which end.
Before a file system is called the units go back (`Paths::give_back`), and the paths it is given move
to memory of the call's own (`PathCopy`), charged to the Domain by their length, so a volume that does not answer
holds up no other long path of the Domain. A thread has at most the two paths of the one call it is in.
Where the ledger or the heap refuses that memory the call keeps its units, so a long path still
does not fail for memory.

## Reclaim order

When memory is low a reclaim task runs four stages in a fixed order, cheapest
first (`zpool::reclaim_pass` over the `Stages` trait). It exists only with
Kconfig `MM_RECLAIM_COMPRESS`; stage 0 included, so with `MM_RECLAIM_OFF` volatile
objects stay resident.

| Stage | Action | Function |
|-------|--------|----------|
| 0. Volatile objects | Objects created with `ATTR_VOLATILE` and marked droppable by their owner (`MemCtl::set_volatile`) give their frames up whole: every mapping is unmapped, the frames and the charge go back, nothing is written. Enough to get from now to `MM_RECLAIM_LOW_PCT` percent in use; runs only when the system as a whole is above `MM_RECLAIM_HIGH_PCT`. A Domain on a `mem = "locked"` row keeps its objects. One `Rule::Purge` record per object (`what` 2); the page cache's clean drop writes the same record (`what` 1). | `memobj_purge_volatile` |
| 1. Page cache | Write back dirty Paged pages and drop clean ones, enough to get from now to `MM_RECLAIM_LOW_PCT` percent in use. Runs only when the system as a whole is above `MM_RECLAIM_HIGH_PCT`. | `memobj_paged_reclaim` |
| 2. Compression | Every Domain over its high watermark gets one storm: its resident anonymous pages leave their address spaces for the compressed pool, until its charge is back at the low watermark. While the system as a whole is above `MM_RECLAIM_HIGH_PCT` the other Domains are asked too, coldest first (`AgeTable::coldest_first`), each for at most the frames the system still needs (`zpool::begin_global_storm`): a Domain with no frame limit is aged and asked like any other, and stops at its own low watermark when it has one. A locked or real-time Domain is never asked. | `zpool::drive` over `pager::DomainReclaim` |
| 3. Swap | When a storm ended because the pool had no room, one full pool segment is written to the swap area, and compression is asked again. | `pager::swap_segment` |

`reclaim_pass` runs stages 0 and 1, then rounds of stage 2; if a round ended with the
pool full it runs stage 3 and goes round again. It stops when a round
stores nothing, memory is no longer low, or stage 3 could move no segment,
after at most `max_rounds` rounds (the reclaim task passes the swap area's
segment count plus one).

**Pressure comes first.** Before a pass, each poll compares every Domain's
frame-budget level (`PageBudget::pressure_change`: normal, warning from the
high watermark, critical at the limit) with the one it last reported, records
a `mem-pressure` decision for a change, and queues one `PORT_EVENT_PRESSURE`
on the Port the Domain bound with `PORT_SRC_PRESSURE`. A Domain told it
crossed into warning, with a Port bound, gets this pass to give memory back:
its storm waits for the next poll. A Domain that jumped to critical, or has
no Port bound, is not delayed.

**Stall time.** The level says how full a Domain is, not whether it is stuck.
The Domain's frame budget also keeps the wall-clock time its tasks wait for
memory (`mm::stall`): "some" counts while at least one task waits (a failed
allocation asleep for reclaim, a restore backing off at the limit), "full"
while every non-idle task of the Domain does. Overlapping waits are one stretch of
time, not a sum. Once per poll a Domain whose window is due
(`MM_STALL_WINDOW_MS`, never below 500) is closed: each state's share of the
window in per mille is averaged over `MM_STALL_AVG_MS`, and when either average
moved by `MM_STALL_STEP_PERMILLE` or between zero and not zero, the Domain's Port
gets a `PORT_EVENT_PRESSURE` ("some") and a `PORT_EVENT_PRESSURE_FULL`, both with
the Domain's level as `source_id` and the share as `code`. A level change also
carries the "some" share. "Full" counts while no task of the
Domain is ready or running (`azos_sched::domain_runnable`, read at each wait's
start and end and at each window), so a task asleep for another reason keeps
"full" from counting. A task that wakes between two of those reads is seen at the
next one. A wait that began under a Domain that has since left its slot is not
taken off the Domain now in it, and an average that is not zero reaches zero.

**When it runs.** `kernel/src/tasks/reclaim.rs` polls every `MM_RECLAIM_POLL_MS`.
A pass runs when frames in use reach `MM_RECLAIM_HIGH_PCT` percent, or a Domain
with a frame limit has crossed its own high watermark. A Domain whose last pass
took nothing gets no other for it until its charge, its marks or the age of its
pages moves, or it marks an object droppable (`PageBudget::wants_pass`), so one
that sits at its limit costs at most a pass every `MM_AGING_INTERVAL_MS`. The poll is not the only
trigger. The slow path of the page allocator (a refill of a CPU's frame cache, a
larger block, a contiguous run) raises a flag when the buddy lists fall to the
`MM_RECLAIM_HIGH_PCT` mark (`pmm::set_low_mark`); it takes no lock for it and wakes
nothing. The timer tick sees the flag and wakes the reclaim task, from no
real-time CPU, and the task runs a pass at once. A pass that gave nothing back
(cache pages dropped or written, frames stored, a segment swapped out; not the
free level after it, which other CPUs move) holds further kicks off until the
next poll, unless an allocation is asleep for reclaim.

**A first touch that finds no frame** (`pager::resolve_fault`, no mm lock held), and a
copy-on-write break that finds none for its copy (`cow::handle_cow_fault`),
does not fail at once. A task that is not real-time first asks the page cache
for a batch of clean frames (no I/O), then raises the kick and sleeps, in bounded
slices, until the reclaim task ends a pass that began after the task started to wait
(`assist::wait_mark`, `assist::progress`), for at most
`MM_ALLOC_WAIT_MS` in all; then the fault has no answer yet (next paragraph). A wait queue holds sixteen
sleepers: a task it has no place for naps a millisecond by the clock, so it does
not spin to its deadline. A real-time task, a task
asked to stop and a boot without the hooks fail at once. A Domain over its own
frame limit is refused by quota, not by this path. The task is placed on
the lowest CPU outside `RCU_NOCBS_CPUS` and the topology's `isolcpus`, at
`MM_RECLAIM_PRIORITY`, and a pass is refused if the CPU it finds itself on is
in that set. A Domain is never reclaimed (`PageBudget::storm_begin`, the
age table, the volatile purge, the swap policy) when its row is `mem = "locked"`
or one of its tasks has a real-time class or a base priority in the real-time
band (`boot::swap::pins_memory`, built on `azos_sched::domain_pinning_task`).
Each page is asked about again as it is taken, so a storm that was open when the class changed takes no more.
Pages that went out before come back when the class changes, for the process that
changes it ("Pinning starts with nothing out", below); those of the Domain's other
processes come back by their first touch and are not swapped further. The swap policy reads a
per-Domain answer refreshed once per reclaim round, so a class change that lands
during one swap step is seen by the next. Real-time tasks' frames mapped after the
change are committed at map time and have no region to take a page from, and
`mprotect` or `fork` of a process with a real-time thread waits only for a
store that was already in flight when its class changed: the storm opens no new
one in its space.

**No frame for a page a program may use** (`azos_mm::shortage`). The access was good, so the program does not end at its
first failure. There are two waits, one after the other. The first is the one above, inside the fault, for at most
`MM_ALLOC_WAIT_MS`. The second is in the trap of an access in user mode, where the task holds no lock: it sleeps one
`MM_RECLAIM_POLL_MS`, which counts as time stalled for memory, and the access runs again, first wait included
(`FaultServices::wait_for_memory`). A kernel copy holds locks and has the first wait only: it answers `NoMemory`.

| What the access lacks | What happens |
|---|---|
| A page table its own Domain's limit refuses (`KernelError::Quota`) | Not a shortage. The task ends at once with `Limit(Pages)` and `MemKillReason::Quota`; nobody waits, nobody else pays. |
| A page that does not stay in the cache long enough to be mapped (`KernelError::Busy`) | Tried again a few times a millisecond apart, then in the trap for `MM_OOM_WAIT_MS`. Then the task ends. Nobody else pays. |
| A frame, while the machine has frames (`pmm::at_floor` is false) | The same: only the task that waits ends. |
| A frame, and the machine has none | After `MM_OOM_WAIT_MS` the kernel ends something, in the order below. |

One thing is ended at a time (`shortage::Shortage`), and the next no sooner than twice the time between two tries, and
not while the Domain ended last still lives, for `MM_OOM_WAIT_MS` at most. Before each end every online CPU outside the
real-time set gives the free frames of its cache back to the lists (`pmm::want_cache`, served in the interrupt the reclaim
task sends it, which an idle CPU hears too), and one more look must find the machine without a frame:

1. The Domain furthest past its declared base (`PageBudget::over_base`): the pages charged and the pages it has in the
   pool or on swap, over its base. A stored page leaves the charge and its restore is never refused, so a Domain that
   maps again while its pages are away comes to hold more than it was admitted for. Growth past the base counts, page
   tables do not, and a Domain with no limit was promised nothing. An excess below 16 pages or 1/64 of the base, the
   larger, is nobody's fault. A Domain past its base with its pages in memory alone goes before any that is so only with
   its stored pages. Two looks must name the same Domain, or three looks must have named somebody: a page on
   its way counts twice for a moment.
2. The first Domain of the topology's `[pressure_service]` list that runs, the most expendable first.
3. The program that has waited longest, at its next try. Its supervisor starts it again.

The component manager, a locked row and a Domain with a real-time task are never chosen by 1 or 2. The manager is chosen
by 3 only when nobody else waits, and its end takes the path any end of the manager takes. The first two are force-stopped
with `StopReason::RESOURCE`; the third ends with `Limit(Pages)`. Each leaves a memory-kill record (`OverPromise`,
`Listed`, `DemandOom` or `CowOom`) and a log line, `[RECLAIM] OUT OF MEMORY:`, that also names the largest holder and
says when it is one that is never ended.

A real-time task leaves a record at its first failure (`MemKillReason::RtNoFrame`), has one more try a poll later, and
then ends, so that its supervisor acts. The looks run on every round of the reclaim task, also one whose pass is refused
because the task finds itself on a real-time CPU. When no end helps for four waits (the reclaim task is held by a device
that does not answer, or waits for a program that does not go) the program that began to wait first ends by itself, the
others after it one at a time, a wait apart, and the component manager only when it waits alone. A Domain that was only asked
to end holds the next end back once in two waits, however often it is asked. The time of a suspend does not count, because sleeps are counted
and not the clock.

Before it comes to an end, while memory is low and a pass gives nothing back, an `mmap` or a `brk` that takes the charge
and the stored pages past the limit is refused with `Quota` (`PageBudget::note_short`). At any other time the limit is on
resident frames, and a program may map past it as the pool takes its pages. A build without the reclaim task ends the
program that touched the page, with `Limit(Pages)` and `MemKillReason::DemandOom` or `CowOom`, never as a bad pointer.

**The kernel's last resort** (`azos_mm::last_resort`, looked at once per poll).
Whom to ask to shrink and whom to end is the pressure service's
(`Documentation/contracts/pressure-service.md`). The kernel steps in only when
that service is late or dead: a Domain of the service's list is at its frame
limit (critical), and for `PRESSURE_SERVICE_DEADLINE_MS` (never less than the
row's `trim_wait_ms` plus one poll) the service has neither asked a Domain to
shrink nor ended one. The kernel then force-stops the listed Domain with the
largest stalled share, the most expendable on a tie, records `last-resort`
(rule 117), and waits a whole deadline before it ends another. It ends nobody
while a Domain told to end for memory still lives, by whichever rule or by the
service, for `MM_OOM_WAIT_MS` at most (`last_resort::Ended`). There is no
score: the list and its order are the topology's, and a Domain off the list
(the kernel's rows, the component manager, real-time rows) is never ended. With
no `[pressure_service]` row nothing is listed, and this rule ends nothing. The
look is held while a suspend freezes the machine (the service is frozen and
cannot answer), and a gap of more than two deadlines between looks starts the
episode over, so the clock of a sleep or of a task that was not run is not the
service's silence.

A suspend holds swap with the write-back (`pager::swap_hold`, after the volumes
are synced): the steps on the medium end, a storm stops, a page-in is told `Busy`
and waits for `swap_release`, and a trim is refused. A hold that cannot drain
within `POWER_OFF_STEP_TIMEOUT_MS` says so and holds nothing.

### Stage 2: the compressed pool

The page is compressed with WKdm (`crates/core/crypto/src/wkdm.rs`, Kconfig
`MM_COMPRESS_ALGO_WKDM`, the one member of the algorithm choice) and packed
into a *segment*, `MM_ZPOOL_SEGMENT_PAGES` of contiguous frames. A page is one
of three things in the pool: *same-filled* (one 64-bit word repeated; one index
entry, no bytes), a *blob*, or nothing: a page that does not compress below
`MM_ZPOOL_MAX_RATIO_PCT` is skipped and stays resident (`Packed::Skip`).

* Each blob has an 8-byte header, so a segment can be walked front to back.
  Freeing a blob leaves a hole; `Pool::compact` slides segments down over their
  holes and empties the sparsest segment into the others' tails. A store that
  finds no room tries to grow, then compacts, then grows again, then refuses
  (`Error::Full`).
* **Encryption.** Every blob is AES-128-CTR under a key made once per boot from
  the entropy pool and kept in RAM only. The nonce is a 64-bit counter drawn
  once per blob and moves with the blob under compaction. CTR is not
  authenticated; this protects confidentiality of frames that are reused or
  dumped, not integrity of the pool in kernel RAM.
* **Quota.** A store that would take a Domain past `MM_ZPOOL_DOMAIN_KIB` is
  refused (`Error::Quota`) and the page stays resident.
* **Fork.** `Pool::dup_obj` gives the child index entries that point at the
  parent's immutable blob (a reference count), charged to the same Domain.
  The child's object must hold no pages (`Error::Busy` otherwise).
* **Concurrency.** The pool is plain data behind one lock, taken for index
  operations and copies in and out of a segment. Compression, encryption and
  their inverses run outside the lock on the caller's buffers. Restoring leaves
  the entry in place until the restored frame is installed, so a thread that
  loses the install race leaves it for its retry.

A storm picks victims from the source it is given, unmaps each from its address
space with a shootdown, stores it, frees the frame, and gives the charge back.
`pager::DomainReclaim` offers resident anonymous mapping pages that are owned by
their space alone and are plain 4 KiB leaves whose slot names their frame,
coldest generation first (see *Page generations* below). Taking one out turns
its slot into the `InTransit` marker and clears its leaf. It never offers
file-mapping pages,
pages shared copy-on-write, pages of a promoted block or contiguous run, or
any page of a space with a fork walking it. A storm stops at the first refusal
that is not "this page does not compress", and is recorded as one
`Rule::Compress` decision however many pages it took: `Refuse` when candidates reached the pool and
none was stored, `Admit` otherwise, with no pages when there was no candidate. Shared frames take other paths: the page cache's
clean frames go through `memobj_paged_drop_clean`, and the pages of a named Anon
MemObj that carries `ATTR_SWAPPABLE` are offered by the same source, as below.

#### Swappable objects

A storm of the Domain that is charged for a `SHM_ATTR_SWAPPABLE` object takes its
pages through the object, not through any one address space. A page has four
states under the object table's lock: resident (`phys_pages[i]`), storing (the
frame is the reclaimer's, the `transit` bit is set), out (the `out` bit: the
pool or swap holds the bytes) and restoring (`out` and `transit`: one fault owns
the way back). The pool names a page of an object by `memobj::pool_container`
and its number in the object, so one entry serves every mapper.

* **Take.** `memobj_swap_take` clears the page's leaf in every recorded mapping
  of the object (the holder table is the object's reverse map) and shoots it
  down on every hart, then the frame leaves the object, in one hold of the
  table. It refuses while a holder is pinned by a failed map, leaves are being
  built or removed, a fault holds the frame (`installing`), the kernel holds
  the object, a clone shares its frames, or any holder is a process whose
  Domain is `mem = "locked"` or which is real-time (`Host::pins_memory`),
  whichever Domain the object is charged to.
* **Fault.** A fault in a mapping of the object asks it (`memobj_fault_look`): a
  resident page is installed (`install_leaf`, shared with the file fault, which
  checks that the mapping still reaches the page after the leaf is written), a
  page in transit is waited for (`MARKER_WAIT`, rung by every end of a store or
  restore), and a page that is out is restored with no lock held across the
  decompression or the swap device, then installed by the next attempt. A page
  with neither frame nor copy is not the pager's and the fault fails.
* **Kernel-attached rings.** The kernel's end of a ring (a device or sound queue,
  a NIC queue, a buffer shared for one call: a key or frame buffer) addresses its region's pages directly, and a page
  that can be out cannot be addressed. A swappable object handed as such a region
  is refused by name (`ring_region`: `UNSUPPORTED` for a queue and a call buffer,
  `Invalid` for a NIC queue) and the refusal is a `swappable-ring` decision record
  with the attach site. An application that wants swappable memory and a kernel
  ring uses two objects.
* **Who pins.** A mapper pins the object when any thread of its process group has a
  Domain on a `mem = "locked"` row, a real-time class or a base priority in the
  real-time band (`group::any_member`, `thread_pins_memory`; a priority inheritance
  boost does not count). A thread that asks `SYS_SCHEDCTL` for a fair priority gives
  its row's real-time class up and pins nothing by it. A storm that leaves an object alone for that reason writes one
  `reclaim-skip` record for the object (the pages of it are offered one by one,
  so a storm remembers the last sixteen objects it recorded).
* **Pinning starts with nothing out.** A process is admitted to pinning by a
  `SYS_SCHEDCTL` change to a real-time class or priority (the class lands first,
  then the pages of every object it holds and of its private memory come back
  (`pager::restore_objects_of`, `pager::restore_private`), so its loop starts with
  no page to decompress or read; the change is undone and recorded, `pin-restore`
  site 3, when one cannot; with a swap area on, the same walk also runs before the
  class lands, because a real-time task is refused block I/O, and the one after it
  has the last word), or by an exec into a
  `mem = "locked"` row (the Domain is locked first, then every page out of an object
  any of its processes holds comes back; the exec is refused and the Domain unlocked,
  site 4, when one cannot: such an exec may wait on the swap device). A map after
  the admission, of an object another Domain's storm took pages from, is the one
  case left:
  - a process with no real-time thread (a locked Domain alone) is not on a
    real-time path, and its map waits for the pages (refused, site 1, when one
    cannot come back);
  - a process with a real-time thread is refused, `Busy` with a `pin-restore`
    record of site 1, and never waits on the pool or the swap device on its
    real-time path. Its contract: map such objects before it becomes real-time,
    or call `MEMOBJ_RESTORE` on the object in its setup phase (its reference then
    keeps every storm off the object) and map after it, never in the loop. The
    op needs `READ` and `MAP`, and refuses (`Invalid`, nothing done) a process
    that does not pin memory: for it the next storm takes the pages again, and
    the restores would be charged to the object's owner.
* **Opt-in.** Private anonymous memory is always reclaimable; a shared object needs
  `SHM_ATTR_SWAPPABLE`, because its other mappers did not choose to share a
  Domain's pressure (the asymmetry is intended).
* **Map and fork.** A map of an object with a page out leaves that page without
  a leaf; a fork child inherits the mapping the same way (`ForkLeaves::sparse`).
* **Charge and life.** A page that is out has given its charge back and its
  restore charges it again (`PageBudget::charge_restore`); the last release
  gives back what is resident and drops the object's pool entries. MOVE of the
  owning reference and clone answer `Busy` while a page is out or moving.
* **Aging.** `pager::age_objects` feeds the same generation table as
  `pager::age_slots` does for private pages: the object's slots say what is
  resident, and the Accessed bit is harvested through each recorded mapping.

#### Page generations (`crates/core/mm/src/aging.rs`)

Four generations per page, 2 bits each, fed by the page table's Accessed bit
(`Mmu::harvest_accessed`, 64 pages per call). Every `MM_AGING_INTERVAL_MS` a
Domain with a frame limit and a charge above its low watermark is aged
(`pager::age_slots` over the slots of its private anonymous mappings and
`pager::age_objects` over its swappable objects, driven by
`kernel/src/tasks/reclaim.rs`; residency comes from the slots, the Accessed
bit from the leaves the slots' mappings reach): a resident
anonymous page moves one generation older, or back to the youngest when its
Accessed bit was set; a page first seen starts at generation 2 if idle and 0 if
used. A storm takes generation 3 first (address order inside a generation), so
the page compressed is the one idle longest. A page the coder gave up on
(`Packed::Skip`) is flagged and not offered again until a pass sees it used, so
the coder runs on it once, not on every storm. A zero or same-filled page needs
no such flag: `Codec::pack` tests for one repeated word before it compresses
anything and stores an index entry. The table (records of 64
pages, 48 B each) is shared by all Domains. Its storage comes from the page
allocator when the reclaim task starts and is sized from the RAM the allocator
manages (one record per chunk of RAM, twice that for chunks half used), up to the
ceiling `MM_AGING_CHUNKS`; a page whose chunk does not fit is not tracked, and the
reclaim task logs once per Domain slot when a pass leaves chunks out. Where
the CPU does not set the Accessed bit itself (Svade without Svadu,
aarch64 without FEAT_HAFDBS) a cleared page costs one fault on its next use.

### Stage 3: segment swap (Kconfig `MM_SWAP_BACKEND`)

The unit written out is a full pool segment, never a single page. The
backend is a Kconfig choice: `MM_SWAP_BACKEND_OFF`, `MM_SWAP_BACKEND_PARTITION`
(server), `MM_SWAP_BACKEND_EXTENTS` (desktop, iot-hmi) or `MM_SWAP_BACKEND_FILE`
(a board option, left out of a Hardened image: it reaches the file by path);
`MM_SWAP_BACKEND` is true when a backend is on and `MM_RECLAIM_COMPRESS` is too. The area
holds at most `MM_SWAP_SEGMENTS` segments. With a partition, the boot step (`kernel/src/boot/swap.rs`) claims
the partition the topology's `[swap.NAME]` row names by its GUID, on the boot disk or
a data disk (`registry::claim_swap`; from then on no capability names it), draws a
boot secret from the entropy pool, and attaches the area. If there is no row, no
partition of type swap with that GUID, or the entropy pool is not yet seeded, swap
stays off for the boot. One row is served. The built-in topology has it when
`MM_SWAP_BACKEND_PARTITION` is on, as in the server preset: `[swap.main]`, with the
GUID of Kconfig `MM_SWAP_PARTITION`, which `tools/image/make_parted_disk.py --swap`
gives the partition it makes. With a file, the same step runs after the mounts
and makes `MM_SWAP_FILE_PATH` the swap file (below).

A segment leaves in three steps, none holding the pool lock across I/O:
`Pool::swap_pick` chooses a full segment, slides its holes out and marks it leaving (appends, compaction and release skip a leaving segment);
`Pool::swap_stage` copies its bytes out; `Pool::swap_commit` frees the frames
once the copy is on the medium. The Domain's bytes move from the pool ledger to
the swap ledger at the commit. A segment holding a page of a Domain on a
`mem = "locked"` row, or holding one of a Domain with a real-time task, is never
picked.

A segment brought back by a swap-in has its slot discarded (Kconfig `BLK_DISCARD`
not off) after the commit freed it. Each slot has its own mark while its discard
runs: a swap-out that picks that slot gives up and asks again later, however many
swap-ins overlap, because the medium does not order a discard against a later write.

Each staged segment is encrypted with AES-128-CTR and tagged with
`HMAC-SHA256(mac_key, slot || nonce || ciphertext)` cut to 16 bytes, under keys
made once per boot from the entropy pool and kept in RAM only (so swap does not survive a reboot). The
tag and the nonce stay in RAM in the slot's record, not on the medium; a block
that was changed, moved to another slot, or replaced by an earlier write of the
same slot fails its tag on read and nothing of it is attached
(`SwapError::Tamper`). The tag is checked in constant time before decryption.
`MM_SWAP_ENCRYPT` is not a knob: the build asserts that it is on whenever swap
is.

**Fixed extents** (`MM_SWAP_BACKEND_EXTENTS`). An azvol mount hands over an
object of fixed blocks: not copy-on-write, no checksum, no path, and out of
snapshots, scrub, defrag and free while it is held (`Extents`,
`crates/core/mm/src/swap_extents.rs`). Attaching needs a `Grant`, which the boot
step makes from a `[swap.NAME]` row of the topology that names the volume
(`volume = "NAME"`); a holder of the object without that row, or with the row of
another volume, is refused (`AttachError::NoAuthority`). The volume may be on
a data disk: the object names its disk and the area the disk it writes, and the two
must be one (`AttachError::OtherDisk`). The runs are checked
against the device and the volume's partition (inside both, none empty, none
sharing a sector) before the area is built, and the area is fixed for the
attach: it does not grow or shrink. The key is drawn inside the attach
(`pager::swap_attach_extents`), once per attach: the nonce starts again with each
one, so a key kept across attaches would repeat every counter block.

`pager::swap_detach_extents` ends it. It looks first for a segment parked in the
area and refuses (`DetachError::InUse`) at once, with nothing stopped: the pages
in it would be lost, and no page-in is failed for a detach that was going to be
refused. Otherwise it stops the steps that write, waits until every step that is
on the medium has ended, and only then gives the extents back (`release`); a
write that landed after that would land in blocks that are another file's. A
segment parked between the look and the stop is refused after the wait, and the
writing steps are on again. A page-in that meets the stop is told `Busy` and
asks again when the detach ends, whichever way it ends. The wait for the steps
on the medium ends too: after `MM_SWAP_DETACH_WAIT_MS`, or when the caller is
being ended, `DetachError::Draining` leaves the area attached with its writes on.
The detach wipes the tag key and the cipher key; the next attach draws new ones.
It never brings pages back: with a page still on the area it can only refuse,
and the pages leave it only by being used. The grant is not transferable and not
derivable.

The kernel step has two runtime entries (`kernel/src/boot/swap.rs`):
`swap_on(name)` makes the grant from the `[swap.NAME]` row of that name and
attaches, and `swap_off(name)` detaches and drops the volume's hold, which frees
the blocks. The boot step is `swap_on` of the first row that names a volume.
One call runs at a time (`Busy` otherwise), and the hold records the row it
was made for: `swap_off` of another row, or of an area no row made, finds
nothing attached and changes nothing (`azos_mm::swap_hold::Hold`).

A program reaches them through `NODE_SWAP_ON` and `NODE_SWAP_OFF` on a
`Cap<Swap>` (`crates/core/syscall/src/swap_ctl.rs`; the toolbox's `swapon` and
`swapoff`). The right is `WRITE` alone, never copied or handed on, and
granted only by a task row `{ kind = "node", target = "swap.NAME", perm = "w" }`,
which admission accepts only when `[swap.NAME]` names a plain volume. The
capability's resource is the row, so the ops carry no name and a holder reaches
that row and no other; `SYS_CAP_INFO` with `CAP_INFO_SWAP` answers the handle
for a name only to a task whose row grants it. A busy area answers `Busy`, a
page still on the area, or a wait for the medium that ran out, `Again` (swap stays
attached), a volume that gives no fixed
extents `Refused`.

**The swap file** (`MM_SWAP_BACKEND_FILE`) is an area that changes size. The
VFS makes the file (FAT32, below 4 GiB, or azvol), empties it at every boot and
pins it: nothing opens, truncates, renames, replaces or removes it, nor
renames a directory above it (the pin is a path). The
filesystem reports the sector runs under it (`FileSystem::swap_runs`: a FAT32
cluster chain, an azvol extent list; azvol's copy on write never moves blocks
nobody writes through the engine) and the kernel's `SwapDev` cuts each request
along them, so a segment never goes through the filesystem. It starts at
`MM_SWAP_FILE_GROW_SEGMENTS` segments. When a storm finds no free slot,
`swap_grow` has the filesystem append that many segments of zeros
(`FileSystem::swap_resize`, durable on return, fewer when the volume lacks the
room) and only then raises the pool's slot count; a restore that meets the
ceiling never grows it (it may hold the filesystem's locks), so a storm that
fills the last slot grows the file once more before it ends. When memory is not low and the pass took nothing the reclaim
task calls `pager::swap_trim` once per poll; after `MM_SWAP_FILE_SHRINK_POLLS`
polls without a segment moving, the free tail (whole growth steps, never below
the highest slot in use or one step) is given back: the slot count goes down
first, then the file, and never while a segment is leaving or a discard is
still on a tail slot. A file the filesystem scatters over more than
`MM_SWAP_FILE_RUNS` runs is not grown. The blocks are written directly and
azvol's checksum table does not know them, which is why the file is emptied
at the next boot and why a scrub of a volume with a live swap file reports it.

**A kept page can always be read.** A restore brings the page's whole segment back, and at the pool's
ceiling writes another one out first. When that cannot be done (no free slot in the area, no segment
that may leave, no memory), the page alone is read out of its segment (`swap::swap_read`), which stays
in the area until its last page left. It needs nothing but a buffer of one segment
(`MM_ZPOOL_SEGMENT_PAGES`) that the area holds from its attach to its detach; without that memory the
attach fails. The price is the read of a whole segment for each such page, one at a time. An area is
detached only when it is empty, so a fault that finds the area gone after it found its segment there looks in the
pool once more (`pager::swap_bring_in`, `pager::swap_read_page`). A medium
that fails or a segment that does not verify still ends the task.

The device is the block layer's queue (`SwapDev`, implemented over
`blkdev::{write,read}_quiet`). An eviction storm on a real-time hart is
refused before anything is touched. One `Rule::SwapOut` decision is written per
storm: `[segments, live bytes, bytes written]`, `Refuse` when nothing went out.

Source: `crates/core/mm/src/zpool.rs`, `crates/core/mm/src/swap.rs`,
`crates/core/mm/src/swap_extents.rs`, `crates/core/mm/src/pager.rs`, `crates/core/mm/src/budget.rs`,
`crates/core/crypto/src/wkdm.rs`, `crates/core/mm/src/memobj.rs`,
`kernel/src/tasks/reclaim.rs`, `kernel/src/boot/swap.rs`,
`config/limits/Kconfig.limits`.

## Page markers

A page of a mapping that is not resident has an empty page-table word: its
state is its object's slot (*Anonymous objects and slots*), and a not-present
user entry carries nothing. There is no demand marker: a page reserved and not
touched yet is an `Empty` slot of its mapping's object, `brk` included.

The reclaimer leaves a marker in an anonymous page's slot (`slot::marker`,
`slot::PageMarker`) while the page is outside the address space, its leaf
cleared. A fault decides from the slot, never from a look at the pool: an empty
slot is a zero page, `InTransit` is waited for, and a compressed or swapped
marker is restored. The encoding is the slot word's, the same on every ISA:
the payload in bits 63:32, the code in bits 2:1, bit 0 clear (a set bit 0 is
a `Frame`).

| `PageMarker` | Code | Meaning | Payload |
|--------------|------|---------|---------|
| `Compressed` | 1 | The page is in the compressed pool. | Generation of the pool entry, so a marker never restores an earlier or later store of the same page. |
| `Swapped` | 2 | As `Compressed`, and the entry's segment is on the swap area; a fault brings it back first. | Same |
| `InTransit` | 3 | The reclaimer is storing the page now: out of the table, not yet in the pool. A fault waits. | Unused |

Marker lifecycle rules (`pager.rs`): the pool entry stays until the restored
frame is installed, then is dropped by generation; whatever ends the address
range (an unmap, a protect to `Prot::NONE`, the space's end) clears the markers and
drops the entries; a fork gives the child a marker and a pool entry sharing the
parent's blob for each page the parent has out, after waiting for stores in
flight.

The pool is keyed by the address space and the page's address, not by the
object: a private object has its space as its one mapper and numbers its pages
by address, so the two keys name the same page. Keying by object needs an
object handle that outlives reuse (a generation, as an address space's key
has) and per-object duplicate, discard and retag, which shared objects with
several mappers bring.

Source: `crates/core/mm/src/slot.rs`, `crates/core/mm/src/zpool.rs`,
`crates/core/mm/src/pager.rs`.

## TLB invalidation per ISA

The cross-ISA contract is in `Mmu` (`arch/api/src/lib.rs`):

| Function | Contract |
|----------|----------|
| `flush_tlb_page(va)` | Invalidate the entry translating `va`. For changes where a stale entry elsewhere only faults and re-walks: a first-touch install, permission widening, the kernel's own table at boot. |
| `tlb_shootdown(root, va, len)` | After the caller removed, downgraded or repointed user PTEs of the table at `root`, invalidate `[va, va + len)` (`TLB_ALL`: everything) on every hart that may hold a translation, this one included, and return only when none can use one. Frames the old PTEs named may be freed after it returns, not before. Returns how many remote harts were interrupted. |
| `flush_tlb_all` | Whole-TLB form. |
| `root_holders(root)` | Harts that still translate through `root`, as a `CpuMask` (`NR_CPUS` wide); a page table may be freed only while it is empty. |
| `asid_bits` | ASID/PCID bits this hart implements (0: none). |

| | riscv64 | aarch64 | x86_64 |
|---|---------|---------|--------|
| `flush_tlb_page` | `sfence.vma va`, local | `TLBI VAAE1IS` (broadcast) | `invlpg` of the current PCID only |
| `tlb_shootdown` | SBI `remote_sfence_vma` (and the `_asid` form) to the harts running the space; a local `sfence.vma` first, scoped to the space's ASID when this hart runs it under that ASID | `TLBI ...IS` broadcast then `DSB ISH` (with `TLB_ASID_SCOPED`, `ASIDE1IS`/`VAE1IS` on the space's ASID); no IPI, return value 0 | IPI to the CPUs holding the root, each running `invlpg`; or, with INVLPGB (Kconfig choice, default `X86_INVLPGB_PROBE`), a hardware broadcast followed by `TLBSYNC`, no IPI |
| Who is signalled | Harts whose published `satp` (`AZOS_HART_SATP`) names the root | Everyone (hardware broadcast) | CPUs whose published CR3 (`AZOS_HART_CR3`) names the root |
| Ranged form | Local part: `sfence.w.inval; sinval.vma; sfence.inval.ir` for ranges of `SVINVAL_MIN_PAGES` (2) or more when Svinval is present (Kconfig choice, default `RV_SVINVAL_PROBE`, execution-probed); above `TLB_FLUSH_CEILING_PAGES` pages one full flush, ASID-scoped where it can be | `TLBI RVAE1IS`/`RVAAE1IS` (FEAT_TLBIRANGE, Kconfig choice, default `A64_TLBIRANGE_PROBE`) for ranges of `A64_TLBIRANGE_MIN_PAGES` (4) or more, at most five operations for any length; per page otherwise | Above `TLB_FLUSH_CEILING_PAGES` (33) pages, the whole PCID is dropped instead of one `invlpg` each |
| `flush_tlb_all` | `sfence.vma`, local | `TLBI VMALLE1IS` | `invpcid` type 2, else a CR4.PGE toggle; local |
| `root_holders` | Exact, from the published `satp` of every hart | Exact, from the published `TTBR0_EL1` of every PE | From the published CR3 of every CPU |

Each shootdown guarantees that when it returns, no CPU can use a translation
cached before the caller's PTE change. Where there is no broadcast
(riscv64, and x86_64 without INVLPGB) the guarantee rests on a
store-buffering argument fenced on both sides: the shooter stores the PTE,
fences, then loads each hart's published root; the switcher stores its root,
fences, writes the root register and walks. Either the shooter sees the
publication and signals the hart, or the switcher's first walk sees the new
PTE.

**Retained translations** (Kconfig `TLB_RETAIN`). A user address-space switch
installs the incoming root with its ASID or PCID and does not flush, so a task
coming back finds its translations cached. ASIDs carry a generation
(`crates/core/sched/src/asid.rs`); when the space runs out the generation
advances and each hart flushes once before running a new-generation ASID.
A root word read while its task can still be switched out may be a generation
behind, and a hart that loads it holds translations no shootdown of the space
names. A task's first entry to user mode therefore takes the word again with
interrupts off until it is there (`crates/core/sched/src/root_entry.rs`).
A task that ends takes its hart to the kernel root with interrupts off around
the root register and the published word, so that both are written on one hart.
It writes the register first: until then the hart may still walk the tables that
end, and a shooter that skipped it would free them (`tlb_gen::leave_root`).
Shootdowns that cannot reach a hart that ran the space mark that hart stale
(`azos_arch_api::tlb_gen`), and its next switch flushes. `TLB_SPACE_MASK`
narrows the marking to the harts recorded for that space. `TLB_ASID_SCOPED`
lets a shootdown invalidate only the target space's ASID instead of every
space's. An MMU whose ASID width probes as 0 flushes on every switch whatever
`TLB_RETAIN` says.

Source: `arch/api/src/lib.rs`,
`arch/api/src/tlb_gen.rs`,
`arch/riscv/src/api_impl.rs`,
`arch/riscv/src/tlb.rs`,
`arch/aarch64/src/api_impl.rs`,
`arch/x86_64/src/api_impl.rs`,
`arch/x86_64/src/tlb.rs`, `config/arch/Kconfig.isa`.
