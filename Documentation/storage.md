# Storage

This page describes the storage stack from the block device up: the block
layer and its queues, the FAT32 driver and its power-loss ordering, the file
page cache, the native `azvol` volume format, the directory-capability
namespace that ring-3 tasks open files through, and the ext4 module set
built from the Linux tree. The memory side of the page cache
(frames, reclaim, mappings) is in [memory.md](memory.md).

Contents:

1. [The VFS and the RAM file systems](#the-vfs-and-the-ram-file-systems)
2. [Block layer and queues](#block-layer-and-queues)
3. [FAT32: journal, write ordering and the dirty bit](#fat32-journal-write-ordering-and-the-dirty-bit)
4. [The page-cache path](#the-page-cache-path)
5. [azvol](#azvol)
6. [Directory capabilities and `Cap<Dir>` namespaces](#directory-capabilities-and-capdir-namespaces)
7. [The file protocol](#the-file-protocol)
8. [ext4 and the Linux module set](#ext4-and-the-linux-module-set)

## The VFS and the RAM file systems

`crates/fs/src/vfs.rs` is a mount table and a router. A path goes to the
mount with the longest matching prefix (`/` matches every absolute path, so it
answers only when no other mount does), and the `FileSystem` mounted there
does the work: `stat`, `readdir`, `mkdir`, `rmdir`, `rename`, `truncate`,
`unlink` and the reads and writes of an open file. The inode pool is the
open-file table (one inode per open file); it holds no directory tree.
`vfs::init()` mounts two RAM file systems; the table size is Kconfig
`VFS_MAX_MOUNTS` (default 9, which leaves room for `/fat` and six volumes).

| Mount | File system | Notes |
|-------|-------------|-------|
| `/` | tmpfs (`TMPFS_ROOT`) | files and directories |
| `/tmp` | tmpfs (`TMPFS_TMP`) | a second instance with its own bounds; each row's private scratch `/tmp/<IMAGE>` (Kconfig `SHARED_TMP` off, [services.md](services.md)) |

`crates/fs/src/tmpfs.rs` is one fixed table of `TMPFS_MAX_FILES` entries (files
and directories) per instance, with file data on the kernel heap. The bounds
(Kconfig `TMPFS_MAX_FILES`, `TMPFS_MAX_KB`) apply to each instance, and
`TMPFS_TOTAL_KB` to the data of all of them together:

* A full entry table refuses the next create or `mkdir` with `NoSpace`;
  nothing is evicted for a slot.
* A write that would pass `TMPFS_MAX_KB` is refused with `NoSpace` on `/`:
  the system does not drop a file it was asked to keep. `/tmp` is scratch
  space (the bound and the eviction are tmpfs's original design): there the
  write first evicts the oldest files, never a directory, never the file
  being written and never a file that is open (a descriptor follows its file),
  and is refused when none is left. One file cannot be larger than the bound
  on either.
* A write that would pass `TMPFS_TOTAL_KB` meets the same rule: `/tmp` evicts
  its own files, never one of `/`, and `/` refuses. The last eighth of the
  total stays for `/`: a full `/tmp` never keeps it from writing. `statfs`
  answers the room left under all of these bounds.
* A name is at most 63 bytes (`NameTooLong`). A path inside the mount is
  limited only by the VFS (`MAX_PATH`, 4096 bytes).

A file is named to the VFS by its entry: the key holds the entry's slot and
id, so it follows the file through a rename and names nothing once the file is
gone. A file that is not there yet is named by its directory's key plus the
leaf name. A descriptor therefore follows the file, not the name: a file
unlinked or renamed over while open stays alive, unnamed, until the last
close (`FileSystem::opened` / `released`), and a write through the descriptor
never makes the old name again. The page cache keys a file by the same bytes, so
a rename leaves its cached pages valid.

A directory is never the target of a rename, cannot move into itself, and is
removed only by `rmdir` when empty. `open` and `unlink` refuse a directory
(`IsDir`), as on FAT32; the shell's `rm` falls back to `rmdir`, and relibc and
the Linux personality list a directory through `readdir` and never open it.

A listing hands on as many entries as the reader has room for, in one pass over
the directory, each with a cookie that continues after it. A cookie is a place
that does not move (the 32-byte slot on FAT32, the record's byte on azvol, the
slot in tmpfs), so an entry there throughout is listed once whatever is made or
removed meanwhile. A cookie comes back from ring 3: a backend goes on from the
first whole entry at or after it, ends, or refuses it.

## Block layer and queues

Every filesystem and the swap area reach the medium through one module,
`azos_drv_block::blkdev`. It forwards to a single backend chosen at build time
as a `BlockDev` (`crates/drivers/api/src/block.rs`), the one block device type:
`geometry()` and `submit(BlockReq)`, where a request is a read, write, flush or
discard over sector runs with the ordering flags `FLAG_FUA` and `FLAG_PREFLUSH`,
completed (with a typed `BlockError`) when `submit` returns. Sectors are 512
bytes. A partition is a stacked device (`Part`: an offset and a bound, every
request shifted and refused when it leaves the window). The consumers speak the
same type: the FAT32 block cache (`bcache`), azvol (a thin block-unit helper,
`Blocks`) and the SCSI target. `blkdev::Boot` is the boot disk behind this
module's checks (real-time rule, observers, fault injection); the free functions
below are its synchronous helpers.

| Backend | Where | Notes |
|---------|-------|-------|
| `Queued` | `blkdev::Queued`, over `crates/drivers/block/src/queue.rs` | Default backend: the device bound to the block request layer. Every method is a request for the caller's Domain that waits for its outcome. |
| virtio-blk | `crates/drivers/virtio/src/virtio/blk.rs` | A hardware queue (`HwQueue`, `crates/drivers/api/src/block.rs`) the layer is bound to when no NVMe controller or AHCI disk was attached. |
| NVMe | `crates/drivers/block/src/nvme.rs` | Cargo feature `nvme` (Kconfig `DRV_NVME`), a hardware queue too; bound first when a controller was attached before `blkdev::init`. One disk is bound: a controller that finds another disk bound (AHCI, or an NVMe controller up first) is refused (`AlreadyBound`) and left stopped, and the bound disk stays. |
| AHCI | `crates/drivers/block/src/ahci.rs` | Cargo feature `ahci` (Kconfig `DRV_AHCI`), a hardware queue too: a SATA disk behind an AHCI 1.3 host (PCI class 01:06:01). Bound when no NVMe controller was attached first. READ/WRITE FPDMA QUEUED when the disk and the HBA have NCQ (READ/WRITE DMA EXT one at a time otherwise), through a PRDT over `AHCI_XFER_KB` of staging per slot; FUA where IDENTIFY word 84 has it, TRIM by DATA SET MANAGEMENT where word 169 has it; FLUSH CACHE EXT, or FLUSH CACHE on a disk with only the 28-bit command (a disk with a write cache and neither fails the flush, one without a cache answers `Unsupported`, an aborted flush is an I/O error). The HBA reaches only pages mapped through its function's DMA domain and is told their bus addresses; the domain is enabled before the port's FIS receiver starts. Completes by MSI, polled without a route. |
| `Mmc` | `crates/drivers/block/src/mmc.rs`, `blkdev::Mmc` | SDHCI SD/eMMC controller driver (the SpacemiT K1, feature `k1`; QEMU's `sdhci-pci` under `mmc-pci`). Data moves by ADMA2 (one descriptor per bounce page, up to 128 sectors per command) and completes by the controller's interrupt through the `irq-thread`; until the line is routed it polls. |
| `DwMshc` | `crates/drivers/block/src/dwmshc.rs`, `blkdev::DwMshc` | Synopsys DesignWare MSHC SD driver (the VisionFive 2's microSD socket, `starfive,jh7110-mmc`, feature `vf2`), bound from the device-tree node by the hardware bus (`dw-mshc`). Data moves by the controller's IDMAC over a chain of descriptors (one per bounce page, up to 128 sectors per command; the bounce pages and the chain sit below 4 GiB and are bracketed with the DMA domain's cache maintenance); multi-block transfers are closed with an explicit CMD12. The card is identified at 400 kHz, takes 4-bit mode and 25 MHz, then high speed (50 MHz) when CMD6 says it has it; its capacity is read from the CSD. Completion is by the controller's interrupt (the waiter lists itself in a `DeviceWait`, looks again, then sleeps for at most one slice); until the line is routed it polls. Not driven: the eMMC (`non-removable`), UHS modes, tuning. |

A flush request makes every completed write durable. `BlockError::Unsupported`
is the answer of a device that cannot confirm it, never `Ok`: a caller that
claims durability passes that on. `FLAG_PREFLUSH` on a write makes every earlier
completed write durable before it starts (the write-back cache's epoch rule); if
the flush ahead answers `Unsupported` (a device with no volatile cache) the write
proceeds, and any other flush failure fails the request (`PreFlush`) with the
write not made, unlike a plain flush request, whose `Unsupported` is an error;
`FLAG_FUA` makes that write stable when it completes and orders nothing before
it. `tests/host/fs-tests/src/block_order.rs` checks both per request against a
device with a volatile cache.

A USB mass-storage disk (Kconfig `USB_STORAGE`, `crates/drivers/usb-msc/src/usb_msc.rs`)
is a hardware queue of the request layer too, but never a `blkdev` backend: it
keeps a request queue of its own, so a stick that comes and goes cannot take the
boot disk's place, and the kernel only reads its sector 0 when it becomes ready
(`kernel/src/boot/usb.rs`). One command at a time (Bulk-Only Transport has no
tags), `fua` false, no discard; a flush is SYNCHRONIZE CACHE(10), and a device
that answers it INVALID COMMAND OPERATION CODE reports the flush `Unsupported`.
The class driver is in [drivers.md](drivers.md).

### `blkdev` entry points

| Function | Behaviour |
|----------|-----------|
| `read`, `write` | Run the real-time check, then the device. `read` first calls the read observer, so a write-back cache owner flushes dirty sectors in the range before the read. `read_would_wait` asks the observer's probe whether that flush has anything to write, for a caller that must not wait for the device (the io_ring submit). `write` calls the write observer afterwards, whether or not the write succeeded (a failed multi-sector write may have landed in part). |
| `read_quiet`, `write_quiet` | The same without the observers. For the cache owner itself, and for the swap area. |
| `read_raw`, `write_raw` | Straight to the backend: no fault injection, no real-time check, no observers. For the ring-3 block entry, which calls `note_external_read` / `note_external_write` itself. |
| `submit_raw`, `wait_raw`, `raw_max_sectors` | The queued form of a raw transfer, for the io_ring block entries (Kconfig `IORING_ASYNC`): `submit_raw` puts a request in the request layer, with the time in which the device must have started it (0: none), and returns at once, `wait_raw` runs the device and collects it. `raw_max_sectors` is `None` on a board whose disk is not behind the layer (SD/eMMC), where the entry falls back to `read_raw` / `write_raw`. |
| `write_run`, `fua_commit` | The write-back cache owner's write with `PREFLUSH` and/or `FUA` (below); `fua_commit` says whether a commit may use FUA: Kconfig `BLK_FUA` on and a bound device with a native FUA. |
| `flush` | `BlockDev::flush` after the real-time check. |
| `set_read_observer`, `set_write_observer` | Install the single `fn(u64, u32)` observer of each kind (`write_observer.rs`). The FAT32 block cache registers both. |
| `write_observer::set_account` | The write ledger: a `fn(u32, u64)` called once per write request the device completed (the request layer's completion, and the SD/eMMC backend's write), with the owner Domain and the bytes. The kernel registers `azos_sched::domain::add_written`; the per-Domain and total counters are published under `metrics/storage`. A failed write, a flush and a discard count nothing. |
| `set_rt_io_refusal`, `rt_io_check`, `rt_io_refused` | The hook run at every entry: it answers whether the caller is a real-time task. A real-time task is refused with `BlockError::Refused` (`Status::Refused` on the io_ring inline path) before any request exists, in every build; the kernel's hook records `Rule::RtBlockIo` and names the task on the console. `rt_io_refused` counts the refusals since boot. |
| `io_errors` | Count of failed reads and writes, injected ones included (only with fault injection built in). |

Every entry that runs the real-time check also calls `lockdep::might_wait_device`, so entering the block
layer with a spinlock held, with interrupts off, or from interrupt context is
reported when lockdep is on.

### Discard and force-unit-access

Both are marked on the request (`azos_devif::block`: the op `REQ_DISCARD`, the
flags `FLAG_FUA` and `FLAG_PREFLUSH`) and the layer checks them against what the device says in
`HwCaps`: `max_discard_sectors` (0: no command, the request is refused) and
`fua` (native only: NVMe has it, virtio-blk does not and a request that asks is
refused rather than faked with a flush). A discard is cut at the device's
largest discard, which is not its largest transfer. A `PREFLUSH` the device
answers `Unsupported` (no volatile cache) counts as done: there is nothing to
order; an explicit flush so answered is `Err(FlushError::Unsupported)`.

* **`BLK_DISCARD`** (`off`, `online`, `batched`). `blkdev::discard(runs)` waits
  for every run: `online` one request at a time, `batched` all the runs in the
  device together. It is a hint, never ordered against writes by the layer, so
  its users order it themselves:
  * FAT32 discards a chain only when the write that stopped naming it is
    durable (the flush that releases a held chain, or a write-through
    barrier) and while the chain is still allocated, then frees it: a crash
    leaves a leaked chain, never a named file over erased blocks, and the
    allocator cannot hand the clusters out under the discard. `batched`
    gathers the runs of every chain one flush releases (`FS_DISCARD_RUNS` at a
    time, adjacent runs merged). A refusal switches it off until the next
    mount. Chains freed on the error and cleanup paths, which have no durable
    unlink behind them, are not discarded.
  * The swap area discards the slot of a segment it brought back. The slot is
    reserved until the discard is over: the commit frees it, and a storm that
    picks it before then is told `Busy` and asks again.
* **`BLK_FUA`**. The write-back pass of an fsync ends with the run that leaves
  no dirty line, written `PREFLUSH | FUA` (`blkdev::write_run`, where
  `blkdev::fua_commit()` says the device has a native FUA), and the explicit
  device flush is skipped; a pass whose last run is not the last dirty line, or
  a device without FUA, ends with the flush as before. An fsync still makes
  its own writes durable and none is implied by the writes before it.

### Queues: no lock across a device wait

One rule runs through every driver: no mutex or spinlock is held while
waiting for the device. A request is submitted under a short lock and then
waited for without it.

* **`DevQueue`** (`crates/drivers/block/src/dev_queue.rs`) fronts a controller
  that runs one command at a time (the SD/eMMC drivers, `mmc.rs` and
  `dwmshc.rs`). `submit()` takes a
  ticket under a mutex held only for the ticket; waiters sleep on a
  `WaitQueue` until `serving == ticket`, so requests are served FIFO. The
  returned `Turn` has `program(f)`, which runs register writes with the
  programming lock held, and `wait(f)`, which runs a device wait with no lock.
  Dropping the `Turn` serves the next ticket and wakes the waiters.
* **virtio-blk** keeps `VIRTIO_BLK_INFLIGHT` staging slots, each with its own
  request header, status byte and bounce buffer of `VIRTIO_BLK_SLOT_KB` in
  driver-owned static storage; a slot is a tag of the request layer. The
  device is never handed a pointer into caller memory: a request cannot be
  recalled once it is in the avail ring, and a caller buffer is often a popped
  stack frame. The request layer cuts a transfer into commands of one slot and
  keeps several in flight. With `VIRTIO_BLK_F_MQ` offered (QEMU
  `num-queues=N`) and Kconfig `VIRTIO_BLK_QUEUES` above one, slot `t` is on
  request queue `t mod queues` and a CPU is given the slots of its own queue
  first, each queue with its own lock and used ring; the device has one
  interrupt line, one reaper. A command that misses its deadline resets the
  device and programs it again over the same rings, once per boot; the next
  one latches the driver failed until reboot (see "A device that stops
  answering"). A completion naming no slot in flight latches it at once.
* **AHCI** uses as many slots as the smallest of the disk's NCQ depth, the
  HBA's slots and `AHCI_NCQ_DEPTH` (one without NCQ on either side); a flush
  or a TRIM is not queued and waits for the queue to drain. `claim` answers
  `Busy` while every slot is held and the layer keeps the rest queued. Each
  slot owns one physically contiguous run of `AHCI_XFER_KB` of staging,
  mapped once in the DMA domain and named page by page by the command
  table's PRDT. A fatal
  port error fails the command and restarts the port; a command past its
  budget resets the HBA and brings the port up again (the same disk, by
  IDENTIFY), once per boot; the next one latches the driver dead.
* **NVMe** creates an I/O queue pair per CPU, up to `NVME_QUEUES`, the
  command slots (`NVME_INFLIGHT`), the pairs the controller grants and the
  MSI-X vectors the machine can route (one for the admin queue, one per
  pair). Slot `t` is on queue `t mod queues` and a CPU is given the slots of
  its own queue first, as virtio-blk does, so two CPUs do not share a
  submission queue while a slot of their own is free; each queue has its own
  lock, held for bookkeeping only (a submit, a reap), tail and completion
  cursor. `NVME_INFLIGHT` commands are in flight at once, each owning a slot
  of `NVME_SLOT_KB` of bounce pages plus a PRP-list page, and the slot is the
  command identifier: a completion that names a slot of another queue is a
  controller not following the protocol. A transfer larger than one slot is
  split and several chunks go out together before the first wait. Completion
  is by MSI-X where a route exists: queue `q`'s vector is delivered to CPU
  `q` (each hart's IMSIC file on riscv64, which that hart enables when it
  comes up; each CPU's local APIC on x86_64; on aarch64 each CPU's own ITS
  collection, which it maps when it comes up), and the one reaper sleeps
  until any of them wakes it, then drains every queue. The affinity is
  managed (`azos_irq::managed`, `IRQ_MANAGED_VECTORS`): while CPU `q` is not
  running, or is one of the topology's `[sched] isolcpus`, the vector lands
  on another of the controller's CPUs, and it goes home when that CPU is
  back. If none of them may take it, the vector is held masked in the MSI-X
  table (a `msi-vector` record, why 5) and the queue is polled: its slots are
  taken last, and a command on it is noticed by the reap that ends the
  reaper's 1 ms slice. The admin queue's vector stays on the boot CPU.
  Without a route the waiter polls the completion queues' phase tags. A
  command that misses its deadline disables the controller (which stops the
  DMA of every queue), waits for `CSTS.RDY` to drop and brings it up again
  over the same pages (admin queue, queue count, every I/O pair), once per
  boot; the next one, or a completion naming no command in flight on its
  queue, latches the driver failed.
* **DMA confinement (NVMe, AHCI).** Both drivers declare
  `dma=IOMMU_STORAGE_TRANSLATE` in `crates/drivers/block/hwbus.ids`: with that
  Kconfig symbol and an IOMMU unit, the boot gives each controller's PCI
  function a translating domain of its own, and the controller reaches only
  the pages its driver mapped through it, by the bus addresses it is told
  (`dma_pages::alloc_mapped`). The function is
  `Block` from `iommu_init` until the driver enables the domain
  (`DmaDomain::enable`), so no DMA passes untranslated during bring-up. NVMe
  maps its admin and I/O queues, every slot's bounce and PRP-list pages and
  its MSI-X doorbells, enables the domain, then sets `CC.EN`. AHCI maps its
  command-list page (command list, received-FIS area, IDENTIFY buffer) and
  its MSI doorbell, enables the domain, then points a port at that page; each
  slot's command table and staging run are mapped into the live domain before
  a command names them. A controller reset or a port restart reuses those
  mappings. A failed bring-up stops the controller, then unmaps and frees its
  pages; a controller that does not confirm it stopped keeps them mapped and
  allocated, and a page the domain may still map after a refused map never
  goes back to the allocator. Without the symbol the function has no domain
  of its own: the controller is told physical addresses and the function is
  unconfined, so an IOMMU blocks it: Kconfig offers that only with `IOMMU_BYPASS` (see `Documentation/drivers.md`). Without an IOMMU unit nothing translates
  the controller's DMA.

### The request layer's scheduler (`BLK_IOSCHED`)

A device bound to the request layer (`crates/drivers/block/src/queue.rs`; the
NVMe controller) is driven through per-hart submission queues of
`BLK_QUEUE_DEPTH` request slots. Kconfig `BLK_IOSCHED` chooses which queued
request is started next:

| `BLK_IOSCHED` | Next request |
|---------------|--------------|
| `none` | The oldest. A request's own deadline still ends it with a miss if it passes before the request starts, but no longer moves it forward. |
| `mq-deadline` | The earliest deadline, then the oldest; no deadline sorts last. |
| `rt-deadline` (default) | As `mq-deadline`, with the real-time **request class** first, and one slot of every hart's queue kept for that class. |

Behind the request picked, requests of the same owner and operation that are
adjacent on the medium, queued by any hart, go to the device as one command:
up to Kconfig `BLK_MERGE_MAX` requests (default 8, 4 embedded; 1 turns merging
off) and up to the device's largest command.

The class belongs to the request. A request is real-time when it serves a
durable flight-recorder record that waits for the medium (an e-stop, the
release nonce floor, a decision refusal: pushed by a `*_durable` call and not
yet covered by an `Ok` fsync). The kernel registers one source
(`queue::set_rt_class_source`, `block_request_serves_record` in
`kernel/src/boot/rt/mod.rs`) that answers for two cases: the flush that carries the record
(`logger::rt_request_class_now`: the log flusher's pass, or a non-real-time
`*_durable` caller's own flush, in whatever Domain's context) and, while such a
record is pending, a write-back
pass of the FAT32 cache (`fat32_wb_pass_here`: the `fs-wb` task, or an fsync
that runs a pass meanwhile), since a pass writes the dirty lines oldest epoch
first and the record's lines go out with it. Such a request never sleeps for a
free slot behind bulk traffic, is started before every other, and is not
merged with ordinary ones; the same task's next request is ordinary once the
record is durable. Hardware command slots are not reserved, so it waits for at
most the earliest command in flight. A real-time task is not let in by this:
`blkdev` runs the real-time check before a request exists and refuses the
task with `BlockError::Refused`, in every build; a real-time task's record
still reaches the medium through the ring and the log flusher.

### A device that stops answering

A started command is timed by its device driver, not by the request layer: NVMe,
AHCI and virtio-blk give each command a budget, and when one runs out the driver
follows one policy (`azos_drv_api::recovery`): it
stops the controller, confirms the stop (virtio status reads 0, `CSTS.RDY`
drops, `GHC.HR` clears), programs it again over the same memory and carries on,
`DEVICE_TIMEOUT_RESETS` times per boot (default 1); the next timeout latches the
driver dead until reboot, as the first one did before. A stop that is not
confirmed, or a controller that will not program again (other features, another
size), latches at once. The command that timed out is reported
`HwStatus::Timeout`; the others a reset abandoned `HwStatus::Reset`
(`Outcome::Reset`: failed, a write may or may not be on the medium, not
retried: a started request is never recalled, and merged groups make a retry
here unsafe to reason about); the others a dead device held `Io`. While the
controller is reset, `claim` answers `Busy`, never `Dead` (the layer takes a
device offline for good on the first `Dead`). Each reset and each latch the
policy decides is a `Rule::BlockTimeout` record from the driver
(`drv_supervisor::device_timeout_sink`): `action` 2 reset and back in service,
5 latched with its resets spent, 6 the reset did not bring it back. The layer
fails the request (`Outcome::Io`: the caller gets an error, nothing hangs) and
reports it through the sink the kernel registers
(`queue::set_timeout_sink`, `drv_supervisor::block_timeout_sink`) as a
`Rule::BlockTimeout` decision record: `sector`, `waited_ms` (the time in the
device) and `action` 3 (request failed). The first `Claim::Dead` is reported
once more, `action` 4 (device offline); every later request ends `Io` at
once. A request's own `deadline_ns` is a start-by time: it ends a request that
is still queued (`Outcome::Deadline`) and never recalls a started command.
The record is ring-only (`Deny`): a durable receipt would be a block write on
the device that just died.

**A command's budget is time the guest ran.** The budget (NVMe and virtio-blk
500 ms, 2 s for a flush and for a virtio-blk discard; AHCI 5 s, 20 s for a
flush) is wall-clock, and a host that stops the guest for a second
(QEMU paused with `SIGSTOP`, an overloaded or suspended host) leaves it with
every command in flight out of budget and a device that never had a chance to
answer; the driver then reset it and latched it dead until reboot. Each of
these drivers tells an `azos_drv_api::block::StallClock` whenever it looks at the device
(a submit, a reap). Two looks more than `STALL_GAP_US` (50 ms) apart are time
the device was not asked and could not be heard: the gap is credited, and a
command is out of budget only when its deadline plus the credit gained since
it was submitted has passed. The task that waits looks at least once per
millisecond (the slice below), so a running guest never credits anything, and
a device that really died is found at its budget plus the time the guest did
not run. A gap is a stall only while a command waits in the device: an idle
disk looked at seconds apart (a tickless guest, one client write a second) is
not, and is neither credited nor said. The driver prints `guest did not run
for N ms` when it credits, at most once per `STALL_SAY_EVERY_US` (10 s), the
others counted in the next line; the log sink's write is itself the next look,
so a line per gap fed back on itself.
Decision: this, and not "retry once before latching" (a second budget after
the first expiry): that forgives one stall of any length but only one, and a
guest stopped twice during one command still lost its disk. NVMe, AHCI and
virtio-blk do it; the SD/eMMC drivers time their commands per call and do not
latch, and the USB disk, whose budget is Kconfig `USB_MSC_TIMEOUT_MS` with no
stall credit, is failed until it is unplugged when a command outlives it.
Gate rows `blk: guest stop survives` (both ISAs) pause QEMU during the boot's
disk I/O and must finish, and `blk: idle disk is no stall` boots on past its
I/O and forbids the line; `blk: guest stop canary` (feature
`blk-stall-canary`, no credit) must see a command time out. On that same
kernel the stops are the fault injection of the reset policy: `blk: timeout
resets once` must see one reset and the disk serve the rest of the boot,
`blk: second timeout latches` exactly one reset and then the latch.

**No wait in the request layer is unbounded.** A submitter that waits for its
request or for a free slot registers its TID on a small list and sleeps on a
timer for at most a slice (Kconfig `WAIT_SLICE_US`, default 1 ms; 10 slices for a free slot), through the same
`block_until` / TID wake pair the completion interrupt uses
(`azos_sync::wait_seam`). The completing task bumps an epoch and wakes the
list; a sleeper registers first and reads the epoch second, so one of the two
sees the other and a wake cannot fall between the look and the sleep. If a wake
still does not reach a sleeper (a stamp lost, a TID that is not the sleeper's)
the slice ends it. This replaced a `WaitQueue` sleep, which has no deadline.
The slice bounds a wait that no wake reaches. `WaitQueue` (`crates/core/sync/src/waitqueue.rs`) itself
keeps no entry for a task whose block returned unwoken (a stamp pending, a refused block), so `wake_one` never pops
it instead of the real sleeper; it refuses `wait()` on a full list instead of blocking with no entry; and it never
lists TID 0 (a CPU with no current task), which no wake reaches.

**Is a wake still being lost? The counters say.** Every sleep that ends at its
deadline with no wake is counted per site (`azos_sync::waitstat`, exported as
`metrics/sync/<site>/{expired, lost}`; `block_done` and `block_space` are this
layer's). `lost` is the part whose condition was already true: the event came
and its wake did not within the slice. A board boot (the stop rows above, an OTA
receive with QEMU paused) that ends with `block_done/lost` at 0 refutes a lost
wake in the request layer; a nonzero value is the evidence, and the other
sites' counters say whether the fault is the layer's or the scheduler's.

**What the layer guarantees.** The request
layer's own register-then-check order is sound (a sleeper registers its TID,
then reads the epoch; a completer bumps the epoch, then reads the TIDs; all
`SeqCst`). The device wait is not the same code in each driver, and two of them
could sleep through an event:

- The USB disk listed itself as the waiter and blocked **without looking again**:
  the `usb` task's turn that came between the reaper's last look and its listing
  woke nobody, and the reaper slept the whole slice per protocol stage. It now
  looks at a `progress` flag the `usb` task sets, after listing.
- Virtio-blk and NVMe listed themselves with a store and then read the
  completion queue with no full fence between: on a weakly ordered core (or
  with a store buffer) the interrupt handler can read "nobody listed" while the
  sleeper reads "nothing posted", and the sleeper sleeps to its deadline with the
  completion posted. All three, and AHCI and the DW MSHC driver, share `azos_drv_api::block::DeviceWait`
  (list, fence, re-check; and the waker's event, fence, look), with a host litmus
  test of the pair.

Both are bounded by the slice (a delay, not a hang). A reaper that dies holding the reaper role would leave every
other waiter polling at one slice instead of sleeping in the device; nothing
makes a task die there.

The other `WaitQueue` users are sorted in `waitqueue.rs` ("Two kinds of sleep"):
the FAT claims, the pager, `Claim`, `dev_queue` and `ads1115` sleep through
`wait_if_for` (a slice, counted); the kernel mutex's park, the log flusher and
the RCU callback task keep `wait_if` with a comment at the site that proves the
wake cannot be lost (the waker publishes before it wakes, and the waiter
re-checks under the queue's lock after it is listed).

### Partitions and the ring-3 block entry

`crates/drivers/block/src/partition.rs` parses MBR and GPT at boot. The medium
is attacker-writable, so every field is checked, all arithmetic is checked, and
a table that is present but wrong publishes nothing rather than the parts that
looked right. At most `MAX_PARTS` (16) partitions are published; more is a
refusal, not a truncation. LBA 0 holding a FAT boot sector, or no `0x55AA`
signature, is `Scheme::None` with zero partitions.

A partition of type `0x82` (MBR) or the Linux swap type GUID (GPT) is the swap
area. `claim_swap` hands the first one to the kernel at boot; from then on
`partition`, `contains` and `resolve` no longer name it, so no capability can,
while its index stays reserved so other partitions keep their numbers.

A machine with no partition to spare keeps the swap area in a file instead
(Kconfig `MM_SWAP_BACKEND_FILE`; [memory.md](memory.md#stage-3-segment-swap-kconfig-mm_swap_backend)).
The file system side is two optional `FileSystem` methods, `swap_resize` (make
the file exactly this long, every block allocated, durable) and `swap_runs`
(the device sectors under its first bytes), and the VFS's `vfs_swapfile_open`,
`vfs_swapfile_resize` and `vfs_swapfile_runs`. FAT32 grows the file by
writing zeros and shrinks it by cutting the chain in place
(`fat32_trim_file`: the entry's size, then the new end of chain, then the tail
freed, each durable before the one after it); azvol writes zeroed blocks through the engine and
commits, so the blocks are fixed before anything is written to them directly.
While it is the swap file, `vfs_open`, `vfs_unlink`, `vfs_truncate`,
`vfs_replace_file` and `vfs_rename` answer `Busy` for it, and `vfs_rename` and
`vfs_rmdir` for a directory above it. An azvol volume also hands out its swap
area as an object, by row name and with no path (see "Swap extents" below).

Ring 3 reaches raw sectors only through the `Block` interface the kernel hosts
on the endpoint `block.part.<n>` (`crates/core/devhost/src/block_host.rs`). The
endpoint badge is `n + 1`; `READ` reads and `WRITE` writes; sector numbers are
relative to the partition, so a sector outside it cannot be spelled, and a run
past its end or one that overflows is refused and recorded. The data moves
through the io_ring ops `OP_BLOCK_READ` and `OP_BLOCK_WRITE` (with Kconfig
`IORING_ASYNC`, queued requests of the layer, see [ipc.md](ipc.md)); a write
completes `CQE_F_QUEUED`, done by the device with no flush behind it, and is
durable only after a later flush (an `OP_FSYNC` on the mounted volume). No
capability names the whole medium: badge 0 names no partition.

Source: `crates/drivers/api/src/block.rs`,
`crates/drivers/block/src/blkdev.rs`,
`crates/drivers/block/src/dev_queue.rs`,
`crates/drivers/block/src/queue.rs`,
`crates/drivers/block/src/write_observer.rs`,
`crates/drivers/block/src/partition.rs`,
`crates/drivers/block/src/nvme.rs`,
`crates/drivers/block/src/ahci.rs`,
`crates/drivers/usb-msc/src/usb_msc.rs`,
`crates/drivers/virtio/src/virtio/blk.rs`,
`crates/core/devhost/src/block_host.rs`.

## FAT32: journal, write ordering and the dirty bit

`crates/fs/src/fat32.rs` is the FAT32 driver. It sits on a shared block
cache (`bcache.rs`) and is mounted through the `FileSystem` trait
(`crates/fs/src/vfs.rs`). A FAT handle names a path, not a file, and may go stale: once
the path is unlinked or replaced it names whatever file holds the path then.
A directory that cannot be read to its end is an I/O error, not an empty one: a
create, a rename or an `rmdir` that depends on it is refused, and a listing ends
in the error.

### The journal

A one-sector journal lives at `JOURNAL_SECTOR` (8), inside the reserved region
every FAT32 volume has; mount refuses a volume whose FSInfo or backup boot
sectors alias it or whose reserved region cannot hold it. An entry has the
magic `JRNL`, a state, an operation, and the cluster, directory sector and
offset it concerns.

| State | Meaning |
|-------|---------|
| `JOURNAL_EMPTY` | Nothing in flight. |
| `JOURNAL_PENDING` | Written before the operation touched anything it describes. |
| `JOURNAL_COMMITTED` | The operation completed; the clear did not. |

| Operation | Written by | Recovery at mount |
|-----------|-----------|-------------------|
| `JOURNAL_OP_WRITE_DIR` (3) | Creating a file | PENDING is discarded: nothing names the chain yet. |
| `JOURNAL_OP_UNLINK` (4) | Removing a file's directory entry (any directory) | PENDING is discarded. |
| `JOURNAL_OP_OVERWRITE` (5) | Overwriting a file: one record for new chain and old dirent | PENDING is replayed (dirent pointed at the new chain) if it fits the volume, below; otherwise discarded. |
| `JOURNAL_OP_RENAME` (6) | Rename over an existing file | PENDING is replayed whole (`replay_rename`) if it fits the volume and the source still has its name and chain, or is deleted already; otherwise discarded. |
| 1 and 2 | Reserved, never written | Reserved numbers are never reassigned. |

A COMMITTED entry is simply cleared. The journal sector comes off a volume that
anyone with the medium can rewrite, so recovery never acts on a field it has
not bounded: `dir_sector` must lie in the data region, and an unknown or
discard-only operation is cleared without touching the FAT. A directory entry
that cannot be read is not a mismatch: the record stays.

Another system may have used, or repaired, the volume since the record was
written, and knows nothing of it. So recovery (`fat32_replay.rs`) replays a record
only onto a slot that still holds the 8.3 name the record keeps, over the old or
the new first cluster, and only with a new chain that ends and has room for the
size. While no name reaches that chain yet, the directory tree is walked first: a
chain some file has by now is not given to a second one. If the walk cannot
finish, an overwrite is discarded (the old file is whole) and a rename replayed
(the file has no other name). Recovery frees nothing: the old chain may be another
file's too. The check that follows every record finds out, and gives the chain
back if nothing names it.

Recovery never costs the volume. A record that cannot be read, replayed or
cleared is kept, and the volume is served read-only for that mount (or refused,
Kconfig `FS_CHECK_FAILED`); the next mount replays it.

### Write order

Create (`write_file_journaled`):

1. Journal `PENDING` (`WRITE_DIR`), then a barrier.
2. Data clusters, then the FAT chain.
3. A barrier: data and chain are on the medium before the directory entry
   that makes them a file.
4. The directory entry (`dir_insert`). Extending the directory with a new
   cluster adds its own barrier between filling the cluster and linking it.
5. Journal `COMMITTED`, then clear. No barrier separates steps 4 and 5; the
   final `device_flush` of the whole-file write makes all of them durable. A cut
   before it leaves a `PENDING` `WRITE_DIR` (discarded) or a `COMMITTED` one
   (cleared), and the dirent can only name a chain that the barrier of step 3
   already made durable.

Overwrite builds the entire new chain first (the old file is untouched), then
runs a barrier, writes the `OVERWRITE` record, runs a barrier, repoints the
dirent in place, runs a third barrier, writes `COMMITTED` and clears. The old
chain is freed after one more barrier: no `PENDING` record may be left on the
medium once other operations can change what it names. A
truncating open and a rename over a file go the same way. Unlink journals,
marks the entry deleted, and frees the chain only after the unlink returns, so
the dirent is gone from the medium before its clusters can be handed out again.

`journal_barrier` is `order_barrier`: a device flush, or in write-back mode an
epoch boundary (below). It fails closed: anything but a confirmed flush fails
the operation, including `FsError::Unsupported` (the fat32 layer's form of `FlushError::Unsupported`), because a device that
cannot flush gives no ordering and the journal's guarantees would not hold.

An operation that fails before it touches anything takes its record back. One
that fails later (`journal_strand`) leaves the record and makes the volume
read-only until the next mount, so no other operation writes over the record or
over the chains it names. A rename that fails takes back the empty entry it made
for itself in another directory.

A device flush that fails with an I/O error does the same, in both modes: a
device may drop the writes it had acknowledged, while the cache still shows them
and a later flush passes. The volume is then as a power cut leaves it, so nothing
more is written, `fsync` and `sync` keep failing, and the next mount replays and
checks. One flush runs at a time, so none can pass after another one failed. A
write to a file that was open then answers `ReadOnly`; no page of it is cached.

Two errors are not that. A caller the block layer refuses (a real-time task,
`VolDev::refused`) is refused before a flush or a record: its call fails and
nothing else changes. And a write error is not a flush error
(`BlockError::PreFlush` names the second, for a write that carries its flush): the
sectors are sent again one by one, and stay queued while the device takes no write
at all. A sector that fails while the device takes another one is bad. If it holds
a file's bytes they are given up, the next `sync` or `fsync` of the volume answers
`Io` once, the volume is not marked clean, and later writes go on. If it holds a
FAT, a directory or the journal, the volume's writes end as after a failed flush.

A truncate to a length writes the size, then the new end of the chain, then
frees the tail, with a barrier between each: a cut leaves a tail past the size,
never a size over a shorter chain.
The other ordering barriers (a directory extension, `mkdir`, a truncate or a
free made at once, and the first flush of `fat32_fsync`) let `Unsupported`
pass: a device that cannot flush orders nothing, and an I/O error still fails
them. The whole-file write ends with one more `device_flush` so the caller is
told "written" only once the device confirmed it, or answered `Unsupported`
(only an empty-file create reaches that point on such a device; every other
path crossed a `journal_barrier`). `fat32_fsync` and `fat32_sync_checked` are
the calls that claim durability: `Ok` only after a confirmed flush.
The VFS backend's whole-file writes (`write_all`, `create`) skip that final flush under write-back:
the steps are ordered by epochs, and which of the old and new file a cut
leaves is settled only by the next `fsync`, `sync` or `fs-wb` pass.

A cut at any point leaves a valid volume. What it can leave is *space*:
clusters allocated by a write whose directory entry never landed, a chain
whose free reached only some FAT copies, a chain held for a free that never
ran. That is what the dirty bit and the mount check are for.

### The dirty bit and the mount check

The volume carries the standard "shut down cleanly" state in two places:

| Location | Clean when |
|----------|-----------|
| `FAT[1]` bit 27 (`FAT_STATE_CLEAN`), in every FAT copy | set |
| Boot sector byte `0x41` (`BS_Reserved1`) bit 0 (`BS_STATE_DIRTY`) | clear |
| `FAT[1]` bit 26 (`FAT_STATE_NO_HARD_ERROR`, a hard error recorded when clear) | set |

A volume is clean only when the first two agree (`volume_state`); a clear
hard-error bit asks for the check as well. Mount does, in order:

1. Recover from the journal (`fat32_journal_recover`).
2. If the volume is not clean, or a journal record was found, run
   `check_volume`: walk every directory and chain with a one-bit-per-cluster
   reachability bitmap, count FAT copies that differ (copy 0 wins), cross-linked
   chains and broken chains, and reclaim lost clusters, but only if the scan
   completed without a read error or limit and found no broken or
   cross-linked chain (past one, a "lost" cluster may be a live file's tail).
   A volume whose bitmap would exceed 1 MiB is checked for FAT-copy agreement
   only. The result is `MountReport`, readable with `fat32_mount_report`.
3. Judge the check (`check_verdict`): damage (a broken or cross-linked chain,
   a scan stopped by a read error or a damaged directory, not by its own
   limit) serves the volume **read-only** for this mount, or refuses it
   (Kconfig `FS_CHECK_FAILED`); leaked clusters and differing FAT copies are
   not damage. A read-only mount refuses every write (`write_sector_in`,
   `write_sector_direct`, the swap file's sector runs) and is never marked
   dirty, so it stays unclean and the next mount checks it again. A journal record
   recovery could not finish gives the same verdict. The kernel
   prints the counts and, for a failed check, a decision record
   (`device-admission`, bus 4, partition 0, why 5 read-only or 6 refused).
4. Mark the volume **dirty for this mount, durably, before the first write**:
   `mark_volume_dirty` flushes the cache, writes the state straight to the
   device (`write_sector_direct`), and flushes again so the flag reaches the
   medium ahead of every later write. A device that cannot flush orders
   nothing; one whose flush fails is served read-only.

`fat32_unmount` closes open files, syncs (writing the page cache's dirty pages
back first), flushes once more if anything is dirty, and only if every step
succeeded, no chain is still held for a deferred free, the journal is idle and
nothing was lost (a chain that leaked, an entry that could not be written, lost
clusters the check counted and left) does it clear the flag, as the last write,
followed by a flush. Anything short of that (a cut, a crash, a halt that never
gets there) leaves the volume dirty and the next mount runs the check. A medium that refuses the flag write
(write-protected) still mounts, and the unmount then has nothing to clear; if
something is lost later, the flag is written then.
The clean mark also sets the hard-error bit again: the mount that marked the
volume dirty passed its check.

The unmount's answer tells the two losses apart. `FsError::Io`: something given
to the volume may not be on the medium (a failed write-back or flush, an entry
that could not be written). `FsError::LeftDirty`: everything is written, and the
volume is left dirty for space that leaked or a record that waits. A USB stick's
eject (`usbvol::eject`) passes them on as a failure and as `Ejected::Dirty`.

The same walk runs by hand, counting only (`fat32_check`: nothing repaired or
written, so it is safe beside the volume's users; a write in flight shows as a
lost cluster), through `vfs_check` and the kernel-hosted `Volume` interface
(`volume.<n>`, the badge naming the volume): the toolbox's `fsck`. An azvol
volume's `Volume::check` runs the same two ways: after a mount that had to
rebuild the free-space map or found a superblock copy damaged
(`azvol_mount::open_plain`, the same Kconfig verdict and record, why 5 or 6
with the row's partition), and by hand.

### Write-back and epochs (Kconfig `FS_WRITEBACK`)

`bcache.rs` is the shared block cache: set-associative, with block size from
512 B to 4 KiB, in `FS_BLOCK_CACHE_KB`. With `FS_WRITEBACK` on, the FAT32 cache
runs in `Mode::WriteBack`: a write only dirties a line, stamped with the current
**epoch**, and a journal barrier closes the epoch without I/O. The ordering
rule, enforced at the single place a dirty line is written
(`BlockCache::write_line`):

> No block of epoch `e` reaches the device before every block of every epoch
> `< e` that is already on its way there has been made durable by a device
> flush.

So a cut leaves a prefix of epochs plus part of one, which is a state the
write-through journal could also leave. Dirty lines go out oldest epoch first
as coalesced multi-sector runs of up to `FS_WRITEBACK_RUN_KB`, with a flush
between epochs. A set with no clean line to evict makes the writer write back
through the blocking epoch itself (`Dirty::NeedWriteback`).

Writers of dirty lines:

| Trigger | Mechanism |
|---------|-----------|
| `device_flush` | Every journal barrier, `fat32_fsync`, `fat32_sync*`, and the whole-file write's final flush: close the epoch, write back through it, then flush the device. |
| `fs-wb` task | `fat32_writeback_tick`: when the oldest unsynced write is `FS_WRITEBACK_MAX_AGE_MS` old or the dirty share reaches `FS_WRITEBACK_WATERMARK_PCT`. |
| A writer | Whose block's line holds an older epoch, or whose set has no clean line. |
| A reader of the medium that is not the cache owner | The read observer writes back dirty lines in its range first. |

The lock order is: FAT-sector claim, then write-back claim, then the cache
lock; the device is never waited on under the cache lock, and one flusher at
a time owns a checked-out run. Mount uses write-through when the device cannot
flush. With `FS_DEFERRED_FREE`, a chain that truncate, overwrite or rename takes
away from a name stays allocated until the flush that makes the unlinking
directory entry durable, and is freed into the next epoch (`defer_free`,
`release_held`).

Source: `crates/fs/src/fat32.rs`, `crates/fs/src/bcache.rs`,
`crates/drivers/block/src/blkdev.rs`, `kernel/src/boot/rt/mod.rs`,
`config/limits/Kconfig.limits`.

## The page-cache path

File data of a filesystem whose `FileSystem::page_cached()` is true goes
through the unified page cache. FAT32 and tmpfs (`/` and `/tmp`) return true; azvol does not. A file
of a backend that does not return true has no page source, so `NODE_MMAP` of it answers
`NoDevice`: an azvol file cannot be mapped, on purpose, because azvol's `read`
and `write` go to the volume and not through the cache, so a mapping would not
see them. A backend must also be `streaming()`.

The cache is the one `mmap` maps (see [memory.md](memory.md#page-cache-as-a-paged-memobj)):
one `MemKind::Paged` MemObj per file (per window of `MM_MEMOBJ_MAX_PAGES` pages of a larger one), filled and
written back through `FsPageBacking` (`crates/fs/src/pagecache.rs`), which
wraps the filesystem's `read_at` and `write_at`. One `FsPageBacking` exists per
filesystem (`backing_of`, at most 8 distinct), so a `write` and a store through a
shared mapping meet in one frame.

`azos_fs` cannot name the object table, so the kernel installs the cache as a
table of function pointers, `PageCacheHooks`
(`kernel/src/boot/pagecache.rs`, once, before the first volume is mounted).
With none installed every path falls back to the backend's own `read_at` and
`write_at`.

| Hook | Role |
|------|------|
| `read`, `write` | Serve bytes through the cache objects (`file_map::cache_read_with`, `cache_write_with`), handing each run of a page to a copy of the caller's. `None` means "cannot serve now" and the caller uses the backend. |
| `writeback` | Write every dirty page of one file back, mapped pages included. |
| `flush_fs` | The same for every file of a filesystem. |
| `drop` | Forget pages from a byte offset on, dirty ones too (the file changed or is gone); `key: None` is every file (unmount). |
| `capacity_pages` | What the dirty share is a share of: at most `CACHE_PAGES` and at most half the machine's frames. |
| `domain`, `domain_budget` | The calling task's Domain, and the dirty pages it may hold: `FS_WRITEBACK_WATERMARK_PCT` of its frame budget, or of the cache capacity when it has none. |
| `now_ms`, `wake` | The `fs-wb` task's clock and waker. |

**One copy.** A read or write from ring 3 copies between the file's memory (a cache
page) and the program's own, with no kernel buffer between. The copy runs under the
lock that keeps the page, so it never resolves a fault: at a program page that is
not there it stops, the lock is released, the page is brought in
(`CallerMem::resolve`) and the transfer goes on from that byte. A page taken away
again three times in a row before a byte moves goes through a 4 KiB kernel buffer,
which always makes progress, and so does a page that is itself the file page being
read. tmpfs copies the same way from its own memory with no cache, and FAT32 takes a
write that lengthens a file from the program. Both ask for the first bytes before
they make room for them: no cluster is linked and no file is evicted for a write that
gets none. An append goes through the kernel's buffer, so a step is one record and
another writer's never lands inside it. What only fills or
empties a buffer always goes through the kernel's (`FileSystem::read_with` and
`write_with` answer `None`): a FAT32 read the cache does not serve (the device fills
it), azvol (it opens and seals whole blocks), a file system served from ring 3 (its
bytes cross in a shared region), and a write to a backend that is not `streaming()`,
which rewrites the whole file at close.

A FAT32 write gathers up to `FAT32_WRITE_RUN_KB`, hangs every cluster those bytes need
on the file, and only then writes them. Neighbouring clusters are one run: their
entries go out in one write of each FAT copy, as a chain that ends, and the link from
the file's last cluster comes after it (a barrier in between when the two are in
different FAT sectors). On a write-through volume neighbouring sectors are one device
command. A power cut in the middle of a run leaves a run nobody names, which the check
at the next mount gives back, or a sound chain longer than the size, which the file's
next growth uses.

**One writer at a time per file.** A write, an append, a cut, an unlink or a rename of a
file on a device takes the file's turn (`vfs_writers.rs`): a write from the size it reads
to the end of its backend write, whoever makes it (a call, a run or an io_ring entry).
Turns go in the order they were asked for, a waiter lends its priority to the writer in
turn, and nothing in a turn waits for a program's memory. An open file is asked for its
name again once the turn has come: whoever had it before may have unlinked or renamed
it, and the name is then another file's. Different files do not wait for
each other, up to 16 of a device written at one instant. A FAT32 volume has turns of its
own, so a stuck stick does not stop the boot volume; other devices share theirs. A
read-only file system has none. A rename has the turns of both names, and one
of a directory waits for every writer and keeps the rest out. Reads take no turn:
one that is under way when its file is unlinked can still get bytes of a file made under
that name meanwhile. RAM files are written under the descriptor table's lock instead.

The write-back of cached pages, a mapping's included, takes no turn either, because a
writer in turn waits for it. A FAT32 volume has a second turn for each raw write, cut,
unlink and rename, so a file's clusters are not freed or moved while a page is written to
them.

That write-back never makes a file and never lengthens one. `FileSystem::write_inside` is
the contract, and it has no default: the size and the write are one step inside the
backend, which only it can make so. A server in ring 3 that gets a write operation gets
this one as another. `page_write_contract` (tests/host/fs-tests) is the check each file
system that takes writes passes.

Kernel code writes files through the VFS, with one exception. The flight recorder writes
its log through the volume's own handles (`fat32_write`), because the record must not need
a mount in the VFS, or the leave of the task that happens to flush it. Those writes take
the volume's turn and never the file's: a refused delete is recorded, and may be flushed,
by a task that has some file's turn. The handle goes on from the size it knows, so the
log has no other writer, and a cut or an unlink of it ends the handle. The crash log of a panic goes through the VFS and is skipped when a turn it needs
is taken, since a panic waits for nobody.

**A file whose name goes.** tmpfs and azvol know an open file by itself: it lives until
its last close whatever happens to its name. FAT32 has nothing but the name. After an
unlink, or when another file is renamed onto its name, an open FAT32 file is gone: reads,
writes and new mappings answer `Stale`, its dirty pages are dropped, and a file made later
under that name is never touched by it. After a rename, its own or of a directory above
it, the open file and its mappings go on under the new name.

Rules of the path (`vfs.rs`, "The page cache seam"):

* **Writes inside the file dirty pages.** The bytes of a write that lie past the
  end of the file do not go through the cache: a cached object clamps to the size it
  was made with and never lengthens a file. The ones before the end do, so no page
  keeps old bytes. The file's dirty pages are then written
  back and the extension is a plain `write_at`, so it keeps the backend's
  ordered path (data and chain, then the directory entry in a later epoch). An
  append therefore holds no dirty page and gets no write-behind. The cache is
  told the new length by the next call and re-attaches the file at it, keeping
  every page except the one that held the old end. On a device the writers of a file take turns (including a write past its end,
  truncate, unlink and rename). An open descriptor rechecks its key once its
  turn comes.
* **A FAT32 file whose name goes.** FAT32 knows a file by its name only. A write
  never makes a file: after an unlink, or when another file is renamed onto the
  name, a write through a descriptor fails with `Stale`. After a rename the
  descriptors of the file and of files under a moved directory follow their
  new names. The volume's raw write turn protects shared data sectors.
* **A failed read is an error.** `read_at` answers fewer bytes than asked only
  at the end of the file; a sector, a chain or a server that fails is `Err`,
  whatever was copied before it. `FsPageBacking` checks a short page against the
  file's size and refuses one that ends early, so a page that did not load has no
  frame, is never dirty, and a fault on it is a fault. A `read` call that fails
  after some of its steps answers the bytes it delivered, and the call that starts
  at the bad place answers the error. Inside the kernel (page cache, exec, whole
  files) any failure is the error of the whole read.
* **Coherence.** Everything that reads or discards a file's bytes behind the
  cache settles it first: `fsync` and `sync` write back; unlink, truncate,
  rename, replace and `O_TRUNC` write back or drop; a content stamp of an image
  is only given for bytes that are on the backend. A stale object (a forget
  that was refused) is neither served, mapped nor written back until a later
  call has forgotten it, so nothing old reaches whatever has the name now.
* **Metadata stays in the block cache.** With a page cache installed the FAT32
  block cache stops retaining file data on fills; it holds the FAT, directory
  clusters, the boot sector and the journal. A page written back still passes
  through it as dirty lines of the current epoch, because the epochs are what
  order data before the chain and directory entry that name it.
* **Policy.** `vfs.rs` keeps per file and per Domain the dirty pages and when
  the oldest was dirtied. The `fs-wb` task writes a file back at
  `FS_WRITEBACK_MAX_AGE_MS`, or the oldest files until under
  `FS_WRITEBACK_WATERMARK_PCT` of the cache. A writer whose Domain is over its
  budget writes back its own files before its write returns. A file whose
  write-back fails stays tracked and is left aside for the rest of the pass;
  the failure is kept and is the verdict of the next `fsync` or `sync`, once.
  Pages dirtied through a writable mapping reach the backend at the file's
  `fsync`, at `sync`, at `munmap`, and at the owner's exit.
* **Accounting.** The cache is system memory charged to no Domain; it goes back
  to the allocator under memory pressure (first stage of the reclaim order in
  [memory.md](memory.md#reclaim-order)).

Source: `crates/fs/src/vfs.rs`, `crates/fs/src/pagecache.rs`,
`crates/fs/src/bcache.rs`, `crates/core/syscall/src/file_map.rs`,
`crates/core/mm/src/memobj.rs`, `kernel/src/boot/pagecache.rs`.

## azvol

`azvol` is the project's own volume format. The engine
(`crates/fs/src/azvol/`) uses only `core` and `alloc`, talks to the medium
through the block device trait (`BlockDev`, addressed in azvol blocks by the
`Blocks` helper), and holds no global state; the same source runs in
the kernel and in the host tools. `tools/image/mkazvol.py` is a second implementation
that builds plain (unsealed) images. `AzvolFs`
(`crates/fs/src/azvol/mount.rs`) is the adapter that mounts it into the VFS.

### Format

Blocks are 4096 bytes and all fields are little-endian.

| Blocks | Contents |
|--------|----------|
| 0 and 64 | Superblock copies A and B |
| 1..127 except 64 | Reserved (zero); `RESERVED_BLOCKS` = 128 |
| from 128 | Free-space bitmap (one bit per volume block, with a crc32c trailer), then the per-block checksum table |
| `data_start`.. | File data, directory blocks, tree nodes, the inode table's own data |

* **Superblock.** Magic `AZVOLUME`, version, block size, a crc32c over the
  block, incompat feature bits (a bit this implementation does not know is refused),
  the commit **generation**, volume size, uuid, label, free-inode list head,
  inode-table slot count, live-block count, the key slot (algorithm id, key id,
  wrapped key; all zero = unsealed), and the records of the inode table, the
  snapshot table and the dead list. A commit with generation `g` writes copy
  `g & 1`; mount takes the valid copy with the highest generation. Geometry is
  derived from the block count and the superblock repeats it; a superblock that
  disagrees is refused.
* **Checksums.** Every data-area block has a crc32c in the side table, indexed
  by block number. A read verifies it, and a mismatch is an error, never
  silently wrong data. A side table, not a trailer, so a data block keeps all
  4096 bytes (page-aligned, mappable).
* **Inodes.** 256 bytes each: size, times, the generation of the last change,
  kind, mode, extent root. The inode table is itself a file whose record is in
  the superblock. Slot 0 is reserved, inode 1 is the root directory.
* **Extents.** A file is a sorted list of `{file_blk, disk_blk, nblocks, flags,
  gen}`. Up to six sit in the inode record; more go to tree nodes (leaf nodes
  of 127 extents, index nodes of 127 `{key, child, child_gen}`, depth up to
  three above the leaves). A node names its own block, its owner inode and its
  generation, so a misdirected or stale node is refused. A directory is a file
  of name records (`dir.rs`), scanned linearly. Directory sizes are whole
  blocks. At extent-tree load, directories, inode tables (including snapshots),
  the snapshot table and the dead list must have contiguous file-block coverage
  through their size. Sparse regular files remain supported. Block counts in
  each extent list, each checked tree and the dead list are bounded by the data
  area; inconsistent metadata returns `Error::Corrupt`. `mkazvol.py verify`
  refuses the same images.

### Copy on write and the commit order

A committed block is never overwritten. A write to a block whose extent carries
an older generation allocates new blocks, writes them, and swaps the mapping; a
block carrying the open transaction's generation is named by no committed tree
and is overwritten in place. Everything between two commits is one
transaction, and `commit` makes it durable in this order:

1. Each changed inode's extent tree and record, then the inode table's own tree.
2. The checksum-table and bitmap blocks changed so far (the bitmap still lists
   every block the old tree names: a superset).
3. **Flush**, then the superblock into the copy slot that does not hold the
   newest generation, then **flush**.
4. Only now are the blocks the old tree gave up freed in the bitmap.

A cut at any point leaves either the old superblock or the new one valid, and
every block either names intact. A cut between 3 and 4 leaves blocks marked
used that nothing names; the next mount sees the bitmap's population count
differ from the superblock's `used_blocks` and rebuilds the map from the trees
(`MountReport::bitmap_rebuilt`). A failed commit poisons the handle
(`Error::Poisoned`); remount to continue. The ordering argument rests on
a flush request being a barrier (`Blocks::barrier`); the kernel's partition
device (`kernel/src/boot/azvol.rs`) maps every flush error, `Unsupported`
included, to a failed flush, so a device that cannot flush fails the commit.

### Change groups

`begin_group`, any number of `create`, `write`, `truncate` and `unlink`, then
`commit_group` makes a set of operations across any number of files durable
together or not at all, without the temporary-file-and-rename dance. `begin_group`
first commits earlier work so an abort returns to a durable state;
`abort_group` throws the group away without touching the device. While a group
is open plain `commit`, `check` and snapshot create/delete answer
`Error::GroupOpen`. One group at a time; reads inside the group see its own
writes.

### Snapshots

A snapshot is the old tree kept past the commit that would have let it go. The
snapshot table (a file with a record in the superblock) holds one 512-byte
record per retained generation, carrying the inode table's record as of that
generation. Every extent and node carries the generation `born` that wrote it
and stays in the live tree until a commit `died` drops it; a retained
generation `s` names the block exactly when `born <= s < died`. When the live
tree drops a committed run that a snapshot still names, it goes to the **dead
list** (a file of `{run, born, died}`) instead of the free list; deleting a
snapshot frees every dead run that no remaining snapshot names, by the same
commit protocol. API: `snapshot_create`, `snapshot_delete`, `snapshot_open`
(a read-only `SnapView`), `snapshots`. `Volume::check(scrub)` walks the live
tree, every retained tree and the two auxiliary files and reports problems
(`CheckReport`).

### AEAD at rest

`seal.rs` encrypts and authenticates every block of the data area with
ChaCha20-Poly1305. Superblocks, the bitmap and the per-block table are not
sealed; they hold geometry, allocation state and tags.

* **Table.** A sealed volume's per-block table holds one 24-byte entry per
  volume block: the 16-byte tag and the 8-byte write sequence number the block
  was sealed under. A block whose tag fails is `Error::Auth`, never returned.
* **Nonce** (12 bytes): the sequence number (8 bytes) then the block number (4
  bytes, so a sealed volume holds fewer than 2^32 blocks). The sequence number
  is `generation << 28 | counter`. The generation makes copy-on-write never
  reuse a nonce; the counter covers rewrites of the same block within one
  transaction. `Volume::mount_sealed` commits a new generation before it
  returns so a cut transaction's generation is never reused. Past 2^28 block
  writes in a transaction, or generation 2^36, a write fails with
  `Error::NonceExhausted` instead of repeating a nonce.
* **Associated data** is the block number and the volume uuid, so a sealed block
  moved elsewhere, or to another volume under the same key, fails its tag.
* **Keys.** The caller passes a 32-byte master key (`VolumeKey`, wiped on
  drop). The block key is derived from the master key and the volume uuid with HKDF-SHA256. The
  superblock's `key_id` is a second, independent derivation, compared first so a
  wrong key is `Error::WrongKey` before any data is touched. `wrapped_key` stays
  zero. In the kernel the master key of a sealed `[volume.NAME]` row is
  derived with HKDF from the device seed (`crates/fs/src/azvol/key.rs`), the seed being the one the
  `LinkKey` endpoint keeps in its reserved sector; it is never handed to ring 3.
* Entry points: `Volume::format_sealed`, `Volume::mount_sealed`.

### Verity

A read-only volume (the system image a package installer stages) can be served
over a SHA-256 hash tree kept after it on the same partition
(`crates/fs/src/azvol/verity.rs`). The volume format does not change: the
tree is a wrapper device, `VerityDev`, between the engine and the partition.

```text
  [0, N)     the volume
  N          header: AZVERITY, version 1, algorithm 1 (SHA-256), N, levels,
             SHA-256 of the top hash block, zero padding
  N+1 ..     level 0: one 32-byte hash per volume block, 128 to a hash block;
             level 1: one hash per level-0 hash block; ... up to one block
```

* **Covered:** every block of the volume, `[0, N)`, not only the data area: the
  superblocks, the free-space map and the checksum table too. A superblock that
  could be swapped would point the files at other, individually authentic
  blocks; covering the whole volume means no read the engine makes is
  unchecked and no range needs a rule.
* **The root** is the SHA-256 of the header block. It commits to `N`, the shape
  and the top, hence to every block. It is not stored on the volume: it is the
  topology row's `verity_root`, and `tools/image/mkazvol.py create --verity` prints it
  (`verity_root HEX`). `--size` stays the size of the volume; the image file is
  longer by the tree.
* **Open.** The superblock's block count is only a hint where the header is;
  the block there must hash to the root, and then `N` is the header's.
* **Read.** The blocks are read in one device call, hashed, and compared with
  their level-0 slot; that hash block is checked against its slot a level up,
  to the header's top. A verified hash block is kept (64 of them), so a repeat
  costs the data block's hash. On a mismatch the whole call fails, the buffer
  is zeroed, and one `Tamper` goes to `Env::tampered` (`kernel/src/boot/azvol.rs`
  prints a warning for the first and each doubling). The engine sees an I/O
  error, so the VFS read returns no bytes.
* **Mount.** A failure while the mount itself reads the volume refuses the row,
  whatever block it was: the engine would otherwise mount from the second
  superblock copy or rebuild a damaged free-space map and carry on.
* **Which image.** The root names one image; which root the device
  accepts is the signed topology's decision. A block no read touches (the
  reserved blocks, free space) is checked only when something reads it, or by
  `mkazvol.py verify --verity-root`, which recomputes the whole tree.

### Swap extents

A served row hands out its swap area as an object, never through a path:
`azvol_mount::swap_extents_open(row_name, sectors)` returns a `SwapExtents`
for the row the topology named, `sectors` rounded up to whole blocks, every
block allocated. `SwapExtents::runs` gives the blocks as device sectors,
ascending and joined where adjacent (more runs than the caller has room for
is `NoSpace`; a device that is not a plain window onto the medium is
`Unsupported`). `SwapExtents::release`, and dropping the object, frees the
blocks; the holder calls it once no write to them is in flight. The object is
not `Clone` and has no public field.

The engine holds the blocks in memory only (`Volume::swap_hold`). The
free-space map counts them as used, but the stored bitmap and the superblock's
`used_blocks` leave them out, so no commit records them: after a power cut the
next mount finds them free, with no orphan list to replay. No tree names them,
so nothing moves them by copy on write or checksums them, and `check` and the
scrub neither read them nor report them as leaked; a held block that a tree
names is a check problem. A discarded change group keeps them. While they are
held, a second hold answers `Busy` (`Error::SwapHeld`) and so does
`snapshot_create`, which takes no snapshot over blocks that raw writes
change. The engine has no defrag, balance or shrink. A read-only row and a
sealed one answer `Unsupported`: a raw block cannot carry its seal. The hold
keeps the reserve that lets a full volume still delete.

### Mounting into the VFS

Each `[volume.NAME]` row of the topology (`VolumeSpec`: `name`, `partition`, `mount`,
`read_only`, `aead`, `verity_root`) names a partition and a mount point.
`kernel/src/boot/azvol.rs` supplies the partition as a `BlockDev` (a `Part` over
`blkdev::Boot`, partition-relative) and the system around
the mount (`Env`: the clock, the calling task, whether a task is alive), then
calls `azvol_mount::mount_rows`. For each row, in order:

* A row with `aead = true` is mounted with `Volume::mount_sealed` and the
  row's key (see "Keys" above). A board with no device seed has no key: the
  row is refused (`Why::NoKey`), and so is a volume the key does not open
  (`Error::WrongKey`), each with a `Rule::DeviceAdmission` receipt (why 3,
  why 4); a sealed volume is never served as a plain one, and a sealed volume
  under a row without `aead` is refused (`Error::KeyRequired`). `aead`
  together with `verity_root` is refused (`Why::SealedAndHashed`).
* A row with `verity_root` set is opened through the hash tree it names
  (see "Verity" above) and served read-only, whatever its `read_only` says. A
  partition that does not open as the volume of that root is refused
  (`Why::Verity`), and so is a volume from which the mount itself reads a
  block that does not hash into the root (`Why::Tampered`).
* The partition must exist, and the probe (`probe_volume`) must find an azvol
  volume. A blank partition is never formatted by the mount.
* The engine mounts it (`Volume::mount`, refusing a bad superblock, a
  mismatched geometry, or checksum failures) and `vfs_mount_fs` serves it at
  the row's mount point. A failure leaves the other rows mounted.

`AzvolFs` implements `FileSystem` as a streaming backend; its file key is the
path beneath the mount point (no `.` or `..`, no empty component, at most
`PATH_KEY_LEN` (64) bytes). An open descriptor keeps the inode instead
(`FileSystem::handle_key`: inode number and `igen`, the slot's generation): it
follows its file across a rename, and once the file is unlinked, renamed over
or its slot holds another file, every read, write, truncate and stat of it
answers `FsErr::Stale` (`CapStale` to ring 3), never an end of file or another
file's bytes. Authority stays with the path the open was checked against. It is
not page-cached. The volume sits behind a `Claim`, not a lock, because its owner
waits on the device while holding it.

**Only `fsync` and `sync` commit.** Nothing commits on its own: no timer, no
size threshold. A writer that never calls `fsync` loses what it wrote at a power
cut. The transaction has an **owner**: the task whose change opened it. While it
is open every other task's change, `fsync` and `sync` answer `Busy`, so a
commit by someone who did not write the transaction can never make half of the
owner's multi-file change durable. If the owner exits without committing
(`Env::alive` says so; task ids are never reused), the next change or commit by
any task discards the transaction, which is what a power cut at that point
would have done. Reads see the open transaction's writes. `rename` is its own
atomic unit: it commits the caller's earlier changes, then moves the entry (the
same inode under the new name) inside one group and commits that. No snapshot or caller-opened change group is
reachable through `AzvolFs`.

Source: `crates/fs/src/azvol/mod.rs`, `crates/fs/src/azvol/layout.rs`,
`crates/fs/src/azvol/engine.rs`, `crates/fs/src/azvol/volume.rs`,
`crates/fs/src/azvol/group.rs`, `crates/fs/src/azvol/snap.rs`,
`crates/fs/src/azvol/seal.rs`, `crates/fs/src/azvol/check.rs`,
`crates/fs/src/azvol/mount.rs`, `crates/fs/src/azvol/dev.rs`,
`crates/fs/src/azvol/verity.rs`, `crates/fs/src/azvol/swap.rs`,
`crates/fs/src/probe.rs`, `kernel/src/boot/azvol.rs`, `crates/fs/src/azvol/key.rs`,
`crates/core/topology/src/types.rs`, `tools/image/mkazvol.py`.

## Directory capabilities and `Cap<Dir>` namespaces

A ring-3 task has no open-by-absolute-path call. Every open names a file
**relative to a directory the task holds a capability for**, and the join of the
two cannot leave that directory. (This is the property Linux calls
`RESOLVE_BENEATH`; here it is the only way to open, not an option.)

### The capability

A directory is a tree `Cap<File>` (`crates/core/caps/src/file_cap.rs`): the same
capability kind as an open file, with a resource number at or above
`TREE_RESOURCE_BASE` that indexes a table of interned absolute paths. A file
descriptor's resource (its number and the count of its opens, `objref::FILE`) is
always below that base, and the two ranges cannot meet (checked at compile time); every place that turns a `Cap<File>`
into a descriptor refuses a tree resource as the wrong kind of object.

* **The only minter is the topology.** A `cap_seed` entry of kind `"node"`
  whose target is the absolute path of the tree's root (a `node` target
  without a leading `/` is an image name to launch, not a tree). Targets are refused if
  relative, if they contain a `.` or `..` component, if longer than
  `TREE_PATH_MAX` bytes, or if they ask for more than read and/or write. A tree
  grant carries no `DUP`, so it cannot be handed on. At most `MAX_TREES` (16)
  distinct trees exist across all tasks.
* **The root directory.** The tree on `/` is always interned first
  (`ROOT_TREE_RESOURCE`), so ring 3 can find it by a constant. A task holds it
  only if its signed row grants the target `/`; it is the task's root
  `Cap<Dir>`. A task that holds no tree opens nothing, and the trees it holds
  bound everything it can open.
* **Rights.** `READ` on a directory is the right to look names up beneath it.
  Naming and writing are separate: an open that changes the tree
  (`OpenFlags::WRITE`, `CREATE` or `TRUNCATE`) needs a held tree
  with `WRITE` that covers the resulting path (`covering_tree`). A row
  that grants `/` read-only therefore reads anywhere and writes only under the
  write trees it also holds: the directories of one row complete each other. A
  directory that was minted (`NODE_SUBDIR`) or lent is judged by its own rights
  alone (`sole_judge`): no other tree of the holder widens it, so a program lent
  a directory read-only changes nothing through it, whatever its row grants.
  This is a rule of handles. A Linux image run by the in-kernel personality
  (`PERSONALITY_LINUX`) names files by absolute path, with no handle: there each
  tree of its row counts, and a directory lent to it is where it starts, no limit. The ops that change the tree (`NODE_MKDIRAT`,
  `NODE_UNLINKAT`, `NODE_RENAMEAT`, `NODE_TRUNCATEAT`) name an entry beneath a
  directory handle too, and check the held tree on the path the name joins to:
  create, remove and rename need the directory the entry is in to lie strictly
  under a held tree's root, so a grant on `/fat` cannot remove `/fat`; truncate
  is checked against the file, which may be the tree's root itself or lie under
  it. Stat, readdir and statfs (`NODE_STATAT`, `NODE_READDIR`, `NODE_STATFS`)
  need `READ` on the directory only. No op takes an absolute path. A mint asked
  through a directory of the row for a right it lacks takes it from another tree
  of the holder that covers the name, and hangs under that tree.

### The join

`azos_common::path::join_beneath(root, rel, out)`
(`crates/core/common/src/path.rs`) is the one join, shared by the filesystem,
which opens the result, and the syscall layer, which checks the authority the
result needs. Two layers that each joined a root and a name on their own would
be two definitions of "beneath".

* `root` is absolute; `.` and `..` components in it are refused.
* `rel` must be non-empty and relative: a leading `/` is refused, as is a NUL
  byte. `//` collapses and `.` is skipped.
* `..` pops the component before it and is refused when there is none, so `..`
  and `a/../..` escape and `a/../b` does not.
* The result is the root plus the normalised components, and must fit
  `MAX_PATH` (4096) bytes, or the join is `JoinError::TooLong`. Every escape and
  malformed input is `JoinError::Invalid`, without saying which.

The join is lexical, which is exact here: the native namespace has no symlinks
and no bind mounts a `..` could cross.

A volume served from ring 3 can hold symlinks, so for it the join is not enough.
The `Dir` operations that take a name (`openat`, `statat`, `readdir`, `statfs`)
carry a `floor`: how many leading components of the name are the directory the
caller holds. The syscall layer passes that directory's root to the filesystem
(`FileOps::open_at`, `stat_beneath`, `list`, `statfs_beneath`;
`vfs_stat_beneath`, `vfs_readdir_each`, `vfs_statfs_beneath`), and
`EndpointFs` sends it as the floor, so a link never resolves above the directory
the caller was granted. There is one resolution mode, for every floor including
the volume's root: the floor is the root of every symlink (`openat2`'s
RESOLVE_IN_ROOT). An absolute target starts again at the floor, a `..` at the
floor stays there, and a file of the same name above the floor is never reached;
a listing shows a link that names nothing at the floor as the link itself. A
request name that climbs lexically above its floor is malformed and refused.
`EXT4D.ELF` also refuses a symlink among the components that make that directory
itself (a grant made through a link is refused, not followed).

### The calls

| Layer | Item |
|-------|------|
| Invoke op | `NODE_OPENAT` (`sys_file_openat_typed`): `a0` is the directory capability, `a1` a NUL-terminated relative name, `a2` the flags. It checks `READ` on the directory, copies the name from user space, joins it to the directory's path, checks write authority over the result if the flags change the tree, opens that same path, and mints a `Cap<File>` naming the descriptor in the caller's own table. Errors: `Invalid` for a name that leaves the directory, `NameTooLong`, `CapKind` for a handle that is not a directory, `CapPerms` when no held tree with `WRITE` covers the result. |
| Seam | `FileOps::open_at(root, path, flags)`, `path` the joined one, in `crates/core/syscall/src/file_ops.rs` |
| VFS | `vfs_open_beneath(table, root, path, flags)` opens a joined path and refuses one that is not beneath `root` (`azos_common::path::is_beneath`). `vfs_open_at(table, root, rel, flags)` joins a short name of the kernel's own first. `vfs_open(table, path, flags)` opens from `ROOT_DIR`, for the kernel's own boot, recovery and spawn reads. |
| User library | `azos_libsys::fs::open_at(dir: CapRef<Dir>, rel, flags) -> Result<Cap<File>, FsError>` and `fs::root()` in `crates/core/libsys/src/fs.rs` |

The kernel's own files (boot files, the crash log, an image to spawn) are opened
from `ROOT_DIR`; ring 3 reaches the VFS only through `vfs_open_beneath` with its own
`Cap<Dir>`. Kernel code that writes on a task's behalf, such as the crash dump
for a faulting task, writes beneath that Domain's write tree
(`crates/fs/src/crash_log.rs`).

Source: `crates/core/caps/src/file_cap.rs`, `crates/core/common/src/path.rs`,
`crates/core/syscall/src/handlers.rs`, `crates/core/syscall/src/file_ops.rs`,
`crates/fs/src/vfs.rs`, `crates/core/libsys/src/lib.rs`,
`crates/core/abi/src/invoke.rs`, `crates/fs/src/crash_log.rs`,
`kernel/src/trap/crash.rs`.

## The file protocol

A file and a directory are one protocol, defined once in the IDL
(`crates/core/devif/src/fs.rs`): `Node` (read, write, fsync, seek) and `Dir`
(openat, statat, readdir, statfs, mkdirat, unlinkat, renameat, truncateat), at
API level 1. The kernel serves it itself as the `SYS_INVOKE` ops of a
`Cap<File>` and a `Cap<Dir>`: each method of the two interfaces names its op
number as the kernel's `NODE_*` constant (`#[op = ..]`), so the IDL table and
the kernel's dispatch are one table, which `tests/host/syscall-tests`
(`fs_protocol.rs`) checks in both directions. The socket ops of a `Node` and
the mapping of a file (`NODE_MMAP`) are outside it.

The two forms differ in where the bytes are. The kernel's form takes names and
buffers at addresses of the caller's memory; the endpoint form takes an
`Extent` (offset and length) in a region the server shares with its client,
because no address crosses an IDL call. The outcome codes of the protocol and
the errnos of the kernel's form are one mapping (`ERRNO_CODES`). A read moves
`min(len, READ_MAX)` bytes unless the file ends, and says so; a client refuses
a shorter answer that does not (`read_checked`, `SHORT_READ`).

A mount served by a ring-3 server is `azos_fs::endpoint::EndpointFs`, a
`FileSystem` that forwards each operation to the server in this protocol; its
first user is the read-only ext4 server ([ext4 served from ring 3](#ext4-served-from-ring-3)).

## ext4 served from ring 3

Kconfig `FS_EXT4_RING3` (on for the desktop and server presets) mounts an ext4
volume read-only. The image is untrusted data, so the kernel never parses it:

| Part | What it does | Where |
|------|--------------|-------|
| The parser | Superblock and group descriptors; inodes; files mapped by extents (depth at most 5) or the legacy block map (direct to triple indirect), holes and unwritten extents read as zeros; directories read linearly (an htree's index blocks hold no names); fast and slow symlinks, followed with a floor as their root (`Volume::resolve_at`; `Volume::resolve` is the volume's root as the floor): an absolute target starts again at the floor, `..` never climbs above it, at most 8 links; a symlink among the components that make the floor itself is `Error::Escape` (`Volume::resolve_plain`: a grant is refused, not followed, through a link); an inode's mode yields only its file type: owner, group and permission bits, set-id and sticky included, are foreign metadata the parser does not keep; 1, 2 and 4 KiB blocks, 128 to 1024-byte inodes; `64bit`; with `metadata_csum` the checksums of the superblock, every descriptor, every inode read, every extent block and every directory leaf. no_std, no alloc, no unsafe; every on-disk number is checked before it addresses anything and a damaged structure is a typed `Error::Corrupt` | `userspace/lib/ext4` |
| The server | `EXT4D.ELF`: serves `Dir` to the kernel's capability on `endpoint.ext4` alone (badge `DIR_BADGE`; the volume's root) and `Node` (each open file a right derived with a badge of its own, its slot and an open sequence that starts at the server's incarnation, checked on every call, and lent to the opener; 32 slots, the oldest revoked when they run out, a slot whose revoke failed never reused). One block entry is in flight at a time: a read that gives up (`FS_EXT4_RING3_REPLY_MS`) leaves the ring's data window to its entry, and the next read waits for that entry's completion, inside its own wait, before it queues anything. Every change is refused `READ_ONLY`. Reads its partition through the io_ring's block entries; caches metadata blocks (16 windows of 4 KiB), not file data | `userspace/services/ext4d` |
| The mount | `EndpointFs` behind the VFS: names go to the server and records and data come back in the region `MemObj fs.share`, which the kernel creates at boot and grants to the server's row alone; each answer is copied out before it is checked; a read shorter than asked that does not say the file ended is refused (`read_checked`) and reaches the client as an I/O error, never as the end of the file (`FileSystem::read_at_checked`), and the next read seeks again; a listed name that is empty, `.`, `..`, or holds `/` or NUL is refused here and in the parser; the opens the mount keeps are dropped when the server restarts (its endpoint's owner changes), and every capability an answer carries beyond the one an open lends is closed. The calls are made by the kernel task `ext4-call` with capabilities in its own table, so the client that reads the mount never holds one on the server; a client waits at most `FS_EXT4_RING3_REPLY_MS` | `crates/fs/src/endpoint.rs`, `kernel/src/boot/ext4.rs` |
| The rows | A `[volume.NAME]` row with `format = "ext4"` (it must say `read_only = true` and carries no `aead` or `verity_root`); the built-in topology declares `[volume.ext4]` at `FS_EXT4_RING3_PARTITION` (default 2) and `FS_EXT4_RING3_MOUNT` (default `/ext4`). `EXT4D.ELF`'s row holds `READ` on that partition (`block.part.<n - 1>`), `endpoint.ext4` (`READ`, and `WRITE` with `transfer` to lend) and `fs.share`, nothing else; its seccomp profile lists the block ring, the calls and the region | `crates/core/topology/src/builder.rs`, `crates/core/caps/src/seccomp.rs` |

What is refused at mount, with the reason the server prints (`[EXT4D] refused:`):
the incompatible features it does not read (`inline_data`, `encrypt`,
`casefold`, `meta_bg`, `mmp`, `dirdata`, `compression`, a journal device, any
unknown bit), `bigalloc`, blocks over 4 KiB, a journal that needs recovery (it
is not replayed), a checksum type other than crc32c, a superblock or
descriptor whose checksum does not match, and a geometry that does not add
up. `has_journal` on a clean volume is read as it stands. One ext4 row is
served per boot (one region, one endpoint).

Limits: one operation in flight per mount; the mount
is not page-cached (a backing read cannot fail through `read_at`, so a page
filled from a refused read would hold zeros), so every read crosses to the
server, which keeps only metadata; the server reads 2 KiB per block entry (the
ring's data window); a path through the VFS is at most 72 bytes beneath the
mount (`INODE_KEY_LEN`); a listed entry's size is a `u32`. There is no supply-pages
pager (the server's cached pages are the cache's, no second copy) and no write
path (the volume is read-only here), and a volume with a journal is refused
for writing.

Tests: `tests/host/ext4-tests` (eleven mke2fs-made images, feature sets and
1, 2 and 4 KiB blocks, read against the fixture tree; refusals; byte flips and mangled
directory entries over four images; the server's protocol through the
generated clients), `tests/host/fs-tests` (`endpoint_fs`: the mount behind the
real VFS), `tests/host/topology-tests` (the row, its authority, the format
field). The QEMU rows (`ext4: a ring-3 volume through the VFS`, and its
canary, a server that answers short reads) boot `tools/image/make_ext4_fixture.py`'s
volume on partition 2.

## ext4 and the Linux module set

The ext4 module set is the unmodified Linux `fs/ext4` code, built as
relocatable modules that the module loader lays out and relocates, for a
journaled read-write ext4. No Kconfig symbol selects them, and
nothing loads the modules: the imports listed below are not there. A read-only
ext4 volume is served natively ([ext4 served from ring 3](#ext4-served-from-ring-3)).

The tree contains:

| Item | Where |
|------|-------|
| The build of the unmodified `fs/ext4`, `fs/jbd2`, `fs/mbcache.c` and `lib/crc/crc16.c` of the pinned Linux tag, for both ISAs, into `<isa>/fs/{crc16,mbcache,jbd2,ext4}.ko`, in load order | `make lx-kbuild`, `tools/build/lx_kbuild/run.sh` (`fs_modules`), pinned by the `third_party/linux` gitlink |
| The relocatable-module loader: parses an `ET_REL` object, lays out text and data regions, resolves symbols through a caller-supplied table and applies relocations | `crates/core/relobj/src/lib.rs` (the `.ko` rules in `crates/drivers/lx/loader/src/lib.rs`) |
| The kernel half of loading: a module's file bytes are checked against a digest table built into the kernel image before they run, and text is flipped to read-execute after loading | invoke ops `DOMAIN_MODULE_VERIFY` and `DOMAIN_MODULE_MAP_X` (`crates/core/abi/src/invoke.rs`) |
| The base of the compatibility layer a ring-3 server would run modules on (memory, locks, timers, workqueues, RCU, printk, device model, reference counts, exported-symbol table) | `crates/drivers/lx/emul` |
| The list of imports of the ext4 module set that neither the host ABI (`crates/drivers/lx/HOST_ABI`) nor an earlier module exports | `crates/drivers/lx/FS_EXT4_UNRESOLVED` (the Linux VFS, page cache, buffer heads, bio, wait queues and per-CPU data are among the symbols listed) |

Linux filesystems use the native `BlockDev` rather than a Linux block
driver (`config/axes/Kconfig.personality`).

Three details of the native side are shaped by ext4: `bcache.rs` accepts block
sizes from 512 B to 4 KiB, `NAME_MAX` in `vfs.rs` is 255 (ext4's name limit),
and `FileSystem::readdir` takes a cookie rather than an index because a hashed
directory cannot be addressed by position. An image that contains a Linux
module is GPL-2.0-only as a whole (`config/axes/Kconfig.personality`).

Source: `config/axes/Kconfig.personality`, `tools/build/lx_kbuild/run.sh`, `crates/drivers/lx/loader/src/lib.rs`,
`crates/drivers/lx/FS_EXT4_UNRESOLVED`, `.gitmodules`, `crates/drivers/lx/emul/src/lib.rs`,
`crates/fs/src/bcache.rs`, `crates/fs/src/vfs.rs`.
