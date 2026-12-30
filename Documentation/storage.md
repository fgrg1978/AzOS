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
(`IsDir`), as on FAT32; the shell's `rm` falls back to `rmdir`, and
the Linux personality lists a directory through `readdir` and never opens it.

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
bytes on every disk: the unit of an address or a count never follows the medium.
The disk's logical block is `HwCaps::block_shift` (`blkdev::block_shift()`), 512
bytes to 4 KiB, and the NVMe and AHCI drivers turn whole blocks into the disk's
own addresses. A partition table counts in logical blocks, so its parser takes
the shift and answers in sectors. A run that cuts a block goes through a bounce
buffer (see "Disks of larger logical blocks"). A partition is a
stacked device (`Part`: an offset and a bound, every request shifted and refused
when it leaves the window). The consumers speak the same type: the FAT32 block
cache (`bcache`), azvol (a thin block-unit helper, `Blocks`) and the SCSI
target. `blkdev::Boot` is the boot disk behind this module's checks (real-time
rule, observers, fault injection); the free functions
below are its synchronous helpers.

| Backend | Where | Notes |
|---------|-------|-------|
| `Queued` | `blkdev::Queued`, over `crates/drivers/block/src/queue.rs` | Default backend: the device bound to the block request layer. Every method is a request for the caller's Domain that waits for its outcome. |
| virtio-blk | `crates/drivers/virtio/src/virtio/blk.rs` | A hardware queue (`HwQueue`, `crates/drivers/api/src/block.rs`) the layer is bound to when no NVMe controller or AHCI disk was attached. The device is a virtio-mmio one or, with `DRV_PCI`, the modern PCI function `1af4:1042`, which is tried first. |
| NVMe | `crates/drivers/block/src/nvme.rs` | Cargo feature `nvme` (Kconfig `DRV_NVME`), a hardware queue too; bound first when a controller was attached before `blkdev::init`. One disk is bound: a controller that finds another disk bound (AHCI, or an NVMe controller up first) is refused (`AlreadyBound`) and left stopped, and the bound disk stays. |
| AHCI | `crates/drivers/block/src/ahci.rs` | Cargo feature `ahci` (Kconfig `DRV_AHCI`), a hardware queue too: a SATA disk behind an AHCI 1.3 host (PCI class 01:06:01). Bound when no NVMe controller was attached first. READ/WRITE FPDMA QUEUED when the disk and the HBA have NCQ (READ/WRITE DMA EXT one at a time otherwise), through a PRDT over `AHCI_XFER_KB` of staging per slot; FUA where IDENTIFY word 84 has it, TRIM by DATA SET MANAGEMENT where word 169 has it; FLUSH CACHE EXT, or FLUSH CACHE on a disk with only the 28-bit command (a disk with a write cache and neither fails the flush, one without a cache answers `Unsupported`, an aborted flush is an I/O error). The HBA reaches only pages mapped through its function's DMA domain and is told their bus addresses; the domain is enabled before the port's FIS receiver starts. A disk put into the port of one that was pulled, or answering after a link reset, is identified before it gets a command: the same one goes on, another one ends the driver's use of the port. Completes by MSI, polled without a route. |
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
it. A failed request keeps the name of its failure: `Medium` (an unrecovered
read or a write fault: NVMe status type 2h, the ATA error register's UNC bit),
`DataCheck` (NVMe end-to-end protection), `Timeout` (out of the driver's
budget), `Deadline` (its own deadline passed first: never started), `NoDevice`
(nothing bound, or a device latched dead) and `Io` for the rest, a command a
reset abandoned included. Requests merged into one command share its result, so
`Medium` names the command, not one sector. `tests/host/fs-tests/src/block_order.rs` checks both per request against a
device with a volatile cache.

A USB mass-storage disk (Kconfig `USB_STORAGE`, `crates/drivers/usb-msc/src/usb_msc.rs`)
is a hardware queue of the request layer too, but never a `blkdev` backend: it
keeps a request queue of its own, so a stick that comes and goes cannot take the
boot disk's place, and the kernel only reads its sector 0 when it becomes ready
(`kernel/src/boot/usb.rs`). One command at a time (Bulk-Only Transport has no
tags), `fua` false, no discard; a flush is SYNCHRONIZE CACHE(10), and a device
that answers it INVALID COMMAND OPERATION CODE reports the flush `Unsupported`.
The class driver is in [drivers.md](drivers.md).

### The boot partition

The kernel boots from the partition its loader read it from, when the loader
says which one that is. The name is the partition's own GPT GUID:

| Boot path | What it hands over |
|-----------|--------------------|
| Own EFI application (the three ISAs) | Nothing to configure: the application asks the firmware for its device path and passes the GUID of the hard-drive node and the PCI steps to the disk's controller, with the port of a SATA disk (`Extras::boot` on x86_64, `/chosen/azos,boot-disk` of the device tree on aarch64 and riscv64, where the steps are left out unless the firmware has exactly one PCI root bridge). The property is always there, empty when the application came from no disk; one that cannot be read counts as a disk with no GUID. A kernel that runs on the device tree of its image (`DTB_FROM_IMAGE`) still takes this property from the firmware's. A device read in blocks whose path cannot be followed is named with no GUID and no steps. A partition of an MBR disk, or a disk with no table, is named as one with no GUID, and a path through a USB device says so. |
| Limine (x86_64) | Nothing to configure: `gpt_part_uuid` and `gpt_disk_uuid` of the kernel's file, from the executable-file request. A file with no GUID that did not come over TFTP is on an MBR disk or one with no table. |
| OpenSBI and U-Boot, with a device tree | `azos.part=<GUID>` in `/chosen/bootargs`, and `azos.disk=<GUID>`, the disk's own. `tools/image/boot.cmd` sets them with `part uuid` and `gpt guid`. For an MBR card the first is `<disk signature>-<number>`, and for a card with no table it is empty: both name a partition with no GUID. |
| Raspberry Pi firmware, with a device tree | Nothing by itself. `make rpi5` builds `kernel8.img` and writes no card, so the `rpi5` configuration does not name its boot partition. Whoever lays out a GPT card adds `azos.part=<GUID>` to its `cmdline.txt`; the firmware copies the line to `/chosen/bootargs`. |
| A direct kernel boot (QEMU `-kernel`), a network boot | Nothing; a card that iPXE gives a block interface is not a disk. The EFI application knows the RAM disk that a boot over HTTP makes; Limine does not say that it read one, so there the image counts as a disk with no GUID, or with its own when the image has a GPT. |

It is a boot contract between a loader and the kernel, not part of the ABI. A
firmware's own GUID (`ArchEntry::boot_partition`, or `/chosen/azos,boot-disk`) needs
no command line, and the last `azos.part=` wins there. When both name one, they have
to agree (below).

* **A partition is named.** Each storage controller is brought up and its table
  read; one whose disk does not hold the partition is stopped, its pages are
  given back, and the next is tried (`crates/drivers/block/src/boot_part.rs`).
  virtio-blk comes last, as always. `/fat` is that partition and no other, so the
  files the system reads there have to be on the partition the kernel was loaded
  from. When no disk has it, or its table cannot be read, there is no boot disk:
  nothing is mounted in its place, and neither the seed nor any record is read
  from another disk.
* **Two disks have it.** A copied disk carries the same GUIDs. The search goes on
  after the first match, and two of them leave no boot disk, unless the loader
  said which disk is its own: by the controller (the EFI path), and then no other
  is asked, or by the disk's GUID, which has to match too. A whole copy has that
  one as well, so only the controller tells it apart. Every disk of a SATA HBA is
  asked, or only the port the EFI path names. At most `NVME_CONTROLLERS` NVMe
  controllers and one AHCI controller are brought up; when another could not be
  asked, the record says so, and a build that enforces a verified boot
  (`SECURE_BOOT_ENFORCED`) has no boot disk then.
* **None is named**, or the one named has no GUID. The first disk found is the boot
  disk and `/fat` its first FAT32 partition, or the bare medium. With a partition named
  and no disk at all, the start records it as refused.
* **The firmware and `azos.part=` name different partitions**, one with no GUID included.
  Neither is chosen by name: the first disk is searched as above. The console says both
  names, the record has the firmware's, and the start is latched, because the stop may be
  kept on the partition that was not read. A TPM that vouches for the stop state that was
  read rules that out ([effects.md](effects.md)).
* **The loader is on a USB stick.** USB disks are not asked for the boot partition, so a
  stick cannot be the system disk: with a GPT the stick's partition is on no disk, and with
  an MBR or no table the first other disk is taken, if there is one.

A start that ends with no volume keeps the actuators stopped, unless there is no disk and
none was named, and says why and what to do on the console and on the screen
([effects.md](effects.md)).

Either way a `boot-chain` record (stage 9) says which it was. The signed topology
is read from `/fat`, so it cannot choose it; it can check it: with
`[storage] root = "gpt:<GUID>"`, files read from any other volume are refused as
any other refused set is. A GUID selects a disk and authenticates nothing. Two
entries of one table with the same GUID name neither.

An x86_64 configuration with `X86_BOOT_EFI` (the `+efi` cells) boots from one GPT
disk, `x86-efi-disk.img`: its EFI system partition holds `EFI/BOOT/BOOTX64.EFI`
next to the system's files, and the records partition follows it.
`tools/image/make_parted_disk.py` draws the GUIDs from the image's content, so
two images do not share them. Two disks written from one image do, and are the
case above: `--id TEXT` gives each its own.

### `blkdev` entry points

| Function | Behaviour |
|----------|-----------|
| `read`, `write` | Run the real-time check, then the device. `read` first calls the read observer, so a write-back cache owner flushes dirty sectors in the range before the read. `read_would_wait` asks the observer's probe whether that flush has anything to write, for a caller that must not wait for the device (the io_ring submit). `write` calls the write observer afterwards, whether or not the write succeeded (a failed multi-sector write may have landed in part). |
| `read_quiet`, `write_quiet` | The same without the observers. For the cache owner itself, and for the swap area. |
| `read_raw`, `write_raw` | Straight to the backend, with its typed `BlockError`: no fault injection, no real-time check, no observers. For the ring-3 block entry, which calls `note_external_read` / `note_external_write` itself. |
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
  driver-owned static storage; a slot is a tag of the request layer. Every queue is
  asked for room for all of them, three descriptors each (`blk_proto::queue_entries`),
  and a device that grants fewer entries gets as many commands as fit. Indirect
  descriptors are not used: a command is never more than three, so they would save
  ring entries that are not short. The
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
* **An idle disk sleeps** where the build spends a battery. `NVME_SLEEP_CEILING_US`
  gives an NVMe controller with `APSTA` its power transition table: only states whose
  entry and exit, as the controller reports them, last that long at most, entered after
  50 times as long with no command. `AHCI_LINK_SLEEP` lets the HBA put the SATA link in
  Partial, which ends within 10 us. Neither is on by default where the machine has
  hard deadlines, and neither comes back after a reset: a device that stopped answering
  may have done so asleep.
* **Which request the disk takes first** (`BLK_DEVICE_PRIORITY`, with
  `BLK_IOSCHED_RT_DEADLINE`). The layer claims the slot of a request of the
  real-time class with `HwQueue::claim_urgent`. A driver whose disk can be told keeps
  slots for those and tells it: NVMe the slots of its last queue, created with the
  urgent priority where `CAP.AMS` has weighted arbitration and there is another queue;
  AHCI one slot, and the high priority in the command, where IDENTIFY word 76 bit 12
  allows it. On any other disk the order ends at the device, which serves what it holds
  as it likes. Command duration limits are not used: a disk may end a command past its
  limit as done and without data, which only its sense data tells apart.
* **AHCI** uses as many slots as the smallest of the disk's NCQ depth, the
  HBA's slots and `AHCI_NCQ_DEPTH` (one without NCQ on either side); a flush
  or a TRIM is not queued and waits for the queue to drain. `claim` answers
  `Busy` while every slot is held and the layer keeps the rest queued. Each
  slot owns one physically contiguous run of `AHCI_XFER_KB` of staging,
  mapped once in the DMA domain and named page by page by the command
  table's PRDT. A fatal
  port error fails the command and restarts the port; a command past its
  budget resets the HBA and brings the port up again (the same disk, by
  IDENTIFY) as often as commands complete in between; one that fails latches the driver dead.
* **NVMe** creates an I/O queue pair per CPU, up to `NVME_QUEUES`, the
  command slots (`NVME_INFLIGHT`), the pairs the controller grants and the
  MSI-X vectors the machine can route (one for the admin queue, one per
  pair). Slot `t` is on queue `t mod queues` and a CPU is given the slots of
  its own queue first, as virtio-blk does, so two CPUs do not share a
  submission queue while a slot of their own is free; each queue has its own
  lock, held for bookkeeping only (a submit, a reap), tail and completion
  cursor. `NVME_INFLIGHT` commands are in flight at once, each owning a slot
  of `NVME_SLOT_KB` in one run plus a PRP list, and the slot is the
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
  (`dma_pages::alloc_mapped`). Every storage, USB and virtio driver takes its
  pages from one source, `azos_mm::dma_pages::DmaPages`: it counts kernel
  frames (16 or 64 KiB under those aarch64 granules) and frees a run in one
  call. The function is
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

### Disks of larger logical blocks

A device request is whole logical blocks; `ReqQueue::submit` refuses any other.
`read`, `write` and `discard` take any run of sectors and cut it at the blocks
(`crates/drivers/block/src/sub_block.rs`). The copy of a cut block is wiped
afterwards, since the sectors beside the caller's may be a record of the kernel:

* A read of part of a block reads the block and copies the part.
* A write of part of a block reads the block, changes it and writes it as one
  command of one block. The disk writes a logical block whole or not at all
  across a power cut only as far as it promises that for any write, so the
  neighbours are exposed to nothing more. Every read is done before the first
  write: a block that cannot be read fails the write and the medium is as it was.
* Every write on such a disk claims its blocks first and holds them until it
  ends, so a small write cannot put back sectors another write has just changed.
  Only writes of the same blocks wait for each other. This is the one wait for
  the device with something held: it is a claim of sector numbers, not a lock.
* `PREFLUSH` flushes once, ahead of the first piece; `FUA` goes on every piece.
  The write ledger counts the bytes the disk was given, the whole blocks.
* A discard keeps the blocks a range only cuts.

A queued raw transfer (`submit_raw`) of such a disk is a read of whole blocks;
the rest takes `read_raw` or `write_raw`. The reserved tail's eight sectors are
one block of a 4 KiB disk: each record write rewrites the others with it.
virtio-blk takes its logical block from `blk_size` (`proto::F_BLK_SIZE`), and
a device that names one outside 512 bytes to 4 KiB is not driven. A USB disk's is
the one READ CAPACITY gives, with the same limits.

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

As many tasks start commands at once as the device has queues (`HwQueue::queues`:
NVMe's and virtio-blk's queue pairs, one for the others), each on its CPU's queue. The
order above is the device's and not a CPU's: whoever starts a command takes the first
request of all the harts' queues, so an urgent one does not wait for its own CPU. A
second task on the same queue leaves its requests to the one that is starting.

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
first and the record's lines go out with it. A pass takes the class for its first
`BLK_RT_WRITEBACK_KB` KiB only (default 512, 128 embedded), whoever runs it, the log
flusher included (`fat32_request_serves_record`): the data it writes past that is
ordinary, and the flush that closes the pass has the class again (with `BLK_FUA`
the last run is that flush, and counts as data). So a program
that dirties the whole cache does not put it ahead of every other request each
time a record waits. Such a request never sleeps for a
free slot behind bulk traffic, is started before every other, and is not
merged with ordinary ones; the same task's next request is ordinary once the
record is durable. Hardware command slots are not reserved, so it waits for at
most the earliest command in flight. A real-time task is not let in by this:
`blkdev` runs the real-time check before a request exists and refuses the
task with `BlockError::Refused`, in every build; a real-time task's record
still reaches the medium through the ring and the log flusher.

### A device that stops answering

A started command is timed by its device driver, not by the request layer: NVMe,
AHCI and virtio-blk give each command a budget. NVMe and AHCI take it from Kconfig
(`BLK_CMD_BUDGET_MS`, `BLK_FLUSH_BUDGET_MS`), short on a hard real-time system
and 30 s and 60 s on a general one; virtio-blk's is 500 ms, 2 s for a flush. A late
NVMe command is first aborted (Abort, admin opcode 08h) and gets at most one
second more to end; an Abort does not end the command by itself, only its own
completion does, and the slot stays its own until then. A command id carries the
slot and a count, so a late answer is not taken for the slot's next command. When
that does not help, and at once on the other two, the driver follows one policy
(`azos_drv_api::recovery`): it
stops the controller, confirms the stop (virtio status reads 0, `CSTS.RDY`
drops, `GHC.HR` clears), programs it again over the same memory and carries on,
each time (`Latch::ResetsInRow`). After `BLK_LATCH_RESETS_IN_ROW` resets with no
command completed since the first of them, the timeout that follows latches the
driver dead until reboot: a disk that answers only its resets does not cost every
caller a whole budget. One completed command sets the count back. A stop that is
not confirmed, or a controller that will not program again (other features,
another size), latches it at once. With Kconfig `BLK_LATCH_RESETS_SPENT` a disk has
`DEVICE_TIMEOUT_RESETS` resets in any `DEVICE_TIMEOUT_WINDOW_S` instead, as a network or USB host
controller does, and the timeout after them latches it. The command that timed out is reported
`HwStatus::Timeout`; the others a reset abandoned `HwStatus::Reset`
(a write may or may not be on the medium); the others a dead device held `Io`. While the
controller is reset, `claim` answers `Busy`, never `Dead` (the layer takes a
device offline for good on the first `Dead`). Each reset and each latch the
policy decides is a `Rule::BlockTimeout` record from the driver
(`drv_supervisor::device_timeout_sink`): `action` 2 reset and back in service,
5 latched with its resets spent, 6 the reset did not bring it back. The layer
fails the request (`Outcome::Timeout`: the caller gets an error, nothing hangs) and
reports it through the sink the kernel registers
(`queue::set_timeout_sink`, `drv_supervisor::block_timeout_sink`) as a
`Rule::BlockTimeout` decision record: `sector`, `waited_ms` (the time in the
device) and `action` 3 (request failed). The first `Claim::Dead` is reported
once more, `action` 4 (device offline); every later request ends `NoDevice` at
once.

A failure the device says may pass is tried again by the request layer, not by
the driver: an NVMe status without Do Not Retry (`HwDone::again`), and `Reset`,
after which the device has confirmed that it holds the command no more. A flush
cut by a reset is the exception and fails: nothing says the volatile cache
outlived the reset, and a second flush would answer for writes it lost. That is
the contract of every failed flush (`REQ_FLUSH`): it makes no write durable, and
a later flush does not answer for the writes before it, so the caller writes them
again and then flushes. AHCI ends
a command so on an interface CRC error too, and resets the link first. The
members of the failed command go back on the queue, their buffers still lent, and
each is then started alone, so a bad sector fails only the request that names it.
A request is started again at most `BLK_RETRIES` times, before its own deadline
and within the budgets of that many commands; then it ends with the last
failure's name. A timeout is never retried.

A request's own `deadline_ns` is a start-by time: it ends a request that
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
stall credit, is failed when a command outlives it twice, and its device is
reset and enumerated again as a new disk.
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

**A disk whose interrupts do not come says so.** Such a disk answers right, but
each wait runs to its timer. When at least 16 waits in a row, over at least 4
seconds, end with work already done and no interrupt taken, the driver prints
one `WARNING` line, once per disk (`azos_drv_api::block::IrqWatch`). NVMe, AHCI,
virtio-blk and both SD drivers do it. A slow command does not count. An
interrupt that comes after all, held back by another handler or by a host that
did not run the CPU, is late and not lost: it ends the row, and the waits that
ended before it are only counted (`IrqWatch::late`, the `interrupts late` of the
boot's `by interrupt` line).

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

A partition of type `0x82` (MBR) or the Linux swap type GUID (GPT) may be a
swap area, and is one only when a `[swap.NAME]` row of the topology names it by its
GUID (Kconfig `MM_SWAP_BACKEND_PARTITION`), on whichever disk it is.
`registry::claim_swap` takes it for the kernel before the first task; from then on no
capability and no volume row can name it. A partition of another type is refused:
what is on it would be lost. Without a row there is no swap.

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

**Several disks.** The boot disk is the one the loader booted from, or the first
found. Every other disk a driver brings up is a data disk (Kconfig
`BLK_DATA_DISKS`, `crates/drivers/block/src/data_disks.rs`): it has a request
queue of its own, so one that stops answering holds up nobody else. A USB disk is
one too, and so is a stick with a GPT: `/usb` is then the first FAT32 partition of it
that no signed row uses, through the same queue, and the others stay reachable. A disk and its
partitions are known by their GPT GUIDs, never by the order they were found in
(`crates/drivers/block/src/registry.rs`); a disk with no GPT is not driven, since
nothing on it has a name (an installer's blank disk is the exception, below). A disk written from another carries its GUIDs. The
boot disk's partitions keep their names beside such a copy, for a volume or swap row and for a
capability alike, so each machine made from one image uses its own disk. Two partitions
with one GUID on other disks, or two of the boot disk, name neither: no new
capability to it is minted, and one that is out keeps the partition it was minted
for. A disk that is unbound or latched dead is gone: its names go, every
capability to them ends (the device generation of the badge moves on,
`azos_common::devgen`), and what waits in its queue ends `NoDevice`. The same disk
back needs a new grant. NVMe drives up to `NVME_CONTROLLERS` controllers, the first
namespace of each; AHCI and virtio-blk drive one disk each. On aarch64 only the
first NVMe controller has interrupts, the others are polled.

Ring 3 reaches raw sectors only through the `Block` interface the kernel hosts
(`crates/core/devhost/src/block_host.rs`), one endpoint for each partition a row of
the signed topology grants: `block.gpt.<GUID>` is the partition with that GUID, on
whichever disk it is, and its badge is a digest of the GUID
(`azos_devif::block::badge_of_guid`), which is what its holder looks it up by.
A partition has no other name: its number in a table is not one, so nothing on a disk
with an MBR can be granted. The one grant that names no partition is
`block.install_target`, below. `READ` reads and `WRITE` writes; sector numbers are
relative to the partition, so a sector outside it cannot be spelled, and a run
past its end or one that overflows is refused and recorded. The data moves
through the io_ring ops `OP_BLOCK_READ` and `OP_BLOCK_WRITE` (with Kconfig
`IORING_ASYNC`, queued requests of the layer, see [ipc.md](ipc.md)); a write
completes `CQE_F_QUEUED`, done by the device with no flush behind it, and is
durable only after a later flush (an `OP_FSYNC` on the mounted volume). A failed
run completes with the status of its failure (`block_host::status_of`): `Io`,
`Medium`, `DataCheck`, `TimedOut`, `Deadline`, `NoDevice` or `Unsupported`; a
failed read leaves the ring window as it was. No
capability names a whole medium.

**A blank disk for an installer (Kconfig `BLK_INSTALL_TARGET`, off by default).** A disk
with nothing on it has no GUID for a signed row to name. It is known by its
controller's path and by its serial number or WWN (`azos_drv_api::block::DiskName`:
NVMe `SN`, `NGUID` or `EUI64`, ATA IDENTIFY words 10 to 19 or 108 to 111, virtio-blk
`T_GET_ID`), which nobody knows when the topology is signed. The program is not told the path: it gets a number
for the disk (`BlankDisk::name`), the serial number or WWN and the size, whoever serves the
disk. So the row is granted a
right to ask, `block.install_target`, only to `INSTALL.ELF` (the neverallow rule `install-target-installer-only`), and a
person at the machine gives the word
(`crates/drivers/block/src/install.rs`, `kernel/src/boot/install_target.rs`):

1. `Block::blank` lists the disks whose first MiB and last 34 blocks hold only zeros
   and that say which disk they are, `Block::used` those with anything there. The boot
   disk is never one: it has no place among the data disks. A read-only virtio-blk disk
   is not one either. What becomes of a used disk is the choice `BLK_INSTALL_USED`: refused
   until `Block::erase` has asked the person, with a question of its own, whether all
   its data may be erased (the default); erased and opened on one yes, which the
   question says (`Block::ask` takes a used disk then); or neither, for a build that
   installs on empty disks only (the default of the levels Separation and
   Confidential). A yes that nobody has acted on ends with its question's time
   (`BLK_INSTALL_ASK_S`), to open as to erase, and the disk's name and size are looked at again before each write:
   another stick put in the same USB device is not erased, it is asked about. To erase, the kernel ends
   every capability to its partitions, has the disk erase itself (below), and writes zeros
   over both ends. The task that
   asked does it, inside its next `Block::asked`, and not the one that hears the answer:
   that one may serve the disk. One with a volume or the swap of the kernel on it is not
   erased, and none comes to be on it meanwhile.
2. `Block::ask` takes the disk's number, a digest of its name under a key drawn at each boot: the order of the list says
   nothing, and nobody can prepare a disk that has the number of another. Without an entropy seed there is no key, and
   the lists answer `NOT_READY`. The kernel, not the program, draws the disk's path, its serial number, its
   size and a six-digit code on the trusted plane of the screen, or on the board's
   UART when no plane can show it. The heading has the eight hexadecimal digits (`DiskTag`) the
   installer's list calls the disk by: two disks with one serial number differ in them.
3. The disk opens when that code is typed with Ctrl and Alt held on an accepted
   keyboard, within `BLK_INSTALL_ASK_S`. Those digits reach no program. The code typed
   without them has reached one, and the answer is no. It opens one disk, not a place, inside the
   next `Block::asked` of the task that asked: its name, its size and that it is still blank are
   looked at again there, and its name and size at each request afterwards. A card changed in a USB
   reader and a stick put in for another are other disks, though both say one serial number: no
   request reaches them. The same disk pulled and put back closes too (USB, and SATA by its Port Connect Change), and
   on SATA a write that still waits, or that a reset cut, is not started on what came. After a
   controller reset an NVMe disk has to say the same serial number, identifiers and format, or it is given up. Another disk put
   there meanwhile, or one written since, stays closed: the answer is `ASKED_NOT_DONE`, the console says so and
   a `Changed` record keeps it. When the task that asked ends, the
   question comes off the screen and the disk is closed. After a no the kernel puts no
   question for a minute, twice as long after each further one.
4. The badge then reaches every sector of that disk through the io_ring. Before, it
   reaches none, and the refusal is recorded.
5. `Block::installed` makes the writes durable, reads the new table, names its
   partitions and closes the disk. With no table there yet it answers `NO_RESOURCE`, the
   writes are durable all the same and the disk stays open: that is how an installer
   waits for them before it writes the table. A table that gives a partition a GUID another named
   partition has is refused: it could not be granted afterwards. From there on each is reached by a grant of its GUID.
   An installer writes the tables last: until then the disk still counts as blank, so an
   installation cut short can start again.

**A used disk erases itself where it can** (Kconfig `BLK_ERASE_DEVICE`,
`crates/drivers/block/src/own_erase.rs`). Zeros over both ends leave what the files held
until it is written over, and no write reaches the blocks a flash disk moved elsewhere.
Which command a disk has is read from it: NVMe Sanitize (block erase, else crypto
erase), else Format NVM with user data erase; SATA SANITIZE DEVICE (block erase, else
crypto scramble). None is sent that would reach more than the disk the person saw: a
Sanitize only when the namespace is the only one of its NVM subsystem, attached or not,
and a Format only when it is one of that namespace alone. An overwrite, and the SATA
security erase, which needs a password on the disk, are not used.

* **It is not believed.** Sectors that held something are read before, at the start of
  the disk and all over it. If one of them reads the same afterwards, or does not read,
  the erase counts for nothing.
* **What then.** The zeros go over both ends in every case, and the disk is blank only
  when they read back. A disk with no such command, one whose command failed or was not
  proven, and one that did erase all of itself are three different lines on the console,
  three records (`Erased`, `ErasedEdgesOnly`, `ErasedWhole`) and, for the last,
  `ASKED_WHOLE` in the answer the installer prints.
* **Progress.** The disk goes on alone. `Block::asked` looks at it, answers
  `ASKED_ERASING` with how far it is, and ends the erase once the disk has: the installer
  asks every second. A Format says nothing until it ends. One that shows no step forward for
  `BLK_ERASE_QUIET_MIN` is given up.
* **A cut in the middle.** A Sanitize goes on by itself after a reset, a power cut or the
  end of the program that asked. A disk found like that at start-up reads nothing yet; it is
  listed as a used one, and a yes to erasing it waits for the erase that is under way.
  What it held is not known any more, so that one ends as not proven. A Format that was cut has
  to be asked for again: the disk may look blank at both ends with data further in.

Each step is a `device-admission` record (bus 5, `azos_decision::numbers::InstallWhy`). Its `id` is
made of the disk's path and serial number (`DiskName::record_id`) and is the same at every
boot, so a record says later which disk was opened or erased. It is not the number an installer asks for a disk by.
The kernel log says it beside the path and the serial number; the record holds neither, and a device's
record is not one a gateway forwards.
A machine with neither a trusted plane nor a UART, or with no accepted keyboard, cannot
answer, and nothing is written: a machine with no keyboard cannot install. One question is on the screen at a time: a new input
device waits for the installer's, and the installer is answered `BUSY` while a device is
asked.

**A disk whose system is repaired (Kconfig `BLK_REPAIR_TARGET`).** A start of the recovery medium asks the same way
about a used disk: may the system on its first FAT32 partition that no signed row uses be repaired
([update.md](update.md))? The kernel's own task asks (`InstallWhy` 29), once for each disk in a start, and no program can. It
reads each disk for `BLK_INSTALL_ASK_S` at most before it asks, and tells the person of the ones it cannot ask about, and why. After
the yes the disk takes writes inside that partition alone, until the repair ends.

**The installer (`INSTALL.ELF`, Kconfig `USERSPACE_INSTALL`, for an installation medium).**
`install` at the shell lists the disks, `install N` puts the system on one
(`userspace/services/install`; what it does and in which order is
`userspace/lib/install`). Its row holds the right to ask, `READ` on one partition, the
image, and the draw on `entropy`: no file, no network. The shell of a locked-down
console may start it too, since all it can do is ask.

- The image is a partition of its own on the medium, `INSTALL_IMAGE_PARTITION`, and not
  the one the medium was started from: that one is mounted, changes as it runs and holds
  what this machine wrote. `make defconfig-<cell>+install` and `make build` make such a
  medium for a machine with UEFI firmware (`+efi+pci`).
- The new disk gets the system's partition (an EFI system partition, a copy of the
  image), a swap partition of `INSTALL_SWAP_MIB` where the build swaps to one, with the
  GUID the built-in `[swap.main]` row names, and an empty records partition. The rest of
  the disk belongs to no partition. A disk with no room for them is refused before the
  person is asked. Blocks of 512 bytes and of 4 KiB are both written in the disk's own
  unit.
- The records of the medium are never copied: they hold the link key, the entropy seed
  and the device's identity. The new machine starts as one that was never provisioned,
  so a configuration or topology signed for another device is not taken and the factory
  defaults apply until it is provisioned. Every GUID but the swap's is drawn at random,
  because of two disks with a partition of one name only the boot disk's is open.
- The image is read back and its SHA-256 compared with what the medium gave. The first
  sector, without which no reader finds a table, is written last and only once all the
  rest is durable. Before it, a cut leaves a disk that starts nothing and can be
  installed again. When the kernel takes the table for another disk's twin, new names
  are drawn, three times at most; a table it refuses is not left on the disk.
- What becomes of a disk with data is the kernel's rule (`BLK_INSTALL_USED`), which the
  program follows without knowing it: it asks to install, and where that is refused, to
  erase.

Source: `crates/drivers/api/src/block.rs`,
`crates/drivers/block/src/blkdev.rs`,
`crates/drivers/block/src/dev_queue.rs`,
`crates/drivers/block/src/queue.rs`,
`crates/drivers/block/src/write_observer.rs`,
`crates/drivers/block/src/partition.rs`,
`crates/drivers/block/src/registry.rs`,
`crates/drivers/block/src/data_disks.rs`,
`crates/drivers/block/src/install.rs`,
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

**A path is looked up where it is used.** A cluster number outlives the directory or the
file it was: once that goes, the number is another's. One change of a volume's directories
runs at a time (the mutation claim), and create, open, mkdir, rename, unlink, truncate,
`rmdir` and `set_times` look their paths up with the claim held (`claim_name`, `look_up` in
`fat32_place.rs`), so a directory removed or renamed before that is `NotFound`. A reader takes no
claim. The volume counts each chain that lost its name before its clusters can be given
out (`chains_gone`), and a `stat`, a listing or a read during which the count moved is made again
from the path (`settled`); after eight of them it is made with the claim held. The clusters of a
handle, of a cookie or of an earlier `stat` are read under the same count. The writes of the swap
layer to its own file's sectors are not counted.

### Volumes of larger sectors

A volume may count in sectors of 512, 1024, 2048 or 4096 bytes: a disk of 4 KiB logical blocks is
formatted with 4096. The mount turns the boot sector's numbers into 512-byte sectors (`Layout`), the unit of
every transfer, and nothing after it knows the volume's own size. A cluster above 64 KiB and a volume above
2 TiB are refused.

### The journal

A one-sector journal lives at the volume's sector `JOURNAL_SECTOR` (8), inside the reserved region
every FAT32 volume has; mount refuses a volume whose FSInfo or backup boot
sectors alias it or whose reserved region cannot hold it. Mount also refuses a
volume whose FAT cannot name every data cluster: a table with fewer entries than
the volume has clusters, or more clusters than FAT32 has numbers for. A journal
entry has the magic `JRNL`, a state, an operation, and the cluster, directory
sector and offset it concerns.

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
truncating open and a rename over a file go the same way. A rename has one barrier
more, between the target's entry and the source's delete, unless both entries are in one
sector: after a cut some name reaches the file even without the record. That is one
device flush on a write-through volume (a USB stick), and one epoch more in write-back
mode, where the rename itself waits for no device. Unlink journals,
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
`Io` once, and later writes go on. If it holds a
FAT, a directory or the journal, the volume's writes end as after a failed flush.

A read of a sector whose bytes were given up fails until a write lands there: the
medium still holds what was there before, maybe a deleted file's bytes. The same
`sync` then moves the sector's whole cluster: its bytes (the given-up ones kept in
RAM, the rest from the cache or the device) go to a new cluster, the new cluster
takes the old one's place in the chain or in the directory entry, and the old one
is marked bad (`0x0FFFFFF7`), which no mount or allocation hands out again. Each
step goes behind a barrier, so a cut leaves the old chain or the new one whole.
A sector of it that an earlier mount lost does not hold the others back: the list names
it at its new place, durably before the file reaches it, and it still does not read.
A cluster can move when exactly one thing names it: a FAT entry, a directory entry,
or the handle of a new file whose entry is not written yet. Every writer waits for the
search, so it ends after two million links, sectors and runs of the FAT, whatever size the
volume claims, and the cluster then stays. The largest FAT fits. A cluster that cannot move (no
free cluster, another of its sectors does not read, or a damaged volume names it
twice) stays given up while mounted, and is never marked bad while something names
it. Nor while it is in a chain a delete, truncate or replace still holds for a later
free: the medium or a journal record may still name it there, and the release that
frees the chain marks it bad instead of freeing it. The unmount tries again. If it still cannot move and it is the end of its chain
with nothing in it but given-up sectors, the file ends before it, and a read there
fails with `Io`. Otherwise the file keeps all its clusters, because a cut would take
good bytes with it, and the sector stays on the list below. In
both cases the unmount answers `Io` and leaves the volume dirty. Once every given-up
sector moved, its bytes are on the medium: the old cluster's lines are dropped from the
cache, so nothing more goes to the bad sector, and later syncs and the unmount answer
`Ok`.

**The sectors not saved are listed on the medium**, in the volume's reserved sector
10, by the `sync` that could not move them and by the unmount: the volume's serial
number, up to 31 sectors, and for each a fingerprint of what the device holds
there. A mount keeps the bytes of up to eight new ones beside those of earlier mounts;
past either number the volume's writes end, as after a failed flush, once those given
up before are on the list, and with them the one that had no room for its bytes, if
the list has a place. The next mount, also after a power cut, prints each with the path of its file
and gives it up again: a read there answers `Io`, never the old bytes, until a whole
write lands there. One walk of the tree names them all, no longer than a sound volume
of that size needs (two million links and sectors at most), so a crafted tree does not
hold the mount: a sector it did not reach is printed without a path. That loss is told already, so later unmounts pass. A sector whose
fingerprint changed was written by another system and is dropped from the list. If that
system wrote the very bytes the device held before, nothing tells it from a sector
nobody wrote, and it still answers `Io` until this system writes it. One the
device did not read when the list was written is there without a fingerprint, and stays
until this system writes it. Two
cases stay unknown to the next mount: a cut before the first `sync` or `fsync` after
the failed write, which nobody was told was saved, and a volume whose sector 10 is
missing or holds something else (a boot loader), which is left alone.

A sector that does not read fails its own bytes only. A run the device refuses is
read again sector by sector, and newer bytes in the cache answer for the bad one.
A read through a descriptor delivers what comes before the bad sector, and the
read that starts there answers `Io`. A page of a mapping needs all its sectors.
The same holds on azvol, block by block, and on an ext4 mount: ext4d fails a
whole read that touches the bad block, so the kernel asks again by halves, down to
a sector, and delivers what lies before it.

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

1. Recover from the journal (`fat32_journal_recover`). On a removable volume a record
   may take 8192 device requests. Past them the record goes where nothing is lost with
   it. An overwrite is dropped, and the entry keeps the chain it has. A rename is dropped
   while the source or the target names the file, and where both do, with the same size,
   the source is deleted, which ends the rename. Where the source is gone and the target
   still has its old chain, only the record knows where the data is, and another system may
   have used those clusters since. A cut rename leaves that only on a device that
   does not do its flushes. Another system leaves it when it removes or moves the source,
   and the two look the same. Where the limit ends the search for that, or the walk
   along the chain, the target keeps its old file: the record stays, the volume
   is read-only at every mount (`MountReport::replay_limited`), and the console names the
   limit, both names, the first cluster and the way out: a copy of everything, a disk check
   on another computer that saves lost data as files, and a new format. Where damage or
   want of memory ends that search on a removable volume, the target keeps its old file
   too, and the record waits for a mount that can tell. Another system may have written
   the file since the cut. An entry that has the new chain keeps its own size, and only
   the source's delete is left to do. A source whose size is neither the record's nor the
   target's keeps its name, and the record is dropped. A record has the old file's write
   time and size: where the target still has its old chain and either is another now, the
   old file was written since, and an overwrite is dropped, and a rename whose source still
   has its name too. With the source gone, a removable volume keeps the record.
2. If the volume is not clean, or a journal record was found, run
   `check_volume`: walk every directory and chain with a one-bit-per-cluster
   reachability bitmap, count FAT copies that differ (copy 0 wins), cross-linked
   chains and broken chains, and reclaim lost clusters, but only if the scan
   completed without a read error or limit and found no broken or
   cross-linked chain (past one, a "lost" cluster may be a live file's tail).
   A directory that shares a cluster with something else is counted and not looked
   in, and what may be its files is counted as unseen, not as lost. So each cluster
   is looked in once, and the walk is as long as what it marked. It reads the FAT
   8 KiB at a time, and may ask the device once for each such run and two million
   times more, which a disk of one-sector clusters can pass. The directories that
   wait for their turn are a second bitmap. A bitmap comes a page at a time, one for
   each 32,768 clusters that hold something: 1 MiB for a full 256 GiB of 32 KiB
   clusters, 4 MiB for 1 TiB, 8 MiB for 2 TiB. The two and their indexes take up to
   half of `KERNEL_HEAP_SIZE`, and only while a quarter of it stays free. Where memory
   or requests run out the check stops, calls nothing lost and gives nothing back.
   An internal volume of more than 8,388,608 clusters is not walked at all, because
   the boot waits for the check: only its FAT copies are compared. The result is
   `MountReport`, readable with `fat32_mount_report`.
3. Judge the check (`check_verdict`): damage (a broken or cross-linked chain,
   a scan stopped by a read error or a damaged directory, not by its own
   limit) serves the volume **read-only** for this mount, or refuses it
   (Kconfig `FS_CHECK_FAILED`); leaked clusters and differing FAT copies are
   not damage. A check stopped at its limit vouches for nothing: a removable
   volume is then read-only as well, and the internal one is served, since
   refusing its writes would stop the machine. The console says which of these made
   the volume read-only (`ReadOnlyWhy`), and for a removable one what to do: a copy to
   another disk before any repair, a disk check on another computer that saves lost data as
   files, a new format where nothing else takes the record off. A read-only mount refuses every write (`write_sector_in`,
   `write_sector_direct`, the swap file's sector runs) and is never marked
   dirty, so it stays unclean and the next mount checks it again. A journal record
   recovery could not finish gives the same verdict. The kernel
   prints the counts and, for a failed check, a decision record
   (`device-admission`, bus 4, partition 0, why 5 read-only or 6 refused).
4. Mark the volume **dirty for this mount, durably, before the first write**:
   `mark_volume_dirty` flushes the cache, writes the state straight to the
   device (`write_sector_direct`), and flushes again so the flag reaches the
   medium ahead of every later write. A device that cannot flush orders
   nothing; one whose flush fails is served read-only. So is a removable volume that
   refuses the mark: pulled out after a write, it would read clean. The console then
   names the write-protect switch and the copy.

A USB volume does not wait for steps 2 to 4. An unclean one is mounted after step 1,
with the listed sectors of an earlier mount (`fat32_unsaved`) already out of reach, so a
reader never sees a directory whose record is still to be replayed. It is read-only, and
the `usb-vol` task then runs the check (`usbvol::check`) beside its readers. Repairs
(`USB_VOLUME_REPAIR`) change nothing a reader can reach: the FAT copies nobody reads, and
clusters that no name leads to. Before each device request the check looks at what
happened to the other USB disks and serves it. It ends at once, and judges nothing, when
the stick is pulled or swapped; an eject answers `Ejected::Unchecked` and leaves the stick
unclean. When the check ends well the volume is marked dirty and opened to writers. One
console line says that the check began and one that the volume is writable, or why it
stays read-only. An open for writing during the check fails, and a file opened then stays
read-only until it is opened again. With `FS_CHECK_FAILED_REFUSE` the mount waits for the
check, because a volume that may be refused is not shown before, and a console line says so.
A refused one gets the same line as a read-only one: why, and what to do, the copy first,
on another computer, as this one does not show it. While a journal record waits, that line
names no repair. The mount then answers `Why::Damaged`, not `Why::NoFat32`. A stick pulled
during its mount fails its reads as a damaged one does: where its first sector does not
read any more, nothing is judged, no remedy is named, and the mount answers `Why::Gone`.

`fat32_unmount` closes open files, syncs (writing the page cache's dirty pages
back first), flushes once more if anything is dirty, and only if every step
succeeded, no chain is still held for a deferred free, the journal is idle and
nothing was lost (a chain that leaked, an entry that could not be written, lost
clusters the check counted and left) does it clear the flag, as the last write,
followed by a flush. Anything short of that (a cut, a crash, a halt that never
gets there) leaves the volume dirty and the next mount runs the check. An internal medium that refuses the flag write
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
(`volume.<n>`, the badge naming the volume: 0 the boot volume, `n` the topology's
`n`-th volume row): the toolbox's `fsck`. An azvol
volume's `Volume::check` runs the same two ways: after a mount that had to
rebuild the free-space map or found a superblock copy damaged
(`azvol_mount::open_plain`, the same Kconfig verdict and record, why 5 or 6
with the volume's number), and by hand.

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
* **Reserved places.** The engine answers `Error::Unsupported` to an image that
  sets one, and `mkazvol.py verify` refuses it.
  * Extent `flags`, must be zero. Bit 0: the data came from outside the machine.
    Bits 8 to 31: an index into a table of who wrote the extent.
  * Inode bytes 58 to 63, must be zero.
  * Inode kind 4: a secret sealed for one user and one signed program. Its data
    is a 64-byte header, the sealed bytes and a 16-byte tag over both. Header:
    user at 0 (8 bytes), program at 8 (32), save counter at 40 (8, against an
    old copy put back), length at 48 (4), algorithm at 52 (4), zero from 56.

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
`blkdev::Medium`, the partition's disk) and the system around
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
* One partition of one disk must have the row's GUID, on the boot disk or on a data disk
  (`registry::find`, what a grant would reach), and the probe (`probe_volume`) must find an azvol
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

* **A row's directory is a place, a minted one is a folder.** What a row
  grants is the path the signed file names, whatever folder is there. What a
  task mints with `NODE_SUBDIR` stands for the folder
  (`crates/core/caps/src/folder.rs`): when it is renamed, or one above it is,
  the handle goes along; when it is removed, or its volume is taken out, the
  handle is `CapStale`, and a new folder of that name does not bring it back.
  Every rename and removal of a directory passes `NODE_RENAMEAT` or
  `NODE_UNLINKAT`, which first close the names and wait for the calls that are
  beneath a folder there, and a call holds its folder from the moment it reads
  its path until the file system has answered: no call lands in a folder that
  took the name meanwhile. The wait lends no priority and has no bound but the
  file system's own, so a real-time task opens its files before its loop. A
  volume taken out waits for the calls beneath it, at power-off a tenth of a
  second at most. Names are compared as the
  volume does, so on FAT a different case is the same folder. An empty folder
  that a rename replaces ends as a removed one does, and so do the folders of a
  rename or removal that ends in an error of the medium.
* **Only the topology grants a place.** A `cap_seed` entry of kind `"node"`
  whose target is the absolute path of the tree's root (a `node` target
  without a leading `/` is an image name to launch, not a tree). Targets are refused if
  relative, if they contain a `.` or `..` component, if longer than
  `TREE_PATH_MAX` bytes, or if `perm` gives nothing to do there. A tree
  grant carries no `DUP`, and no message carries a directory. At most `MAX_TREES` (32)
  distinct trees exist across all tasks, including the reserved root. The kernel build and
  the signed-topology tools check the configured rows against that table. At start, a new root past the table
  stops the row with `NoMemory` and records `cap-denial` reason 37 against the task.
* **The root directory.** The tree on `/` is always interned first
  (`ROOT_TREE_RESOURCE`), so ring 3 can find it by a constant. A task holds it
  only if its signed row grants the target `/`; it is the task's root
  `Cap<Dir>`. A task that holds no tree opens nothing, and the trees it holds
  bound everything it can open.
* **Rights.** A directory capability gives one class for each thing done in a
  directory (`azos_abi::cap::DirRights`), and a holder has the ones it was given
  and no other:

  | Letter | Class | What it lets through |
  |--------|-------|----------------------|
  | `l` | `LIST` | read the names and what each is, the free space |
  | `r` | `READ` | open a file to read it, map it |
  | `a` | `APPEND` | open a file to add at its end; the handle writes and maps nothing else |
  | `c` | `CREATE` | make a file or a directory, and fill the file just made |
  | `w` | `MODIFY` | change bytes that are there, set a size or a time; it covers `a` |
  | `d` | `DELETE` | remove a name; the old name of a rename; a file a rename replaces |
  | `t` | `LEND` | hand a narrower directory to a child, and the files opened through it on |

  Knowing a name is no class: whoever holds any of them may use a name they
  know, and `l` is what tells the names (`a`, `c`, `w` and `d` still tell, by
  their answer, whether a name the holder guesses is taken). A stat asks for `l`
  or `r`. A listing of `/tmp` shows the caller's own scratch. Who may make
  names and not change files opens a file only if its name is free: the open
  answers `Exists` otherwise, in the same step that makes the file
  (`OpenFlags::NEW`). The file falls with the directory it was opened through
  when that is revoked; `OpenFlags::DETACHED` keeps it, and needs `t`
  ([capabilities.md](capabilities.md)). A rename needs `d` where the name goes and `c` where it
  comes, `r` too when the file changes directory, and at the old name each of
  `l` and `r` any directory of the caller gives at the new one or beneath it; it replaces a file only where
  `d` covers it (`NoReplace` otherwise). One module decides
  (`crates/core/syscall/src/dir_gate.rs`).

  What an open or an op asks may come from two directories of one row: a row
  that grants `/` as `lr` reads anywhere and changes only what its other trees
  let it. A minted directory never completes a row's. A
  directory that was minted (`NODE_SUBDIR`) or lent is judged by its own rights
  alone (`sole_judge`): no other tree of the holder widens it, so a program lent
  a directory to look and read changes nothing through it, whatever its row grants.
  This is a rule of handles. A Linux image run by the in-kernel personality
  (`PERSONALITY_LINUX`) names files by absolute path, with no handle: there each
  tree of its row counts, and a directory lent to it is where it starts, no limit. The ops that change the tree (`NODE_MKDIRAT`,
  `NODE_UNLINKAT`, `NODE_RENAMEAT`, `NODE_TRUNCATEAT`) name an entry beneath a
  directory handle too, and check the held tree on the path the name joins to:
  create, remove and rename need the directory the entry is in to lie strictly
  under a held tree's root, so a grant on `/fat` cannot remove `/fat`; truncate
  is checked against the file, which may be the tree's root itself or lie under
  it. No op takes an absolute path. A mint asked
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
| Invoke op | `NODE_OPENAT` (`sys_file_openat_typed`): `a0` is the directory capability, `a1` a NUL-terminated relative name, `a2` the flags. It copies the name from user space, joins it to the directory's path, checks that the caller holds every class the flags ask over the result, opens that same path, and mints a `Cap<File>` naming the descriptor in the caller's own table. Errors: `Invalid` for a name that leaves the directory, `NameTooLong`, `CapKind` for a handle that is not a directory, `CapPerms` when no held tree that covers the result has the classes, `Exists` when the name is taken and only new files may be opened, `CapStale` when the directory went meanwhile. |
| Seam | `FileOps::open_at(root, path, flags)`, `path` the joined one, in `crates/core/syscall/src/file_ops.rs` |
| VFS | `vfs_open_beneath(table, root, path, flags)` opens a joined path and refuses one that is not beneath `root` (`azos_common::path::is_beneath`). `vfs_open_at(table, root, rel, flags)` joins a short name of the kernel's own first. `vfs_open(table, path, flags)` opens from `ROOT_DIR`, for the kernel's own boot, recovery and spawn reads. |
| User library | `azos_libsys::fs::open_at(dir: CapRef<Dir>, rel, flags) -> Result<Cap<File>, FsError>` and `fs::root()` in `crates/core/libsys/src/fs.rs` |

The kernel's own files (boot files, the crash log, an image to spawn) are opened
from `ROOT_DIR`; ring 3 reaches the VFS only through `vfs_open_beneath` with its own
`Cap<Dir>`. Kernel code that writes on a task's behalf, such as the crash dump
for a faulting task, writes in the first directory of that Domain's row where files may be made
(`crates/fs/src/crash_log.rs`).

Source: `crates/core/caps/src/file_cap.rs`, `crates/core/caps/src/folder.rs`,
`crates/core/common/src/path.rs`,
`crates/core/syscall/src/dir_gate.rs`, `crates/core/syscall/src/handlers.rs`,
`crates/core/syscall/src/file_ops.rs`, `crates/fs/src/vfs.rs`, `crates/core/libsys/src/lib.rs`,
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
| The mount | `EndpointFs` behind the VFS: names go to the server and records and data come back in the region `MemObj fs.share`, which the kernel creates at boot and grants to the server's row alone, with the GUID of the row's partition at its end, by which the server finds its own capability; each answer is copied out before it is checked; a read shorter than asked that does not say the file ended is refused (`read_checked`) and reaches the client as an I/O error, never as the end of the file (`FileSystem::read_at_checked`), and the next read seeks again; a listed name that is empty, `.`, `..`, or holds `/` or NUL is refused here and in the parser; the opens the mount keeps are dropped when the server restarts (its endpoint's owner changes), and every capability an answer carries beyond the one an open lends is closed. The calls are made by the kernel task `ext4-call` with capabilities in its own table, so the client that reads the mount never holds one on the server; a client waits at most `FS_EXT4_RING3_REPLY_MS` | `crates/fs/src/endpoint.rs`, `kernel/src/boot/ext4.rs` |
| The rows | A `[volume.NAME]` row with `format = "ext4"` (it must say `read_only = true` and carries no `aead` or `verity_root`); the built-in topology declares `[volume.ext4]` on the partition with the GUID `FS_EXT4_RING3_PARTITION` and `FS_EXT4_RING3_MOUNT` (default `/ext4`). `EXT4D.ELF`'s row holds `READ` on that partition (`block.gpt.<GUID>`), `endpoint.ext4` (`READ`, and `WRITE` with `transfer` to lend) and `fs.share`, nothing else; its seccomp profile lists the block ring, the calls and the region | `crates/core/topology/src/builder.rs`, `crates/core/caps/src/seccomp.rs` |

What is refused at mount, with the reason the server prints (`[EXT4D] refused:`):
the incompatible features it does not read (`inline_data`, `encrypt`,
`casefold`, `meta_bg`, `mmp`, `dirdata`, `compression`, a journal device, any
unknown bit), `bigalloc`, blocks over 4 KiB, a journal it cannot replay (below),
a checksum type other than crc32c, a superblock or
descriptor whose checksum does not match, and a geometry that does not add
up. `has_journal` on a clean volume is read as it stands. One ext4 row is
served per boot (one region, one endpoint).

A volume that was not unmounted is read through its journal
(`userspace/lib/ext4/src/journal.rs`), replayed in memory at mount: a map from
each block a committed transaction changed to its copy in the log, which every
later read consults. Nothing is written, so the volume is the same for the next
system that mounts it.

* A transaction counts when its commit block is there and its descriptor, revoke
  and commit blocks match their checksums (`csum_v2`, `csum_v3`; a journal without
  them is taken by its sequence numbers). Of the copies, those that will be read
  are checked at mount: not one that a later transaction replaced or revoked. The first one that does not is the end of the log, which
  is how a power cut leaves it.
* If the log goes on after a block that does not match, a transaction that did
  commit is damaged and the mount is refused: what it changed may be half in
  place. `e2fsck` on another system is the way out.
* A revoked block is read from the volume, not from the copies logged up to that
  transaction. Orphan inodes are left as they are: nothing names them.
* Refused: fast commits, asynchronous commits without checksums, any unknown
  journal feature, a journal on another device, and a journal that changed more
  blocks than `FS_EXT4_RING3_REPLAY_SLOTS` holds.

Limits: one operation in flight per mount; the mount
is not page-cached (a backing read cannot fail through `read_at`, so a page
filled from a refused read would hold zeros), so every read crosses to the
server, which keeps only metadata; a block entry carries 2 KiB (the ring's
data window), so the replay reads through
four rings side by side when the system has one to spare after them, gives three
back when it ends, and the server keeps one
(`userspace/services/ext4d/src/gather.rs`); a path through the VFS is at most 72 bytes beneath the
mount (`INODE_KEY_LEN`); a listed entry's size is a `u32`. There is no supply-pages
pager (the server's cached pages are the cache's, no second copy) and no write
path (the volume is read-only here), and a volume with a journal is refused
for writing.

Tests: `tests/host/ext4-tests` (eleven mke2fs-made images, feature sets and
1, 2 and 4 KiB blocks, read against the fixture tree; refusals; byte flips and mangled
directory entries over four images; journals cut at every block, wrapped, with revokes and
damaged, against `e2fsck`'s replay; the server's protocol through the
generated clients), `tests/host/fs-tests` (`endpoint_fs`: the mount behind the
real VFS), `tests/host/topology-tests` (the row, its authority, the format
field). The QEMU rows (`ext4: a ring-3 volume through the VFS`, and its
canary, a server that answers short reads) boot `tools/image/make_ext4_fixture.py`'s
volume, on the partition after the FAT32 one.

The native side leaves room for ext4: `bcache.rs` accepts block sizes from
512 B to 4 KiB, `NAME_MAX` in `vfs.rs` is 255 (ext4's name limit), and
`FileSystem::readdir` takes a cookie rather than an index because a hashed
directory cannot be addressed by position.
