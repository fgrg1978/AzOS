// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VirtIO block device. The request layer claims a slot and waits in
//! [`HwQueue::wait`]. This driver submits on a virtqueue under that queue's
//! lock and reports the completion. Nothing waits while a driver lock is held.
//!
//! With `VIRTIO_BLK_F_MQ`, [`proto::queues_used`] caps the device's queue
//! count at `VIRTIO_BLK_QUEUES` and `NR_CPUS`. Slot `t` belongs to queue
//! `t mod queues`. [`HwQueue::claim`] prefers the caller's CPU modulo the
//! queue count, then tries the other queues. All queues share one interrupt
//! waiter. Multiple callers can reap completions concurrently.
//!
//! Read and write are header, data, status. The data descriptor points at the
//! slot's staging buffer, never caller memory: a request in the avail ring
//! cannot be cancelled, and a late DMA into a popped frame would corrupt
//! unrelated state. Flush is header, status, and is sent only when
//! `VIRTIO_BLK_F_FLUSH` was offered (virtio 1.2 section 5.2.6.2). Otherwise
//! the command is `Unsupported`. With `BLK_DISCARD` not off, discard is
//! header, one 16-byte segment and status, up to `max_discard_sectors`.
//! There is no per-request FUA bit, so the capabilities say so and the layer
//! refuses a request that asks. `WRITE_ZEROES` is not negotiated, because
//! nothing asks for it.
//!
//! A timeout triggers a reset over the same rings. A reset that fails, or too
//! many in a row, latches the driver dead ([`BLOCK_LATCH`]).
//!
//! In a QEMU 11.0 boot trace (`blklogwrites`), each write triggered a host
//! flush with FLUSH unnegotiated. With FLUSH negotiated, host flushes followed
//! explicit `T_FLUSH` requests. Callers that need durability issue a flush.

use super::blk_proto as proto;
use super::{
    begin, mmio_ack_irq, probe, stopped, unmap_all, Dma, Link, Release, Transport, VirtioDev, Virtq, RESET_WAIT_US,
    VIRTIO_DEV_BLOCK, VIRTIO_STATUS_FAILED, VIRTQ_DESC_F_WRITE,
};
use azos_dma::Direction;
use azos_drv_api::block::{Claim, DeviceWait, DiskId, DiskName, DiskPath, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, IrqWatch, StallClock, HW_TAGS_MAX, SECTOR_SHIFT, SILENT_DISK, STALL_GAP_US, STALL_SAY_EVERY_US};
use azos_drv_api::recovery::{Class, Latch, Recovery, Verdict};
use azos_drv_base::kit_irq::OneVector;
use azos_records::kprintln;
use azos_sync::kmutex::{Mutex, MutexGuard};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub use azos_virtio_proto::blk::SECTOR_SIZE;

/// How many request queues the driver has room for (`VIRTIO_BLK_QUEUES`).
const MAXQ: usize = azos_limits::VIRTIO_BLK_QUEUES as usize;
/// The tables hold this many in-flight commands (`VIRTIO_BLK_INFLIGHT`). `BlkDev::slots` is how many are usable.
const SLOTS: usize = azos_limits::VIRTIO_BLK_INFLIGHT as usize;
const _: () = assert!(SLOTS >= 1 && SLOTS <= HW_TAGS_MAX && MAXQ >= 1 && MAXQ <= 4);
/// Entries asked for of each request queue: one queue alone holds every slot.
const QUEUE_ENTRIES: usize = proto::queue_entries(SLOTS);
const _: () = assert!(QUEUE_ENTRIES / proto::DESCS_PER_REQUEST >= SLOTS);

/// Sectors in one slot's staging buffer (`VIRTIO_BLK_SLOT_KB`). That is the largest transfer one command carries.
const BLK_DMA_SECTORS: usize = azos_limits::VIRTIO_BLK_SLOT_KB as usize * 1024 / SECTOR_SIZE;
const BLK_DMA_BYTES:   usize = BLK_DMA_SECTORS * SECTOR_SIZE;
const _: () = assert!(BLK_DMA_SECTORS >= 8 && BLK_DMA_BYTES >= proto::DISCARD_SEG_BYTES);

use proto::{OP_DATA, OP_DISCARD, OP_FLUSH};

// The header is packed so it matches the virtio-blk request on the wire.

#[repr(C, packed)]
struct BlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector:   u64,
}

/// Written under [`BLK_LOCK`] before `READY`. A rebind refreshes the DMA addresses.
#[derive(Clone, Copy)]
struct BlkDev {
    link:       Link,
    /// The device's DMA domain, plus the bus address of slot 0 (`base + i * stride`).
    dma:        Dma,
    hdr_bus:    u64,
    status_bus: u64,
    buf_bus:    u64,
    /// The medium holds this many sectors.
    capacity:  u64,
    /// Its logical block, as [`HwCaps::block_shift`].
    block_shift: u8,
    readonly:  bool,
    /// When `VIRTIO_BLK_F_FLUSH` is negotiated, `T_FLUSH` may be sent.
    flush:     bool,
    /// Largest discard the driver will issue, in sectors. Zero disables discard.
    discard_max: u32,
    /// How many request queues are in use, and how many slots are usable (at most `SLOTS`).
    queues:    usize,
    slots:     usize,
    /// The features accepted at bring-up. A reset device must accept the same ones again.
    accepted:  u64,
}

impl BlkDev {
    const fn new() -> BlkDev {
        BlkDev {
            link:       Link::Mmio(VirtioDev::zeroed()),
            dma:        Dma::fallback(),
            hdr_bus:    0,
            status_bus: 0,
            buf_bus:    0,
            capacity:   0,
            block_shift: SECTOR_SHIFT,
            readonly:   false,
            flush:      false,
            discard_max: 0,
            queues:     1,
            slots:      1,
            accepted:   0,
        }
    }
}

/// What `claim`, `start` and `reap` check a request against, read with no lock: one word, [`SHAPE`].
#[derive(Clone, Copy)]
struct Shape {
    queues: usize,
    slots: usize,
    readonly: bool,
    flush: bool,
    block_shift: u8,
    discard_max: u32,
}

impl Shape {
    const fn word(d: &BlkDev) -> u64 {
        d.queues as u64 | (d.slots as u64) << 8 | (d.readonly as u64) << 16 | (d.flush as u64) << 17
            | (d.block_shift as u64) << 24 | (d.discard_max as u64) << 32
    }

    /// The shape bring-up published. Read after `READY`, whose release it follows.
    fn now() -> Shape {
        let w = SHAPE.load(Ordering::Relaxed);
        Shape {
            queues: (w & 0xFF) as usize,
            slots: (w >> 8 & 0xFF) as usize,
            readonly: w >> 16 & 1 != 0,
            flush: w >> 17 & 1 != 0,
            block_shift: (w >> 24) as u8,
            discard_max: (w >> 32) as u32,
        }
    }
}
const _: () = assert!(MAXQ < 256 && SLOTS < 256);

static SHAPE: AtomicU64 = AtomicU64::new(Shape::word(&BlkDev::new()));
/// The medium's sectors, published with [`SHAPE`].
static CAPACITY: AtomicU64 = AtomicU64::new(0);

/// When a block device that times out is given up (Kconfig `BLK_LATCH_RESETS_SPENT`). Every block driver's rule.
pub const BLOCK_LATCH: Latch = if azos_limits::BLK_LATCH_RESETS_SPENT {
    Latch::ResetsWithin { resets: azos_limits::DEVICE_TIMEOUT_RESETS as u8, window_s: azos_limits::DEVICE_TIMEOUT_WINDOW_S as u32 }
} else {
    Latch::ResetsInRow(azos_limits::BLK_LATCH_RESETS_IN_ROW as u8)
};

/// Set once `init_at` has completed and the queues are usable.
static READY: AtomicBool = AtomicBool::new(false);
/// The device is live, resetting after a timeout, or latched dead.
static RECOVERY: Recovery = Recovery::with_latch(Class::Block, "virtio-blk", BLOCK_LATCH);

/// The device, and the lock that serialises bring-up, park, release and reset. Taken before a queue lock, never under one.
static BLK_LOCK: Mutex<BlkDev> = Mutex::new(BlkDev::new());

/// One queue: its ring, the chains of the slots it carries and the device as [`publish`] gave it.
struct BlkQueue {
    vq: Virtq,
    chains: [Chain; SLOTS],
    dev: BlkDev,
}

impl BlkQueue {
    const fn new() -> BlkQueue {
        BlkQueue {
            vq: Virtq::zeroed(),
            chains: [const { Chain { head: usize::MAX, descs: [0; proto::DESCS_PER_REQUEST], n: 0, read_len: 0 } }; SLOTS],
            dev: BlkDev::new(),
        }
    }
}

/// One lock per queue covers the chain, the used ring and the free-descriptor list.
/// Two harts on one queue would corrupt that accounting. Never held across the device wait.
static QLOCK: [Mutex<BlkQueue>; MAXQ] = [const { Mutex::new(BlkQueue::new()) }; MAXQ];

/// Give every queue the device as it is now and publish its shape. The caller holds `BLK_LOCK` and `READY` is clear.
fn publish(dev: &BlkDev) {
    for q in &QLOCK {
        q.lock().dev = *dev;
    }
    SHAPE.store(Shape::word(dev), Ordering::Relaxed);
    CAPACITY.store(dev.capacity, Ordering::Relaxed);
}

// The device is never given a pointer into caller memory. These arrays are
// the only bytes a command's descriptors name.

#[repr(C, align(512))]
struct DmaBuf([u8; BLK_DMA_BYTES]);

/// Alone in its cache line. Behind a non-coherent device, cleaning one slot
/// must not touch a neighbour the device is still writing.
#[repr(C, align(128))]
struct Padded<T>(T);

/// Each array owns its pages: an IOMMU opens whole pages, and the device writes two of the three.
#[repr(C)]
struct BlkDma {
    _hdr_page: [azos_arch_api::PageAlign; 0],
    hdr: [Padded<BlkReqHdr>; SLOTS],
    _status_page: [azos_arch_api::PageAlign; 0],
    status: [Padded<u8>; SLOTS],
    _buf_page: [azos_arch_api::PageAlign; 0],
    buf: [DmaBuf; SLOTS],
}
const _: () = assert!(core::mem::offset_of!(BlkDma, status) % azos_arch_api::PAGE_SIZE == 0
    && core::mem::offset_of!(BlkDma, buf) % azos_arch_api::PAGE_SIZE == 0
    && core::mem::size_of::<BlkDma>() % azos_arch_api::PAGE_SIZE == 0);

/// The staging memory. The CPU writes slot `t`'s part only through an [`Idle`] of `t`, and reads it back only after the
/// device returned the slot's chain.
struct Staging(UnsafeCell<BlkDma>);

// SAFETY: as the doc says: an `Idle` exists only for a slot its holder claimed and the device holds none of, and a
// command's holder is alone on its slot until `release`.
unsafe impl Sync for Staging {}

static BLK_DMA: Staging = Staging(UnsafeCell::new(BlkDma {
    _hdr_page: [],
    hdr: [const { Padded(BlkReqHdr { req_type: 0, reserved: 0, sector: 0 }) }; SLOTS],
    _status_page: [],
    status: [const { Padded(proto::S_PENDING) }; SLOTS],
    _buf_page: [],
    buf: [const { DmaBuf([0u8; BLK_DMA_BYTES]) }; SLOTS],
}));

impl Staging {
    fn at(&self, field: usize) -> *mut u8 {
        self.0.get().cast::<u8>().wrapping_add(field)
    }

    /// The headers', status bytes' and buffers' first bytes, as the DMA domain maps them.
    fn arrays(&self) -> (*const u8, *const u8, *const u8) {
        use core::mem::offset_of;
        (self.at(offset_of!(BlkDma, hdr)), self.at(offset_of!(BlkDma, status)), self.at(offset_of!(BlkDma, buf)))
    }

    fn hdr(&self, t: usize) -> *mut BlkReqHdr {
        self.arrays().0.cast_mut().wrapping_add(t * HDR_STRIDE as usize).cast()
    }

    fn status(&self, t: usize) -> *mut u8 {
        self.arrays().1.cast_mut().wrapping_add(t * STATUS_STRIDE as usize)
    }

    fn buf(&self, t: usize) -> *mut u8 {
        self.arrays().2.cast_mut().wrapping_add(t * BUF_STRIDE as usize)
    }
}

/// Slot `t` while its holder (`claim` to `release`) has no command of it in the device: its staging bytes are the CPU's.
struct Idle(usize);

impl Idle {
    fn of(t: usize) -> Option<Idle> {
        let inflight = SLOT_INFLIGHT.get(t).is_some_and(|f| f.load(Ordering::Acquire));
        proto::staging_open(SLOT_BUSY.load(Ordering::Acquire), inflight, t, SLOTS).then_some(Idle(t))
    }

    /// `false`, and nothing written, past the slot's buffer.
    fn put(&self, off: usize, src: &[u8]) -> bool {
        if off.checked_add(src.len()).is_none_or(|e| e > BLK_DMA_BYTES) {
            return false;
        }
        // SAFETY: inside this slot's buffer (above), which neither the device nor another holder reaches (`Idle`).
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), BLK_DMA.buf(self.0).add(off), src.len()) };
        true
    }

    fn head(&self, req_type: u32, sector: u64) {
        // SAFETY: this slot's header and status byte, the CPU's (`Idle`).
        unsafe {
            BLK_DMA.hdr(self.0).write(BlkReqHdr { req_type, reserved: 0, sector });
            BLK_DMA.status(self.0).write(proto::S_PENDING);
        }
    }
}

const HDR_STRIDE:    u64 = core::mem::size_of::<Padded<BlkReqHdr>>() as u64;
const STATUS_STRIDE: u64 = core::mem::size_of::<Padded<u8>>() as u64;
const BUF_STRIDE:    u64 = core::mem::size_of::<DmaBuf>() as u64;

/// Head, descriptors and expected read length of the slot's command. The queue lock covers it.
#[derive(Clone, Copy)]
struct Chain {
    head:  usize,
    descs: [usize; proto::DESCS_PER_REQUEST],
    n:     usize,
    /// Bytes the device writes into the staging buffer for a read.
    read_len: usize,
}

/// Bit `i` is set while a command owns slot `i`, from `claim` until `release`.
static SLOT_BUSY: AtomicU32 = AtomicU32::new(0);
/// A command is in the device or finished and not yet released.
static SLOT_INFLIGHT: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
/// The device posted the completion. The status byte is in `SLOT_STATUS`.
static SLOT_DONE: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
/// `reap` reported the completion to the layer.
static SLOT_REPORTED: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
static SLOT_STATUS: [AtomicU8; SLOTS] = [const { AtomicU8::new(proto::S_PENDING) }; SLOTS];
static SLOT_OP: [AtomicU8; SLOTS] = [const { AtomicU8::new(OP_DATA) }; SLOTS];
/// The timebase tick at which an unfinished command is out of its budget.
static SLOT_DEADLINE: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// The stall credit captured when the slot's command was submitted.
static SLOT_CREDIT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// Guest time lost while commands were in flight. A budget counts time the device was left to answer, not wall-clock.
static STALL: StallClock = StallClock::new();

/// True when a submitted command is still unanswered, so a gap between looks is time the device was left to answer.
fn waiting_on_device() -> bool {
    (0..SLOTS).any(|t| SLOT_INFLIGHT[t].load(Ordering::Acquire) && !SLOT_DONE[t].load(Ordering::Acquire))
}

/// These are the slot flags [`report_once`] reads.
pub struct ReportFlags<'a> {
    pub inflight: &'a AtomicBool,
    pub done: &'a AtomicBool,
    pub reported: &'a AtomicBool,
}

/// Runtime canary `blk-reap-unlocked`: [`report_once`] takes no lock.
static REAP_UNLOCKED: AtomicBool = AtomicBool::new(false);

pub fn set_reap_unlocked(on: bool) {
    REAP_UNLOCKED.store(on, Ordering::Relaxed);
}

/// Returns `Some(done)` to one reaper per command: `done` when the device
/// posted it, otherwise the device died with the command still in it.
/// A second report would end the slot's next command while the device still
/// holds it, so the check and the set run under `lock`. `checked` runs
/// between them, where the ktest puts the second reaper.
pub fn report_once<T>(lock: &Mutex<T>, f: ReportFlags<'_>, dead: bool, checked: impl FnOnce()) -> Option<bool> {
    let unlocked = azos_limits::CANARY_RUNTIME && REAP_UNLOCKED.load(Ordering::Relaxed);
    let _g = (!unlocked).then(|| lock.lock());
    if !f.inflight.load(Ordering::Acquire) || f.reported.load(Ordering::Acquire) {
        return None;
    }
    let done = f.done.load(Ordering::Acquire);
    if !done && !dead {
        return None;
    }
    checked();
    f.reported.store(true, Ordering::Relaxed);
    Some(done)
}

/// Tell [`STALL`] the guest is looking at the device now; says so once per
/// stall, at most once per `STALL_SAY_EVERY_US`. Returns the timebase tick it
/// read.
fn watch() -> u64 {
    let now = azos_time::now();
    let ticks = |us: u64| us * azos_time::TIMER_FREQ / 1_000_000;
    // Gate canary `blk-stall-canary`: no gap is a stall, the budget is wall-clock.
    let gap = if cfg!(feature = "blk-stall-canary") { u64::MAX } else { ticks(STALL_GAP_US) };
    if let Some(n) = STALL.look(now, gap, ticks(STALL_SAY_EVERY_US), waiting_on_device()) {
        azos_records::kprintln!(
            "[VIRTIO-BLK] guest did not run for {} ms: command budgets extended by that time ({} more since the last line)",
            n.ticks * 1000 / azos_time::TIMER_FREQ, n.held);
    }
    now
}

/// Take a free slot, preferring queue `pref`. Returns `None` when every slot is taken.
fn slot_take(pref: usize, queues: usize, slots: usize) -> Option<usize> {
    for pass in 0..2 {
        for t in 0..slots {
            if proto::tag_preferred(t, queues, pref) != (pass == 0) {
                continue;
            }
            let bit = 1u32 << t;
            if SLOT_BUSY.fetch_or(bit, Ordering::SeqCst) & bit == 0 {
                return Some(t);
            }
        }
    }
    None
}

fn slot_give(t: usize) {
    SLOT_BUSY.fetch_and(!(1u32 << t), Ordering::SeqCst);
}

// Once `set_irq_mode` has wired the virtio-mmio line, [`HwQueue::wait`]
// sleeps until `irq` wakes it, so host disk latency is not spent as guest
// instructions. The handler only acknowledges the device and wakes the
// waiter by task id. A wake that lands before the block is kept. The waiter
// reaps under the queue locks, one slice at a time. A waiter that cannot
// block (early boot, or the panic path) spins.

/// The wired line (`u32::MAX` while polled) and the MMIO base the handler acknowledges.
static IRQ_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
static IRQ_BASE: AtomicUsize = AtomicUsize::new(0);
/// Interrupts taken, and waits that slept. `blk_irq_counts` reads both.
static IRQ_TAKEN: AtomicU32 = AtomicU32::new(0);
static IRQ_SLEPT: AtomicU32 = AtomicU32::new(0);
/// The task asleep in [`HwQueue::wait`], or 0. The layer admits one task at a time.
static WAITER: DeviceWait = DeviceWait::new();
static IRQ_WATCH: IrqWatch = IrqWatch::new();

/// Waits that ended before their interrupt ([`IrqWatch::late`]).
pub fn blk_irq_late() -> u32 {
    IRQ_WATCH.late()
}

azos_common::ro_hook! {
    /// Block until woken or `deadline` (timebase ticks). `false` when the caller cannot block.
    static BLOCK_FN: fn(u64) -> bool;
}
azos_common::ro_hook! {
    /// The kernel's hook that wakes task `tid`.
    static WAKE_FN: fn(u32);
}

/// The virtio-mmio slot `init` found the device in. `usize::MAX` means none.
static FOUND_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Base of a device [`park`] took out of service (0: none). Its rings and DMA mappings are reused, not allocated again.
static PARKED: AtomicUsize = AtomicUsize::new(0);

/// Base recorded after [`release`] attempts all unmaps (0 means none).
/// `claim` answers `Dead`. [`init_at`] at that base remaps the rings and buffers.
static RELEASED: AtomicUsize = AtomicUsize::new(0);

fn mmio_base() -> Option<usize> {
    let dev = BLK_LOCK.lock();
    if !READY.load(Ordering::Acquire) { return None; }
    match dev.link {
        Link::Mmio(d) => Some(d.base as usize),
        #[cfg(feature = "pci")]
        Link::Pci(_) => None,
    }
}

/// Slot and physical address of the virtio-mmio block device, once `init` succeeded, for the interrupt map.
pub fn mmio_slot() -> Option<(usize, usize)> {
    mmio_base()?;
    let i = FOUND_SLOT.load(Ordering::Acquire);
    Some((i, super::slots::SLOTS.get(i)?.base))
}

/// Take completions by interrupt on `line`. Call before the controller enables
/// `line` ([`irq`] must already recognise it). The pending interrupt is acknowledged here.
/// A rebind after the boot seal reuses the installed hooks.
/// `false` leaves the driver polled and `irq` blind to `line`: the caller must not enable it.
#[must_use]
pub fn set_irq_mode(line: u32, block_until: fn(u64) -> bool, wake: fn(u32)) -> bool {
    if cfg!(feature = "blk-poll-canary") { return false; }
    let refused = !cfg!(feature = "blk-irq-open-canary");
    let Some(base) = mmio_base() else { return !refused; };
    if BLOCK_FN.ensure(block_until).and(WAKE_FN.ensure(wake)).is_err() { return !refused; }
    IRQ_BASE.store(base, Ordering::Release);
    IRQ_LINE.store(line, Ordering::Release);
    // Clear the line now: a level line would stay asserted when the controller
    // enables it, and an edge line must be able to rise again.
    // SAFETY: as in `irq`.
    unsafe {
        mmio_ack_irq(base as *mut u32);
    }
    true
}

/// The MSI-X vector of the virtio-pci function (none on virtio-mmio), and whether waits sleep for it.
static MSI_VECTOR: OneVector = OneVector::new();
static MSI_SLEEP: AtomicBool = AtomicBool::new(false);
/// Requester id of the virtio-pci function the disk is behind (`u32::MAX`: none, or virtio-mmio).
static PCI_FUNCTION: AtomicU32 = AtomicU32::new(u32::MAX);

/// Requester id of the PCI function that drives the disk. `None` for virtio-mmio, or no disk.
pub fn function() -> Option<u32> {
    Some(PCI_FUNCTION.load(Ordering::Acquire)).filter(|&f| f != u32::MAX && !cfg!(feature = "boot-part-silent-function-canary"))
}

/// Take completions by the function's MSI-X vector, once a waiter can sleep. `false`: it has none, or the hooks were refused.
pub fn set_msi_mode(block_until: fn(u64) -> bool, wake: fn(u32)) -> bool {
    let on = READY.load(Ordering::Acquire) && MSI_VECTOR.token().is_some() && !cfg!(feature = "blk-poll-canary")
        && BLOCK_FN.ensure(block_until).and(WAKE_FN.ensure(wake)).is_ok();
    MSI_SLEEP.store(on, Ordering::Release);
    on
}

/// The vector the device's completions come on, when it has one.
pub fn msi_token() -> Option<u32> {
    MSI_VECTOR.token()
}

/// Handler for the MSI `token`, as [`irq`] is for a line. The message is the device's whole signal: nothing to acknowledge.
pub fn msi_irq(token: u32) -> Option<bool> {
    MSI_VECTOR.is(token).then(completed)
}

/// Return to polling. The controller refused `line`, so a wait must not sleep until its deadline.
pub fn irq_mode_off() {
    IRQ_LINE.store(u32::MAX, Ordering::Release);
}

/// Returns `true` once completions come by interrupt.
pub fn irq_mode() -> bool {
    IRQ_LINE.load(Ordering::Acquire) != u32::MAX || MSI_SLEEP.load(Ordering::Acquire)
}

/// Interrupts taken, then waits that slept.
pub fn blk_irq_counts() -> (u32, u32) {
    (IRQ_TAKEN.load(Ordering::Relaxed), IRQ_SLEPT.load(Ordering::Relaxed))
}

/// Handler for `line`, in interrupt context on any CPU. `None` if it is not
/// this device. Otherwise acknowledge and wake the waiter: `Some(true)` if one was asleep.
pub fn irq(line: u32) -> Option<bool> {
    if line != IRQ_LINE.load(Ordering::Acquire) {
        return None;
    }
    let base = IRQ_BASE.load(Ordering::Acquire) as *mut u32;
    // SAFETY: `base` is the device's mapped MMIO window (`set_irq_mode`
    // took it from the initialised device); the two registers are the
    // virtio-mmio interrupt status and acknowledge.
    unsafe {
        mmio_ack_irq(base);
    }
    Some(completed())
}

/// Count the interrupt and wake the waiter. `true` if one was asleep.
fn completed() -> bool {
    IRQ_TAKEN.fetch_add(1, Ordering::Relaxed);
    let Some(wake) = WAKE_FN.get() else {
        return false;
    };
    let tid = WAITER.sleeper();
    if tid != 0 {
        wake(tid);
        return true;
    }
    false
}

/// How many timebase ticks `ns` nanoseconds are.
fn ns_to_ticks(ns: u64) -> u64 {
    let f = azos_time::TIMER_FREQ;
    (ns / 1_000_000_000).saturating_mul(f).saturating_add((ns % 1_000_000_000) * f / 1_000_000_000)
}

/// The timebase tick `us` microseconds from now.
fn deadline_after_us(us: u64) -> u64 {
    azos_time::now().saturating_add(us * azos_time::TIMER_FREQ / 1_000_000)
}

/// `blk-wait-probe` (the `lat-fat` smoke): completion waits, and waits taken
/// with a driver `Mutex` held (`QLOCK` across the device wait, the F1 shape).
#[cfg(feature = "blk-wait-probe")]
static WAITS: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "blk-wait-probe")]
static WAITS_LOCKED: AtomicU32 = AtomicU32::new(0);

/// Waits, then waits taken with a driver Mutex held. The second must be 0.
#[cfg(feature = "blk-wait-probe")]
pub fn wait_probe_counts() -> (u32, u32) {
    (WAITS.load(Ordering::Relaxed), WAITS_LOCKED.load(Ordering::Relaxed))
}

#[inline(always)]
fn caller_pi_held() -> u32 {
    #[cfg(feature = "blk-wait-probe")]
    { azos_sync::held::held_by(azos_sync::waitqueue::caller_tid()) }
    #[cfg(not(feature = "blk-wait-probe"))]
    { 0 }
}

/// The logical block the device names, or 512 bytes when `accepted` has no `F_BLK_SIZE`. `None`: one this driver does not take.
fn block_shift_of(link: &Link, accepted: u32) -> Option<u8> {
    let named = accepted & proto::F_BLK_SIZE != 0;
    proto::block_shift(named, if named { link.config32(proto::CFG_BLK_SIZE) } else { 0 })
}

/// Without `VIRTIO_BLK_F_FLUSH` a `T_FLUSH` is forbidden (virtio 1.2 section 5.2.6.2) and a volatile cache cannot be made durable.
/// `F_RO` refuses writes up front. `F_MQ` only when more than one queue may be used, `F_DISCARD` when it is compiled in.
const WANTED: u64 = (proto::F_FLUSH | proto::F_RO | proto::F_BLK_SIZE
    | if MAXQ > 1 { proto::F_MQ } else { 0 }
    | if azos_limits::BLK_DISCARD_OFF { 0 } else { proto::F_DISCARD }) as u64;

/// Bring up the block device at virtio-mmio `base`. One device: a second call
/// is refused while the first is up. `Err` when the window is not a block
/// device, the driver is latched dead, or the handshake fails.
pub fn init_at(base: usize) -> Result<(), ()> {
    init_on(Some(base), || {
        let slot = super::slots::SLOTS.at(base);
        let mut d = VirtioDev::zeroed();
        // SAFETY: a virtio-mmio slot of the mapped window.
        let slot = slot.filter(|_| unsafe { probe(base, &mut d) }.is_ok() && d.device_id == VIRTIO_DEV_BLOCK);
        let Some(slot) = slot else {
            kprintln!("[VIRTIO-BLK] No block device found");
            return Err(());
        };
        kprintln!("[VIRTIO-BLK] Found block device at {:#x}", base);
        FOUND_SLOT.store(slot, Ordering::Release);
        Ok((Link::Mmio(d), Dma::mmio(base)))
    })
}

/// Put a device [`suspend`] took out of service back in it.
pub fn resume() -> Result<(), ()> {
    let dev = BLK_LOCK.lock();
    if RECOVERY.dead() || PARKED.load(Ordering::Acquire) == 0 { Err(()) } else { unpark(&dev) }
}

/// [`park`] the device whichever transport carries it. `Ok` when there is none.
pub fn suspend() -> Result<(), ()> {
    let Some(at) = ({
        let dev = BLK_LOCK.lock();
        READY.load(Ordering::Acquire).then(|| dev.link.window())
    }) else { return Ok(()) };
    park(at)
}

/// The modern virtio-blk function, `1af4:1042`.
pub const PCI_DEVICE: u16 = 0x1042;

/// Bring up the virtio-blk PCI function `info`: its BARs are assigned from `window`, every queue signals the one MSI-X vector
/// `route` gives, and without one the driver polls. One device, as [`init_at`].
#[cfg(all(feature = "pci", target_os = "none"))]
pub fn init_pci<C, R>(cfg: &mut C, info: &azos_pci::FunctionInfo, window: &mut azos_pci::BarWindow, route: &mut R) -> Result<(), ()>
where
    C: azos_pci::ConfigSpace,
    R: super::pci::msix_selftest::MsiRoute,
{
    use super::pci::msix_selftest::{open, route_one, settle, Lease};
    if info.vendor != 0x1af4 || info.device != PCI_DEVICE {
        return Err(());
    }
    let mut opened = None;
    let disarm = |token| MSI_VECTOR.give_back(token);
    let mut lease = Lease::new(route, R::release_quiesced).disarmed_by(&disarm);
    let r = init_on(None, || {
        let o = open(cfg, info, window).map_err(|e| azos_records::kerr!("[VIRTIO-BLK] {}: {:?}", info.bdf, e))?;
        let mut dev = o.dev;
        opened = Some(dev);
        let dma = Dma::pci(info.bdf.requester_id());
        if !dev.keep_doorbells(dev.num_queues().min(MAXQ as u16)) {
            azos_records::kerr!("[VIRTIO-BLK] {}: a doorbell lies outside its window", info.bdf);
            return Err(());
        }
        let token = route_one(cfg, info, &o.bars, &mut *lease, &dma).map_err(|e| azos_records::kerr!("[VIRTIO-BLK] {}: {:?}", info.bdf, e))?;
        if token.is_some() {
            dev.queue_vector = 0;
            lease.running();
        }
        MSI_VECTOR.arm(token);
        kprintln!("[VIRTIO-BLK] Found block device {}", info.bdf);
        Ok((Link::Pci(dev), dma))
    });
    if let (Err(()), Some(mut dev)) = (r, opened) {
        MSI_VECTOR.arm(None);
        if !dev.give_up(cfg, info, &azos_time::Timebase) {
            azos_records::kerr!("[VIRTIO-BLK] {}: the device did not confirm its reset", info.bdf);
        }
    }
    settle(&mut lease, cfg, info, r.is_ok());
    if r.is_ok() {
        PCI_FUNCTION.store(info.bdf.requester_id(), Ordering::Release);
    }
    r
}

/// Bring up the device `find` returns, or put the one kept at window `at` back in service.
fn init_on(at: Option<usize>, find: impl FnOnce() -> Result<(Link, Dma), ()>) -> Result<(), ()> {
    let mut dev = BLK_LOCK.lock();

    // A latched-dead driver keeps its descriptors. Bring-up would set
    // DRIVER_OK while the latch still blocks I/O, so refuse.
    if RECOVERY.dead() {
        azos_records::kerr!("[VIRTIO-BLK] init refused: driver latched dead after timeout");
        return Err(());
    }
    // A second init would leak the ring pages (they cannot be reclaimed) and reset a live device.
    if READY.load(Ordering::Acquire) {
        return Err(());
    }
    match (PARKED.load(Ordering::Acquire), RELEASED.load(Ordering::Acquire)) {
        (0, 0) => {}
        (parked, _) if at == Some(parked) => return unpark(&dev),
        (0, released) if at == Some(released) => return remap_and_unpark(&mut dev),
        // The kept rings are the other device's.
        _ => return Err(()),
    }

    let (link, dma) = find()?;
    dev.link = link;
    dev.dma = dma;

    let f = begin(&link, WANTED, dma.translated()).map_err(|e| {
        azos_records::kerr!("[VIRTIO-BLK] Failed to initialize VirtIO device: {:?}", e);
    })?;
    let (offered, accepted) = (f.offered as u32, f.accepted as u32);

    // Config offset 0 is the capacity in sectors.
    dev.capacity = link.config64(0).ok_or_else(|| {
        azos_records::kerr!("[VIRTIO-BLK] the device keeps changing its size");
    })?;
    dev.block_shift = block_shift_of(&link, accepted).ok_or_else(|| {
        azos_records::kerr!("[VIRTIO-BLK] logical blocks of {} bytes: not driven", link.config32(proto::CFG_BLK_SIZE));
        link.write_status(VIRTIO_STATUS_FAILED);
    })?;
    dev.accepted = f.accepted;
    dev.readonly = accepted & proto::F_RO != 0;
    dev.flush    = accepted & proto::F_FLUSH != 0;
    // Two lines, so a log can tell a device that offered no flush from one the driver did not take.
    if dev.flush {
        kprintln!("[VIRTIO-BLK] flush: negotiated (write cache is volatile until T_FLUSH)");
    } else if offered & proto::F_FLUSH == 0 {
        kprintln!("[VIRTIO-BLK] flush: not offered by the device; a flush reports Unsupported");
    }
    if dev.readonly {
        kprintln!("[VIRTIO-BLK] device is read-only (VIRTIO_BLK_F_RO)");
    }

    let mq = accepted & proto::F_MQ != 0;
    let offered_queues = if mq {
        proto::num_queues_of(link.config32(proto::CFG_NUM_QUEUES_WORD))
    } else {
        1
    };
    dev.queues = proto::queues_used(mq, offered_queues, MAXQ, azos_limits::NR_CPUS);
    dev.discard_max = if accepted & proto::F_DISCARD != 0 {
        proto::max_discard(
            true,
            link.config32(proto::CFG_MAX_DISCARD_SECTORS),
            link.config32(proto::CFG_MAX_DISCARD_SEG),
        )
    } else {
        0
    };

    // Map every buffer the device can touch, through its DMA domain.
    let (hdr, status, buf) = BLK_DMA.arrays();
    dev.hdr_bus = dma.map(hdr, SLOTS * HDR_STRIDE as usize, Direction::ToDevice)
        .map_err(|_| azos_records::kerr!("[VIRTIO-BLK] request headers not mappable"))?;
    dev.status_bus = dma.map(status, SLOTS * STATUS_STRIDE as usize, Direction::FromDevice)
        .map_err(|_| azos_records::kerr!("[VIRTIO-BLK] status bytes not mappable"))?;
    dev.buf_bus = dma.map(buf, SLOTS * BUF_STRIDE as usize, Direction::Bidirectional)
        .map_err(|_| azos_records::kerr!("[VIRTIO-BLK] staging buffers not mappable"))?;

    let mut entries = QUEUE_ENTRIES;
    for (q, lock) in QLOCK.iter().enumerate().take(dev.queues) {
        let mut queue = lock.lock();
        let vq = &mut queue.vq;
        vq.init_sized(&link, q as u32, QUEUE_ENTRIES, &dma).map_err(|_| {
            azos_records::kerr!("[VIRTIO-BLK] Failed to initialize queue {}", q);
        })?;
        // What the device granted, which may be less.
        entries = entries.min(vq.num() as usize);
    }
    dev.slots = proto::slots_usable(SLOTS, dev.queues, entries).ok_or_else(|| {
        azos_records::kerr!("[VIRTIO-BLK] a queue of {} entries holds no request: not driven", entries);
        link.write_status(VIRTIO_STATUS_FAILED);
    })?;
    // `capacity` is device-supplied. Near `u64::MAX` the byte conversion
    // overflows, and overflow checks panic in release. Saturate.
    kprintln!("[VIRTIO-BLK] Disk: {} sectors ({} MB), {} of {} queues, {} slots, discard {}, block {}, {} entries a queue",
        dev.capacity,
        dev.capacity.saturating_mul(SECTOR_SIZE as u64) / (1024 * 1024),
        dev.queues, offered_queues, dev.slots,
        if dev.discard_max != 0 { "yes" } else { "no" }, 1u32 << dev.block_shift, entries);
    dma.enable()?;
    publish(&dev);

    link.driver_ok();

    READY.store(true, Ordering::Release);
    kprintln!("[VIRTIO-BLK] Block device ready");
    Ok(())
}

/// How long [`park`] waits for a tag claimed before the park to reach `start`.
const PARK_CLAIM_WAIT_US: u64 = 10_000;

/// Sleep about a millisecond, or spin if the caller cannot block, and not past `until`.
fn pause(until: u64) {
    let step = azos_time::now()
        .saturating_add((azos_time::TIMER_FREQ / 1000).max(1))
        .min(until);
    if !BLOCK_FN.get().is_some_and(|f| f(step)) {
        core::hint::spin_loop();
    }
}

/// Take the device at `base` out of service and let work already given to it
/// finish. `claim` answers `Busy`. Claimed tags have up to
/// `PARK_CLAIM_WAIT_US` to start, then `READY` is cleared under `BLK_LOCK`
/// (ordered against a timeout reset) and every queue lock is taken once, so no `start` sits
/// between its check and its submit. Drain until the last outstanding deadline.
/// If a timeout reset is still running after a bounded wait, restore service
/// and return `Err`. Otherwise confirm the device reset with no lock held.
/// Any remaining command ends `Reset` under its queue lock. Rings and
/// mappings stay ([`PARKED`]) for suspend and the first step of an unbind.
/// `Err` when this device is not up, or the reset is never confirmed: the
/// driver latches dead and its memory is not reused.
pub fn park(base: usize) -> Result<(), ()> {
    let dev = {
        let dev = BLK_LOCK.lock();
        if !READY.load(Ordering::Acquire) || dev.link.window() != base || PARKED.load(Ordering::Acquire) != 0 {
            return Err(());
        }
        PARKED.store(base, Ordering::Release);
        *dev
    };
    let claimed_unstarted = || {
        let busy = SLOT_BUSY.load(Ordering::Acquire);
        (0..dev.slots).any(|t| busy & (1 << t) != 0 && !SLOT_INFLIGHT[t].load(Ordering::Acquire))
    };
    let until = deadline_after_us(PARK_CLAIM_WAIT_US);
    while claimed_unstarted() && azos_time::now() < until {
        pause(until);
    }
    {
        let _guard = BLK_LOCK.lock();
        READY.store(false, Ordering::Release);
    }
    for q in 0..dev.queues {
        drop(QLOCK[q].lock());
    }
    let in_device = |t: usize| SLOT_INFLIGHT[t].load(Ordering::Acquire) && !SLOT_DONE[t].load(Ordering::Acquire);
    let until = (0..dev.slots).filter(|&t| in_device(t)).map(|t| SLOT_DEADLINE[t].load(Ordering::Relaxed)).max();
    if let Some(until) = until {
        loop {
            for q in 0..dev.queues {
                drain(q, &mut QLOCK[q].lock());
            }
            if !(0..dev.slots).any(in_device) || azos_time::now() >= until {
                break;
            }
            pause(until);
        }
    }
    let until = deadline_after_us(2 * RESET_WAIT_US);
    while RECOVERY.resetting() && azos_time::now() < until {
        pause(until);
    }
    if RECOVERY.resetting() {
        // A timeout reset is still programming the device, so the park is refused and it stays in service.
        let _guard = BLK_LOCK.lock();
        READY.store(true, Ordering::Release);
        PARKED.store(0, Ordering::Release);
        return Err(());
    }
    if !stopped(&dev.link) {
        PARKED.store(0, Ordering::Release);
        latch_dead(&dev.link, "the device did not confirm its reset when taken out of service", false);
        return Err(());
    }
    let mut ended = 0;
    for q in 0..dev.queues {
        let _g = QLOCK[q].lock();
        for t in (0..dev.slots).filter(|&t| proto::queue_of(t, dev.queues) == q) {
            if in_device(t) {
                SLOT_STATUS[t].store(proto::S_RESET, Ordering::Relaxed);
                SLOT_DONE[t].store(true, Ordering::Release);
                ended += 1;
            }
        }
    }
    if let (Some(wake), tid) = (WAKE_FN.get(), WAITER.sleeper()) {
        if tid != 0 {
            wake(tid);
        }
    }
    kprintln!("[VIRTIO-BLK] device at {:#x} out of service: reset ({} command(s) past their budget ended)", base, ended);
    Ok(())
}

/// Requires the device parked at `base`. Attempt to unmap its headers,
/// status bytes, staging buffers and rings. If any unmap fails, return
/// `Err` because the device may still reach that memory. After the unmap
/// attempts, `claim` answers `Dead` and [`init_at`] remaps everything.
pub fn release(base: usize) -> Result<(), ()> {
    let dev = BLK_LOCK.lock();
    if PARKED.load(Ordering::Acquire) != base || base == 0 {
        return Err(());
    }
    // The device is parked: reset, and nothing submits.
    let dma = dev.dma;
    let mut r = unmap_all(
        [
            (dev.hdr_bus, SLOTS * HDR_STRIDE as usize),
            (dev.status_bus, SLOTS * STATUS_STRIDE as usize),
            (dev.buf_bus, SLOTS * BUF_STRIDE as usize),
        ],
        |bus, len| dma.unmap(bus, len),
    );
    for q in QLOCK.iter().take(dev.queues) {
        r = r.and(q.lock().vq.unmap(&dma));
    }
    // Released either way. A refused unmap may drop cached bus addresses, so
    // the next bring-up maps everything again and never programs over them.
    PARKED.store(0, Ordering::Release);
    RELEASED.store(base, Ordering::Release);
    if r == Release::Partial {
        azos_records::kerr!("[VIRTIO-BLK] device at {:#x}: its DMA domain refused an unmap; some memory may still be reachable", base);
        return Err(());
    }
    kprintln!("[VIRTIO-BLK] device at {:#x} let go: its memory is out of its DMA domain", base);
    Ok(())
}

/// Map the released device's memory again and put it back in service. `dev` is behind `BLK_LOCK`, and released: reset, and
/// nothing submits.
fn remap_and_unpark(dev: &mut BlkDev) -> Result<(), ()> {
    let dma = dev.dma;
    let (hdr, status, buf) = BLK_DMA.arrays();
    dev.hdr_bus = dma.map(hdr, SLOTS * HDR_STRIDE as usize, Direction::ToDevice).map_err(|_| ())?;
    dev.status_bus = dma.map(status, SLOTS * STATUS_STRIDE as usize, Direction::FromDevice).map_err(|_| ())?;
    dev.buf_bus = dma.map(buf, SLOTS * BUF_STRIDE as usize, Direction::Bidirectional).map_err(|_| ())?;
    for q in QLOCK.iter().take(dev.queues) {
        q.lock().vq.remap(&dma)?;
    }
    dma.enable()?;
    publish(dev);
    PARKED.store(dev.link.window(), Ordering::Release);
    RELEASED.store(0, Ordering::Release);
    unpark(dev)
}

/// Give the parked device its rings again. It was reset and must still be the
/// same device: features and size are checked. `dev` is behind `BLK_LOCK`.
fn unpark(dev: &BlkDev) -> Result<(), ()> {
    if !reprogram(dev, 0) {
        // Not left parked, or `claim` would answer `Busy` for ever. The driver goes dead instead.
        PARKED.store(0, Ordering::Release);
        latch_dead(&dev.link, "the parked device would not program again", false);
        return Err(());
    }
    PARKED.store(0, Ordering::Release);
    READY.store(true, Ordering::Release);
    kprintln!("[VIRTIO-BLK] device at {:#x} back in service", dev.link.window());
    Ok(())
}

/// Returns `Ok(())` when the virtio block device is ready.
pub fn init() -> Result<(), ()> {
    if READY.load(Ordering::Acquire) { Ok(()) } else { Err(()) }
}

/// True while commands may be submitted: after `init_at`, not during reset, and not once latched dead.
fn usable() -> bool {
    READY.load(Ordering::Acquire) && RECOVERY.live()
}

/// Reset the device and latch the driver dead. The command timed out with
/// the resets spent (`latched` means the policy already says dead), or a
/// completion arrived that was never submitted.
///
/// VirtIO has no cancel. The chain stays in the ring, and the device may
/// still DMA the header, the staging buffer and the status byte. That write
/// stays inert: every buffer is driver-owned `static` storage, so it cannot
/// reach a popped frame; the descriptors are not returned to the free list
/// and a dead device's slots stay taken, so a stale completion cannot land
/// on a live chain. Once latched, the driver requests a reset without waiting
/// for confirmation. Block I/O stays off until reboot.
fn latch_dead(link: &Link, reason: &str, latched: bool) {
    if !latched && !RECOVERY.latch() {
        return;
    }
    link.write_status(0);
    READY.store(false, Ordering::Release);
    azos_records::kerr!("[VIRTIO-BLK] Error: {} - device reset, block I/O disabled", reason);
}

/// Commands in `late` (a slot bitmap, each one in the device) ran out of
/// budget at tick `now`. Reset and program the same rings again, or, with
/// the resets spent, latch the driver dead. The late commands end `Timeout`.
/// A reset ends the others `Reset`. Called by `reap` with no queue lock held.
/// The `READY` check and the verdict are under `BLK_LOCK`, so [`park`] has
/// either cleared `READY` first or waits for this reset to finish. A timeout
/// never programs a parked device again.
fn timed_out(late: u32, now: u64) {
    let guard = BLK_LOCK.lock();
    if !READY.load(Ordering::Acquire) {
        return;
    }
    let dev = *guard;
    let dev = &dev;
    let first = late.trailing_zeros() as usize;
    // SAFETY: the slot's command is in the device; its header was written at
    // start and is not written again until the slot is released.
    let sector = unsafe { core::ptr::read_volatile(&raw const (*BLK_DMA.hdr(first)).sector) };
    let budget = proto::budget_us(SLOT_OP[first].load(Ordering::Relaxed));
    let waited_ms = budget / 1000 + now.saturating_sub(SLOT_DEADLINE[first].load(Ordering::Relaxed))
        * 1000 / azos_time::TIMER_FREQ;
    let verdict = RECOVERY.timed_out(sector, waited_ms, (now / azos_time::TIMER_FREQ) as u32);
    // The verdict is taken under the lock (a `park` clears READY under it and
    // then waits for a reset in progress); the reset wait is not.
    drop(guard);
    match verdict {
        Verdict::Reset => {
            azos_records::kerr!("[VIRTIO-BLK] request timeout at sector {}: resetting the device", sector);
            let stopped = stopped(&dev.link);
            let ok = stopped && reprogram(dev, late);
            if !ok {
                dev.link.write_status(0);
                READY.store(false, Ordering::Release);
                azos_records::kerr!("[VIRTIO-BLK] Error: {} - block I/O disabled",
                    if stopped { "the reset device would not program again" } else { "the device did not confirm its reset" });
            } else {
                azos_records::kprintln!("[VIRTIO-BLK] device reset and programmed again: block I/O resumed");
            }
            RECOVERY.reset_done(ok, sector, waited_ms);
            if !ok {
                mark_late(dev, late);
            }
        }
        Verdict::Latch => {
            latch_dead(&dev.link, "request timeout, resets spent", true);
            mark_late(dev, late);
        }
        Verdict::Handled => {}
    }
}

/// Commands in `late` end `Timeout`, and [`HwQueue::release`] leaves their slots taken while the driver is dead.
fn mark_late(dev: &BlkDev, late: u32) {
    for t in 0..dev.slots {
        if late & (1 << t) != 0 {
            SLOT_STATUS[t].store(proto::S_TIMEOUT, Ordering::Relaxed);
            SLOT_DONE[t].store(true, Ordering::Release);
        }
    }
}

/// The driver has read back status 0, so the device no longer touches the rings or the
/// staging buffers. Negotiate again, require the same device, give it every
/// queue over the same memory, end the commands it held (`late` as `Timeout`,
/// the others as `Reset`), and set DRIVER_OK. Each queue is emptied under its
/// lock, so a `start` either submitted already or sees the reset. `false` when
/// the device is not the one brought up, or a queue did not program.
fn reprogram(dev: &BlkDev, late: u32) -> bool {
    let link = &dev.link;
    // The device is reset and nothing submits to it (the policy says it is being reset; `start` checks that under the queue
    // lock).
    let Ok(f) = begin(link, WANTED, dev.dma.translated()) else { return false };
    if f.accepted != dev.accepted || link.config64(0) != Some(dev.capacity)
        || block_shift_of(link, f.accepted as u32) != Some(dev.block_shift)
    {
        azos_records::kerr!("[VIRTIO-BLK] the reset device offers other features or another size");
        return false;
    }
    for q in 0..dev.queues {
        let mut queue = QLOCK[q].lock();
        if queue.vq.reprogram(link, q as u32).is_err() {
            return false;
        }
        for t in (0..dev.slots).filter(|&t| proto::queue_of(t, dev.queues) == q) {
            if SLOT_INFLIGHT[t].load(Ordering::Acquire) && !SLOT_DONE[t].load(Ordering::Acquire) {
                let st = if late & (1 << t) != 0 { proto::S_TIMEOUT } else { proto::S_RESET };
                SLOT_STATUS[t].store(st, Ordering::Relaxed);
                SLOT_DONE[t].store(true, Ordering::Release);
            }
        }
    }
    link.driver_ok();
    true
}

/// Take the completions queue `q` has posted, free each chain and mark the
/// slot done. A completion that names no in-flight command on this queue
/// would complete some later command before its DMA, so the driver latches
/// dead. `bq` is queue `q`, behind `QLOCK[q]`.
fn drain(q: usize, bq: &mut BlkQueue) {
    let BlkQueue { vq, chains, dev } = bq;
    let bad = vq.bad_completions;
    while let Some((id, written)) = vq.poll_with_len() {
        let found = (0..dev.slots).find(|&t| {
            proto::queue_of(t, dev.queues) == q
                && SLOT_INFLIGHT[t].load(Ordering::Relaxed)
                && !SLOT_DONE[t].load(Ordering::Relaxed)
                && chains[t].head == id
        });
        let Some(t) = found else {
            latch_dead(&dev.link, "foreign completion id", false);
            return;
        };
        let ch = chains[t];
        for &d in &ch.descs[..ch.n] {
            vq.free_desc(d);
        }
        // The device wrote the status by DMA. Read it volatile so the sentinel
        // stored at submit is not constant-folded into the compare.
        // `Virtq::poll_with_len`'s acquire fence sits between the used index and this read.
        // SAFETY: the device returned slot `t`'s chain, so it writes neither its status byte nor its buffer any more.
        let status = unsafe {
            // Behind a non-coherent device, drop lines over the status byte and any read data it wrote.
            dev.dma.sync_for_cpu(BLK_DMA.status(t), 1, Direction::FromDevice);
            if ch.read_len != 0 {
                dev.dma.sync_for_cpu(BLK_DMA.buf(t), ch.read_len, Direction::FromDevice);
            }
            core::ptr::read_volatile(BLK_DMA.status(t))
        };
        let st = proto::status_for_written(status, ch.read_len, written);
        SLOT_STATUS[t].store(st, Ordering::Relaxed);
        SLOT_DONE[t].store(true, Ordering::Release);
    }
    if vq.bad_completions != bad {
        latch_dead(&dev.link, "completion id out of range or repeated", false);
    }
}

/// The device has answered a discard (`hw_status` says how, once per boot).
static DISCARD_ANSWERED: AtomicBool = AtomicBool::new(false);

/// Map a finished command's status byte to what the layer is told.
fn hw_status(op: u8, st: u8) -> HwStatus {
    let s = proto::status_of(op == OP_DATA, st);
    match s {
        HwStatus::Ok => RECOVERY.answered(),
        HwStatus::Io => azos_records::kerr!("[VIRTIO-BLK] Error: status {}", st),
        _ => {}
    }
    // Log the first discard's answer once. A refusal turns file-system discard off, and would be silent otherwise.
    if op == OP_DISCARD && s != HwStatus::Io && !DISCARD_ANSWERED.swap(true, Ordering::Relaxed) {
        if s == HwStatus::Ok {
            azos_records::kprintln!("[VIRTIO-BLK] discard: the device took the first one");
        } else {
            azos_records::kwarn!("[VIRTIO-BLK] discard: the device refused the first one (status {})", st);
        }
    }
    s
}

/// The device as the request layer drives it.
pub struct VirtioBlk;

/// The one virtio-blk device the request layer binds.
pub static VIRTIO_BLK: VirtioBlk = VirtioBlk;

/// Put the chain of slot `t` on its queue: `data` is the bytes of its staging buffer and whether the device writes them. The slot is the caller's (`claim`).
fn send(t: usize, rtype: u32, op: u8, sector: u64, data: Option<(usize, bool)>, budget: u64) -> Result<(), ()> {
    let idle = Idle::of(t).ok_or(())?;
    let q = proto::queue_of(t, Shape::now().queues);
    let mut queue = QLOCK[q].lock();
    if !READY.load(Ordering::Acquire) || RECOVERY.dead() || queue.vq.num() == 0 {
        return Err(());
    }
    // Take posted completions first. One that names nothing in flight
    // latches the driver dead before this command could look complete.
    drain(q, &mut queue);
    if RECOVERY.dead() {
        return Err(());
    }
    if RECOVERY.resetting() {
        // Claimed before the reset: the device is being programmed
        // again, so the command ends now as one the reset abandoned.
        SLOT_OP[t].store(op, Ordering::Relaxed);
        SLOT_STATUS[t].store(proto::S_RESET, Ordering::Relaxed);
        SLOT_DONE[t].store(true, Ordering::Relaxed);
        SLOT_REPORTED[t].store(false, Ordering::Release);
        SLOT_INFLIGHT[t].store(true, Ordering::Release);
        return Ok(());
    }
    let BlkQueue { vq, chains, dev } = &mut *queue;

    // Chain: header, optional data, status. `slots_usable` holds
    // `DESCS_PER_REQUEST` per slot, so this does not fail while the driver is alive.
    let mut descs = [0usize; proto::DESCS_PER_REQUEST];
    let n = if data.is_some() { 3 } else { 2 };
    for i in 0..n {
        match vq.alloc_desc() {
            Some(d) => descs[i] = d,
            None => {
                for &d in &descs[..i] {
                    vq.free_desc(d);
                }
                return Err(());
            }
        }
    }
    let (d_hdr, d_status) = (descs[0], descs[n - 1]);

    let dma = dev.dma;
    idle.head(rtype, sector);
    // Behind a non-coherent device, push the header and the sentinel
    // status to RAM. Clean the buffer when the device reads it, and
    // flush it for a read so a stale line is not written back over the device.
    // SAFETY: this slot's staging bytes, the CPU's (`Idle`), inside their arrays.
    unsafe {
        dma.sync_for_device(BLK_DMA.hdr(t).cast::<u8>(), core::mem::size_of::<BlkReqHdr>(), Direction::ToDevice);
        dma.sync_for_device(BLK_DMA.status(t), 1, Direction::FromDevice);
        if let Some((len, dev_writes)) = data {
            dma.sync_for_device(BLK_DMA.buf(t), len, if dev_writes { Direction::FromDevice } else { Direction::ToDevice });
        }
    }

    vq.set_desc(d_hdr, dev.hdr_bus + t as u64 * HDR_STRIDE, core::mem::size_of::<BlkReqHdr>() as u32, 0);
    vq.link(d_hdr, descs[1]);
    let mut read_len = 0;
    if let Some((len, dev_writes)) = data {
        vq.set_desc(descs[1], dev.buf_bus + t as u64 * BUF_STRIDE, len as u32, if dev_writes { VIRTQ_DESC_F_WRITE } else { 0 });
        vq.link(descs[1], d_status);
        if dev_writes {
            read_len = len;
        }
    }
    vq.set_desc(d_status, dev.status_bus + t as u64 * STATUS_STRIDE, 1, VIRTQ_DESC_F_WRITE);

    chains[t] = Chain { head: d_hdr, descs, n, read_len };
    SLOT_OP[t].store(op, Ordering::Relaxed);
    SLOT_STATUS[t].store(proto::S_PENDING, Ordering::Relaxed);
    // Look before reading the credit, so the baseline includes a stall that ended just now.
    watch();
    SLOT_CREDIT[t].store(STALL.credit(), Ordering::Relaxed);
    SLOT_DEADLINE[t].store(deadline_after_us(budget), Ordering::Relaxed);
    SLOT_DONE[t].store(false, Ordering::Relaxed);
    // After the other stores: a reaper that sees this clear must not see the previous `SLOT_DONE`.
    SLOT_REPORTED[t].store(false, Ordering::Release);
    SLOT_INFLIGHT[t].store(true, Ordering::Release);

    vq.submit(&dev.link, q as u32, d_hdr);
    Ok(())
}

/// The serial number, by `T_GET_ID`. Nothing else is on the queues: the layer would be handed the end of a command it did not start.
fn serial_number() -> Option<[u8; proto::ID_BYTES]> {
    let Claim::Tag(tag) = VIRTIO_BLK.claim() else { return None };
    let (t, queues) = (tag as usize, Shape::now().queues);
    let budget = proto::budget_us(OP_DATA);
    if send(t, proto::T_GET_ID, OP_DATA, 0, Some((proto::ID_BYTES, true)), budget).is_err() {
        VIRTIO_BLK.release(tag);
        return None;
    }
    // Ours, not the layer's, however it ends.
    SLOT_REPORTED[t].store(true, Ordering::Release);
    let until = deadline_after_us(budget);
    while !SLOT_DONE[t].load(Ordering::Acquire) {
        if RECOVERY.dead() || azos_time::now() >= until {
            // The device may still write the buffer: the slot stays taken.
            return None;
        }
        let q = proto::queue_of(t, queues);
        drain(q, &mut QLOCK[q].lock());
        pause(until);
    }
    let mut serial = [0; proto::ID_BYTES];
    let ok = SLOT_STATUS[t].load(Ordering::Relaxed) == proto::S_OK;
    VIRTIO_BLK.copy_out(tag, 0, &mut serial);
    VIRTIO_BLK.release(tag);
    ok.then_some(serial)
}

impl HwQueue for VirtioBlk {
    fn caps(&self) -> HwCaps {
        // The layer asks after `blkdev::init` found the device ready.
        let shape = Shape::now();
        HwCaps {
            sectors: CAPACITY.load(Ordering::Relaxed),
            block_shift: shape.block_shift,
            max_sectors: BLK_DMA_SECTORS as u32,
            max_discard_sectors: shape.discard_max,
            fua: false,
        }
    }

    /// `None` too for a read-only disk: it is asked for to be written.
    fn name(&self) -> Option<DiskName> {
        if Shape::now().readonly {
            return None;
        }
        let path = match function() {
            Some(function) => DiskPath::Pci { function, port: None },
            None => DiskPath::Mmio(mmio_base()? as u64),
        };
        Some(DiskName { path, id: DiskId::serial(&serial_number()?)? })
    }

    /// The device is its disk: another one is another device. `name` would put a command beside the layer's.
    fn still(&self, _name: &DiskName) -> bool {
        usable()
    }

    fn cpu(&self) -> usize {
        azos_arch::Cpu::hart_id(&azos_arch::ARCH)
    }

    /// A slot is claimed with one atomic, filled by its owner alone and published under its queue's lock.
    fn queues(&self) -> usize {
        Shape::now().queues
    }

    fn claim(&self) -> Claim {
        // Out of service is `Busy`, not `Dead`: the layer keeps the request until the device is back.
        if RECOVERY.resetting() || PARKED.load(Ordering::Acquire) != 0 {
            return Claim::Busy;
        }
        if !usable() {
            return Claim::Dead;
        }
        let shape = Shape::now();
        match slot_take(proto::queue_of(self.cpu(), shape.queues), shape.queues, shape.slots) {
            Some(t) => Claim::Tag(t as u8),
            None => Claim::Busy,
        }
    }

    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        let t = tag as usize;
        let (dev, capacity) = (Shape::now(), CAPACITY.load(Ordering::Relaxed));
        // No FUA on this device: the layer does not send it (`HwCaps::fua`).
        if t >= dev.slots || !READY.load(Ordering::Acquire) || RECOVERY.dead() || cmd.fua {
            return Err(());
        }
        let (rtype, op, sector, data, budget): (u32, u8, u64, Option<(usize, bool)>, u64) = match cmd.op {
            HwOp::Read | HwOp::Write => {
                let write = cmd.op == HwOp::Write;
                let bytes = cmd.sectors as usize * SECTOR_SIZE;
                let end = cmd.lba.checked_add(cmd.sectors as u64).ok_or(())?;
                if cmd.sectors == 0 || cmd.sectors as usize > BLK_DMA_SECTORS || end > capacity
                    || (write && (dev.readonly || cmd.segs.iter().map(|s| s.len()).sum::<usize>() != bytes))
                {
                    return Err(());
                }
                if write {
                    let idle = Idle::of(t).ok_or(())?;
                    let mut off = 0;
                    for s in cmd.segs {
                        if !idle.put(off, s) {
                            return Err(());
                        }
                        off += s.len();
                    }
                }
                (if write { proto::T_OUT } else { proto::T_IN }, OP_DATA, cmd.lba,
                 Some((bytes, !write)), proto::budget_us(OP_DATA))
            }
            HwOp::Flush => {
                if !dev.flush {
                    // Never sent when flush was not offered (virtio 1.2
                    // section 5.2.6.2). The command ends at once as unsupported.
                    SLOT_OP[t].store(OP_FLUSH, Ordering::Relaxed);
                    SLOT_STATUS[t].store(proto::S_UNSUPP, Ordering::Relaxed);
                    SLOT_DONE[t].store(true, Ordering::Relaxed);
                    SLOT_REPORTED[t].store(false, Ordering::Release);
                    SLOT_INFLIGHT[t].store(true, Ordering::Release);
                    return Ok(());
                }
                (proto::T_FLUSH, OP_FLUSH, 0, None, proto::budget_us(OP_FLUSH))
            }
            HwOp::Discard => {
                let end = cmd.lba.checked_add(cmd.sectors as u64).ok_or(())?;
                if dev.discard_max == 0 || cmd.sectors == 0 || cmd.sectors > dev.discard_max
                    || end > capacity || dev.readonly
                {
                    return Err(());
                }
                let seg = proto::discard_segment(cmd.lba, cmd.sectors);
                // Gate canary `blk-discard-unmap-canary`: the segment carries
                // `unmap` again, which the device must refuse.
                #[cfg(feature = "blk-discard-unmap-canary")]
                let seg = { let mut s = seg; s[12] = 1; s };
                if !Idle::of(t).is_some_and(|idle| idle.put(0, &seg[..proto::DISCARD_SEG_BYTES])) {
                    return Err(());
                }
                // The segment is the data descriptor. The header sector is unused.
                (proto::T_DISCARD, OP_DISCARD, 0, Some((proto::DISCARD_SEG_BYTES, false)),
                 proto::budget_us(OP_DISCARD))
            }
        };

        send(t, rtype, op, sector, data, budget)
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        let dev = Shape::now();
        for q in 0..dev.queues {
            drain(q, &mut QLOCK[q].lock());
        }
        let now = watch();
        // Out of budget first: the reset ends every command the device held, and the loop below reports them.
        if RECOVERY.live() {
            let late = (0..dev.slots)
                .filter(|&t| {
                    SLOT_INFLIGHT[t].load(Ordering::Acquire)
                        && !SLOT_DONE[t].load(Ordering::Acquire)
                        && STALL.expired(now, SLOT_DEADLINE[t].load(Ordering::Relaxed), SLOT_CREDIT[t].load(Ordering::Relaxed))
                })
                .fold(0u32, |m, t| m | 1 << t);
            if late != 0 {
                timed_out(late, now);
            }
        }
        let dead = RECOVERY.dead();
        let mut n = 0;
        for t in 0..dev.slots {
            let flags = ReportFlags { inflight: &SLOT_INFLIGHT[t], done: &SLOT_DONE[t], reported: &SLOT_REPORTED[t] };
            let Some(done) = report_once(&QLOCK[proto::queue_of(t, dev.queues)], flags, dead, || ()) else {
                continue;
            };
            // Only this reaper reads these, and nothing rewrites them until the layer releases the slot.
            let status = if done {
                hw_status(SLOT_OP[t].load(Ordering::Relaxed), SLOT_STATUS[t].load(Ordering::Relaxed))
            } else {
                // The device died with this command in it: no data to trust.
                HwStatus::Io
            };
            out[n] = HwDone { tag: t as u8, status, again: false };
            n += 1;
        }
        n
    }

    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]) {
        let t = tag as usize;
        let done = SLOT_DONE.get(t).is_some_and(|d| d.load(Ordering::Acquire));
        let inflight = SLOT_INFLIGHT.get(t).is_some_and(|f| f.load(Ordering::Acquire));
        if !proto::staging_returned(SLOT_BUSY.load(Ordering::Acquire), inflight, done, t, SLOTS)
            || off.checked_add(dst.len()).is_none_or(|e| e > BLK_DMA_BYTES)
        {
            return;
        }
        // SAFETY: the device posted this slot's completion (`drain`
        // synchronised the buffer for the CPU), so it is done with the staging
        // buffer; the slot is still the caller's until `release`.
        unsafe { core::ptr::copy_nonoverlapping(BLK_DMA.buf(t).add(off), dst.as_mut_ptr(), dst.len()) };
    }

    fn parked(&self) -> bool {
        PARKED.load(Ordering::Acquire) != 0
    }

    fn release(&self, tag: u8) {
        let t = tag as usize;
        if RECOVERY.dead() {
            // The device is dead, so a command it could not recall may still
            // write this slot. The slot stays taken. A reset that came back
            // confirmed its stop first, and those slots are free again.
            return;
        }
        SLOT_INFLIGHT[t].store(false, Ordering::Release);
        slot_give(t);
    }

    fn wait(&self, until_ns: u64) -> bool {
        // Lockdep (N1): the device wait, with nothing spinning held under it.
        azos_sync::lockdep::might_wait_device("virtio-blk wait");
        #[cfg(feature = "blk-wait-probe")]
        WAITS.fetch_add(1, Ordering::Relaxed);
        let base_held = caller_pi_held();
        // Gate canary: the pre-F1 shape, a driver lock held across the whole
        // wait; `blk-wait-probe` must count it.
        let canary = core::cell::RefCell::new(if cfg!(feature = "blk-lock-wait-canary") { Some(QLOCK[0].lock()) } else { None });
        #[cfg(feature = "blk-wait-probe")]
        if caller_pi_held() > base_held {
            WAITS_LOCKED.fetch_add(1, Ordering::Relaxed);
        }
        let _ = base_held;

        if !irq_mode() {
            return false;
        }
        let tid = azos_sync::waitqueue::caller_tid();
        let Some(f) = BLOCK_FN.get().filter(|_| tid != 0 && tid != u32::MAX) else {
            return false;
        };
        // Re-check after listing the waiter. A completion posted earlier
        // raised its interrupt before a wake could land.
        let slept = WAITER.park(
            tid,
            || !RECOVERY.live() || completions_pending(&canary),
            || {
                let s = f(ns_to_ticks(until_ns));
                if s {
                    IRQ_SLEPT.fetch_add(1, Ordering::Relaxed);
                    let done = || RECOVERY.live() && completions_pending(&canary);
                    if IRQ_WATCH.silent(IRQ_TAKEN.load(Ordering::Relaxed), azos_time::now(), azos_time::TIMER_FREQ, done) {
                        azos_records::kwarn!("[VIRTIO-BLK] {}", SILENT_DISK);
                    }
                }
                s
            },
        );
        drop(canary);
        slept
    }
}

/// True when the device has finished a command the layer has not been told.
/// The used rings are drained so `reap` finds them marked. `held` is queue 0's
/// guard when this task already holds it (the lock-across-wait canary).
fn completions_pending(held: &core::cell::RefCell<Option<MutexGuard<'_, BlkQueue>>>) -> bool {
    let shape = Shape::now();
    for q in 0..shape.queues {
        match held.borrow_mut().as_deref_mut().filter(|_| q == 0) {
            Some(queue) => drain(q, queue),
            None => drain(q, &mut QLOCK[q].lock()),
        }
    }
    (0..shape.slots).any(|t| {
        SLOT_INFLIGHT[t].load(Ordering::Acquire)
            && SLOT_DONE[t].load(Ordering::Acquire)
            && !SLOT_REPORTED[t].load(Ordering::Relaxed)
    })
}
