// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! This file owns the NVMe controllers, one [`Nvme`] each; the wire protocol is `azos_nvme`.
//! Timeout recovery reuses queue and staging pages only after `CSTS.RDY` clears.
//! A command past its budget is aborted first. One that outlives the Abort resets the controller. A reset that fails, or too many in a row, latches the driver dead (`BLOCK_LATCH`).
//! An Abort never frees a slot: the command's own completion does, or a stop the controller confirmed.

use azos_drv_api::block::{BlockError, DiskId, DiskName, DiskPath, EraseStep, OwnErase};
use crate::queue::{Claim, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, HW_TAGS_MAX};
use azos_drv_api::block::{DeviceWait, IrqWatch, StallClock, SECTOR_SHIFT, SILENT_DISK, STALL_GAP_US, STALL_SAY_EVERY_US};
use azos_drv_api::recovery::{Class, Recovery, Verdict};
use azos_drvkit::Mmio;
use azos_records::kprintln;
use azos_drv_virtio::virtio::blk_proto::queue_of;
use azos_drv_virtio::virtio::pci::msix_selftest::{kernel_bar, map_bars, settle, Lease, MsiRoute, SelftestError};
use crate::nvme_route::{self as route_math, qid_of, CpuVectors, Late, QueueTokens, SlotNow, MAXQ, VEC_ADMIN};
pub use crate::nvme_route::{PerCpuRoute, Polled, QueueRoute};

/// Every single-CPU MSI route (an IMSIC file, a local APIC) is one CPU's vectors.
impl<R: MsiRoute> CpuVectors for R {
    fn prepare(&mut self, n: u16) -> bool {
        MsiRoute::prepare(self, n)
    }
    fn target(&self, vec: u16) -> (u64, u32) {
        MsiRoute::target(self, vec)
    }
    fn isr_token(&self, vec: u16) -> u32 {
        MsiRoute::isr_token(self, vec)
    }
    fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
        MsiRoute::release_quiesced(self, disarm)
    }
}
use azos_dma::{Direction, DmaDomain, DmaError};
use crate::dma_pages::{alloc_mapped, in_runs, DmaPages};
use azos_nvme as proto;
use azos_pci::{BarWindow, ConfigSpace, FunctionInfo};
use azos_sync::kmutex::Mutex;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

const SECTOR_SIZE: usize = 512;
const PAGE: usize = proto::PAGE_SIZE;

/// Commands in flight at once (Kconfig `NVME_INFLIGHT`).
const SLOTS: usize = azos_limits::NVME_INFLIGHT as usize;
/// Bounce pages per slot (Kconfig `NVME_SLOT_KB`).
const SLOT_PAGES: usize = azos_limits::NVME_SLOT_KB as usize * 1024 / PAGE;
/// Entries of the I/O queues at most (Kconfig `NVME_QUEUE_DEPTH`): [`Dev::depth`] is what the controller takes of it.
const IO_DEPTH: u16 = azos_limits::NVME_QUEUE_DEPTH as u16;
const ADMIN_DEPTH: u16 = 8;
const _: () = assert!(SLOTS >= 1 && SLOTS <= HW_TAGS_MAX && SLOTS < IO_DEPTH as usize);
const _: () = assert!(MAXQ >= 1 && MAXQ <= 8);
const _: () = assert!(SLOT_PAGES >= 1 && SLOT_PAGES <= 32);
// Each run and each MSI-X doorbell is one DMA mapping, shared with virtio on the default domain.
const _: () = assert!(CONTROLLERS * (MAX_RUNS + 1 + MAXQ) <= azos_limits::DMA_MAP_ENTRIES as usize, "NVMe mappings exceed DMA_MAP_ENTRIES");
// The submission queue is one page of 64-byte entries.
const _: () = assert!(IO_DEPTH as usize * proto::SQE_BYTES <= PAGE);
// A PRP entry is 8 bytes, and the list must cover every bounce page but the first.
const _: () = assert!(SLOT_PAGES - 1 <= LIST_BYTES / 8 && LIST_BYTES <= PAGE);

/// One slot's PRP list, aligned to its size: a list starts anywhere in a page and must not run past its end.
const LIST_BYTES: usize = {
    let n = (SLOT_PAGES * 8).next_power_of_two();
    if n < 64 { 64 } else { n }
};
const LISTS_PER_PAGE: usize = PAGE / LIST_BYTES;
const LIST_PAGES: usize = SLOTS.div_ceil(LISTS_PER_PAGE);

/// Runs a controller owns at most, each one mapping: a staging run per slot, and the queues and lists, which are two runs
/// unless memory is in pieces, when they are a page each; with them the page of Identify after a reset, and the one of an erase's log.
const MAX_RUNS: usize = 3 + crate::own_erase::ON as usize + 2 * MAXQ + LIST_PAGES + SLOTS;

/// Kconfig `BLK_CMD_BUDGET_MS` and `BLK_FLUSH_BUDGET_MS`. `reap` enforces them at least once per slice.
const IO_TIMEOUT_US: u64 = azos_limits::BLK_CMD_BUDGET_MS as u64 * 1000;
const FLUSH_TIMEOUT_US: u64 = azos_limits::BLK_FLUSH_BUDGET_MS as u64 * 1000;
const ADMIN_TIMEOUT_US: u64 = if IO_TIMEOUT_US > 1_000_000 { IO_TIMEOUT_US } else { 1_000_000 };
/// What an aborted command gets to end before the controller is reset.
const ABORT_GRACE_US: u64 = if IO_TIMEOUT_US < 1_000_000 { IO_TIMEOUT_US } else { 1_000_000 };

/// The longest a sleeping controller may take to answer again (Kconfig `NVME_SLEEP_CEILING_US`). 0: it is not told to sleep.
const SLEEP_CEILING_US: u32 = azos_limits::NVME_SLEEP_CEILING_US as u32;

/// Driver cap on sectors per Dataset Management range. The request queue splits larger discards.
const DSM_RANGE_MAX_SECTORS: u32 = 65536;

/// Why [`attach`] did not bring the controller up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeError {
    /// Not class 01:08:02.
    NotNvme,
    /// Every place for a controller is taken (Kconfig `NVME_CONTROLLERS`).
    NoPlace,
    /// Not the boot disk ([`crate::boot_part`]), and not usable as a data disk.
    NotBootDisk,
    Bars(SelftestError),
    /// BAR 0 is not a memory BAR.
    NoRegisters,
    /// `CAP` says no NVM command set or no 4 KiB page support.
    Capabilities,
    /// A doorbell the driver would ring lies past BAR 0's size.
    RegistersOutsideBar,
    /// `CSTS.RDY` did not follow `CC.EN` in time, or `CSTS.CFS` came up.
    Timeout,
    NoMemory,
    /// The function's DMA domain refused a mapping, the interrupt doorbell, or translating.
    Dma,
    /// An admin command failed (named) or timed out.
    Admin(&'static str),
    /// No active namespace, or the first one is empty, has metadata, or blocks the driver does not take.
    Format,
}

/// What bring-up decides. Queues move behind `qlock`; admin cursors are copied
/// for a reset. `ready` and `recovery` say whether the driver is up.
#[derive(Clone, Copy)]
struct Dev {
    /// CPU address of BAR 0 (the registers).
    bar: usize,
    dstrd: u32,
    /// The namespace driven: the first active one.
    nsid: u32,
    /// Its logical block as a power of two of bytes.
    lba_shift: u8,
    /// Its size in 512-byte sectors.
    capacity: u64,
    /// The controller's serial number, or the namespace's NGUID or EUI-64.
    name: Option<DiskName>,
    vwc: bool,
    /// The controller implements Dataset Management (`ONCS` bit 2).
    discard: bool,
    /// The command that erases this namespace and no other, in a build that has a use for it.
    own_erase: Option<proto::OwnErase>,
    /// Which of its formats the namespace has (`FLBAS`).
    flbas: u8,
    /// The page a log is read into: CPU and bus address.
    log: (usize, u64),
    /// The page Identify is read into after a reset.
    again: (usize, u64),
    /// The disk that was brought up.
    identity: proto::Identity,
    /// RTD3 Entry Latency from Identify, microseconds (0: not reported): shutdown's wait for `CSTS.SHST`.
    rtd3e_us: u32,
    /// Sectors one command carries: slot size, MDTS, 65536 (NLB is 16 bits).
    max_sectors: u32,
    /// CPU address of the admin SQ. The bus address is the physical address unless the domain translates.
    asq: usize,
    asq_pa: u64,
    acq: usize,
    acq_pa: u64,
    a_tail: u16,
    a_cq: proto::CqCursor,
    a_cid: u16,
    /// Abort commands the controller holds at once, minus one.
    abort_limit: u8,
    /// I/O queue pairs created (`1..=MAXQ`).
    queues: usize,
    /// Entries of each I/O queue.
    depth: u16,
    /// The controller arbitrates by priority (`CC.AMS`), and the queue it serves first.
    weighted: bool,
    urgent: Option<usize>,
    /// MSI-X routed (completions raise the queues' vectors).
    irq: bool,
    /// The PCI requester id.
    rid: u32,
    /// `CAP.TO`: how long `CSTS.RDY` may take to follow `CC.EN`.
    ready_ms: u64,
    /// The function's DMA domain: caches are maintained around its DMA when it is not coherent.
    dma: &'static dyn DmaDomain,
}

const DEV_ZERO: Dev = Dev {
    bar: 0,
    dstrd: 0,
    nsid: 0,
    lba_shift: SECTOR_SHIFT,
    capacity: 0,
    name: None,
    vwc: false,
    discard: false,
    own_erase: None,
    flbas: 0,
    log: (0, 0),
    again: (0, 0),
    identity: proto::Identity::NONE,
    rtd3e_us: 0,
    max_sectors: 0,
    asq: 0,
    asq_pa: 0,
    acq: 0,
    acq_pa: 0,
    a_tail: 0,
    a_cq: proto::CqCursor::new(),
    a_cid: 0,
    abort_limit: 0,
    queues: 1,
    depth: IO_DEPTH,
    weighted: false,
    urgent: None,
    irq: false,
    rid: 0,
    ready_ms: 0,
    dma: azos_dma::registry::fallback(),
};

/// One I/O queue pair. Its fields move at runtime behind the pair's `qlock`.
struct Queue {
    /// CPU and device addresses of the submission and completion queue pages.
    sq: usize,
    cq: usize,
    sq_pa: u64,
    cq_pa: u64,
    /// Next free entry of the submission queue.
    tail: u16,
    /// The controller's submission head, from the last completion.
    sq_head: u16,
    cur: proto::CqCursor,
}

const QUEUE_ZERO: Queue = Queue { sq: 0, cq: 0, sq_pa: 0, cq_pa: 0, tail: 0, sq_head: 0, cur: proto::CqCursor::new() };

/// The admin queue once the controller is up: Abort commands, and one at a time that somebody waits for ([`OwnErase`]).
/// Taken inside a queue lock, never the other way round, and never held across a device wait.
struct AdminRing {
    tail: u16,
    cq: proto::CqCursor,
    cid: u16,
    /// Abort commands the controller has not answered.
    aborts: u16,
    asked: Asked,
}

/// The admin command somebody waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// None since the controller was last brought up.
    Nothing,
    /// The controller has it, under this id.
    Waiting(u16),
    Ended { ok: bool },
}

impl AdminRing {
    /// As bring-up left it: every command answered.
    fn of(d: &Dev) -> Self {
        AdminRing { tail: d.a_tail, cq: d.a_cq, cid: d.a_cid, aborts: 0, asked: Asked::Nothing }
    }

    /// Take the answers there are.
    fn drain(&mut self, dev: &Dev) {
        while self.aborts != 0 || matches!(self.asked, Asked::Waiting(_)) {
            let Some(e) = cqe_peek(dev.dma, dev.acq, &self.cq) else { return };
            self.cq.advance(ADMIN_DEPTH);
            dev.ring_cq(0, self.cq.head as u32);
            if self.asked == Asked::Waiting(e.cid()) {
                self.asked = Asked::Ended { ok: e.is_success() };
            } else {
                self.aborts = self.aborts.saturating_sub(1);
            }
        }
    }

    fn full(&self) -> bool {
        self.aborts + matches!(self.asked, Asked::Waiting(_)) as u16 >= ADMIN_DEPTH - 1
    }

    fn send(&mut self, dev: &Dev, mk: impl FnOnce(u16) -> proto::Sqe) -> u16 {
        self.cid = self.cid.wrapping_add(1);
        sqe_write(dev.dma, dev.asq, self.tail, &mk(self.cid));
        self.tail = proto::ring_next(self.tail, ADMIN_DEPTH);
        azos_dma::order::io_wmb();
        dev.ring_sq(0, self.tail as u32);
        self.cid
    }

    /// Send a command somebody waits for. `false`: not sent, or the one before it has no answer yet.
    fn ask(&mut self, dev: &Dev, usable: bool, mk: impl FnOnce(u16) -> proto::Sqe) -> bool {
        self.drain(dev);
        if !usable || self.full() || matches!(self.asked, Asked::Waiting(_)) {
            return false;
        }
        self.asked = Asked::Waiting(self.send(dev, mk));
        true
    }

    /// Ask for the end of command `target` of queue `sqid`. `false`: not asked.
    fn abort(&mut self, dev: &Dev, usable: bool, sqid: u16, target: u16) -> bool {
        self.drain(dev);
        if !usable || self.aborts > dev.abort_limit as u16 || self.full() {
            return false;
        }
        self.send(dev, |cid| proto::abort(cid, sqid, target));
        self.aborts += 1;
        true
    }
}

/// The memory of one controller, all written in bring-up.
struct Pages {
    /// Physical address and bytes of each run.
    runs: [(u64, usize); MAX_RUNS],
    runs_n: usize,
    /// Their DMA mappings, kept across a reset because the runs are reused.
    maps: azos_dma::owned::MapLog<MAX_RUNS>,
    /// Slot `i`'s staging run of `SLOT_PAGES`: CPU and device address.
    slot_va: [usize; SLOTS],
    slot_pa: [u64; SLOTS],
    /// Slot `i`'s PRP list.
    list_va: [usize; SLOTS],
    list_pa: [u64; SLOTS],
}

/// One controller, and the namespace driven on it.
pub struct Nvme {
    /// Written by [`attach`] alone, single-threaded, before `ready`. Read only after.
    dev: UnsafeCell<Dev>,
    /// Queue `i` moves behind `qlock[i]`.
    queues: UnsafeCell<[Queue; MAXQ]>,
    /// Bring-up writes them. After it a slot's pages are the owner's of the slot.
    pages: UnsafeCell<Pages>,
    /// Serializes one queue's SQE publish and reap. Never held across a device wait, and never two at once.
    qlock: [Mutex<()>; MAXQ],
    admin_ring: Mutex<AdminRing>,
    /// It drives a disk: the boot disk or a data disk.
    active: AtomicBool,
    /// The controller is enabled and accepts commands. Cleared by a failed bring-up or [`Nvme::latch_dead`].
    ready: AtomicBool,
    /// Live, resetting after a timeout, or latched dead until reboot.
    recovery: Recovery,
    /// Slot `i` holds a started command (set at start, cleared at release).
    slot_inflight: [AtomicBool; SLOTS],
    /// Slot `i`'s completion was drained from the completion queue.
    slot_done: [AtomicBool; SLOTS],
    /// Slot `i`'s completion (or death) was handed to the request layer.
    slot_reported: [AtomicBool; SLOTS],
    slot_status: [AtomicU16; SLOTS],
    /// Slot `i`'s first sector (for the timeout record).
    slot_lba: [AtomicU64; SLOTS],
    /// What slot `i` runs: [`OP_DATA`], [`OP_FLUSH`] or [`OP_DISCARD`].
    slot_op: [AtomicU8; SLOTS],
    /// Timebase tick by which slot `i`'s command must have completed.
    slot_deadline: [AtomicU64; SLOTS],
    /// Timebase tick at which slot `i`'s command was started.
    slot_started: [AtomicU64; SLOTS],
    /// Bit `i` set once slot `i`'s command ran out of budget and was given [`ABORT_GRACE_US`] more.
    slot_aborted: AtomicU32,
    /// The stall credit when slot `i`'s command was submitted, or aborted.
    slot_credit: [AtomicU64; SLOTS],
    /// Bumped at each start of a command on slot `i`, so a recovery names a command, not just a slot.
    slot_gen: [AtomicU32; SLOTS],
    /// Bit `i` set while a recovery owns slot `i`'s timeout: no reap ends it `Io`, whatever the device state.
    slot_claimed: AtomicU32,
    /// Bit `i` set while a command owns slot `i`; claimed with `fetch_or`.
    slot_busy: AtomicU32,
    /// Time the guest did not run while a command was in flight, so budgets count controller time.
    stall: StallClock,
    /// Tokens [`msi_irq`] matches: the admin vector and one per I/O queue (`u32::MAX`: none).
    tokens: QueueTokens,
    /// CPU address of the MSI-X table's BAR, and the table, once the controller signals by it: [`point_queue`] rewrites an entry.
    msix: azos_sync::SpinLock<Option<(usize, azos_pci::MsixInfo)>>,
    /// The CPU that takes each I/O queue's interrupt; `u32::MAX` for a queue whose vector is held masked.
    queue_cpu: [AtomicU32; MAXQ],
    irq_taken: AtomicU32,
    irq_slept: AtomicU32,
    /// The task asleep in [`HwQueue::wait`] (0: none). One sleeper is admitted here;
    /// the others sleep on the request layer's own wait queue.
    waiter: DeviceWait,
    irq_watch: IrqWatch,
}

// SAFETY: the cells are written in bring-up, which is single-threaded and ends with a release store to `ready`. After it
// `dev` and `pages` are only read, `queues[i]` is reached under `qlock[i]`, and a slot's staging run is its owner's.
unsafe impl Sync for Nvme {}

/// Controllers driven at once (Kconfig `NVME_CONTROLLERS`).
const CONTROLLERS: usize = azos_limits::NVME_CONTROLLERS as usize;
static NVMES: [Nvme; CONTROLLERS] = [const { Nvme::new() }; CONTROLLERS];

/// Waiters may sleep ([`enable_irq_sleep`]).
static IRQ_SLEEP: AtomicBool = AtomicBool::new(false);

const OP_DATA: u8 = 0;
const OP_FLUSH: u8 = 1;
const OP_DISCARD: u8 = 2;

/// Status values outside a completion's 11 bits: the budget ran out, or a reset
/// abandoned the command because another command's budget ran out.
const ST_TIMEOUT: u16 = 0xFFFF;
const ST_RESET: u16 = 0xFFFE;
/// Beside a completion's 11 bits: the controller does not say the command would fail again.
const ST_AGAIN: u16 = 1 << 11;

/// BAR 0's registers.
#[inline(always)]
fn regs(bar: usize) -> azos_drvkit::Window {
    // SAFETY: `bar` is BAR 0 mapped by `map_bars`; every offset used is a
    // register of the NVMe register map or a doorbell, inside it.
    unsafe { azos_drvkit::Window::new(bar) }
}

#[inline(always)]
fn rd32(bar: usize, off: usize) -> u32 {
    regs(bar).read32(off)
}

#[inline(always)]
fn wr32(bar: usize, off: usize, val: u32) {
    regs(bar).write32(off, val)
}

/// A 64-bit register as two 32-bit accesses, low dword first, which every controller must accept.
fn rd64(bar: usize, off: usize) -> u64 {
    rd32(bar, off) as u64 | (rd32(bar, off + 4) as u64) << 32
}

fn wr64(bar: usize, off: usize, val: u64) {
    wr32(bar, off, val as u32);
    wr32(bar, off + 4, (val >> 32) as u32);
}

fn now() -> u64 {
    azos_time::now()
}

fn deadline_after_us(us: u64) -> u64 {
    now().saturating_add(us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000)
}

/// Zero `va` and push it to the controller. A dirty line evicted later would
/// overwrite what the controller wrote. A reset clears the same pages this way.
fn zero_for_device(dma: &dyn DmaDomain, va: usize) {
    // SAFETY: a page `take_run` took, mapped in the direct map for as long
    // as the driver is up, and the controller is not touching it.
    unsafe {
        azos_dma::cache::write_for_device(dma, va, PAGE, Direction::Bidirectional, || {
            core::ptr::write_bytes(va as *mut u8, 0, PAGE)
        })
    }
}

/// Hand `[va, va + len)` to the controller. A non-coherent domain writes it
/// back and drops a page the controller writes; a coherent domain does nothing.
fn for_device(dma: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    // SAFETY: every caller passes a range of a page `take_run` took, mapped
    // in the direct map for as long as the driver is up.
    unsafe { azos_dma::cache::sync_for_device(dma, va, len, dir) }
}

/// Take `[va, va + len)` back. A non-coherent domain drops lines the controller may have updated.
fn for_cpu(dma: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    // SAFETY: as `for_device`.
    unsafe { azos_dma::cache::sync_for_cpu(dma, va, len, dir) }
}

fn sqe_write(dma: &dyn DmaDomain, sq: usize, index: u16, sqe: &proto::Sqe) {
    let p = (sq + index as usize * proto::SQE_BYTES) as *mut u32;
    for (i, d) in sqe.0.iter().enumerate() {
        // SAFETY: `sq` is a queue page of ours and `index < depth`, so the
        // 64-byte entry lies inside it.
        unsafe { core::ptr::write_volatile(p.add(i), *d) }
    }
    for_device(dma, p as usize, proto::SQE_BYTES, Direction::ToDevice);
}

/// A matching phase tag identifies a new entry. Then `dma_rmb` orders reads
/// of the remaining dwords after the phase read.
fn cqe_peek(dma: &dyn DmaDomain, cq: usize, cur: &proto::CqCursor) -> Option<proto::Cqe> {
    let p = (cq + cur.head as usize * proto::CQE_BYTES) as *const u32;
    // The CPU never writes a completion queue, so dropping its line loses nothing and the read comes from RAM.
    for_cpu(dma, p as usize, proto::CQE_BYTES, Direction::FromDevice);
    // SAFETY: `cq` is a queue page of ours and `head < depth`.
    unsafe {
        let dw3 = core::ptr::read_volatile(p.add(3));
        let e = proto::Cqe { dw3, ..proto::Cqe::default() };
        if !proto::cqe_is_new(&e, cur.phase) {
            return None;
        }
        azos_dma::order::dma_rmb();
        Some(proto::Cqe {
            dw0: core::ptr::read_volatile(p),
            dw1: core::ptr::read_volatile(p.add(1)),
            dw2: core::ptr::read_volatile(p.add(2)),
            dw3,
        })
    }
}

impl Dev {
    fn ring_sq(&self, qid: u16, tail: u32) {
        wr32(self.bar, proto::doorbell_offset(qid, false, self.dstrd), tail)
    }

    fn ring_cq(&self, qid: u16, head: u32) {
        wr32(self.bar, proto::doorbell_offset(qid, true, self.dstrd), head)
    }

    fn cc(&self) -> u32 {
        proto::cc_enable() | if self.weighted { proto::CC_AMS_WEIGHTED } else { 0 }
    }

    /// The priority of I/O queue `q`. Zero, which the controller does not read, where it arbitrates in turn.
    fn priority_of(&self, q: usize) -> proto::QueuePriority {
        if self.weighted && self.urgent != Some(q) { proto::QueuePriority::Medium } else { proto::QueuePriority::Urgent }
    }

    /// Identify `cns` of `nsid`, by the page at `(va, pa)`, which no other command uses: at bring-up, and after a reset. `out` gets
    /// the first `N` bytes, copied once: the controller may still write the page.
    fn identify<const N: usize>(&mut self, (va, pa): (usize, u64), nsid: u32, cns: u8, what: &'static str, out: &mut [u8; N]) -> Result<(), NvmeError> {
        const { assert!(N <= PAGE) };
        for_device(self.dma, va, PAGE, Direction::FromDevice);
        self.admin(|cid| proto::identify(cid, nsid, cns, pa), what)?;
        for_cpu(self.dma, va, PAGE, Direction::FromDevice);
        // SAFETY: `va` is a whole page of ours the controller filled, `N` is no more than it, and `out` is not in it.
        unsafe { core::ptr::copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), N) };
        Ok(())
    }

    /// After a reset: is this the disk that was brought up?
    fn same_disk(&mut self) -> Result<bool, NvmeError> {
        let (page, nsid, was) = (self.again, self.nsid, self.identity);
        let mut id = [0u8; proto::IDENTITY_BYTES];
        self.identify(page, 0, proto::CNS_CONTROLLER, "identify controller", &mut id)?;
        let serial = proto::serial_number(&id);
        self.identify(page, nsid, proto::CNS_NAMESPACE, "identify namespace", &mut id)?;
        Ok(proto::Identity::of(serial, proto::namespace_ids(&id), proto::decode_namespace(&id)) == was)
    }

    /// Hand the controller its power transition table, by the page at `(va, pa)`. Bring-up only. A controller that refuses it runs without.
    /// A reset forgets the table and [`Nvme::bring_up_again`] gives none: one that stopped answering may have done so asleep.
    fn let_sleep(&mut self, (va, pa): (usize, u64), table: &[u64; proto::POWER_STATES]) -> bool {
        // SAFETY: `va` is a page of ours, zeroed or a finished command's, and the table is 256 bytes at its start.
        unsafe { (va as *mut [u64; proto::POWER_STATES]).write(table.map(u64::to_le)) };
        for_device(self.dma, va, PAGE, Direction::ToDevice);
        self.admin(|cid| proto::set_power_transitions(cid, pa), "set power transitions").is_ok()
    }

    /// Run one admin command to completion, polling. Bring-up only.
    fn admin(&mut self, mk: impl FnOnce(u16) -> proto::Sqe, what: &'static str) -> Result<proto::Cqe, NvmeError> {
        self.a_cid = self.a_cid.wrapping_add(1);
        let cid = self.a_cid;
        let sqe = mk(cid);
        sqe_write(self.dma, self.asq, self.a_tail, &sqe);
        self.a_tail = proto::ring_next(self.a_tail, ADMIN_DEPTH);
        azos_dma::order::io_wmb();
        self.ring_sq(0, self.a_tail as u32);
        let deadline = deadline_after_us(ADMIN_TIMEOUT_US);
        loop {
            if let Some(e) = cqe_peek(self.dma, self.acq, &self.a_cq) {
                self.a_cq.advance(ADMIN_DEPTH);
                self.ring_cq(0, self.a_cq.head as u32);
                if e.cid() != cid {
                    return Err(NvmeError::Admin(what));
                }
                if !e.is_success() {
                    azos_records::kerr!("[NVME] admin {} failed: status {:#x}", what, e.status());
                    return Err(NvmeError::Admin(what));
                }
                return Ok(e);
            }
            if now() >= deadline || rd32(self.bar, proto::REG_CSTS) & proto::CSTS_CFS != 0 {
                azos_records::kerr!("[NVME] admin {} timed out", what);
                return Err(NvmeError::Admin(what));
            }
            core::hint::spin_loop();
        }
    }
}

/// A run bring-up could not have, named.
fn no_run(e: DmaError, dma_mask: u64) -> NvmeError {
    match e {
        DmaError::NeedsBounce => {
            kprintln!("[NVME] no page at or below {:#x}: the controller cannot reach the free memory", dma_mask);
            NvmeError::NoMemory
        }
        DmaError::NoMemory => NvmeError::NoMemory,
        _ => NvmeError::Dma,
    }
}

fn wait_ready(bar: usize, want: bool, timeout_ms: u64) -> Result<(), NvmeError> {
    let deadline = deadline_after_us(timeout_ms.max(500) * 1000);
    loop {
        let csts = rd32(bar, proto::REG_CSTS);
        if csts & proto::CSTS_CFS != 0 {
            return Err(NvmeError::Timeout);
        }
        if (csts & proto::CSTS_RDY != 0) == want {
            return Ok(());
        }
        if now() >= deadline {
            return Err(NvmeError::Timeout);
        }
        core::hint::spin_loop();
    }
}

/// Is `info` an NVM Express controller (class 01, subclass 08, prog-if 02)?
pub fn is_nvme_function<C: ConfigSpace>(cfg: &C, info: &FunctionInfo) -> bool {
    cfg.read32(info.bdf, 0x08) >> 8 == 0x01_08_02
}

/// Bring `info` up after PCI enumeration, before `blkdev::init`: as the boot disk when it is the one (`boot_part`), else as a data disk.
/// `route` may leave it polled. Queue pairs stop at `cpus`. Every page is at or below `dma_mask` (`u64::MAX`: none).
pub fn attach<C: ConfigSpace, R: QueueRoute>(
    cfg: &mut C,
    info: &FunctionInfo,
    window: &mut BarWindow,
    route: &mut R,
    dma_mask: u64,
    cpus: usize,
) -> Result<(), NvmeError> {
    if !is_nvme_function(cfg, info) {
        return Err(NvmeError::NotNvme);
    }
    let rid = Some(info.bdf.requester_id());
    let ask = crate::boot_part::worth_asking(rid, crate::queue::bound().is_some());
    // `held`: places this one has already.
    let spare = |held: usize| {
        let free = NVMES.iter().filter(|c| c.free()).count() + held;
        route_math::may_be_data(free, crate::queue::bound().is_some()) && crate::data_disks::room()
    };
    if !ask && !spare(0) {
        return Err(NvmeError::NotBootDisk);
    }
    let Some(c) = NVMES.iter().find(|c| c.free()) else {
        crate::boot_part::note_unasked();
        return Err(NvmeError::NoPlace);
    };
    // `c` was free: every vector it answers for is this route's.
    let disarm = |_: u32| c.disarm();
    let mut lease = Lease::new(route, R::release_quiesced).disarmed_by(&disarm);
    let r = c.bring_up(cfg, info, window, &mut lease, dma_mask, cpus).and_then(|()| {
        // Polled reads: nothing sleeps this early.
        let boot = ask && crate::boot_part::ask_queue(rid, c);
        let data = !boot && spare(1);
        c.active.store(true, Ordering::Release);
        let dev = crate::queue::Bound::Nvme(c);
        if (boot && crate::queue::bind(dev).is_ok()) || (data && crate::blkdev::data_disk(dev)) {
            return Ok(());
        }
        c.active.store(false, Ordering::Release);
        Err(NvmeError::NotBootDisk)
    });
    if r.is_err() {
        c.stop();
    }
    settle(&mut lease, cfg, info, r.is_ok());
    r
}

/// A controller as bring-up's failure path stops it.
struct Stop {
    bar: usize,
    ready_ms: u64,
}

impl proto::Quiesce for Stop {
    fn disable(&mut self) {
        wr32(self.bar, proto::REG_CC, 0);
    }
    fn stopped(&mut self) -> bool {
        wait_ready(self.bar, false, self.ready_ms).is_ok()
    }
}

/// Let waiters sleep instead of spin, once the scheduler exists. No MSI-X route leaves this a no-op.
pub fn enable_irq_sleep() {
    IRQ_SLEEP.store(true, Ordering::Release);
}

/// The boot disk's completions are taken by interrupt and its waiters may sleep.
pub fn irq_mode() -> bool {
    boot().is_some_and(Nvme::irq_mode)
}

/// `(interrupts taken, waits that slept)` of the boot disk.
pub fn irq_counts() -> (u32, u32) {
    boot().map_or((0, 0), |c| (c.irq_taken.load(Ordering::Relaxed), c.irq_slept.load(Ordering::Relaxed)))
}

/// Waits that ended before their interrupt ([`IrqWatch::late`]).
pub fn irq_late() -> u32 {
    boot().map_or(0, |c| c.irq_watch.late())
}

fn boot() -> Option<&'static Nvme> {
    if let Some(crate::queue::Bound::Nvme(c)) = crate::queue::bound() { Some(c) } else { None }
}

/// Controllers that drive a disk.
pub fn active() -> usize {
    NVMES.iter().filter(|c| c.active.load(Ordering::Acquire)).count()
}

/// [`Nvme::shutdown`] of every controller. `None` when there is none, `Some(false)` when one did not confirm.
pub fn shutdown(floor_ms: u64) -> Option<bool> {
    NVMES.iter().filter_map(|c| c.shutdown(floor_ms)).reduce(|a, b| a && b)
}

/// The admin and I/O vectors the controllers armed, each passed to `each`: what [`msi_irq`] answers for.
pub fn msi_tokens(mut each: impl FnMut(u32)) {
    NVMES.iter().for_each(|c| c.tokens.armed(&mut each));
}

/// The place in this driver of the controller at requester id `rid`: what [`queue_vectors`] and [`point_queue`] take.
pub fn controller_of(rid: u32) -> Option<usize> {
    NVMES.iter().position(|c| c.active.load(Ordering::Acquire) && c.dev().rid == rid)
}

/// Each I/O queue of controller `at` that has a vector: the queue, the vector's number in the table, its token and the CPU it lands on.
pub fn queue_vectors(at: usize, mut each: impl FnMut(usize, u16, u32, u32)) {
    let Some(c) = NVMES.get(at) else { return };
    if c.msix.lock_irqsave().is_none() {
        return;
    }
    for (q, cpu) in c.queue_cpu.iter().enumerate() {
        let token = c.tokens.io_token(q);
        if token != u32::MAX {
            each(q, qid_of(q), token, cpu.load(Ordering::Acquire));
        }
    }
}

/// The vector of queue `q` of controller `at` lands on `cpu` from now on, by the message `route` gives for it (`None` inside: the one in the
/// device stays), or on none: held masked, the queue is polled. `false`, nothing changed, when `route` has no answer. Interrupts off, one caller at a time.
pub fn point_queue(at: usize, q: usize, cpu: Option<u32>, route: impl FnOnce(u32) -> Option<Option<(u64, u32)>>) -> bool {
    let Some(c) = NVMES.get(at) else { return false };
    let (Some((base, m)), Some(at)) = (*c.msix.lock_irqsave(), c.queue_cpu.get(q)) else { return false };
    let table = kernel_bar(base);
    let vec = qid_of(q);
    if !azos_pci::mask_msix_entry(&table, &m, vec, true) {
        return false;
    }
    let Some(cpu) = cpu else {
        at.store(u32::MAX, Ordering::Release);
        return true;
    };
    let answer = route(cpu);
    if let Some(Some((addr, data))) = answer {
        azos_pci::program_msix_entry(&table, &m, vec, addr, data, true);
    }
    if answer.is_some() {
        at.store(cpu, Ordering::Release);
    }
    // A vector that was shut stays so when it could not move.
    if at.load(Ordering::Acquire) != u32::MAX {
        azos_pci::mask_msix_entry(&table, &m, vec, false);
    }
    answer.is_some()
}

/// Handle one MSI `token` in interrupt context, on any CPU.
/// `None` if it is not ours; `Some(true)` if a waiter was woken. No device ack: that waiter reaps.
pub fn msi_irq(token: u32) -> Option<bool> {
    NVMES.iter().find_map(|c| c.msi_irq(token))
}

fn ns_to_ticks(ns: u64) -> u64 {
    let f = azos_time::TIMER_FREQ;
    (ns / 1_000_000_000).saturating_mul(f).saturating_add((ns % 1_000_000_000) * f / 1_000_000_000)
}

impl Nvme {
    const fn new() -> Nvme {
        Nvme {
            dev: UnsafeCell::new(DEV_ZERO),
            queues: UnsafeCell::new([QUEUE_ZERO; MAXQ]),
            pages: UnsafeCell::new(Pages {
                runs: [(0, 0); MAX_RUNS],
                runs_n: 0,
                maps: azos_dma::owned::MapLog::new(),
                slot_va: [0; SLOTS],
                slot_pa: [0; SLOTS],
                list_va: [0; SLOTS],
                list_pa: [0; SLOTS],
            }),
            qlock: [const { Mutex::new(()) }; MAXQ],
            admin_ring: Mutex::new(AdminRing { tail: 0, cq: proto::CqCursor::new(), cid: 0, aborts: 0, asked: Asked::Nothing }),
            active: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            recovery: Recovery::with_latch(Class::Block, "nvme", azos_drv_virtio::virtio::blk::BLOCK_LATCH),
            slot_inflight: [const { AtomicBool::new(false) }; SLOTS],
            slot_done: [const { AtomicBool::new(false) }; SLOTS],
            slot_reported: [const { AtomicBool::new(false) }; SLOTS],
            slot_status: [const { AtomicU16::new(0) }; SLOTS],
            slot_lba: [const { AtomicU64::new(0) }; SLOTS],
            slot_op: [const { AtomicU8::new(0) }; SLOTS],
            slot_deadline: [const { AtomicU64::new(0) }; SLOTS],
            slot_started: [const { AtomicU64::new(0) }; SLOTS],
            slot_aborted: AtomicU32::new(0),
            slot_credit: [const { AtomicU64::new(0) }; SLOTS],
            slot_gen: [const { AtomicU32::new(0) }; SLOTS],
            slot_claimed: AtomicU32::new(0),
            slot_busy: AtomicU32::new(0),
            stall: StallClock::new(),
            tokens: QueueTokens::new(),
            msix: azos_sync::SpinLock::new(None),
            queue_cpu: [const { AtomicU32::new(u32::MAX) }; MAXQ],
            irq_taken: AtomicU32::new(0),
            irq_slept: AtomicU32::new(0),
            waiter: DeviceWait::new(),
            irq_watch: IrqWatch::new(),
        }
    }

    /// Nobody drives it, its last controller did not die in it and gave every page back.
    fn free(&self) -> bool {
        // SAFETY: asked in bring-up, which is single-threaded and the only writer.
        !self.active.load(Ordering::Acquire) && !self.recovery.dead() && unsafe { (*self.pages.get()).runs_n == 0 }
    }

    /// The controller no longer answers for any vector: its identities go back to the pool.
    fn disarm(&self) {
        self.tokens.disarm();
        *self.msix.lock_irqsave() = None;
    }

    fn irq_mode(&self) -> bool {
        self.active.load(Ordering::Acquire) && self.dev().irq && IRQ_SLEEP.load(Ordering::Acquire)
    }

    fn msi_irq(&self, token: u32) -> Option<bool> {
        if !self.tokens.matches(token)? {
            return Some(false);
        }
        self.irq_taken.fetch_add(1, Ordering::Relaxed);
        if !IRQ_SLEEP.load(Ordering::Acquire) {
            return Some(false);
        }
        let tid = self.waiter.sleeper();
        if tid != 0 {
            azos_sync::wait_seam::wake(tid);
        }
        Some(tid != 0)
    }

    /// A failed bring-up, or a disk nobody drives: stop the controller, then give its pages back.
    fn stop(&self) {
        self.ready.store(false, Ordering::Release);
        self.disarm();
        // SAFETY: bring-up is single-threaded.
        let (bar, ready_ms) = unsafe { ((*self.dev.get()).bar, (*self.dev.get()).ready_ms) };
        if bar == 0 {
            self.free_pages();
        } else if !proto::quiesce_then_free(&mut Stop { bar, ready_ms }, || self.free_pages()) {
            kprintln!("[NVME] the controller did not confirm it stopped: its queue and staging pages are not given back");
        }
        // SAFETY: as above. The next controller starts from nothing.
        unsafe { (*self.dev.get()).bar = 0 };
    }

    /// Everything [`attach`] does to the controller but stop it again.
    fn bring_up<C: ConfigSpace, R: QueueRoute>(
        &self,
        cfg: &mut C,
        info: &FunctionInfo,
        window: &mut BarWindow,
        route: &mut Lease<'_, R>,
        dma_mask: u64,
        cpus: usize,
    ) -> Result<(), NvmeError> {
        if dma_mask != u64::MAX {
            kprintln!("[NVME] DMA limit {:#x}: queue and staging pages are taken at or below it", dma_mask);
        }
        let bar_base = map_bars(cfg, info, window).map_err(NvmeError::Bars)?;
        let bar = bar_base[0];
        if bar == 0 {
            return Err(NvmeError::NoRegisters);
        }
        let dma = azos_dma::registry::domain_for(Some(info.bdf.requester_id()));

        // Queue pairs follow CPUs, slots, and Kconfig.
        let mut queues = route_math::queues_wanted(MAXQ, SLOTS, cpus);

        // Vector 0 is the admin queue, vector `q` is I/O queue `q`, programmed
        // before enable. Fewer vectors cap the queues: one without a vector is polled.
        let msix = info.msix.filter(|m| m.table_size >= 2);
        let routed = match msix {
            Some(m) => {
                let asked = route_math::vectors_wanted(queues, m.table_size);
                (route.prepare(asked) as usize).min(asked as usize)
            }
            None => 0,
        };
        let mut msix_on = false;
        if let (true, Some(m)) = (routed > 0, msix) {
            let table_base = bar_base.get(m.table_bar as usize).copied().unwrap_or(0);
            if table_base == 0 {
                return Err(NvmeError::Bars(SelftestError::BarAssign));
            }
            let table = kernel_bar(table_base);
            // The MSI is a DMA write, so a translating domain has its say in it. Refused, every queue is polled.
            if azos_pci::program_msix_entries(&table, &m, routed as u16 + 1, |vec| dma.message(route.target(vec)).ok()) {
                azos_pci::msix_set_enable(cfg, info.bdf, &m, true);
                msix_on = azos_pci::msix_is_enabled(cfg, info.bdf, &m);
            } else {
                azos_records::kwarn!("[NVME] controller {} polled: its DMA domain refused its interrupt messages", info.bdf);
            }
            *self.msix.lock_irqsave() = msix_on.then_some((table_base, m));
            self.tokens.arm_admin(route.isr_token(VEC_ADMIN));
            for q in 0..routed {
                self.tokens.arm_io(q, route.isr_token(qid_of(q)));
                // percpu-hint: bring-up runs on the boot CPU, which takes every vector of a route that is not per CPU
                let boot = azos_arch::Cpu::hart_id(&azos_arch::ARCH) as u32;
                self.queue_cpu[q].store(if route.per_cpu() { q as u32 } else { boot }, Ordering::Release);
            }
        }
        let irq = routed > 0 && msix_on;
        queues = route_math::queues_routed(queues, routed, irq);

        let cap = proto::decode_cap(rd64(bar, proto::REG_CAP));
        if !cap.nvm_command_set || cap.mps_min_shift > 12 || cap.mps_max_shift < 12 {
            return Err(NvmeError::Capabilities);
        }
        // Of the I/O queues alone: the admin queue's depth has no such limit.
        let depth = route_math::depth_of(IO_DEPTH, cap.max_queue_entries).ok_or(NvmeError::Capabilities)?;
        let bar_len = info.bar_len(0);
        if !proto::regs_fit(bar_len, queues as u16, cap.dstrd) {
            return Err(NvmeError::RegistersOutsideBar);
        }

        // SAFETY: bring-up is single-threaded and runs before any user of `dev`
        // and `queues`.
        let dev = unsafe { &mut *self.dev.get() };
        if !dma.coherent() {
            kprintln!("[NVME] DMA is not cache-coherent: queue, list and staging pages are synced around every command");
        }
        let weighted = azos_limits::BLK_DEVICE_PRIORITY && cap.weighted;
        *dev = Dev { bar, dstrd: cap.dstrd, depth, weighted, irq, rid: info.bdf.requester_id(), ready_ms: cap.ready_timeout_ms, dma, ..DEV_ZERO };
        // SAFETY: as above.
        unsafe { *self.queues.get() = [QUEUE_ZERO; MAXQ] };
        self.ready.store(false, Ordering::Relaxed);

        // Reset: disable and wait for RDY to drop (section 7.6.1).
        wr32(bar, proto::REG_CC, 0);
        wait_ready(bar, false, cap.ready_timeout_ms)?;

        // What the controller reads, then what it writes: queues and lists. I/O queues for every pair asked, before the domain
        // translates. The controller may grant fewer; the pages of the rest are never used.
        // SAFETY: single-threaded bring-up, and no other reference to `queues` or `pages` is live across these closures.
        let cells = || unsafe { (&mut *self.queues.get(), &mut *self.pages.get()) };
        self.take_pages(dma, dma_mask, 1 + queues + LIST_PAGES, Direction::ToDevice, |i, va, pa| {
            let (q, p) = cells();
            if i == 0 {
                (dev.asq, dev.asq_pa) = (va, pa);
            } else if i <= queues {
                (q[i - 1].sq, q[i - 1].sq_pa) = (va, pa);
            } else {
                for l in 0..LISTS_PER_PAGE {
                    let s = (i - 1 - queues) * LISTS_PER_PAGE + l;
                    if s < SLOTS {
                        (p.list_va[s], p.list_pa[s]) = (va + l * LIST_BYTES, pa + (l * LIST_BYTES) as u64);
                    }
                }
            }
        })?;
        let log_pages = crate::own_erase::ON as usize;
        self.take_pages(dma, dma_mask, 2 + queues + log_pages, Direction::FromDevice, |i, va, pa| {
            if i == 0 {
                (dev.acq, dev.acq_pa) = (va, pa);
            } else if i == queues + 1 {
                dev.again = (va, pa);
            } else if i > queues {
                dev.log = (va, pa);
            } else {
                let (q, _) = cells();
                (q[i - 1].cq, q[i - 1].cq_pa) = (va, pa);
            }
        })?;
        let (want, mut slots) = (route_math::slots_for(SLOTS, depth), 0);
        while slots < want {
            match self.take_run(dma, dma_mask, SLOT_PAGES, Direction::Bidirectional) {
                Ok((va, pa)) => {
                    let (_, p) = cells();
                    (p.slot_va[slots], p.slot_pa[slots]) = (va, pa);
                    slots += 1;
                }
                Err(e) if slots == 0 => return Err(no_run(e, dma_mask)),
                Err(_) => break,
            }
        }
        self.slot_busy.store(route_math::slots_absent(slots), Ordering::SeqCst);
        if slots < want {
            kprintln!("[NVME] memory for {} of {} command slots only", slots, want);
        }

        // Every page is mapped. A translating domain now refuses the controller anything else.
        dma.enable().map_err(|_| NvmeError::Dma)?;
        crate::dma_pages::log_confinement("NVME", dma);

        // Admin queues, then enable (sections 3.1.8 - 3.1.10, 7.6.1).
        wr32(bar, proto::REG_AQA, proto::aqa(ADMIN_DEPTH as u32, ADMIN_DEPTH as u32));
        wr64(bar, proto::REG_ASQ, dev.asq_pa);
        wr64(bar, proto::REG_ACQ, dev.acq_pa);
        azos_dma::order::io_wmb();
        wr32(bar, proto::REG_CC, dev.cc());
        wait_ready(bar, true, cap.ready_timeout_ms)?;

        // SAFETY: written above; no command uses slot 0 yet.
        let first = unsafe { ((*self.pages.get()).slot_va[0], (*self.pages.get()).slot_pa[0]) };
        let mut id = [0u8; PAGE];
        dev.identify(first, 0, proto::CNS_CONTROLLER, "identify controller", &mut id)?;
        let ctrl = proto::decode_controller(&id);
        let serial = proto::serial_number(&id);
        let sleep = proto::power_transitions(&id, SLEEP_CEILING_US);
        let erase = proto::decode_erase(&id);
        // A 1.0 controller has no list, and its namespaces count from 1.
        let (nsid, one) = if rd32(bar, proto::REG_VS) < proto::VS_1_1 {
            ((ctrl.namespaces != 0).then_some(1), ctrl.namespaces == 1)
        } else {
            dev.identify(first, 0, proto::CNS_ACTIVE_NAMESPACES, "identify active namespaces", &mut id)?;
            (proto::first_namespace(&id, ctrl.namespaces), proto::lists_one(&id))
        };
        let Some(nsid) = nsid else {
            azos_records::kerr!("[NVME] no active namespace among {}", ctrl.namespaces);
            return Err(NvmeError::Format);
        };
        if crate::own_erase::ON {
            let allocated = (one && erase.lists_allocated)
                .then(|| dev.identify(first, 0, proto::CNS_ALLOCATED_NAMESPACES, "identify allocated namespaces", &mut id).ok().map(|()| proto::lists_one(&id)))
                .flatten();
            dev.own_erase = erase.own_erase(erase.alone(one, allocated));
        }
        dev.identify(first, nsid, proto::CNS_NAMESPACE, "identify namespace", &mut id)?;
        let ns = proto::decode_namespace(&id);
        let (nguid, eui64) = proto::namespace_ids(&id);
        let Some(capacity) = ns.sectors() else {
            azos_records::kerr!("[NVME] namespace {}: {} blocks of 2^{} B + {} B metadata: not driven",
                nsid, ns.blocks, ns.lba_shift, ns.metadata_bytes);
            return Err(NvmeError::Format);
        };

        let e = dev.admin(|cid| proto::set_number_of_queues(cid, queues as u16, queues as u16), "set number of queues")?;
        let (nsq, ncq) = proto::granted_queues(e.dw0);
        queues = route_math::queues_granted(queues, nsq, ncq);
        if queues < 1 {
            return Err(NvmeError::Admin("set number of queues"));
        }
        dev.queues = queues;
        dev.urgent = route_math::urgent_queue(weighted, queues);
        for q in 0..queues {
            // SAFETY: single-threaded bring-up; the pages were set above.
            let (cq_pa, sq_pa) = unsafe { ((*self.queues.get())[q].cq_pa, (*self.queues.get())[q].sq_pa) };
            let qid = qid_of(q);
            dev.admin(|cid| proto::create_io_cq(cid, qid, depth, cq_pa, qid, irq), "create io cq")?;
            let prio = dev.priority_of(q);
            dev.admin(|cid| proto::create_io_sq(cid, qid, depth, sq_pa, qid).at_priority(prio), "create io sq")?;
        }

        let asleep = sleep.is_some_and(|table| dev.let_sleep(first, &table));
        dev.nsid = nsid;
        dev.identity = proto::Identity::of(serial, (nguid, eui64), ns);
        dev.lba_shift = ns.lba_shift;
        dev.flbas = ns.flbas;
        dev.capacity = capacity;
        dev.name = DiskId::serial(&serial).or_else(|| DiskId::wwn(&nguid)).or_else(|| DiskId::wwn(&eui64)).map(|id| DiskName {
            path: DiskPath::Pci { function: info.bdf.requester_id(), port: None },
            id,
        });
        dev.vwc = ctrl.volatile_write_cache;
        dev.discard = ctrl.dataset_management;
        dev.rtd3e_us = ctrl.rtd3e_us;
        dev.abort_limit = ctrl.abort_limit;
        dev.max_sectors = (SLOT_PAGES * PAGE / SECTOR_SIZE)
            .min(proto::mdts_max_sectors(ctrl.mdts) as usize)
            .min(65536) as u32;
        *self.admin_ring.lock() = AdminRing::of(dev);
        if irq {
            route.running();
        }
        self.ready.store(true, Ordering::Release);
        kprintln!("[NVME] controller {} ns{} {} sectors mode={} depth={} queues={} slots={} xfer={} KiB block={} vwc={} discard={} urgent={} sleep={} erase={}",
            info.bdf, dev.nsid, dev.capacity, if irq { "irq" } else { "poll" }, depth, queues, slots,
            dev.max_sectors as usize * SECTOR_SIZE / 1024, 1u32 << dev.lba_shift, if dev.vwc { "y" } else { "n" },
            if dev.discard { "y" } else { "n" }, if dev.urgent.is_some() { "queue" } else { "in turn" }, if asleep { "y" } else { "n" },
            match dev.own_erase { Some(proto::OwnErase::Sanitize(_)) => "sanitize", Some(proto::OwnErase::Format) => "format", None => "n" });
        Ok(())
    }

    /// The admin command somebody waits for: how it is now.
    fn asked(&self) -> Asked {
        let mut ring = self.admin_ring.lock();
        ring.drain(self.dev());
        ring.asked
    }

    fn ask_admin(&self, mk: impl FnOnce(u16) -> proto::Sqe) -> bool {
        self.admin_ring.lock().ask(self.dev(), self.usable(), mk)
    }

    /// Send an admin command and wait for its end, asleep where the caller can. `false`: it failed, or did not end in time.
    fn run_admin(&self, mk: impl FnOnce(u16) -> proto::Sqe) -> bool {
        if !self.ask_admin(mk) {
            return false;
        }
        let deadline = deadline_after_us(ADMIN_TIMEOUT_US);
        loop {
            match self.asked() {
                Asked::Ended { ok } => return ok,
                Asked::Nothing => return false,
                Asked::Waiting(_) if now() >= deadline => return false,
                Asked::Waiting(_) => crate::own_erase::pause(1),
            }
        }
    }

    /// A free slot on queue `pref` first, then a queue someone serves, then one
    /// only polling completes. Slot `t` is on queue `t mod queues`. The urgent queue's are for urgent commands alone.
    fn slot_take(&self, urgent: bool, pref: usize, queues: usize, served: u32) -> Option<usize> {
        let lane = self.dev().urgent;
        for pass in 0..3 {
            for t in 0..SLOTS {
                if route_math::slot_rank_for(urgent, lane, t, queues, pref, served) != Some(pass) {
                    continue;
                }
                let bit = 1u32 << t;
                if self.slot_busy.fetch_or(bit, Ordering::SeqCst) & bit == 0 {
                    return Some(t);
                }
            }
        }
        None
    }

    fn slot_give(&self, slot: usize) {
        self.slot_busy.fetch_and(!(1u32 << slot), Ordering::SeqCst);
    }

    /// A command is in the controller and not yet answered, so a gap counts as time it was left to answer.
    fn waiting_on_controller(&self) -> bool {
        (0..SLOTS).any(|s| self.slot_inflight[s].load(Ordering::Acquire) && !self.slot_done[s].load(Ordering::Acquire))
    }

    /// Record this look. A stall is logged once, then at most once per `STALL_SAY_EVERY_US`.
    fn watch(&self) -> u64 {
        let t = now();
        let ticks = |us: u64| us * azos_time::TIMER_FREQ / 1_000_000;
        if let Some(n) = self.stall.look(t, ticks(STALL_GAP_US), ticks(STALL_SAY_EVERY_US), self.waiting_on_controller()) {
            kprintln!(
                "[NVME] guest did not run for {} ms: command budgets extended by that time ({} more since the last line)",
                n.ticks * 1000 / azos_time::TIMER_FREQ, n.held);
        }
        t
    }

    /// `n` zeroed pages for `dir`, in one run where there is one. `put` hears each page's number, CPU address and bus address.
    fn take_pages(&self, dma: &dyn DmaDomain, dma_mask: u64, n: usize, dir: Direction, mut put: impl FnMut(usize, usize, u64)) -> Result<(), NvmeError> {
        let mut why = DmaError::NoMemory;
        let got = in_runs(n, |first, pages| match self.take_run(dma, dma_mask, pages, dir) {
            Ok((va, bus)) => {
                for i in 0..pages {
                    put(first + i, va + i * PAGE, bus + (i * PAGE) as u64);
                }
                true
            }
            Err(e) => {
                why = e;
                false
            }
        });
        if got == n { Ok(()) } else { Err(no_run(why, dma_mask)) }
    }

    /// `pages` zeroed pages the controller can reach (`dma_mask`, `u64::MAX` for none) in one run and one mapping:
    /// its CPU address, and the bus address that names it in the device's DMA domain.
    fn take_run(&self, dma: &dyn DmaDomain, dma_mask: u64, pages: usize, dir: Direction) -> Result<(usize, u64), DmaError> {
        let len = pages * PAGE;
        // SAFETY: bring-up is single-threaded and owns `runs` and `maps`.
        let p = unsafe { &mut *self.pages.get() };
        if p.runs_n == MAX_RUNS {
            return Err(DmaError::TableFull);
        }
        let (pa, bus) = alloc_mapped(dma, dma_mask, len, |pa| p.maps.map(dma, pa, len, dir))?;
        p.runs[p.runs_n] = (pa, len);
        p.runs_n += 1;
        let va = azos_drv_virtio::virtio::dma_page_ptr(pa as usize);
        for i in 0..pages {
            zero_for_device(dma, va + i * PAGE);
        }
        Ok((va, bus.0))
    }

    /// [`for_device`] over bytes `[0, bytes)` of slot `slot`'s staging run.
    fn slot_for_device(&self, dma: &dyn DmaDomain, slot: usize, bytes: usize, dir: Direction) {
        // SAFETY: the slot is the caller's; bring-up set its run.
        for_device(dma, unsafe { (*self.pages.get()).slot_va[slot] }, bytes, dir);
    }

    /// Return the runs after their DMA mappings, so a translating domain keeps no
    /// translation to a page handed out again. A mapping that stays keeps every run.
    fn free_pages(&self) {
        // SAFETY: bring-up is single-threaded and the controller is disabled
        // (or was never enabled) before this runs.
        let (p, dma) = unsafe { (&mut *self.pages.get(), (*self.dev.get()).dma) };
        if p.maps.unmap_all(dma) != 0 {
            azos_records::kerr!("[NVME] a DMA mapping was not taken back: the controller's pages are not given back");
            return;
        }
        for &(pa, len) in &p.runs[..p.runs_n] {
            azos_dma::PageSource::free(&DmaPages, pa, len);
        }
        p.runs_n = 0;
    }

    /// Drain queue `qi` (caller holds `qlock[qi]`). A completion that names no
    /// in-flight command latches the driver dead: a later command could look done early.
    fn drain(&self, dev: &Dev, qi: usize, q: &mut Queue) {
        let mut any = false;
        while let Some(e) = cqe_peek(dev.dma, q.cq, &q.cur) {
            q.cur.advance(dev.depth);
            any = true;
            q.sq_head = e.sq_head();
            let Some(slot) = route_math::completion_slot(qi, dev.queues, e.sq_id(), e.cid(), SLOTS)
                .filter(|&s| e.cid() == route_math::cid_of(s, self.slot_gen[s].load(Ordering::Relaxed)))
                .filter(|&s| self.slot_inflight[s].load(Ordering::Relaxed) && !self.slot_done[s].load(Ordering::Relaxed))
            else {
                self.latch_dead(dev, "foreign completion", false);
                return;
            };
            // Kconfig CHAOS `nvme-completion-drop`: the completion is consumed and lost,
            // so the budget expires and the timeout policy resets. Not while resetting.
            if self.recovery.live() && azos_chaos::fire(azos_chaos::Point::NvmeCompletionDrop) {
                continue;
            }
            self.slot_status[slot].store(e.status() | if e.may_retry() { ST_AGAIN } else { 0 }, Ordering::Relaxed);
            self.slot_done[slot].store(true, Ordering::Release);
        }
        if any {
            dev.ring_cq(qid_of(qi), q.cur.head as u32);
        }
    }

    /// Clear `CC.EN` and latch dead. DMA may continue until `CSTS.RDY` drops,
    /// so the driver keeps the pages. `latched` means the recovery budget is spent.
    fn latch_dead(&self, dev: &Dev, reason: &str, latched: bool) {
        if !latched && !self.recovery.latch() {
            return;
        }
        wr32(dev.bar, proto::REG_CC, 0);
        self.ready.store(false, Ordering::Release);
        azos_records::kerr!("[NVME] Error: {} - controller reset, block I/O disabled", reason);
    }

    /// Take the slots of `found` that still hold the command that ran out, once each: a command another reap
    /// answered or released, or one a recovery already owns, is left out.
    fn claim_late(&self, dev: &Dev, found: &Late<SLOTS>) -> Late<SLOTS> {
        let mut mine = Late::new();
        for slot in 0..SLOTS {
            let Some(gen) = found.get(slot) else { continue };
            let _g = self.qlock[queue_of(slot, dev.queues)].lock();
            if found.waits(slot, &self.slot_now(slot)) && self.slot_claimed.fetch_or(1 << slot, Ordering::AcqRel) & (1 << slot) == 0 {
                mine.add(slot, gen);
            }
        }
        mine
    }

    /// Slots in `found` ran out of budget at tick `t`. Abort them the first time. Then reset over the same pages, or
    /// latch dead when the resets are spent. A successful reset ends other outstanding commands with `Reset`.
    fn timed_out(&self, dev: &Dev, found: &Late<SLOTS>, t: u64) {
        let late = self.claim_late(dev, found);
        if late.is_empty() {
            return;
        }
        let owned = (0..SLOTS).filter(|&s| late.get(s).is_some()).fold(0u32, |m, s| m | 1 << s);
        // A controller that says it failed answers no Abort.
        if route_math::abort_first(owned, self.slot_aborted.load(Ordering::Acquire)) && rd32(dev.bar, proto::REG_CSTS) & proto::CSTS_CFS == 0 {
            self.abort_late(dev, &late);
        } else {
            self.recover(dev, &late, t);
        }
        self.slot_claimed.fetch_and(!owned, Ordering::AcqRel);
    }

    /// Ask the controller to give up the commands in `late` and give them [`ABORT_GRACE_US`] to end. One past the controller's limit of Aborts only gets the time.
    fn abort_late(&self, dev: &Dev, late: &Late<SLOTS>) {
        for slot in 0..SLOTS {
            let Some(gen) = late.get(slot) else { continue };
            let qi = queue_of(slot, dev.queues);
            let _g = self.qlock[qi].lock();
            if !self.still_waiting(slot, late) {
                continue;
            }
            self.slot_aborted.fetch_or(1 << slot, Ordering::AcqRel);
            self.slot_credit[slot].store(self.stall.credit(), Ordering::Relaxed);
            self.slot_deadline[slot].store(deadline_after_us(ABORT_GRACE_US), Ordering::Relaxed);
            let asked = self.admin_ring.lock().abort(dev, self.usable(), qid_of(qi), route_math::cid_of(slot, gen));
            azos_records::kwarn!("[NVME] command timeout at sector {}: {}", self.slot_lba[slot].load(Ordering::Relaxed),
                if asked { "abort sent" } else { "too many aborts pending, waiting" });
        }
    }

    fn recover(&self, dev: &Dev, late: &Late<SLOTS>, t: u64) {
        let first = late.first();
        let sector = self.slot_lba[first].load(Ordering::Relaxed);
        let waited_ms = t.saturating_sub(self.slot_started[first].load(Ordering::Relaxed)) * 1000 / azos_time::TIMER_FREQ;
        match self.recovery.timed_out(sector, waited_ms, (t / azos_time::TIMER_FREQ) as u32) {
            Verdict::Reset => {
                azos_records::kerr!("[NVME] command timeout at sector {}: resetting the controller", sector);
                // `CC.EN = 0`: DMA stops on every queue once `CSTS.RDY` drops (section 7.6.1).
                wr32(dev.bar, proto::REG_CC, 0);
                let stopped = wait_ready(dev.bar, false, dev.ready_ms).is_ok();
                let ok = stopped && self.bring_up_again(dev, late).is_ok();
                if ok {
                    kprintln!("[NVME] controller reset and brought up again: block I/O resumed");
                } else {
                    wr32(dev.bar, proto::REG_CC, 0);
                    self.ready.store(false, Ordering::Release);
                    azos_records::kerr!("[NVME] Error: {} - block I/O disabled",
                        if stopped { "the reset controller did not come back" } else { "the controller did not confirm its reset" });
                }
                if !ok {
                    self.mark_late(dev, late);
                }
                self.recovery.reset_done(ok, sector, waited_ms);
            }
            Verdict::Latch => {
                self.latch_dead(dev, "command timeout, resets spent", true);
                self.mark_late(dev, late);
            }
            Verdict::Handled => {}
        }
    }

    /// The commands in `late` end `Timeout`, and their slots stay taken while the driver is dead.
    /// A command answered meanwhile keeps its own status.
    fn mark_late(&self, dev: &Dev, late: &Late<SLOTS>) {
        for slot in (0..SLOTS).filter(|&s| late.get(s).is_some()) {
            let _g = self.qlock[queue_of(slot, dev.queues)].lock();
            if self.still_waiting(slot, late) {
                self.slot_status[slot].store(ST_TIMEOUT, Ordering::Relaxed);
                self.slot_done[slot].store(true, Ordering::Release);
            }
        }
    }

    /// Slot `slot` still runs the command `late` recorded and nobody answered it. Caller holds the slot's queue lock.
    fn still_waiting(&self, slot: usize, late: &Late<SLOTS>) -> bool {
        late.waits(slot, &self.slot_now(slot))
    }

    fn slot_now(&self, slot: usize) -> SlotNow {
        SlotNow {
            gen: self.slot_gen[slot].load(Ordering::Acquire),
            inflight: self.slot_inflight[slot].load(Ordering::Acquire),
            done: self.slot_done[slot].load(Ordering::Acquire),
            reported: self.slot_reported[slot].load(Ordering::Relaxed),
        }
    }

    /// `CSTS.RDY` is 0. Rebuild on the same pages, for the same disk alone. Identify has a page of its own, so a finished
    /// read stays in the staging page. Late commands end `Timeout`; the others `Reset`.
    fn bring_up_again(&self, dev: &Dev, late: &Late<SLOTS>) -> Result<(), NvmeError> {
        // This copy owns the admin cursors: nothing else issues admin commands after bring-up.
        let mut a = *dev;
        a.a_tail = 0;
        a.a_cq = proto::CqCursor::new();
        // Wait out a `submit` that still holds a queue lock, before enable. It may
        // ring a queue that exists; a later `submit` sees the reset and rings nothing.
        for qi in 0..dev.queues {
            drop(self.qlock[qi].lock());
        }
        // An Abort still being sent, too. A later one sees the reset and sends nothing.
        drop(self.admin_ring.lock());
        zero_for_device(a.dma, a.asq);
        zero_for_device(a.dma, a.acq);
        wr32(a.bar, proto::REG_AQA, proto::aqa(ADMIN_DEPTH as u32, ADMIN_DEPTH as u32));
        wr64(a.bar, proto::REG_ASQ, a.asq_pa);
        wr64(a.bar, proto::REG_ACQ, a.acq_pa);
        azos_dma::order::io_wmb();
        wr32(a.bar, proto::REG_CC, a.cc());
        wait_ready(a.bar, true, a.ready_ms)?;
        if !a.same_disk()? {
            azos_records::kerr!("[NVME] a different disk after the reset");
            return Err(NvmeError::Format);
        }
        let queues = dev.queues;
        let e = a.admin(|cid| proto::set_number_of_queues(cid, queues as u16, queues as u16), "set number of queues")?;
        let (nsq, ncq) = proto::granted_queues(e.dw0);
        if route_math::queues_granted(queues, nsq, ncq) < queues {
            return Err(NvmeError::Admin("set number of queues"));
        }
        for qi in 0..queues {
            // The lock only empties the queue and ends its commands. Create runs
            // with no lock: a device wait must not hold a queue lock (owner rule F1).
            let (cq_pa, sq_pa) = {
                let _g = self.qlock[qi].lock();
                // SAFETY: queue `qi` is under its lock; the controller has no
                // I/O queue yet, so it touches neither page.
                let q = unsafe { &mut (*self.queues.get())[qi] };
                zero_for_device(dev.dma, q.sq);
                zero_for_device(dev.dma, q.cq);
                *q = Queue { sq: q.sq, cq: q.cq, sq_pa: q.sq_pa, cq_pa: q.cq_pa, ..QUEUE_ZERO };
                for slot in (qi..SLOTS).step_by(queues) {
                    if self.slot_inflight[slot].load(Ordering::Acquire) && !self.slot_done[slot].load(Ordering::Acquire) {
                        self.slot_status[slot].store(if self.still_waiting(slot, late) { ST_TIMEOUT } else { ST_RESET }, Ordering::Relaxed);
                        self.slot_done[slot].store(true, Ordering::Release);
                    }
                }
                (q.cq_pa, q.sq_pa)
            };
            let (qid, irq, depth) = (qid_of(qi), dev.irq, dev.depth);
            a.admin(|cid| proto::create_io_cq(cid, qid, depth, cq_pa, qid, irq), "create io cq")?;
            let prio = dev.priority_of(qi);
            a.admin(|cid| proto::create_io_sq(cid, qid, depth, sq_pa, qid).at_priority(prio), "create io sq")?;
        }
        *self.admin_ring.lock() = AdminRing::of(&a);
        Ok(())
    }

    /// Publish `sqe` on queue `qi` and ring it. Caller holds `qlock[qi]`, and `slot` is on that queue.
    fn submit(&self, dev: &Dev, qi: usize, q: &mut Queue, slot: usize, sqe: &proto::Sqe) -> Result<(), ()> {
        if self.recovery.resetting() {
            // This slot was claimed before the reset, so the command ends as one the reset abandoned.
            self.slot_status[slot].store(ST_RESET, Ordering::Relaxed);
            self.slot_reported[slot].store(false, Ordering::Relaxed);
            self.slot_done[slot].store(true, Ordering::Relaxed);
            self.slot_gen[slot].fetch_add(1, Ordering::Release);
            self.slot_inflight[slot].store(true, Ordering::Release);
            return Ok(());
        }
        self.drain(dev, qi, q);
        if !self.recovery.live() || proto::sq_full(q.sq_head, q.tail, dev.depth) {
            return Err(());
        }
        self.slot_done[slot].store(false, Ordering::Relaxed);
        self.slot_reported[slot].store(false, Ordering::Relaxed);
        self.slot_gen[slot].fetch_add(1, Ordering::Release);
        self.slot_inflight[slot].store(true, Ordering::Release);
        sqe_write(dev.dma, q.sq, q.tail, sqe);
        q.tail = proto::ring_next(q.tail, dev.depth);
        azos_dma::order::io_wmb();
        // Check again under this lock before the doorbell. The reset takes the lock
        // before enable, so a ring past the check hits a live queue; the reset ends the command `Reset`.
        if !proto::may_ring(self.recovery.resetting(), self.recovery.live()) {
            return Ok(());
        }
        dev.ring_sq(qid_of(qi), q.tail as u32);
        Ok(())
    }

    /// Build the PRPs that point the controller at the first `bytes` bytes of slot `slot`'s run.
    fn prps_for(&self, dma: &dyn DmaDomain, slot: usize, bytes: usize) -> Result<(u64, u64), ()> {
        // SAFETY: the slot is this caller's; its run and list were set at
        // bring-up and are never freed while the driver is up.
        let (run, list_va, list_pa) = unsafe {
            let p = &*self.pages.get();
            (p.slot_pa[slot], p.list_va[slot], p.list_pa[slot])
        };
        let pages: [u64; SLOT_PAGES] = core::array::from_fn(|i| run + (i * PAGE) as u64);
        // SAFETY: as above. The list is this slot's `LIST_BYTES`, aligned to its size.
        let list = unsafe { core::slice::from_raw_parts_mut(list_va as *mut u64, LIST_BYTES / 8) };
        let prps = proto::build_prps(&pages, 0, bytes, list_pa, list).map_err(|_| ())?;
        for_device(dma, list_va, LIST_BYTES, Direction::ToDevice);
        Ok(prps)
    }

    /// Copy `src` into slot `slot`'s staging run, from its byte `off`.
    fn stage_in(&self, slot: usize, off: usize, src: &[u8]) {
        // SAFETY: the slot is this caller's, its previous command (if any)
        // completed, and `off + src.len() <= SLOT_PAGES * PAGE` (checked by
        // `start`).
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), ((*self.pages.get()).slot_va[slot] + off) as *mut u8, src.len()) }
    }

    /// The controller after bring-up, read only. Queues still move behind `qlock`.
    /// Callers run after bind, never during bring-up.
    fn dev(&self) -> &'static Dev {
        // SAFETY: `dev` is written by `attach` alone, single-threaded, before
        // `ready`; every caller runs after it.
        unsafe { &*self.dev.get() }
    }

    fn claim_for(&self, urgent: bool) -> Claim {
        if self.recovery.resetting() {
            return Claim::Busy;
        }
        if !self.usable() {
            return Claim::Dead;
        }
        let Dev { queues, irq, .. } = *self.dev();
        let served = route_math::served_queues(queues, irq, |q| azos_percpu::cpu_online(self.queue_cpu[q].load(Ordering::Relaxed) as usize));
        self.slot_take(urgent, queue_of(self.cpu(), queues), queues, served).map_or(Claim::Busy, |s| Claim::Tag(s as u8))
    }

    /// `true` while the driver may submit.
    fn usable(&self) -> bool {
        self.ready.load(Ordering::Acquire) && self.recovery.live()
    }

    /// After the last flush, stop submitting and shut down normally (`CC.SHN` = 01b, §7.6.2).
    /// Wait RTD3E or `floor_ms`. `None` if down, `Some(false)` if unconfirmed; power-off still proceeds.
    pub fn shutdown(&self, floor_ms: u64) -> Option<bool> {
        if !self.usable() {
            return None;
        }
        self.ready.store(false, Ordering::Release);
        let (bar, rtd3e_us) = (self.dev().bar, self.dev().rtd3e_us);
        wr32(bar, proto::REG_CC, proto::cc_shutdown(rd32(bar, proto::REG_CC)));
        let deadline = deadline_after_us(proto::shutdown_timeout_ms(rtd3e_us, floor_ms).saturating_mul(1000));
        loop {
            let csts = rd32(bar, proto::REG_CSTS);
            if proto::shutdown_complete(csts) {
                return Some(true);
            }
            if csts & proto::CSTS_CFS != 0 || now() >= deadline {
                return Some(false);
            }
            core::hint::spin_loop();
        }
    }

    /// Map slot `slot`'s completion to the request layer's status, and whether the controller leaves a retry open. Invalid Opcode on discard,
    /// or on a flush with no volatile cache, means the controller has no such command.
    fn hw_status(&self, slot: usize, vwc: bool) -> (HwStatus, bool) {
        let kind = match self.slot_op[slot].load(Ordering::Relaxed) {
            OP_FLUSH => proto::CmdKind::Flush,
            OP_DISCARD => proto::CmdKind::Discard,
            _ => proto::CmdKind::Data,
        };
        let raw = self.slot_status[slot].load(Ordering::Relaxed);
        let (st, again) = (raw & !ST_AGAIN, raw & ST_AGAIN != 0);
        match raw {
            0 => {
                self.recovery.answered();
                (HwStatus::Ok, false)
            }
            ST_TIMEOUT => (HwStatus::Timeout, false),
            ST_RESET => (HwStatus::Reset, false),
            _ if proto::answers_none(kind, st, vwc) => (HwStatus::Unsupported, false),
            // The Abort this driver sent worked: the command's budget had run out.
            _ if st == proto::STATUS_ABORT_REQUESTED && self.slot_aborted.load(Ordering::Acquire) & (1 << slot) != 0 => (HwStatus::Timeout, false),
            _ => {
                say_failed(st, again);
                let status = match proto::data_fault(st) {
                    Some(proto::DataFault::Medium) => HwStatus::Medium,
                    Some(proto::DataFault::Integrity) => HwStatus::DataCheck,
                    None => HwStatus::Io,
                };
                (status, again)
            }
        }
    }
}

/// One line a second at most, with the count of failures since boot: a disk full of bad sectors must not own the log.
fn say_failed(st: u16, again: bool) {
    static FAILED: AtomicU32 = AtomicU32::new(0);
    static SAID: AtomicU64 = AtomicU64::new(0);
    let n = FAILED.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let (t, last) = (now().max(1), SAID.load(Ordering::Relaxed));
    if (last == 0 || t.saturating_sub(last) >= azos_time::TIMER_FREQ)
        && SAID.compare_exchange(last, t, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        azos_records::kerr!("[NVME] command failed: status type {} code {:#x}{} ({} since boot)",
            proto::status_type(st), proto::status_code(st), if again { ", may be retried" } else { "" }, n);
    }
}

/// A command that is over in a moment is waited for. A format is not: it ends when the namespace is erased.
impl OwnErase for Nvme {
    fn begin(&self) -> Result<(), BlockError> {
        let Dev { own_erase, nsid, flbas, .. } = *self.dev();
        let sent = match own_erase {
            Some(proto::OwnErase::Sanitize(how)) => self.run_admin(|cid| proto::sanitize(cid, how)),
            Some(proto::OwnErase::Format) => self.ask_admin(|cid| proto::format_erase(cid, nsid, flbas)),
            None => return Err(BlockError::Unsupported),
        };
        sent.then_some(()).ok_or(BlockError::Io)
    }

    fn look(&self) -> Option<EraseStep> {
        let dev = self.dev();
        if dev.own_erase == Some(proto::OwnErase::Format) {
            return Some(match self.asked() {
                Asked::Nothing => EraseStep::Idle,
                Asked::Waiting(_) => EraseStep::Running(0),
                Asked::Ended { ok: true } => EraseStep::Done,
                Asked::Ended { ok: false } => EraseStep::Failed,
            });
        }
        let (va, pa) = dev.log;
        for_device(dev.dma, va, proto::SANITIZE_LOG_BYTES, Direction::FromDevice);
        if !self.run_admin(|cid| proto::get_log(cid, proto::LID_SANITIZE, proto::SANITIZE_LOG_BYTES as u32, pa)) {
            return None;
        }
        for_cpu(dev.dma, va, proto::SANITIZE_LOG_BYTES, Direction::FromDevice);
        let mut log = [0; proto::SANITIZE_LOG_BYTES];
        // SAFETY: `va` is the log's page, and the command that wrote it is over.
        unsafe { core::ptr::copy_nonoverlapping(va as *const u8, log.as_mut_ptr(), log.len()) };
        Some(match proto::sanitize_state(&log)? {
            proto::SanitizeState::Never => EraseStep::Idle,
            proto::SanitizeState::Running(part) => EraseStep::Running(part),
            proto::SanitizeState::Done => EraseStep::Done,
            proto::SanitizeState::Failed => EraseStep::Failed,
        })
    }

    fn give_up(&self) {
        if let Some(proto::OwnErase::Sanitize(_)) = self.dev().own_erase {
            // Refused when there was no failure to leave.
            let _ = self.run_admin(proto::leave_sanitize_failure);
        }
    }
}

impl HwQueue for Nvme {
    fn caps(&self) -> HwCaps {
        let dev = self.dev();
        HwCaps {
            sectors: dev.capacity,
            block_shift: dev.lba_shift,
            max_sectors: dev.max_sectors.max(1),
            max_discard_sectors: if dev.discard { DSM_RANGE_MAX_SECTORS } else { 0 },
            fua: true,
        }
    }

    fn name(&self) -> Option<DiskName> {
        self.dev().name
    }

    fn own_erase(&self) -> Option<&dyn OwnErase> {
        self.dev().own_erase.map(|_| self as &dyn OwnErase)
    }

    fn cpu(&self) -> usize {
        azos_arch::Cpu::hart_id(&azos_arch::ARCH)
    }

    /// A slot is claimed with one atomic, filled by its owner alone and published under its queue's lock.
    fn queues(&self) -> usize {
        self.dev().queues
    }

    fn claim(&self) -> Claim {
        self.claim_for(false)
    }

    fn claim_urgent(&self) -> Claim {
        self.claim_for(true)
    }

    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        let slot = tag as usize;
        let Dev { max_sectors: max, queues, dma, nsid, lba_shift, .. } = *self.dev();
        // The slot is the caller's, so only `submit` below moves its generation, by one.
        let cid = route_math::cid_of(slot, self.slot_gen[slot].load(Ordering::Relaxed).wrapping_add(1));
        let (sqe, op, budget) = match cmd.op {
            HwOp::Read | HwOp::Write => {
                let bytes = cmd.sectors as usize * SECTOR_SIZE;
                let (slba, blocks) = cmd.blocks(lba_shift).ok_or(())?;
                if cmd.sectors == 0 || cmd.sectors > max || (cmd.op == HwOp::Write && cmd.segs.iter().map(|s| s.len()).sum::<usize>() != bytes) {
                    return Err(());
                }
                let write = cmd.op == HwOp::Write;
                if write {
                    let mut off = 0;
                    for s in cmd.segs {
                        self.stage_in(slot, off, s);
                        off += s.len();
                    }
                }
                // Write-back a write. Also drop a read's lines so a dirty eviction cannot cover the controller's data.
                self.slot_for_device(dma, slot, bytes, if write { Direction::ToDevice } else { Direction::FromDevice });
                let (prp1, prp2) = self.prps_for(dma, slot, bytes)?;
                let sqe = proto::read_write(cid, nsid, write, slba, blocks, prp1, prp2);
                (if cmd.fua { proto::with_fua(sqe) } else { sqe }, OP_DATA, IO_TIMEOUT_US)
            }
            HwOp::Flush => (proto::flush(cid, nsid), OP_FLUSH, FLUSH_TIMEOUT_US),
            HwOp::Discard => {
                // One range, at the start of the slot's run.
                let (slba, blocks) = cmd.blocks(lba_shift).ok_or(())?;
                let range = proto::dsm_range(slba, blocks);
                self.stage_in(slot, 0, &range);
                self.slot_for_device(dma, slot, range.len(), Direction::ToDevice);
                // SAFETY: bring-up set the slot's pages.
                let pa = unsafe { (*self.pages.get()).slot_pa[slot] };
                (proto::dataset_management_deallocate(cid, nsid, 1, pa), OP_DISCARD, IO_TIMEOUT_US)
            }
        };
        self.slot_op[slot].store(op, Ordering::Relaxed);
        self.slot_lba[slot].store(cmd.lba, Ordering::Relaxed);
        // Look before reading the credit, so the baseline includes a stall that ended just now.
        self.watch();
        self.slot_credit[slot].store(self.stall.credit(), Ordering::Relaxed);
        self.slot_deadline[slot].store(deadline_after_us(budget), Ordering::Relaxed);
        self.slot_started[slot].store(now(), Ordering::Relaxed);
        self.slot_aborted.fetch_and(!(1 << slot), Ordering::AcqRel);
        // The queue the slot is on, whichever CPU claimed it.
        let qi = queue_of(slot, queues);
        let _g = self.qlock[qi].lock();
        // SAFETY: bring-up wrote `dev`; queue `qi` is under its lock.
        let (dev, q) = unsafe { (&*self.dev.get(), &mut (*self.queues.get())[qi]) };
        self.submit(dev, qi, q, slot, &sqe)
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        let dev = self.dev();
        // Drain each queue under its lock first.
        for qi in 0..dev.queues {
            let _g = self.qlock[qi].lock();
            // SAFETY: queue `qi` is under its lock.
            let q = unsafe { &mut (*self.queues.get())[qi] };
            self.drain(dev, qi, q);
        }
        // Then budgets, with no lock held: a reset waits for the controller and ends every command it held.
        let t = self.watch();
        if self.recovery.live() {
            // This scan only filters: `claim_late` decides under the slot's queue lock.
            let mut late = Late::new();
            for s in 0..SLOTS {
                if !self.slot_inflight[s].load(Ordering::Acquire) {
                    continue;
                }
                let gen = self.slot_gen[s].load(Ordering::Acquire);
                if !self.slot_done[s].load(Ordering::Acquire)
                    && self.stall.expired(t, self.slot_deadline[s].load(Ordering::Relaxed), self.slot_credit[s].load(Ordering::Relaxed))
                    && self.slot_gen[s].load(Ordering::Acquire) == gen
                {
                    late.add(s, gen);
                }
            }
            if !late.is_empty() {
                self.timed_out(dev, &late, t);
            }
        }
        let dead = self.recovery.dead();
        let mut n = 0;
        for qi in 0..dev.queues {
            // One queue at a time, under its lock: a slot is reported once.
            let _g = self.qlock[qi].lock();
            for slot in (qi..SLOTS).step_by(dev.queues) {
                if !self.slot_inflight[slot].load(Ordering::Acquire) || self.slot_reported[slot].load(Ordering::Relaxed) {
                    continue;
                }
                let (status, again) = if self.slot_done[slot].load(Ordering::Acquire) {
                    self.hw_status(slot, dev.vwc)
                } else if route_math::unanswered_ends(dead, self.slot_claimed.load(Ordering::Acquire) & (1 << slot) != 0) {
                    // The device died with this command in it: no data to trust.
                    (HwStatus::Io, false)
                } else {
                    continue;
                };
                self.slot_reported[slot].store(true, Ordering::Relaxed);
                out[n] = HwDone { tag: slot as u8, status, again };
                n += 1;
            }
        }
        n
    }

    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]) {
        let slot = tag as usize;
        if slot >= SLOTS || !proto::span_fits(off, dst.len(), SLOT_PAGES * PAGE) {
            return;
        }
        // SAFETY: the controller posted this slot's completion, so it is
        // done with the run; the slot is still the caller's until
        // `release`. `off + dst.len()` is inside the command's data;
        // `dma` was written in bring-up, before `bind`.
        unsafe {
            let src = (*self.pages.get()).slot_va[slot] + off;
            for_cpu((*self.dev.get()).dma, src, dst.len(), Direction::FromDevice);
            core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len());
        }
    }

    fn release(&self, tag: u8) {
        let slot = tag as usize;
        if self.recovery.dead() {
            // The controller is dead, so a command may still write this slot's pages and the slot stays taken.
            // A reset that came back had already confirmed its stop, and those slots are free.
            return;
        }
        self.slot_inflight[slot].store(false, Ordering::Release);
        self.slot_give(slot);
    }

    fn wait(&self, until_ns: u64) -> bool {
        if !self.irq_mode() {
            return false;
        }
        let tid = azos_sync::wait_seam::current();
        if tid == 0 {
            return false;
        }
        // Re-check after listing the waiter: a completion may have raised its interrupt before a wake.
        // SAFETY: bring-up wrote `dev`.
        let (queues, dma) = unsafe { ((*self.dev.get()).queues, (*self.dev.get()).dma) };
        let answered = || {
            (0..queues).any(|qi| {
                let _g = self.qlock[qi].lock();
                // SAFETY: queue `qi` is under its lock.
                let q = unsafe { &(*self.queues.get())[qi] };
                cqe_peek(dma, q.cq, &q.cur).is_some()
            })
        };
        self.waiter.park(
            tid,
            || !self.recovery.live() || answered(),
            || {
                let s = azos_sync::wait_seam::block_until(ns_to_ticks(until_ns));
                if s {
                    self.irq_slept.fetch_add(1, Ordering::Relaxed);
                    if self.irq_watch.silent(self.irq_taken.load(Ordering::Relaxed), azos_time::now(), azos_time::TIMER_FREQ, || self.recovery.live() && answered()) {
                        azos_records::kwarn!("[NVME] {}", SILENT_DISK);
                    }
                }
                s
            },
        )
    }
}
