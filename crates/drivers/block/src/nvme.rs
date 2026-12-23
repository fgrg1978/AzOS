// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! This file owns the NVMe device; the wire protocol is `azos_nvme`.
//! Timeout recovery reuses queue and staging pages only after `CSTS.RDY` clears.
//! `DEVICE_TIMEOUT_RESETS` bounds recovery attempts per boot.

use crate::queue::{Claim, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, HW_TAGS_MAX};
use azos_drv_api::block::{DeviceWait, StallClock, STALL_GAP_US, STALL_SAY_EVERY_US};
use azos_drv_api::recovery::{Class, Recovery, Verdict};
use azos_drvkit::Mmio;
use azos_records::kprintln;
use azos_drv_virtio::virtio::blk_proto::queue_of;
use azos_drv_virtio::virtio::pci::msix_selftest::{kernel_bar, map_bars, settle, Lease, MsiRoute, SelftestError};
use crate::nvme_route::{self as route_math, qid_of, CpuVectors, Late, QueueTokens, SlotNow, MAXQ, VEC_ADMIN};
pub use crate::nvme_route::{PerCpuRoute, QueueRoute};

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
    fn release_quiesced(&mut self) {
        MsiRoute::release_quiesced(self)
    }
}
use azos_dma::{Direction, DmaDomain, DmaError};
use crate::dma_pages::alloc_mapped;
use azos_nvme as proto;
use azos_pci::{BarWindow, ConfigSpace, FunctionInfo};
use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

const SECTOR_SIZE: usize = 512;
const PAGE: usize = proto::PAGE_SIZE;

/// Commands in flight at once (Kconfig `NVME_INFLIGHT`).
const SLOTS: usize = azos_limits::NVME_INFLIGHT as usize;
/// Bounce pages per slot (Kconfig `NVME_SLOT_KB`).
const SLOT_PAGES: usize = azos_limits::NVME_SLOT_KB as usize * 1024 / PAGE;
/// Entries of the I/O queues (Kconfig `NVME_QUEUE_DEPTH`).
const IO_DEPTH: u16 = azos_limits::NVME_QUEUE_DEPTH as u16;
const ADMIN_DEPTH: u16 = 8;
const _: () = assert!(SLOTS >= 1 && SLOTS <= HW_TAGS_MAX && SLOTS < IO_DEPTH as usize);
const _: () = assert!(MAXQ >= 1 && MAXQ <= 8);
const _: () = assert!(SLOT_PAGES >= 1 && SLOT_PAGES <= 32);
// Each queue page and each MSI-X doorbell is one DMA mapping, shared with virtio on the default domain.
const _: () = assert!(MAX_PAGES + 1 + MAXQ <= azos_limits::DMA_MAP_ENTRIES as usize, "NVMe pages exceed DMA_MAP_ENTRIES");
// The submission queue is one page of 64-byte entries.
const _: () = assert!(IO_DEPTH as usize * proto::SQE_BYTES <= PAGE);
// A PRP entry is 8 bytes, and the list must cover every bounce page but the first.
const _: () = assert!(SLOT_PAGES - 1 <= PAGE / 8);

/// Admin SQ and CQ, both queues of every I/O pair, and each slot's bounce pages plus its PRP list.
const MAX_PAGES: usize = 2 + 2 * MAXQ + SLOTS * (SLOT_PAGES + 1);

const NSID: u32 = 1;

/// These bound a dead controller, not a slow disk. A flush writes the whole cache
/// back, so its budget is four times the I/O one. `reap` enforces that at least once per slice.
const ADMIN_TIMEOUT_US: u64 = 1_000_000;
const IO_TIMEOUT_US: u64 = 500_000;
const FLUSH_TIMEOUT_US: u64 = 4 * IO_TIMEOUT_US;

/// Driver cap on sectors per Dataset Management range. The request queue splits larger discards.
const DSM_RANGE_MAX_SECTORS: u32 = 65536;

/// Why [`attach`] did not bring the controller up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeError {
    /// Not class 01:08:02, or already attached.
    NotNvme,
    AlreadyUp,
    /// Another controller is already the block device; this one was not touched, or was stopped.
    AlreadyBound,
    Bars(SelftestError),
    /// BAR 0 is not a memory BAR.
    NoRegisters,
    /// `CAP` says no NVM command set or no 4 KiB page support.
    Capabilities,
    /// `CSTS.RDY` did not follow `CC.EN` in time, or `CSTS.CFS` came up.
    Timeout,
    NoMemory,
    /// The function's DMA domain refused a mapping, the interrupt doorbell, or translating.
    Dma,
    /// An admin command failed (named) or timed out.
    Admin(&'static str),
    /// Namespace 1 is empty, or not 512-byte blocks without metadata.
    Format,
}

/// What bring-up decides. Queues move behind [`QLOCK`]; admin cursors are copied
/// for a reset. [`READY`] and [`RECOVERY`] say whether the driver is up.
#[derive(Clone, Copy)]
struct Dev {
    /// CPU address of BAR 0 (the registers).
    bar: usize,
    dstrd: u32,
    capacity: u64,
    vwc: bool,
    /// The controller implements Dataset Management (`ONCS` bit 2).
    discard: bool,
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
    /// I/O queue pairs created (`1..=MAXQ`).
    queues: usize,
    /// MSI-X routed (completions raise the queues' vectors).
    irq: bool,
    /// `CAP.TO`: how long `CSTS.RDY` may take to follow `CC.EN`.
    ready_ms: u64,
    /// The function's DMA domain: caches are maintained around its DMA when it is not coherent.
    dma: &'static dyn DmaDomain,
}

const DEV_ZERO: Dev = Dev {
    bar: 0,
    dstrd: 0,
    capacity: 0,
    vwc: false,
    discard: false,
    rtd3e_us: 0,
    max_sectors: 0,
    asq: 0,
    asq_pa: 0,
    acq: 0,
    acq_pa: 0,
    a_tail: 0,
    a_cq: proto::CqCursor::new(),
    a_cid: 0,
    queues: 1,
    irq: false,
    ready_ms: 0,
    dma: azos_dma::registry::fallback(),
};

static mut DEV: Dev = DEV_ZERO;

/// One I/O queue pair. Its fields move at runtime behind the pair's [`QLOCK`].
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

static mut QUEUES: [Queue; MAXQ] = [QUEUE_ZERO; MAXQ];

/// Serializes one queue's SQE publish and reap. Never held across a device wait, and never two at once.
static QLOCK: [Mutex<()>; MAXQ] = [const { Mutex::new(()) }; MAXQ];

/// Set once the controller is up; `blkdev` routes here when true.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The controller is enabled and accepts commands. Cleared by a failed bring-up or [`latch_dead`].
static READY: AtomicBool = AtomicBool::new(false);
/// Live, resetting after a timeout, or latched dead until reboot (`DEVICE_TIMEOUT_RESETS`).
static RECOVERY: Recovery = Recovery::new(Class::Block, "nvme", azos_limits::DEVICE_TIMEOUT_RESETS as u8);

static mut ALLOCATED: [usize; MAX_PAGES] = [0; MAX_PAGES];
static mut ALLOCATED_N: usize = 0;
/// DMA mappings of the bring-up pages, kept across a reset because the pages are reused.
static mut MAPS: azos_dma::owned::MapLog<MAX_PAGES> = azos_dma::owned::MapLog::new();
/// Slot `i`'s bounce pages: CPU and device addresses.
static mut SLOT_VA: [[usize; SLOT_PAGES]; SLOTS] = [[0; SLOT_PAGES]; SLOTS];
static mut SLOT_PA: [[u64; SLOT_PAGES]; SLOTS] = [[0; SLOT_PAGES]; SLOTS];
/// Slot `i`'s PRP list page.
static mut LIST_VA: [usize; SLOTS] = [0; SLOTS];
static mut LIST_PA: [u64; SLOTS] = [0; SLOTS];

/// Slot `i` holds a started command (set at start, cleared at release).
static SLOT_INFLIGHT: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
/// Slot `i`'s completion was drained from the completion queue.
static SLOT_DONE: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
/// Slot `i`'s completion (or death) was handed to the request layer.
static SLOT_REPORTED: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
static SLOT_STATUS: [AtomicU16; SLOTS] = [const { AtomicU16::new(0) }; SLOTS];
/// Slot `i`'s first sector (for the timeout record).
static SLOT_LBA: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// What slot `i` runs: [`OP_DATA`], [`OP_FLUSH`] or [`OP_DISCARD`].
static SLOT_OP: [AtomicU8; SLOTS] = [const { AtomicU8::new(0) }; SLOTS];
/// Timebase tick by which slot `i`'s command must have completed.
static SLOT_DEADLINE: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// The stall credit when slot `i`'s command was submitted.
static SLOT_CREDIT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// Bumped at each start of a command on slot `i`, so a recovery names a command, not just a slot.
static SLOT_GEN: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
/// Bit `i` set while a recovery owns slot `i`'s timeout: no reap ends it `Io`, whatever the device state.
static SLOT_CLAIMED: AtomicU32 = AtomicU32::new(0);
/// Time the guest did not run while a command was in flight, so budgets count controller time.
static STALL: StallClock = StallClock::new();

const OP_DATA: u8 = 0;
const OP_FLUSH: u8 = 1;
const OP_DISCARD: u8 = 2;

/// Status values outside a completion's 11 bits: the budget ran out, or a reset
/// abandoned the command because another command's budget ran out.
const ST_TIMEOUT: u16 = 0xFFFF;
const ST_RESET: u16 = 0xFFFE;

/// Bit `i` set while a command owns slot `i`; claimed with `fetch_or`.
static SLOT_BUSY: AtomicU32 = AtomicU32::new(0);

/// A free slot on queue `pref` first, then a queue someone serves, then one
/// only polling completes. Slot `t` is on queue `t mod queues`.
fn slot_take(pref: usize, queues: usize, served: u32) -> Option<usize> {
    for pass in 0..3 {
        for t in 0..SLOTS {
            if route_math::slot_rank(t, queues, pref, served) != pass {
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

fn slot_give(slot: usize) {
    SLOT_BUSY.fetch_and(!(1u32 << slot), Ordering::SeqCst);
}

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

/// A command is in the controller and not yet answered, so a gap counts as time it was left to answer.
fn waiting_on_controller() -> bool {
    (0..SLOTS).any(|s| SLOT_INFLIGHT[s].load(Ordering::Acquire) && !SLOT_DONE[s].load(Ordering::Acquire))
}

/// Record this look. A stall is logged once, then at most once per `STALL_SAY_EVERY_US`.
fn watch() -> u64 {
    let t = now();
    let ticks = |us: u64| us * azos_time::TIMER_FREQ / 1_000_000;
    if let Some(n) = STALL.look(t, ticks(STALL_GAP_US), ticks(STALL_SAY_EVERY_US), waiting_on_controller()) {
        kprintln!(
            "[NVME] guest did not run for {} ms: command budgets extended by that time ({} more since the last line)",
            n.ticks * 1000 / azos_time::TIMER_FREQ, n.held);
    }
    t
}

fn deadline_after_us(us: u64) -> u64 {
    now().saturating_add(us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000)
}

/// One zeroed page the controller can reach (`dma_mask`, `u64::MAX` for none),
/// as `(CPU address, bus address)`. The bus address names this page in the device's DMA domain.
fn alloc_page(dma: &dyn DmaDomain, dma_mask: u64, dir: Direction) -> Result<(usize, u64), NvmeError> {
    // SAFETY: bring-up is single-threaded and owns `MAPS` and `ALLOCATED`.
    let (pa, bus) = alloc_mapped(dma, dma_mask, PAGE, |pa| unsafe { (*(&raw mut MAPS)).map(dma, pa, PAGE, dir) })
        .map_err(|e| match e {
            DmaError::NeedsBounce => {
                kprintln!("[NVME] no page at or below {:#x}: the controller cannot reach the free memory", dma_mask);
                NvmeError::NoMemory
            }
            DmaError::NoMemory => NvmeError::NoMemory,
            _ => NvmeError::Dma,
        })?;
    let (pa, bus) = (pa as usize, bus.0);
    let va = azos_drv_virtio::virtio::dma_page_ptr(pa);
    zero_for_device(dma, va);
    // SAFETY: as above.
    unsafe {
        if ALLOCATED_N < MAX_PAGES {
            ALLOCATED[ALLOCATED_N] = pa;
            ALLOCATED_N += 1;
        }
    }
    Ok((va, bus))
}

/// Zero `va` and push it to the controller. A dirty line evicted later would
/// overwrite what the controller wrote. A reset clears the same pages this way.
fn zero_for_device(dma: &dyn DmaDomain, va: usize) {
    // SAFETY: a page `alloc_page` took, mapped in the direct map for as long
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
    // SAFETY: every caller passes a range of a page `alloc_page` took, mapped
    // in the direct map for as long as the driver is up.
    unsafe { azos_dma::cache::sync_for_device(dma, va, len, dir) }
}

/// Take `[va, va + len)` back. A non-coherent domain drops lines the controller may have updated.
fn for_cpu(dma: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    // SAFETY: as `for_device`.
    unsafe { azos_dma::cache::sync_for_cpu(dma, va, len, dir) }
}

/// [`for_device`] over bytes `[0, bytes)` of slot `slot`'s bounce pages.
fn slot_for_device(dma: &dyn DmaDomain, slot: usize, bytes: usize, dir: Direction) {
    for p in 0..proto::pages_spanned(0, bytes) {
        // SAFETY: the slot is the caller's; bring-up set its pages.
        let va = unsafe { SLOT_VA[slot][p] };
        for_device(dma, va, (bytes - p * PAGE).min(PAGE), dir);
    }
}

/// Return the pages after their DMA mappings, so a translating domain keeps no
/// translation to a page handed out again. A mapping that stays keeps every page.
fn free_pages() {
    // SAFETY: bring-up is single-threaded and the controller is disabled
    // (or was never enabled) before this runs.
    unsafe {
        if (*(&raw mut MAPS)).unmap_all(DEV.dma) != 0 {
            azos_records::kerr!("[NVME] a DMA mapping was not taken back: the controller's pages are not given back");
            return;
        }
        for i in 0..ALLOCATED_N {
            let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr(ALLOCATED[i]));
        }
        ALLOCATED_N = 0;
    }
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

/// Bring `info` up as the boot disk after PCI enumeration, before `blkdev::init`.
/// `route` may leave it polled. Queue pairs stop at `cpus`. Every page is at or below `dma_mask` (`u64::MAX`: none).
pub fn attach<C: ConfigSpace, R: QueueRoute>(
    cfg: &mut C,
    info: &FunctionInfo,
    window: &mut BarWindow,
    route: &mut R,
    dma_mask: u64,
    cpus: usize,
) -> Result<(), NvmeError> {
    if ACTIVE.load(Ordering::Acquire) {
        return Err(NvmeError::AlreadyUp);
    }
    if crate::queue::bound().is_some() {
        return Err(NvmeError::AlreadyBound);
    }
    if !is_nvme_function(cfg, info) {
        return Err(NvmeError::NotNvme);
    }
    let mut lease = Lease::new(route, R::release_quiesced).disarmed_by(disarm_tokens);
    let r = attach_inner(cfg, info, window, &mut lease, dma_mask, cpus);
    if r.is_err() {
        READY.store(false, Ordering::Release);
        // SAFETY: bring-up is single-threaded.
        let (bar, ready_ms) = unsafe { (DEV.bar, DEV.ready_ms) };
        if bar == 0 {
            free_pages();
        } else if !proto::quiesce_then_free(&mut Stop { bar, ready_ms }, free_pages) {
            kprintln!("[NVME] the controller did not confirm it stopped: its queue and staging pages are not given back");
        }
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

fn attach_inner<C: ConfigSpace, R: QueueRoute>(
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
        for vec in 0..=routed as u16 {
            let (addr, data) = route.target(vec);
            // The MSI is a DMA write to the doorbell, so a translating domain must let it through.
            dma.allow_msi(addr).map_err(|_| NvmeError::Dma)?;
            azos_pci::program_msix_entry(&table, &m, vec, addr, data, false);
        }
        azos_pci::msix_set_enable(cfg, info.bdf, &m, true);
        msix_on = azos_pci::msix_is_enabled(cfg, info.bdf, &m);
        *MSIX.lock_irqsave() = msix_on.then_some((table_base, m));
        TOKENS.arm_admin(route.isr_token(VEC_ADMIN));
        for q in 0..routed {
            TOKENS.arm_io(q, route.isr_token(qid_of(q)));
            // percpu-hint: bring-up runs on the boot CPU, which takes every vector of a route that is not per CPU
            let boot = azos_arch::Cpu::hart_id(&azos_arch::ARCH) as u32;
            QUEUE_CPU[q].store(if route.per_cpu() { q as u32 } else { boot }, Ordering::Release);
        }
    }
    let irq = routed > 0 && msix_on;
    queues = route_math::queues_routed(queues, routed, irq);

    let cap = proto::decode_cap(rd64(bar, proto::REG_CAP));
    if !cap.nvm_command_set || cap.mps_min_shift > 12 || cap.mps_max_shift < 12 {
        return Err(NvmeError::Capabilities);
    }
    if (cap.max_queue_entries as usize) < IO_DEPTH as usize || cap.max_queue_entries < ADMIN_DEPTH as u32 {
        return Err(NvmeError::Capabilities);
    }

    // SAFETY: bring-up is single-threaded and runs before any user of `DEV`
    // and `QUEUES`.
    let dev = unsafe { &mut *(&raw mut DEV) };
    if !dma.coherent() {
        kprintln!("[NVME] DMA is not cache-coherent: queue, list and staging pages are synced around every command");
    }
    *dev = Dev { bar, dstrd: cap.dstrd, irq, ready_ms: cap.ready_timeout_ms, dma, ..DEV_ZERO };
    // SAFETY: as above.
    unsafe { *(&raw mut QUEUES) = [QUEUE_ZERO; MAXQ] };
    READY.store(false, Ordering::Relaxed);

    // Reset: disable and wait for RDY to drop (section 7.6.1).
    wr32(bar, proto::REG_CC, 0);
    wait_ready(bar, false, cap.ready_timeout_ms)?;

    // Admin pages, then every slot's pages. The I/O queues come after the
    // controller says how many it grants.
    let (asq, asq_pa) = alloc_page(dma, dma_mask, Direction::ToDevice)?;
    let (acq, acq_pa) = alloc_page(dma, dma_mask, Direction::FromDevice)?;
    dev.asq = asq;
    dev.asq_pa = asq_pa;
    dev.acq = acq;
    dev.acq_pa = acq_pa;
    for s in 0..SLOTS {
        for p in 0..SLOT_PAGES {
            let (va, pa) = alloc_page(dma, dma_mask, Direction::Bidirectional)?;
            // SAFETY: single-threaded bring-up.
            unsafe {
                SLOT_VA[s][p] = va;
                SLOT_PA[s][p] = pa;
            }
        }
        let (va, pa) = alloc_page(dma, dma_mask, Direction::ToDevice)?;
        // SAFETY: as above.
        unsafe {
            LIST_VA[s] = va;
            LIST_PA[s] = pa;
        }
    }
    // I/O queue pages for every pair asked, before the domain translates.
    // The controller may grant fewer; unused pairs' pages are never used.
    for q in 0..queues {
        let (sq, sq_pa) = alloc_page(dma, dma_mask, Direction::ToDevice)?;
        let (cq, cq_pa) = alloc_page(dma, dma_mask, Direction::FromDevice)?;
        // SAFETY: single-threaded bring-up.
        unsafe { (*(&raw mut QUEUES))[q] = Queue { sq, cq, sq_pa, cq_pa, ..QUEUE_ZERO } };
    }

    // Every page is mapped. A translating domain now refuses the controller anything else.
    dma.enable().map_err(|_| NvmeError::Dma)?;
    crate::dma_pages::log_confinement("NVME", dma);

    // Admin queues, then enable (sections 3.1.8 - 3.1.10, 7.6.1).
    wr32(bar, proto::REG_AQA, proto::aqa(ADMIN_DEPTH as u32, ADMIN_DEPTH as u32));
    wr64(bar, proto::REG_ASQ, asq_pa);
    wr64(bar, proto::REG_ACQ, acq_pa);
    azos_dma::order::io_wmb();
    wr32(bar, proto::REG_CC, proto::cc_enable());
    wait_ready(bar, true, cap.ready_timeout_ms)?;

    // Identify controller, then namespace 1, into slot 0's first page.
    // SAFETY: slot 0's page is not in use yet.
    let (scratch_va, scratch_pa) = unsafe { (SLOT_VA[0][0], SLOT_PA[0][0]) };
    for_device(dma, scratch_va, PAGE, Direction::FromDevice);
    dev.admin(|cid| proto::identify(cid, 0, proto::CNS_CONTROLLER, scratch_pa), "identify controller")?;
    for_cpu(dma, scratch_va, PAGE, Direction::FromDevice);
    let mut id = [0u8; 4096];
    // SAFETY: `scratch_va` is a whole page the controller just filled.
    unsafe { core::ptr::copy_nonoverlapping(scratch_va as *const u8, id.as_mut_ptr(), PAGE) };
    let ctrl = proto::decode_controller(&id);
    if ctrl.namespaces == 0 {
        return Err(NvmeError::Format);
    }
    for_device(dma, scratch_va, PAGE, Direction::FromDevice);
    dev.admin(|cid| proto::identify(cid, NSID, proto::CNS_NAMESPACE, scratch_pa), "identify namespace")?;
    for_cpu(dma, scratch_va, PAGE, Direction::FromDevice);
    // SAFETY: as above.
    unsafe { core::ptr::copy_nonoverlapping(scratch_va as *const u8, id.as_mut_ptr(), PAGE) };
    let ns = proto::decode_namespace(&id);
    if ns.blocks == 0 || ns.lba_shift != 9 || ns.metadata_bytes != 0 {
        azos_records::kerr!("[NVME] namespace 1: {} blocks of 2^{} B + {} B metadata: not driven",
            ns.blocks, ns.lba_shift, ns.metadata_bytes);
        return Err(NvmeError::Format);
    }

    let e = dev.admin(|cid| proto::set_number_of_queues(cid, queues as u16, queues as u16), "set number of queues")?;
    let (nsq, ncq) = proto::granted_queues(e.dw0);
    queues = route_math::queues_granted(queues, nsq, ncq);
    if queues < 1 {
        return Err(NvmeError::Admin("set number of queues"));
    }
    dev.queues = queues;
    for q in 0..queues {
        // SAFETY: single-threaded bring-up; the pages were set above.
        let (cq_pa, sq_pa) = unsafe { ((*(&raw const QUEUES))[q].cq_pa, (*(&raw const QUEUES))[q].sq_pa) };
        let qid = qid_of(q);
        dev.admin(|cid| proto::create_io_cq(cid, qid, IO_DEPTH, cq_pa, qid, irq), "create io cq")?;
        dev.admin(|cid| proto::create_io_sq(cid, qid, IO_DEPTH, sq_pa, qid), "create io sq")?;
    }

    dev.capacity = ns.blocks;
    dev.vwc = ctrl.volatile_write_cache;
    dev.discard = ctrl.dataset_management;
    dev.rtd3e_us = ctrl.rtd3e_us;
    dev.max_sectors = (SLOT_PAGES * PAGE / SECTOR_SIZE)
        .min(proto::mdts_max_sectors(ctrl.mdts) as usize)
        .min(65536) as u32;
    READY.store(true, Ordering::Release);
    ACTIVE.store(true, Ordering::Release);
    if irq {
        route.running();
    }
    if crate::queue::bind(crate::queue::Bound::Nvme).is_err() {
        ACTIVE.store(false, Ordering::Release);
        return Err(NvmeError::AlreadyBound);
    }

    kprintln!("[NVME] controller {} ns{} {} sectors mode={} depth={} queues={} slots={} xfer={} KiB vwc={} discard={}",
        info.bdf, NSID, dev.capacity, if irq { "irq" } else { "poll" }, IO_DEPTH, queues, SLOTS,
        dev.max_sectors as usize * SECTOR_SIZE / 1024, if dev.vwc { "y" } else { "n" },
        if dev.discard { "y" } else { "n" });
    Ok(())
}

/// Tokens [`msi_irq`] matches: the admin vector and one per I/O queue (`u32::MAX`: none).
static TOKENS: QueueTokens = QueueTokens::new();

/// The controller no longer answers for any vector: its identities go back to the pool.
fn disarm_tokens() {
    TOKENS.disarm();
    *MSIX.lock_irqsave() = None;
}

static IRQ_TAKEN: AtomicU32 = AtomicU32::new(0);
static IRQ_SLEPT: AtomicU32 = AtomicU32::new(0);
/// The task asleep in [`HwQueue::wait`] (0: none). One sleeper is admitted here;
/// the others sleep on the request layer's own wait queue.
static WAITER: DeviceWait = DeviceWait::new();
/// Waiters may sleep ([`enable_irq_sleep`]).
static IRQ_SLEEP: AtomicBool = AtomicBool::new(false);

/// Let waiters sleep instead of spin, once the scheduler exists. No MSI-X route leaves this a no-op.
pub fn enable_irq_sleep() {
    IRQ_SLEEP.store(true, Ordering::Release);
}

/// `true` once completions are taken by interrupt and waiters may sleep.
pub fn irq_mode() -> bool {
    // SAFETY: `irq` is written once in bring-up, before `ACTIVE`.
    ACTIVE.load(Ordering::Acquire)
        && unsafe { DEV.irq }
        && IRQ_SLEEP.load(Ordering::Acquire)
}

/// `(interrupts taken, waits that slept)`.
pub fn irq_counts() -> (u32, u32) {
    (IRQ_TAKEN.load(Ordering::Relaxed), IRQ_SLEPT.load(Ordering::Relaxed))
}

/// The admin and I/O vectors the controller armed, each passed to `each`: what [`msi_irq`] answers for.
pub fn msi_tokens(mut each: impl FnMut(u32)) {
    TOKENS.armed(&mut each);
}

/// CPU address of the MSI-X table's BAR, and the table, once the controller signals by it: [`point_queue`] rewrites an entry.
static MSIX: azos_sync::SpinLock<Option<(usize, azos_pci::MsixInfo)>> = azos_sync::SpinLock::new(None);

/// The CPU that takes each I/O queue's interrupt; `u32::MAX` for a queue whose vector is held masked.
static QUEUE_CPU: [AtomicU32; MAXQ] = [const { AtomicU32::new(u32::MAX) }; MAXQ];

/// Each I/O queue that has a vector: the queue, the vector's number in the table, its token and the CPU it lands on.
pub fn queue_vectors(mut each: impl FnMut(usize, u16, u32, u32)) {
    if MSIX.lock_irqsave().is_none() {
        return;
    }
    for (q, cpu) in QUEUE_CPU.iter().enumerate() {
        let token = TOKENS.io_token(q);
        if token != u32::MAX {
            each(q, qid_of(q), token, cpu.load(Ordering::Acquire));
        }
    }
}

/// Queue `q`'s vector lands on `cpu` from now on, by the message `route` gives for it (`None` inside: the one in the device stays), or on
/// none: held masked, the queue is polled. `false`, nothing changed, when `route` has no answer. Interrupts off, one caller at a time.
pub fn point_queue(q: usize, cpu: Option<u32>, route: impl FnOnce(u32) -> Option<Option<(u64, u32)>>) -> bool {
    let (Some((base, m)), Some(at)) = (*MSIX.lock_irqsave(), QUEUE_CPU.get(q)) else { return false };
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
    if !TOKENS.matches(token)? {
        return Some(false);
    }
    IRQ_TAKEN.fetch_add(1, Ordering::Relaxed);
    if !IRQ_SLEEP.load(Ordering::Acquire) {
        return Some(false);
    }
    let tid = WAITER.sleeper();
    if tid != 0 {
        azos_sync::wait_seam::wake(tid);
        return Some(true);
    }
    Some(false)
}

fn ns_to_ticks(ns: u64) -> u64 {
    let f = azos_time::TIMER_FREQ;
    (ns / 1_000_000_000).saturating_mul(f).saturating_add((ns % 1_000_000_000) * f / 1_000_000_000)
}

/// Drain queue `qi` (caller holds [`QLOCK`]`[qi]`). A completion that names no
/// in-flight command latches the driver dead: a later command could look done early.
fn drain(dev: &Dev, qi: usize, q: &mut Queue) {
    let mut any = false;
    while let Some(e) = cqe_peek(dev.dma, q.cq, &q.cur) {
        q.cur.advance(IO_DEPTH);
        any = true;
        q.sq_head = e.sq_head();
        let Some(slot) = route_math::completion_slot(qi, dev.queues, e.sq_id(), e.cid(), SLOTS)
            .filter(|&s| SLOT_INFLIGHT[s].load(Ordering::Relaxed) && !SLOT_DONE[s].load(Ordering::Relaxed))
        else {
            latch_dead(dev, "foreign completion", false);
            return;
        };
        // Kconfig CHAOS `nvme-completion-drop`: the completion is consumed and lost,
        // so the budget expires and the timeout policy resets. Not while resetting.
        if RECOVERY.live() && azos_chaos::fire(azos_chaos::Point::NvmeCompletionDrop) {
            continue;
        }
        SLOT_STATUS[slot].store(e.status(), Ordering::Relaxed);
        SLOT_DONE[slot].store(true, Ordering::Release);
    }
    if any {
        dev.ring_cq(qid_of(qi), q.cur.head as u32);
    }
}

/// Clear `CC.EN` and latch dead. DMA may continue until `CSTS.RDY` drops,
/// so the driver keeps the pages. `latched` means the recovery budget is spent.
fn latch_dead(dev: &Dev, reason: &str, latched: bool) {
    if !latched && !RECOVERY.latch() {
        return;
    }
    wr32(dev.bar, proto::REG_CC, 0);
    READY.store(false, Ordering::Release);
    azos_records::kerr!("[NVME] Error: {} - controller reset, block I/O disabled", reason);
}

/// Take the slots of `found` that still hold the command that ran out, once each: a command another reap
/// answered or released, or one a recovery already owns, is left out.
fn claim_late(dev: &Dev, found: &Late<SLOTS>) -> Late<SLOTS> {
    let mut mine = Late::new();
    for slot in 0..SLOTS {
        let Some(gen) = found.get(slot) else { continue };
        let _g = QLOCK[queue_of(slot, dev.queues)].lock();
        if found.waits(slot, &slot_now(slot)) && SLOT_CLAIMED.fetch_or(1 << slot, Ordering::AcqRel) & (1 << slot) == 0 {
            mine.add(slot, gen);
        }
    }
    mine
}

/// Slots in `found` ran out of budget at tick `t`. Reset over the same pages, or
/// latch dead when the resets are spent. A successful reset ends other outstanding commands with `Reset`.
fn timed_out(dev: &Dev, found: &Late<SLOTS>, t: u64) {
    let late = claim_late(dev, found);
    if late.is_empty() {
        return;
    }
    recover(dev, &late, t);
    let owned = (0..SLOTS).filter(|&s| late.get(s).is_some()).fold(0u32, |m, s| m | 1 << s);
    SLOT_CLAIMED.fetch_and(!owned, Ordering::AcqRel);
}

fn recover(dev: &Dev, late: &Late<SLOTS>, t: u64) {
    let first = late.first();
    let sector = SLOT_LBA[first].load(Ordering::Relaxed);
    let budget = if SLOT_OP[first].load(Ordering::Relaxed) == OP_FLUSH { FLUSH_TIMEOUT_US } else { IO_TIMEOUT_US };
    let waited_ms = budget / 1000
        + t.saturating_sub(SLOT_DEADLINE[first].load(Ordering::Relaxed)) * 1000 / azos_time::TIMER_FREQ;
    match RECOVERY.timed_out(sector, waited_ms) {
        Verdict::Reset => {
            azos_records::kerr!("[NVME] command timeout at sector {}: resetting the controller", sector);
            // `CC.EN = 0`: DMA stops on every queue once `CSTS.RDY` drops (section 7.6.1).
            wr32(dev.bar, proto::REG_CC, 0);
            let stopped = wait_ready(dev.bar, false, dev.ready_ms).is_ok();
            let ok = stopped && bring_up_again(dev, late).is_ok();
            if ok {
                kprintln!("[NVME] controller reset and brought up again: block I/O resumed");
            } else {
                wr32(dev.bar, proto::REG_CC, 0);
                READY.store(false, Ordering::Release);
                azos_records::kerr!("[NVME] Error: {} - block I/O disabled",
                    if stopped { "the reset controller did not come back" } else { "the controller did not confirm its reset" });
            }
            if !ok {
                mark_late(dev, late);
            }
            RECOVERY.reset_done(ok, sector, waited_ms);
        }
        Verdict::Latch => {
            latch_dead(dev, "command timeout, resets spent", true);
            mark_late(dev, late);
        }
        Verdict::Handled => {}
    }
}

/// The commands in `late` end `Timeout`, and their slots stay taken while the driver is dead.
/// A command answered meanwhile keeps its own status.
fn mark_late(dev: &Dev, late: &Late<SLOTS>) {
    for slot in (0..SLOTS).filter(|&s| late.get(s).is_some()) {
        let _g = QLOCK[queue_of(slot, dev.queues)].lock();
        if still_waiting(slot, late) {
            SLOT_STATUS[slot].store(ST_TIMEOUT, Ordering::Relaxed);
            SLOT_DONE[slot].store(true, Ordering::Release);
        }
    }
}

/// Slot `slot` still runs the command `late` recorded and nobody answered it. Caller holds the slot's queue lock.
fn still_waiting(slot: usize, late: &Late<SLOTS>) -> bool {
    late.waits(slot, &slot_now(slot))
}

fn slot_now(slot: usize) -> SlotNow {
    SlotNow {
        gen: SLOT_GEN[slot].load(Ordering::Acquire),
        inflight: SLOT_INFLIGHT[slot].load(Ordering::Acquire),
        done: SLOT_DONE[slot].load(Ordering::Acquire),
        reported: SLOT_REPORTED[slot].load(Ordering::Relaxed),
    }
}

/// `CSTS.RDY` is 0. Rebuild on the same pages and skip Identify, so a finished
/// read stays in the staging page. Late commands end `Timeout`; the others `Reset`.
fn bring_up_again(dev: &Dev, late: &Late<SLOTS>) -> Result<(), NvmeError> {
    // This copy owns the admin cursors: nothing else issues admin commands after bring-up.
    let mut a = *dev;
    a.a_tail = 0;
    a.a_cq = proto::CqCursor::new();
    // Wait out a `submit` that still holds a queue lock, before enable. It may
    // ring a queue that exists; a later `submit` sees the reset and rings nothing.
    for qi in 0..dev.queues {
        drop(QLOCK[qi].lock());
    }
    zero_for_device(a.dma, a.asq);
    zero_for_device(a.dma, a.acq);
    wr32(a.bar, proto::REG_AQA, proto::aqa(ADMIN_DEPTH as u32, ADMIN_DEPTH as u32));
    wr64(a.bar, proto::REG_ASQ, a.asq_pa);
    wr64(a.bar, proto::REG_ACQ, a.acq_pa);
    azos_dma::order::io_wmb();
    wr32(a.bar, proto::REG_CC, proto::cc_enable());
    wait_ready(a.bar, true, a.ready_ms)?;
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
            let _g = QLOCK[qi].lock();
            // SAFETY: queue `qi` is under its lock; the controller has no
            // I/O queue yet, so it touches neither page.
            let q = unsafe { &mut (*(&raw mut QUEUES))[qi] };
            zero_for_device(dev.dma, q.sq);
            zero_for_device(dev.dma, q.cq);
            *q = Queue { sq: q.sq, cq: q.cq, sq_pa: q.sq_pa, cq_pa: q.cq_pa, ..QUEUE_ZERO };
            for slot in (qi..SLOTS).step_by(queues) {
                if SLOT_INFLIGHT[slot].load(Ordering::Acquire) && !SLOT_DONE[slot].load(Ordering::Acquire) {
                    SLOT_STATUS[slot].store(if still_waiting(slot, late) { ST_TIMEOUT } else { ST_RESET }, Ordering::Relaxed);
                    SLOT_DONE[slot].store(true, Ordering::Release);
                }
            }
            (q.cq_pa, q.sq_pa)
        };
        let (qid, irq) = (qid_of(qi), dev.irq);
        a.admin(|cid| proto::create_io_cq(cid, qid, IO_DEPTH, cq_pa, qid, irq), "create io cq")?;
        a.admin(|cid| proto::create_io_sq(cid, qid, IO_DEPTH, sq_pa, qid), "create io sq")?;
    }
    Ok(())
}

/// Publish `sqe` on queue `qi` and ring it. Caller holds [`QLOCK`]`[qi]`, and `slot` is on that queue.
fn submit(dev: &Dev, qi: usize, q: &mut Queue, slot: usize, sqe: &proto::Sqe) -> Result<(), ()> {
    if RECOVERY.resetting() {
        // This slot was claimed before the reset, so the command ends as one the reset abandoned.
        SLOT_STATUS[slot].store(ST_RESET, Ordering::Relaxed);
        SLOT_REPORTED[slot].store(false, Ordering::Relaxed);
        SLOT_DONE[slot].store(true, Ordering::Relaxed);
        SLOT_GEN[slot].fetch_add(1, Ordering::Release);
        SLOT_INFLIGHT[slot].store(true, Ordering::Release);
        return Ok(());
    }
    drain(dev, qi, q);
    if !RECOVERY.live() || proto::sq_full(q.sq_head, q.tail, IO_DEPTH) {
        return Err(());
    }
    SLOT_DONE[slot].store(false, Ordering::Relaxed);
    SLOT_REPORTED[slot].store(false, Ordering::Relaxed);
    SLOT_GEN[slot].fetch_add(1, Ordering::Release);
    SLOT_INFLIGHT[slot].store(true, Ordering::Release);
    sqe_write(dev.dma, q.sq, q.tail, sqe);
    q.tail = proto::ring_next(q.tail, IO_DEPTH);
    azos_dma::order::io_wmb();
    // Check again under this lock before the doorbell. The reset takes the lock
    // before enable, so a ring past the check hits a live queue; the reset ends the command `Reset`.
    if !proto::may_ring(RECOVERY.resetting(), RECOVERY.live()) {
        return Ok(());
    }
    dev.ring_sq(qid_of(qi), q.tail as u32);
    Ok(())
}

/// Build the PRPs that point the controller at slot `slot`'s pages for `bytes` bytes.
fn prps_for(dma: &dyn DmaDomain, slot: usize, bytes: usize) -> Result<(u64, u64), ()> {
    let n = proto::pages_spanned(0, bytes);
    // SAFETY: the slot is this caller's; its pages and list were set at
    // bring-up and are never freed while the driver is up.
    let prps = unsafe {
        let list = core::slice::from_raw_parts_mut(LIST_VA[slot] as *mut u64, PAGE / 8);
        let pages = core::slice::from_raw_parts((&raw const SLOT_PA[slot]) as *const u64, n);
        proto::build_prps(pages, 0, bytes, LIST_PA[slot], list).map_err(|_| ())?
    };
    // The list holds at most an entry per page; the controller reads it.
    // SAFETY: as above.
    for_device(dma, unsafe { LIST_VA[slot] }, n * 8, Direction::ToDevice);
    Ok(prps)
}

/// Copy `src` into slot `slot`'s bounce pages, from byte `off` of them.
fn stage_in(slot: usize, mut off: usize, src: &[u8]) {
    let mut done = 0;
    while done < src.len() {
        let in_page = PAGE - off % PAGE;
        let n = (src.len() - done).min(in_page);
        // SAFETY: the slot is this caller's, its previous command (if any)
        // completed, and `off + src.len() <= SLOT_PAGES * PAGE` (checked by
        // `start`).
        unsafe {
            let dst = (SLOT_VA[slot][off / PAGE] + off % PAGE) as *mut u8;
            core::ptr::copy_nonoverlapping(src.as_ptr().add(done), dst, n);
        }
        done += n;
        off += n;
    }
}

/// The controller after bring-up, read only. Queues still move behind [`QLOCK`].
/// Callers run after bind, never during bring-up.
fn dev() -> &'static Dev {
    // SAFETY: `DEV` is written by `attach` alone, single-threaded, before
    // `queue::bind` publishes the controller; every caller runs after it.
    unsafe { &*(&raw const DEV) }
}

/// `true` while the driver may submit.
fn usable() -> bool {
    READY.load(Ordering::Acquire) && RECOVERY.live()
}

/// `true` once a controller is up and `blkdev` routes block I/O here.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// After the last flush, stop submitting and shut down normally (`CC.SHN` = 01b, §7.6.2).
/// Wait RTD3E or `floor_ms`. `None` if down, `Some(false)` if unconfirmed; power-off still proceeds.
pub fn shutdown(floor_ms: u64) -> Option<bool> {
    if !usable() {
        return None;
    }
    READY.store(false, Ordering::Release);
    let (bar, rtd3e_us) = (dev().bar, dev().rtd3e_us);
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

/// The controller as the request layer drives it.
pub(crate) struct Nvme;

pub(crate) static NVME: Nvme = Nvme;

/// Map a completion to the request layer's status. Invalid Opcode on discard,
/// or on a flush with no volatile cache, means the controller has no such command.
fn hw_status(op: u8, st: u16, vwc: bool) -> HwStatus {
    let kind = match op {
        OP_FLUSH => proto::CmdKind::Flush,
        OP_DISCARD => proto::CmdKind::Discard,
        _ => proto::CmdKind::Data,
    };
    match st {
        0 => HwStatus::Ok,
        _ if proto::answers_none(kind, st, vwc) => HwStatus::Unsupported,
        ST_TIMEOUT => HwStatus::Timeout,
        ST_RESET => HwStatus::Reset,
        _ => {
            azos_records::kerr!("[NVME] command failed: status type {} code {:#x}",
                proto::status_type(st), proto::status_code(st));
            HwStatus::Io
        }
    }
}

impl HwQueue for Nvme {
    fn caps(&self) -> HwCaps {
        let dev = dev();
        HwCaps {
            sectors: dev.capacity,
            max_sectors: dev.max_sectors.max(1),
            max_discard_sectors: if dev.discard { DSM_RANGE_MAX_SECTORS } else { 0 },
            fua: true,
        }
    }

    fn cpu(&self) -> usize {
        azos_arch::Cpu::hart_id(&azos_arch::ARCH)
    }

    fn claim(&self) -> Claim {
        if RECOVERY.resetting() {
            return Claim::Busy;
        }
        if !usable() {
            return Claim::Dead;
        }
        // SAFETY: written once in bring-up, before `bind`.
        let (queues, irq) = unsafe { (DEV.queues, DEV.irq) };
        let served = route_math::served_queues(queues, irq, |q| azos_percpu::cpu_online(QUEUE_CPU[q].load(Ordering::Relaxed) as usize));
        match slot_take(queue_of(self.cpu(), queues), queues, served) {
            Some(s) => Claim::Tag(s as u8),
            None => Claim::Busy,
        }
    }

    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        let slot = tag as usize;
        // SAFETY: `max_sectors`, `queues` and `dma` are written in bring-up,
        // before `bind`.
        let (max, queues, dma) = unsafe { (DEV.max_sectors, DEV.queues, DEV.dma) };
        let (sqe, op, budget) = match cmd.op {
            HwOp::Read | HwOp::Write => {
                let bytes = cmd.sectors as usize * SECTOR_SIZE;
                if cmd.sectors == 0 || cmd.sectors > max || (cmd.op == HwOp::Write && cmd.segs.iter().map(|s| s.len()).sum::<usize>() != bytes) {
                    return Err(());
                }
                let write = cmd.op == HwOp::Write;
                if write {
                    let mut off = 0;
                    for s in cmd.segs {
                        stage_in(slot, off, s);
                        off += s.len();
                    }
                }
                // Write-back a write. Also drop a read's lines so a dirty eviction cannot cover the controller's data.
                slot_for_device(dma, slot, bytes, if write { Direction::ToDevice } else { Direction::FromDevice });
                let (prp1, prp2) = prps_for(dma, slot, bytes)?;
                let sqe = proto::read_write(slot as u16, NSID, write, cmd.lba, cmd.sectors, prp1, prp2);
                (if cmd.fua { proto::with_fua(sqe) } else { sqe }, OP_DATA, IO_TIMEOUT_US)
            }
            HwOp::Flush => (proto::flush(slot as u16, NSID), OP_FLUSH, FLUSH_TIMEOUT_US),
            HwOp::Discard => {
                // One range, in the slot's first bounce page.
                let range = proto::dsm_range(cmd.lba, cmd.sectors);
                stage_in(slot, 0, &range);
                slot_for_device(dma, slot, range.len(), Direction::ToDevice);
                // SAFETY: bring-up set the slot's pages.
                let pa = unsafe { SLOT_PA[slot][0] };
                (proto::dataset_management_deallocate(slot as u16, NSID, 1, pa), OP_DISCARD, IO_TIMEOUT_US)
            }
        };
        SLOT_OP[slot].store(op, Ordering::Relaxed);
        SLOT_LBA[slot].store(cmd.lba, Ordering::Relaxed);
        // Look before reading the credit, so the baseline includes a stall that ended just now.
        watch();
        SLOT_CREDIT[slot].store(STALL.credit(), Ordering::Relaxed);
        SLOT_DEADLINE[slot].store(deadline_after_us(budget), Ordering::Relaxed);
        // The queue the slot is on, whichever CPU claimed it.
        let qi = queue_of(slot, queues);
        let _g = QLOCK[qi].lock();
        // SAFETY: bring-up wrote `DEV`; queue `qi` is under its lock.
        let (dev, q) = unsafe { (&*(&raw const DEV), &mut (*(&raw mut QUEUES))[qi]) };
        submit(dev, qi, q, slot, &sqe)
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        let dev = dev();
        // Drain each queue under its lock first.
        for qi in 0..dev.queues {
            let _g = QLOCK[qi].lock();
            // SAFETY: queue `qi` is under its lock.
            let q = unsafe { &mut (*(&raw mut QUEUES))[qi] };
            drain(dev, qi, q);
        }
        // Then budgets, with no lock held: a reset waits for the controller and ends every command it held.
        let t = watch();
        if RECOVERY.live() {
            // This scan only filters: `claim_late` decides under the slot's queue lock.
            let mut late = Late::new();
            for s in 0..SLOTS {
                if !SLOT_INFLIGHT[s].load(Ordering::Acquire) {
                    continue;
                }
                let gen = SLOT_GEN[s].load(Ordering::Acquire);
                if !SLOT_DONE[s].load(Ordering::Acquire)
                    && STALL.expired(t, SLOT_DEADLINE[s].load(Ordering::Relaxed), SLOT_CREDIT[s].load(Ordering::Relaxed))
                    && SLOT_GEN[s].load(Ordering::Acquire) == gen
                {
                    late.add(s, gen);
                }
            }
            if !late.is_empty() {
                timed_out(dev, &late, t);
            }
        }
        let dead = RECOVERY.dead();
        let mut n = 0;
        for qi in 0..dev.queues {
            // One queue at a time, under its lock: a slot is reported once.
            let _g = QLOCK[qi].lock();
            for slot in (qi..SLOTS).step_by(dev.queues) {
                if !SLOT_INFLIGHT[slot].load(Ordering::Acquire) || SLOT_REPORTED[slot].load(Ordering::Relaxed) {
                    continue;
                }
                let status = if SLOT_DONE[slot].load(Ordering::Acquire) {
                    hw_status(SLOT_OP[slot].load(Ordering::Relaxed), SLOT_STATUS[slot].load(Ordering::Relaxed), dev.vwc)
                } else if route_math::unanswered_ends(dead, SLOT_CLAIMED.load(Ordering::Acquire) & (1 << slot) != 0) {
                    // The device died with this command in it: no data to trust.
                    HwStatus::Io
                } else {
                    continue;
                };
                SLOT_REPORTED[slot].store(true, Ordering::Relaxed);
                out[n] = HwDone { tag: slot as u8, status };
                n += 1;
            }
        }
        n
    }

    fn copy_out(&self, tag: u8, mut off: usize, dst: &mut [u8]) {
        let slot = tag as usize;
        if slot >= SLOTS || !proto::span_fits(off, dst.len(), SLOT_PAGES * PAGE) {
            return;
        }
        let mut done = 0;
        while done < dst.len() {
            let n = (dst.len() - done).min(PAGE - off % PAGE);
            // SAFETY: the controller posted this slot's completion, so it is
            // done with the pages; the slot is still the caller's until
            // `release`. `off + dst.len()` is inside the command's data;
            // `dma` was written in bring-up, before `bind`.
            unsafe {
                let src = (SLOT_VA[slot][off / PAGE] + off % PAGE) as *const u8;
                for_cpu(DEV.dma, src as usize, n, Direction::FromDevice);
                core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr().add(done), n);
            }
            done += n;
            off += n;
        }
    }

    fn release(&self, tag: u8) {
        let slot = tag as usize;
        if RECOVERY.dead() {
            // The controller is dead, so a command may still write this slot's pages and the slot stays taken.
            // A reset that came back had already confirmed its stop, and those slots are free.
            return;
        }
        SLOT_INFLIGHT[slot].store(false, Ordering::Release);
        slot_give(slot);
    }

    fn wait(&self, until_ns: u64) -> bool {
        if !irq_mode() {
            return false;
        }
        let tid = azos_sync::wait_seam::current();
        if tid == 0 {
            return false;
        }
        // Re-check after listing the waiter: a completion may have raised its interrupt before a wake.
        // SAFETY: bring-up wrote `DEV`.
        let (queues, dma) = unsafe { (DEV.queues, DEV.dma) };
        WAITER.park(
            tid,
            || {
                !RECOVERY.live()
                    || (0..queues).any(|qi| {
                        let _g = QLOCK[qi].lock();
                        // SAFETY: queue `qi` is under its lock.
                        let q = unsafe { &(*(&raw const QUEUES))[qi] };
                        cqe_peek(dma, q.cq, &q.cur).is_some()
                    })
            },
            || {
                let s = azos_sync::wait_seam::block_until(ns_to_ticks(until_ns));
                if s {
                    IRQ_SLEPT.fetch_add(1, Ordering::Relaxed);
                }
                s
            },
        )
    }
}
