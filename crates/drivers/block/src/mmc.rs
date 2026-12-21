// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// SDHCI uses 32-bit ADMA2, so descriptor tables and bounce pages must be below 4 GiB.
// Poll until IRQ mode is installed. Deadline and slice bounds let waits recover from lost interrupts.

use azos_drv_api::block::{DeviceWait, FlushError};
use azos_drvkit::{Mmio, Window};
use azos_dma::Direction;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crate::dev_queue::{DevQueue, Turn};
use crate::sd_csd::{csd_from_sdhci, csd_sectors};

// BLOCK_SIZE is 16-bit: [14:12] boundary, [11:0] size. CAPABILITIES is 64-bit;
// [15:8] is the base clock in MHz.
const SDHCI_BLOCK_SIZE:    usize = 0x04;
const SDHCI_BLOCK_COUNT:   usize = 0x06;
const SDHCI_ARGUMENT:      usize = 0x08;
const SDHCI_TRANSFER_MODE: usize = 0x0C;
const SDHCI_COMMAND:       usize = 0x0E;
const SDHCI_RESPONSE0:     usize = 0x10;
const SDHCI_RESPONSE1:     usize = 0x14;
const SDHCI_RESPONSE2:     usize = 0x18;
const SDHCI_RESPONSE3:     usize = 0x1C;
const SDHCI_PRESENT_STATE: usize = 0x24;
const SDHCI_HOST_CONTROL:  usize = 0x28;
const SDHCI_POWER_CONTROL: usize = 0x29;
const SDHCI_CLOCK_CONTROL: usize = 0x2C;
const SDHCI_TIMEOUT:       usize = 0x2E;
const SDHCI_SW_RESET:      usize = 0x2F;
const SDHCI_INT_STATUS:    usize = 0x30;
const SDHCI_INT_ENABLE:    usize = 0x34;
const SDHCI_SIGNAL_ENABLE: usize = 0x38;
const SDHCI_ADMA_ERROR:    usize = 0x54;
const SDHCI_ADMA_ADDRESS:  usize = 0x58;
const SDHCI_CAPABILITIES:  usize = 0x40;

/// CAPABILITIES bit 19: the host supports ADMA2.
const CAP_ADMA2: u32 = 1 << 19;

const STATE_CMD_INHIBIT:  u32 = 1 << 0;
const STATE_DAT_INHIBIT:  u32 = 1 << 1;
const STATE_CARD_PRESENT: u32 = 1 << 16;

const INT_CMD_COMPLETE:  u32 = 1 << 0;
const INT_TRANSFER_DONE: u32 = 1 << 1;
/// Bits 16..=25. Bit 15, the error summary, follows them and is not tracked.
const INT_ERR_MASK:      u32 = 0x03FF_0000;
const INT_ADMA_ERROR:    u32 = 1 << 25;
/// What a request waits on, and what status-enable and signal-enable report.
const EV_MASK:           u32 = INT_CMD_COMPLETE | INT_TRANSFER_DONE | INT_ERR_MASK;

const RESET_ALL:  u8 = 1 << 0;
const RESET_CMD:  u8 = 1 << 1;
const RESET_DAT:  u8 = 1 << 2;

const HC_4BIT_BUS:    u8 = 1 << 1;
/// DMA Select [4:3] = 0b10: ADMA2 with 32-bit descriptors.
const HC_DMA_ADMA2_32: u8 = 0b10 << 3;

/// 3.3 V, power on.
const PWR_33V_ON: u8 = 0x0F;

const TM_DMA_EN:     u16 = 1 << 0;
const TM_BLK_CNT_EN: u16 = 1 << 1;
const TM_AUTO_CMD12: u16 = 1 << 2;
const TM_READ:       u16 = 1 << 4; // 1 = card-to-host, 0 = host-to-card
const TM_MULTI:      u16 = 1 << 5;

// ADMA2 descriptor, SDHCI v3.00 §1.13.2, 32-bit form: attribute, length, address.
const ADMA2_VALID:    u16 = 1 << 0;
const ADMA2_END:      u16 = 1 << 1;
/// Act [5:4] = 0b10: transfer the described data ("tran").
const ADMA2_ACT_TRAN: u16 = 0b10 << 4;
const ADMA2_DESC_BYTES: usize = 8;

// Command register [5:0]: data-present, index check, CRC check, response type
// (00 none, 01 136-bit, 10 48-bit, 11 48-bit + busy).
const RESP_NONE: u16 = 0x00;
const RESP_R1:   u16 = 0x1A;
const RESP_R1B:  u16 = 0x1B; // 48-bit + busy on DAT0
const RESP_R2:   u16 = 0x09;
const RESP_R3:   u16 = 0x02; // OCR: no CRC, no index
const RESP_R6:   u16 = 0x1A; // same encoding as R1
const RESP_R7:   u16 = 0x1A;
const RESP_DATA: u16 = 0x20; // OR in when the command transfers data
/// Command Type 11b (Command register bits 7:6): an Abort command, which the
/// controller issues although the data lines are busy (SDHCI v3.00 2.2.5).
const CMDTYPE_ABORT: u16 = 0xC0;

const CMD_GO_IDLE:        u16 = 0;
const CMD_ALL_SEND_CID:   u16 = 2;
const CMD_SEND_RCA:       u16 = 3;
const CMD_SEND_CSD:       u16 = 9;
const CMD_SELECT:         u16 = 7;
const CMD_SEND_IF_COND:   u16 = 8;
const CMD_STOP_TRANSMISSION: u16 = 12;
const CMD_SWITCH:         u16 = 6;  // eMMC SWITCH; SD's CMD6 is a different command
const CMD_SEND_STATUS:    u16 = 13;
const CMD_SET_BLOCKLEN:   u16 = 16;
const CMD_READ_SINGLE:    u16 = 17;
const CMD_READ_MULTI:     u16 = 18;
const CMD_WRITE_SINGLE:   u16 = 24;
const CMD_WRITE_MULTI:    u16 = 25;
const CMD_APP_CMD:        u16 = 55;
const ACMD_SD_SEND_OP:    u16 = 41;
const ACMD_SET_BUS_WIDTH: u16 = 6;

/// R1 errors are mostly clear-on-read, so `mmc_write` checks its own response.
const R1_ERRORS:         u32 = 0xFDF9_8008;
const R1_READY_FOR_DATA: u32 = 1 << 8;
/// eMMC only: SWITCH_ERROR(7), set when a CMD6 was refused.
const R1_SWITCH_ERROR:   u32 = 1 << 7;
const R1_STATE_SHIFT:    u32 = 9;
const R1_STATE_MASK:     u32 = 0xF;
const STATE_TRAN: u32 = 4;
const STATE_RCV:  u32 = 6;
const STATE_PRG:  u32 = 7;

// Wall-clock bounds apply independently of the controller's data timeout so requests cannot hang.
/// A command's Command Complete: a 48-bit exchange at 400 kHz is ~0.2 ms.
const CMD_TIMEOUT_US: u64 = 100_000;
/// CMD/DAT inhibit to clear before a command is issued.
const INHIBIT_TIMEOUT_US: u64 = 250_000;
/// A data command's Transfer Complete (the whole chunk, Auto CMD12 included).
const XFER_TIMEOUT_US: u64 = 4_000_000;
/// An R1b command's busy release (Transfer Complete without data).
const BUSY_TIMEOUT_US: u64 = 4_000_000;
/// ACMD41 until the card says it is powered up: the SD spec allows one second.
const POWER_UP_TIMEOUT_US: u64 = 1_000_000;
/// After CMD0, which has no response: the card resets before CMD8.
const IDLE_SETTLE_US: u64 = 1_000;
/// Between ACMD41 polls, well inside the power-up second.
const POWER_UP_POLL_GAP_US: u64 = 100;
/// The pause between the CMD13 polls of `mmc_flush` when completions are polled.
const STATUS_POLL_GAP_US: u64 = 200;
/// Bound the wait for the card to leave `prg`. SD permits 250 ms per block write for garbage collection.
const FLUSH_TIMEOUT_US: u64 = 5_000_000;
/// SDHCI Timeout Control: DAT timeout = TMCLK × 2^(13 + 0xE), the maximum.
const DATA_TIMEOUT_MAX: u8 = 0x0E;

const PAGE: usize = 4096;
/// Each slot has 16 bounce pages (128 sectors), the most one command can move.
/// Each page uses a 32-bit ADMA2 descriptor.
const XFER_PAGES: usize = 16;
const MAX_XFER_BLOCKS: u32 = (XFER_PAGES * PAGE / 512) as u32;
/// The highest address a 32-bit ADMA2 descriptor can name (inclusive).
const DMA_MASK_32: u64 = u32::MAX as u64;

#[derive(Clone, Copy)]
struct SlotState {
    rca:      u32,
    is_sdhc:  bool,
    capacity: u64,
    ready:    bool,
    /// CMD6 FLUSH_CACHE is used only if eMMC EXT_CSD[33] CACHE_CTRL was enabled.
    /// This driver's SD-only initialisation never enables it.
    cache_on: bool,
}

static mut SLOT_STATE: [SlotState; 2] = [
    SlotState { rca: 0, is_sdhc: false, capacity: 0, ready: false, cache_on: false },
    SlotState { rca: 0, is_sdhc: false, capacity: 0, ready: false, cache_on: false },
];

fn slot_state(idx: usize) -> SlotState {
    // SAFETY: written only by `init_on` (boot, before any request of the slot).
    unsafe { *(&raw const SLOT_STATE[idx]) }
}

/// Platform base clock in Hz when CAPABILITIES reports zero; 0 means not given.
static BASE_CLOCK_HZ: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

/// Supply the base clock in Hz before `mmc_init` if CAPABILITIES[15:8] (MHz) is zero.
/// Without either source the slot cannot initialize.
pub fn mmc_set_base_clock(slot: MmcSlot, hz: u32) {
    BASE_CLOCK_HZ[slot as usize].store(hz, Ordering::Release);
}

/// Latch write failures until the next flush reports and clears them.
/// This prevents confirming durability after the card has discarded its clear-on-read error.
static WRITE_FAULT: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

/// A line reset the controller did not complete: it cannot be trusted with
/// another command until the card is initialised again.
static WEDGED: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

/// The slot's card is initialised and its controller answers its resets.
fn usable(idx: usize) -> bool {
    slot_state(idx).ready && !WEDGED[idx].load(Ordering::Acquire)
}

/// CMD13 reads and last accepted status show whether `mmc_flush` actually asked the card.
static FLUSH_STATUS_READS: AtomicU32 = AtomicU32::new(0);
static FLUSH_LAST_STATUS:  AtomicU32 = AtomicU32::new(0);

pub fn mmc_flush_evidence() -> (u32, u32) {
    (FLUSH_STATUS_READS.load(Ordering::Acquire), FLUSH_LAST_STATUS.load(Ordering::Acquire))
}

/// The ticket owns the controller through waits; the mutex covers only [`Turn::program`].
/// `mmc_init` runs at boot without queueing.
static MMC_QUEUES: [DevQueue; 2] = [DevQueue::new(), DevQueue::new()];

/// The SDHCI window at `base`, a slot's (`slot_base`).
fn hw(base: usize) -> Window {
    // SAFETY: `base` is a mapped SDHCI window and every register offset the
    // driver names is inside it.
    unsafe { Window::new(base) }
}

/// The MMIO read that saw the controller finish ordered before the CPU's
/// reads of what it wrote to RAM.
#[inline(always)]
fn io_rmb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: a fence has no operands and no effect beyond ordering.
    unsafe {
        core::arch::asm!("fence i, r", options(nostack))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above.
    unsafe {
        core::arch::asm!("dsb ld", options(nostack))
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    core::sync::atomic::fence(Ordering::SeqCst);
}

fn now() -> u64 {
    azos_time::now()
}

fn deadline_after_us(us: u64) -> u64 {
    now().saturating_add(us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000)
}

/// A polled pause: on the paths that use it there is nothing to sleep on.
fn pause_us(us: u64) {
    let until = deadline_after_us(us);
    while now() < until {
        core::hint::spin_loop();
    }
}

pub use crate::dev_queue::IrqHooks;

static HOOKS: AtomicPtr<IrqHooks> = AtomicPtr::new(core::ptr::null_mut());

fn hooks() -> Option<&'static IrqHooks> {
    // SAFETY: only `set_irq_mode_on` stores here, and it stores a `&'static IrqHooks`.
    unsafe { HOOKS.load(Ordering::Acquire).as_ref() }
}

/// Status bits harvested and not yet consumed by the request waiting on
/// them, per slot.
static EVENTS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
/// The interrupt line the slot completes on (`u32::MAX`: polled).
static IRQ_LINE: [AtomicU32; 2] = [AtomicU32::new(u32::MAX), AtomicU32::new(u32::MAX)];
/// [`DeviceWait`] fences the waiter listing against the handler to avoid a lost wake on weakly ordered CPUs.
static WAITER: [DeviceWait; 2] = [DeviceWait::new(), DeviceWait::new()];
/// Interrupts taken / waits that slept (diagnostics, `mmc_irq_counts`).
static IRQ_TAKEN: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
static IRQ_SLEPT: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

fn irq_mode(idx: usize) -> bool {
    IRQ_LINE[idx].load(Ordering::Acquire) != u32::MAX
}

/// Write back only the W1C status bits read to preserve events raised in between.
/// Publishing the same harvested bits from two callers is idempotent.
fn harvest<R: Mmio>(r: &R, idx: usize) -> u32 {
    let st = r.read32(SDHCI_INT_STATUS) & EV_MASK;
    if st != 0 {
        r.write32(SDHCI_INT_STATUS, st);
        EVENTS[idx].fetch_or(st, Ordering::AcqRel);
    }
    st
}

/// Forget everything pending, before a command is issued.
fn clear_events<R: Mmio>(r: &R, idx: usize) {
    r.write32(SDHCI_INT_STATUS, 0xFFFF_FFFF);
    EVENTS[idx].store(0, Ordering::Release);
}

/// Harvest the controller before waking the waiter so a level IRQ is quiet.
/// Callable in interrupt context on any CPU. Unknown lines return `None`.
pub fn irq(line: u32) -> Option<bool> {
    let idx = (0..2).find(|&i| IRQ_LINE[i].load(Ordering::Acquire) == line)?;
    let base = slot_base(if idx == 0 { MmcSlot::Emmc } else { MmcSlot::Sd });
    Some(irq_on(&hw(base), idx))
}

pub fn irq_on<R: Mmio>(r: &R, idx: usize) -> bool {
    harvest(r, idx);
    IRQ_TAKEN[idx].fetch_add(1, Ordering::Relaxed);
    // Look up the sleeper only after making the harvested events visible.
    let tid = WAITER[idx].sleeper();
    match hooks() {
        Some(h) if tid != 0 => {
            (h.wake)(tid);
            true
        }
        _ => false,
    }
}

/// Cap a sleep at one `VIRTIO_BLK_IRQ_SLICE_US` slice so QEMU icount cannot jump straight to the deadline.
/// Return false to request polling when the caller cannot sleep.
fn sleep_for_event<R: Mmio>(r: &R, idx: usize, deadline: u64) -> bool {
    if !irq_mode(idx) {
        return false;
    }
    let Some(h) = hooks() else { return false };
    let tid = (h.tid)();
    if tid == 0 || tid == u32::MAX {
        return false;
    }
    // List and fence before rechecking events to avoid a lost wake.
    let mut slept = false;
    WAITER[idx].park(
        tid,
        || {
            harvest(r, idx);
            EVENTS[idx].load(Ordering::Acquire) != 0
        },
        || {
            let slice = azos_limits::VIRTIO_BLK_IRQ_SLICE_US as u64
                * azos_time::TIMER_FREQ / 1_000_000;
            let until = deadline.min(now().saturating_add(slice.max(1)));
            slept = (h.block_until)(until);
            if slept {
                IRQ_SLEPT[idx].fetch_add(1, Ordering::Relaxed);
            }
            slept
        },
    );
    // A wake that found the event already there counts as one.
    slept || EVENTS[idx].load(Ordering::Acquire) != 0
}

/// `want` is one bit of `EV_MASK`. Wait up to `timeout_us` and reset the lines on failure.
fn wait_events<R: Mmio>(r: &R, idx: usize, want: u32, timeout_us: u64) -> Result<(), ()> {
    let deadline = deadline_after_us(timeout_us);
    loop {
        harvest(r, idx);
        let ev = EVENTS[idx].load(Ordering::Acquire);
        if ev & INT_ERR_MASK != 0 {
            let adma = if ev & INT_ADMA_ERROR != 0 { r.read32(SDHCI_ADMA_ERROR) } else { 0 };
            azos_records::kerr!("[MMC] slot {}: error interrupt {:#010x} (ADMA error {:#x}) waiting for {:#x}",
                idx, ev & INT_ERR_MASK, adma, want);
            recover(r, idx);
            return Err(());
        }
        if ev & want != 0 {
            EVENTS[idx].fetch_and(!want, Ordering::AcqRel);
            return Ok(());
        }
        if now() >= deadline {
            azos_records::kerr!("[MMC] slot {}: timeout waiting for {:#x} ({} us)", idx, want, timeout_us);
            recover(r, idx);
            return Err(());
        }
        if !sleep_for_event(r, idx, deadline) {
            core::hint::spin_loop();
        }
    }
}

/// Reset command and data lines after error or timeout (SDHCI §3.7.1).
fn recover<R: Mmio>(r: &R, idx: usize) {
    r.write8(SDHCI_SW_RESET, RESET_CMD | RESET_DAT);
    let done = (0..200_000u32).any(|_| r.read8(SDHCI_SW_RESET) & (RESET_CMD | RESET_DAT) == 0);
    if !done && !cfg!(feature = "mmc-reset-unchecked-canary") {
        azos_records::kerr!("[MMC] slot {}: the command/data line reset never completed: slot disabled", idx);
        WEDGED[idx].store(true, Ordering::Release);
    }
    clear_events(r, idx);
}

/// Install the completion hooks before enabling the line at the interrupt controller so [`irq`] recognizes it.
/// where it cannot be (slot not initialised, or `mmc-poll-canary`).
pub fn set_irq_mode_on<R: Mmio>(r: &R, slot: MmcSlot, line: u32, hooks: &'static IrqHooks) -> bool {
    let idx = slot as usize;
    if cfg!(feature = "mmc-poll-canary") || !slot_state(idx).ready {
        return false;
    }
    HOOKS.store(hooks as *const IrqHooks as *mut IrqHooks, Ordering::Release);
    // Drop polled completions before enabling the line to avoid an immediate assertion.
    clear_events(r, idx);
    IRQ_LINE[idx].store(line, Ordering::Release);
    r.write32(SDHCI_SIGNAL_ENABLE, EV_MASK);
    true
}

/// Back to polled completions (the line could not be routed).
pub fn irq_off_on<R: Mmio>(r: &R, slot: MmcSlot) {
    let idx = slot as usize;
    r.write32(SDHCI_SIGNAL_ENABLE, 0);
    IRQ_LINE[idx].store(u32::MAX, Ordering::Release);
}

pub fn mmc_irq_counts(slot: MmcSlot) -> (u32, u32) {
    let i = slot as usize;
    (IRQ_TAKEN[i].load(Ordering::Relaxed), IRQ_SLEPT[i].load(Ordering::Relaxed))
}

/// Allocate each slot's table and bounce pages on first init and retain them.
/// Keep CPU and bus addresses for the same DMA memory.
struct DmaMem {
    ready:    AtomicBool,
    table_va: AtomicUsize,
    table_pa: AtomicU64,
    page_va:  [AtomicUsize; XFER_PAGES],
    page_pa:  [AtomicU64; XFER_PAGES],
}

impl DmaMem {
    const fn new() -> Self {
        DmaMem {
            ready: AtomicBool::new(false),
            table_va: AtomicUsize::new(0),
            table_pa: AtomicU64::new(0),
            page_va: [const { AtomicUsize::new(0) }; XFER_PAGES],
            page_pa: [const { AtomicU64::new(0) }; XFER_PAGES],
        }
    }
}

static DMA: [DmaMem; 2] = [DmaMem::new(), DmaMem::new()];

struct Pmm;

impl azos_dma::PageSource for Pmm {
    fn alloc(&self, len: usize) -> Option<u64> {
        debug_assert_eq!(len, PAGE);
        azos_mm::pmm::alloc_page().ok().map(|p| p.0 as u64)
    }
    fn free(&self, pa: u64, _len: usize) {
        let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr(pa as usize));
    }
}

/// One zeroed page a 32-bit ADMA2 descriptor can name: `(CPU address, bus address)`.
fn alloc_dma_page() -> Option<(usize, u64)> {
    let pa = azos_dma::alloc_below(&Pmm, DMA_MASK_32, PAGE).ok()?;
    let va = azos_mm::addr::phys_to_virt(pa as usize);
    // SAFETY: a page the allocator just handed out, mapped in the kernel's
    // direct map; nothing else refers to it.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, PAGE) };
    Some((va, pa))
}

fn dma_prepare(idx: usize) -> bool {
    let d = &DMA[idx];
    if d.ready.load(Ordering::Acquire) {
        return true;
    }
    let Some((tva, tpa)) = alloc_dma_page() else { return false };
    d.table_va.store(tva, Ordering::Relaxed);
    d.table_pa.store(tpa, Ordering::Relaxed);
    for p in 0..XFER_PAGES {
        let Some((va, pa)) = alloc_dma_page() else {
            for q in 0..p {
                let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr(d.page_pa[q].load(Ordering::Relaxed) as usize));
            }
            let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr(tpa as usize));
            return false;
        };
        d.page_va[p].store(va, Ordering::Relaxed);
        d.page_pa[p].store(pa, Ordering::Relaxed);
    }
    d.ready.store(true, Ordering::Release);
    true
}

/// Encode an 8-byte little-endian ADMA2 transfer descriptor with a 32-bit bus address and length 1..=65535.
/// Set End only on the last entry.
pub fn adma2_descriptor(addr: u32, len: usize, last: bool) -> [u8; ADMA2_DESC_BYTES] {
    debug_assert!(len >= 1 && len <= 0xFFFF);
    let attr = ADMA2_VALID | ADMA2_ACT_TRAN | if last { ADMA2_END } else { 0 };
    let mut d = [0u8; ADMA2_DESC_BYTES];
    d[0..2].copy_from_slice(&attr.to_le_bytes());
    d[2..4].copy_from_slice(&(len as u16).to_le_bytes());
    d[4..8].copy_from_slice(&addr.to_le_bytes());
    d
}

/// Use one descriptor per bounce page, with End and the remaining byte count on the last descriptor.
fn write_table(idx: usize, bytes: usize) -> usize {
    let d = &DMA[idx];
    let pages = bytes.div_ceil(PAGE);
    debug_assert!(pages >= 1 && pages <= XFER_PAGES);
    let table = d.table_va.load(Ordering::Relaxed) as *mut u8;
    for p in 0..pages {
        let len = (bytes - p * PAGE).min(PAGE);
        let pa = d.page_pa[p].load(Ordering::Relaxed);
        debug_assert!(pa <= DMA_MASK_32 - (PAGE as u64 - 1));
        let desc = adma2_descriptor(pa as u32, len, p + 1 == pages);
        // SAFETY: the table page is ours and `p < XFER_PAGES`, so the 8-byte
        // entry lies inside it.
        unsafe { core::ptr::copy_nonoverlapping(desc.as_ptr(), table.add(p * ADMA2_DESC_BYTES), ADMA2_DESC_BYTES) };
    }
    pages
}

/// Fill the bounce pages before issuing the write command.
fn bounce_in(idx: usize, src: &[u8]) {
    let d = &DMA[idx];
    for (p, chunk) in src.chunks(PAGE).enumerate() {
        let va = d.page_va[p].load(Ordering::Relaxed) as *mut u8;
        // SAFETY: bounce page `p` is ours, `chunk` is at most a page, and
        // the two do not overlap (the page is not caller memory).
        unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), va, chunk.len()) };
    }
}

/// Copy bounce pages to the caller only after the read transfer.
fn bounce_out(idx: usize, dst: &mut [u8]) {
    let d = &DMA[idx];
    for (p, chunk) in dst.chunks_mut(PAGE).enumerate() {
        let va = d.page_va[p].load(Ordering::Relaxed) as *const u8;
        // SAFETY: as `bounce_in`.
        unsafe { core::ptr::copy_nonoverlapping(va, chunk.as_mut_ptr(), chunk.len()) };
    }
}

/// Pick the highest SDCLK at or below `target_hz`, using CAPABILITIES[15:8] (MHz) or the platform clock.
/// SDHCI v3 uses base / (2 × N), with N = 0 for bypass. Fail if the internal clock never stabilises.
fn mmc_set_clock<R: Mmio>(r: &R, idx: usize, target_hz: u32) -> bool {
    // Preserve timeout byte; disable SD clock first.
    let timeout = r.read8(SDHCI_TIMEOUT);
    r.write16(SDHCI_CLOCK_CONTROL, 0);

    let caps     = r.read32(SDHCI_CAPABILITIES);
    let base_mhz = ((caps >> 8) & 0xFF) as u32;
    let platform = BASE_CLOCK_HZ[idx].load(Ordering::Acquire);
    let base_hz  = match (base_mhz, platform) {
        (m, _) if m > 0 => m * 1_000_000,
        (_, hz) if hz > 0 => hz,
        // No 50 MHz guess: the divider would be wrong and so would every clock.
        _ if cfg!(feature = "mmc-base-clock-default-canary") => 50_000_000,
        _ => {
            azos_records::kerr!("[MMC] slot {}: no base clock (CAPABILITIES say 0 and the platform gave none)", idx);
            return false;
        }
    };

    // Divider N: SDCLK = base / (2N).  N=0 → divide-by-1 on some controllers.
    let n: u32 = if target_hz >= base_hz {
        0
    } else {
        (base_hz + 2 * target_hz - 1) / (2 * target_hz) // ceiling division
    }.min(0x3FF);

    // SDHCI v3 10-bit divider: bits [15:8] = N[7:0], bits [7:6] = N[9:8].
    let n_lo = (n & 0xFF) as u16;
    let n_hi = ((n >> 8) & 0x3) as u16;
    let clkctl: u16 = (n_lo << 8) | (n_hi << 6) | 0x01; // bit 0 = Internal Clock Enable

    r.write16(SDHCI_CLOCK_CONTROL, clkctl);
    r.write8(SDHCI_TIMEOUT, timeout);

    // Wait for Internal Clock Stable (bit 1) before enabling SDCLK.
    for _ in 0..200_000u32 {
        if r.read16(SDHCI_CLOCK_CONTROL) & 0x02 != 0 {
            r.write16(SDHCI_CLOCK_CONTROL, clkctl | 0x04); // bit 2 = SD Clock Enable
            return true;
        }
    }
    false
}

/// A step that writes registers: under the queue's lock when queued.
fn programming<T>(turn: Option<&Turn<'_>>, f: impl FnOnce() -> T) -> T {
    match turn { Some(t) => t.program(f), None => f() }
}

/// A device wait: with no lock held when queued.
fn waiting<T>(turn: Option<&Turn<'_>>, f: impl FnOnce() -> T) -> T {
    match turn { Some(t) => t.wait(f), None => f() }
}

fn wait_inhibit<R: Mmio>(r: &R, check_dat: bool) -> bool {
    let mask = STATE_CMD_INHIBIT | if check_dat { STATE_DAT_INHIBIT } else { 0 };
    let deadline = deadline_after_us(INHIBIT_TIMEOUT_US);
    loop {
        if r.read32(SDHCI_PRESENT_STATE) & mask == 0 { return true; }
        if now() >= deadline { return false; }
        core::hint::spin_loop();
    }
}

/// An R1b command completes at Transfer Complete, after DAT0 busy ends.
fn send_cmd_on<R: Mmio>(r: &R, idx: usize, turn: Option<&Turn<'_>>, cmd: u16, arg: u32, flags: u16) -> Option<[u32; 4]> {
    let busy = flags & 0x3 == 0x3;
    // An Abort command goes out although the data lines are busy.
    let dat = busy && flags & CMDTYPE_ABORT != CMDTYPE_ABORT;
    if !waiting(turn, || wait_inhibit(r, dat)) { return None; }

    programming(turn, || {
        clear_events(r, idx);
        r.write32(SDHCI_ARGUMENT, arg);
        r.write16(SDHCI_TRANSFER_MODE, 0);
        // SDHCI command word: index in bits 15:8, type in 7:6, and data/index/CRC/response flags in 5:0.
        r.write16(SDHCI_COMMAND, ((cmd & 0x3F) << 8) | (flags & 0xFF));
    });

    waiting(turn, || wait_events(r, idx, INT_CMD_COMPLETE, CMD_TIMEOUT_US)).ok()?;
    let resp = [
        r.read32(SDHCI_RESPONSE0),
        r.read32(SDHCI_RESPONSE1),
        r.read32(SDHCI_RESPONSE2),
        r.read32(SDHCI_RESPONSE3),
    ];
    if busy {
        waiting(turn, || wait_events(r, idx, INT_TRANSFER_DONE, BUSY_TIMEOUT_US)).ok()?;
    }
    Some(resp)
}

fn send_cmd<R: Mmio>(r: &R, idx: usize, cmd: u16, arg: u32, flags: u16) -> Option<[u32; 4]> {
    send_cmd_on(r, idx, None, cmd, arg, flags)
}

/// After resetting the lines on multi-block failure, send CMD12 Abort to return the card to `tran`.
/// Reset DAT again if it remains busy.
fn abort_transfer<R: Mmio>(r: &R, idx: usize, turn: &Turn<'_>) {
    let sent = send_cmd_on(r, idx, Some(turn), CMD_STOP_TRANSMISSION, 0, RESP_R1B | CMDTYPE_ABORT);
    if sent.is_none() || r.read32(SDHCI_PRESENT_STATE) & STATE_DAT_INHIBIT != 0 {
        recover(r, idx);
    }
}

/// Transfer 1..=`MAX_XFER_BLOCKS` sectors; write data must already be in the bounce pages.
/// Returns R1 including Auto CMD12 status, or an error on controller failure, timeout, or refusal.
fn xfer_chunk<R: Mmio>(r: &R, idx: usize, turn: &Turn<'_>, write: bool, addr: u32, nblk: u32) -> Result<u32, ()> {
    debug_assert!(nblk >= 1 && nblk <= MAX_XFER_BLOCKS);
    let d = &DMA[idx];
    let bytes = nblk as usize * 512;
    let pages = write_table(idx, bytes);

    // Non-coherent controllers read RAM behind the CPU caches.
    let domain = azos_dma::registry::domain_for_mmio(r.base() as u64);
    let dir = if write { Direction::ToDevice } else { Direction::FromDevice };
    // SAFETY: the table and the pages are ours, mapped kernel memory.
    unsafe {
        azos_dma::cache::sync_for_device(domain, d.table_va.load(Ordering::Relaxed), pages * ADMA2_DESC_BYTES, Direction::ToDevice);
        for p in 0..pages {
            azos_dma::cache::sync_for_device(domain, d.page_va[p].load(Ordering::Relaxed), PAGE, dir);
        }
    }
    azos_dma::order::io_wmb();

    if !turn.wait(|| wait_inhibit(r, true)) { return Err(()); }

    let (cmd, tm) = match (write, nblk > 1) {
        (false, false) => (CMD_READ_SINGLE, TM_DMA_EN | TM_BLK_CNT_EN | TM_READ),
        (false, true)  => (CMD_READ_MULTI,  TM_DMA_EN | TM_BLK_CNT_EN | TM_READ | TM_MULTI | TM_AUTO_CMD12),
        (true, false)  => (CMD_WRITE_SINGLE, TM_DMA_EN | TM_BLK_CNT_EN),
        (true, true)   => (CMD_WRITE_MULTI,  TM_DMA_EN | TM_BLK_CNT_EN | TM_MULTI | TM_AUTO_CMD12),
    };
    let table_pa = d.table_pa.load(Ordering::Relaxed);
    turn.program(|| {
        clear_events(r, idx);
        r.write16(SDHCI_BLOCK_SIZE, 512);
        r.write16(SDHCI_BLOCK_COUNT, nblk as u16);
        r.write32(SDHCI_ADMA_ADDRESS, table_pa as u32);
        r.write32(SDHCI_ADMA_ADDRESS + 4, (table_pa >> 32) as u32);
        r.write32(SDHCI_ARGUMENT, addr);
        // Write TRANSFER_MODE then COMMAND (order matters for some controllers).
        r.write16(SDHCI_TRANSFER_MODE, tm);
        // The command needs an R1 response and Data Present (bit 5) for the controller's data phase.
        r.write16(SDHCI_COMMAND, (cmd << 8) | (RESP_R1 | RESP_DATA));
    });

    let phases = || -> Result<u32, ()> {
        turn.wait(|| wait_events(r, idx, INT_CMD_COMPLETE, CMD_TIMEOUT_US))?;
        let r1 = r.read32(SDHCI_RESPONSE0);
        if r1 & R1_ERRORS != 0 && !cfg!(feature = "mmc-status-unchecked-canary") {
            // A refused command has no data; waiting for transfer end would cost the 4 s timeout.
            azos_records::kerr!("[MMC] slot {}: CMD{} refused, status {:#010x} (error bits {:#010x})",
                idx, cmd, r1, r1 & R1_ERRORS);
            recover(r, idx);
            return Err(());
        }
        turn.wait(|| wait_events(r, idx, INT_TRANSFER_DONE, XFER_TIMEOUT_US))?;
        // Auto CMD12 R1b is in RESPONSE3. CARD_ECC_FAILED can appear there or on the next command despite a good data CRC.
        let stop = if nblk > 1 { r.read32(SDHCI_RESPONSE3) } else { 0 };
        Ok(r1 | (stop & R1_ERRORS))
    };
    let r1 = match phases() {
        Ok(r1) => r1,
        Err(()) => {
            // Auto CMD12 is not sent on data error, leaving the card in its data phase.
            if nblk > 1 && !cfg!(feature = "mmc-no-abort-canary") {
                abort_transfer(r, idx, turn);
            }
            return Err(());
        }
    };

    io_rmb();
    if !write {
        // SAFETY: as above.
        unsafe {
            for p in 0..pages {
                azos_dma::cache::sync_for_cpu(domain, d.page_va[p].load(Ordering::Relaxed), PAGE, Direction::FromDevice);
            }
        }
    }
    Ok(r1)
}

/// MMC/SD controller slot.
#[derive(Clone, Copy, PartialEq)]
pub enum MmcSlot {
    Emmc = 0, // the first SDHCI node of the tree — eMMC (onboard)
    Sd   = 1, // the second — microSD slot
}

/// Each slot has a bound MMIO base (0 means unbound).
/// Its interrupt source is `u32::MAX` when none was bound.
static SLOT_BASE: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
static SLOT_LINE: [AtomicU32; 2] = [const { AtomicU32::new(u32::MAX) }; 2];

fn slot_base(slot: MmcSlot) -> usize {
    SLOT_BASE[slot as usize].load(Ordering::Acquire)
}

/// Point `slot` at the SDHCI block mapped at `base`, its completions on
/// source `line` (`u32::MAX`: polled): a device-tree node the kernel found
/// (the K1's `spacemit,k1-sdhci`, in tree order).
pub fn mmc_bind_slot(slot: MmcSlot, base: usize, line: u32) {
    SLOT_LINE[slot as usize].store(line, Ordering::Release);
    SLOT_BASE[slot as usize].store(base, Ordering::Release);
}

/// Point both slots at a mapped SDHCI BAR (`mmc-pci`, QEMU only) whose INTx
/// arrives on interrupt-controller source `line`.
pub fn mmc_bind_pci_bar(base: usize, line: u32) {
    mmc_bind_slot(MmcSlot::Emmc, base, line);
    mmc_bind_slot(MmcSlot::Sd, base, line);
}

fn board_irq_line(slot: MmcSlot) -> Option<u32> {
    Some(SLOT_LINE[slot as usize].load(Ordering::Acquire)).filter(|&l| l != u32::MAX)
}

/// Return the completion line for an initialised slot, or `None` for polled mode.
pub fn mmc_irq_line(slot: MmcSlot) -> Option<u32> {
    if !slot_state(slot as usize).ready { return None; }
    board_irq_line(slot)
}

pub fn mmc_set_irq_mode(slot: MmcSlot, line: u32, hooks: &'static IrqHooks) -> bool {
    let base = slot_base(slot);
    base != 0 && set_irq_mode_on(&hw(base), slot, line, hooks)
}

pub fn mmc_irq_off(slot: MmcSlot) {
    let base = slot_base(slot);
    if base != 0 { irq_off_on(&hw(base), slot); }
}

/// Bring the card in `slot` up. `true` on success. Safe to call again.
pub fn mmc_init(slot: MmcSlot) -> bool {
    let base = slot_base(slot);
    if base == 0 { return false; }
    init_on(&hw(base), slot)
}

pub fn init_on<R: Mmio>(r: &R, slot: MmcSlot) -> bool {
    let idx  = slot as usize;

    r.write8(SDHCI_SW_RESET, RESET_ALL);
    for _ in 0..200_000u32 {
        if r.read8(SDHCI_SW_RESET) & RESET_ALL == 0 { break; }
    }

    // The data path is ADMA2: a host without it cannot run this driver.
    if r.read32(SDHCI_CAPABILITIES) & CAP_ADMA2 == 0 {
        azos_records::kerr!("[MMC] slot {}: controller does not advertise ADMA2", idx);
        return false;
    }
    if !dma_prepare(idx) {
        azos_records::kerr!("[MMC] slot {}: no DMA-reachable memory for the ADMA2 table", idx);
        return false;
    }

    r.write8(SDHCI_POWER_CONTROL, PWR_33V_ON);

    if !mmc_set_clock(r, idx, 400_000) {
        azos_records::kerr!("[MMC] slot {}: clock setup failed", idx);
        return false;
    }

    // Reset dropped both enables; the interrupt line waits for `mmc_set_irq_mode`.
    r.write8(SDHCI_TIMEOUT, DATA_TIMEOUT_MAX);
    r.write32(SDHCI_INT_ENABLE,    EV_MASK);
    r.write32(SDHCI_SIGNAL_ENABLE, if irq_mode(idx) { EV_MASK } else { 0 });
    clear_events(r, idx);

    if r.read32(SDHCI_PRESENT_STATE) & STATE_CARD_PRESENT == 0 {
        azos_records::kprintln!("[MMC] slot {}: no card present", idx);
        return false;
    }

    send_cmd(r, idx, CMD_GO_IDLE, 0, RESP_NONE);
    pause_us(IDLE_SETTLE_US);

    // Echo of 0x1AA (VHS=1, pattern 0xAA) means the card can be SDHC/SDXC.
    let sdhc_hint = match send_cmd(r, idx, CMD_SEND_IF_COND, 0x0000_01AA, RESP_R7) {
        Some(resp) if resp[0] & 0x1FF == 0x1AA => true,
        _ => false,
    };

    // Set HCS only if CMD8 echoed and advertise 3.0–3.6 V. Stop the bounded ACMD41 poll on the first command that fails to complete.
    let acmd41_arg = if sdhc_hint { 0x4000_0000u32 } else { 0 } | 0x00FF_8000;
    let checked = !cfg!(feature = "mmc-init-unchecked-canary");
    let deadline = deadline_after_us(POWER_UP_TIMEOUT_US);
    let mut ocr = 0u32;
    let mut tries = 0u32;
    loop {
        let prefix = send_cmd(r, idx, CMD_APP_CMD, 0, RESP_R1);
        let op = send_cmd(r, idx, ACMD_SD_SEND_OP, acmd41_arg, RESP_R3);
        if checked && (prefix.is_none() || op.is_none()) {
            azos_records::kerr!("[MMC] slot {}: ACMD41: the controller did not complete a command", idx);
            return false;
        }
        if let Some(resp) = op {
            ocr = resp[0];
            if ocr >> 31 != 0 { break; }
        }
        tries += 1;
        if if checked { now() >= deadline } else { tries >= 1_000 } { break; }
        pause_us(POWER_UP_POLL_GAP_US);
    }
    if ocr >> 31 == 0 {
        azos_records::kerr!("[MMC] slot {}: ACMD41 timeout (OCR={:#x})", idx, ocr);
        return false;
    }
    let is_sdhc = (ocr >> 30) & 1 != 0; // CCS: 1 = SDHC/SDXC, block-addressed

    if send_cmd(r, idx, CMD_ALL_SEND_CID, 0, RESP_R2).is_none() && checked {
        azos_records::kerr!("[MMC] slot {}: CMD2 (CID) failed", idx);
        return false;
    }

    let rca = match send_cmd(r, idx, CMD_SEND_RCA, 0, RESP_R6) {
        Some(resp) => resp[0] >> 16,
        None => {
            azos_records::kerr!("[MMC] slot {}: CMD3 (RCA) failed", idx);
            return false;
        }
    };

    // CSD must be read while the card is in stand-by, before CMD7 selects it.
    let capacity = if cfg!(feature = "mmc-hardcoded-capacity-canary") {
        if is_sdhc { 0x100_0000 } else { 0x40_0000 }
    } else {
        let Some(csd) = send_cmd(r, idx, CMD_SEND_CSD, rca << 16, RESP_R2) else {
            azos_records::kerr!("[MMC] slot {}: CMD9 (CSD) failed", idx);
            return false;
        };
        let Some(sectors) = csd_sectors(&csd_from_sdhci(&csd)) else {
            azos_records::kerr!("[MMC] slot {}: CSD {:08x}{:08x}{:08x}{:08x}: structure not supported", idx, csd[3], csd[2], csd[1], csd[0]);
            return false;
        };
        sectors
    };

    if send_cmd(r, idx, CMD_SELECT, rca << 16, RESP_R1B).is_none() {
        azos_records::kerr!("[MMC] slot {}: CMD7 (select) failed", idx);
        return false;
    }

    if !is_sdhc && send_cmd(r, idx, CMD_SET_BLOCKLEN, 512, RESP_R1).is_none() && checked {
        azos_records::kerr!("[MMC] slot {}: CMD16 failed", idx);
        return false;
    }

    let acmd6 = send_cmd(r, idx, CMD_APP_CMD, rca << 16, RESP_R1)
        .and_then(|_| send_cmd(r, idx, ACMD_SET_BUS_WIDTH, 2, RESP_R1)); // 2 = 4-bit
    if acmd6.is_none() && checked {
        azos_records::kerr!("[MMC] slot {}: ACMD6 (bus width) failed", idx);
        return false;
    }
    r.write8(SDHCI_HOST_CONTROL, HC_4BIT_BUS | HC_DMA_ADMA2_32);

    if !mmc_set_clock(r, idx, 25_000_000) && checked {
        azos_records::kerr!("[MMC] slot {}: data clock setup failed", idx);
        return false;
    }

    // SAFETY: boot-time, before any request of this slot.
    unsafe {
        *(&raw mut SLOT_STATE[idx]) = SlotState { rca, is_sdhc, capacity, ready: true, cache_on: false };
    }
    WRITE_FAULT[idx].store(false, Ordering::Release);
    WEDGED[idx].store(false, Ordering::Release);

    azos_records::kprintln!("[MMC] slot {}: {} card ready  RCA={:#06x}  ~{} MiB",
        idx,
        if is_sdhc { "SDHC" } else { "SDSC" },
        rca,
        capacity / 2048);
    true
}

/// Number of 512-byte sectors on the card in `slot`.  Zero if not initialised.
pub fn mmc_capacity(slot: MmcSlot) -> u64 {
    slot_state(slot as usize).capacity
}

/// SDHC uses block addresses; SDSC uses byte addresses.
fn card_addr(is_sdhc: bool, lba: u64) -> Option<u32> {
    if is_sdhc { u32::try_from(lba).ok() } else { lba.checked_mul(512).and_then(|a| u32::try_from(a).ok()) }
}

/// `count` sectors from `lba` lie inside the card (and, on an SDSC card, their
/// byte addresses fit the command argument).
fn in_range(st: &SlotState, lba: u64, count: u32) -> bool {
    if cfg!(feature = "mmc-hardcoded-capacity-canary") {
        return true;
    }
    let Some(end) = lba.checked_add(count as u64) else { return false };
    end <= st.capacity && card_addr(st.is_sdhc, end.saturating_sub(1)).is_some()
}

/// Read `count` 512-byte sectors starting at `lba` into `buf` (ADMA2).
pub fn mmc_read(slot: MmcSlot, lba: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
    let base = slot_base(slot);
    if base == 0 { return Err(()); }
    read_on(&hw(base), slot, lba, count, buf)
}

pub fn read_on<R: Mmio>(r: &R, slot: MmcSlot, lba: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
    if buf.len() < count as usize * 512 { return Err(()); }
    let idx  = slot as usize;
    let turn = MMC_QUEUES[idx].submit();
    let st   = slot_state(idx);
    if !usable(idx) { return Err(()); }

    if !in_range(&st, lba, count) {
        azos_records::kerr!("[MMC] slot {}: read of {} sectors at {} is past the card's {} sectors", idx, count, lba, st.capacity);
        return Err(());
    }
    let mut done = 0u32;
    while done < count {
        let n = (count - done).min(MAX_XFER_BLOCKS);
        let addr = card_addr(st.is_sdhc, lba + done as u64).ok_or(())?;
        let r1 = xfer_chunk(r, idx, &turn, false, addr, n)?;
        // A card error reported during transfer makes the data untrustworthy.
        if r1 & R1_ERRORS != 0 && !cfg!(feature = "mmc-status-unchecked-canary") {
            azos_records::kerr!("[MMC] slot {}: read lba {} status {:#010x} (error bits {:#010x})",
                idx, lba + done as u64, r1, r1 & R1_ERRORS);
            return Err(());
        }
        bounce_out(idx, &mut buf[done as usize * 512..(done + n) as usize * 512]);
        done += n;
    }
    Ok(())
}

/// Write 512-byte sectors; any failure latches `WRITE_FAULT` so the next flush cannot confirm durability.
pub fn mmc_write(slot: MmcSlot, lba: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
    let base = slot_base(slot);
    if base == 0 { return Err(()); }
    write_on(&hw(base), slot, lba, count, buf)
}

pub fn write_on<R: Mmio>(r: &R, slot: MmcSlot, lba: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
    if buf.len() < count as usize * 512 { return Err(()); }
    let idx  = slot as usize;
    let turn = MMC_QUEUES[idx].submit();
    let res  = write_chunks(r, slot, &turn, lba, count, buf);
    if res.is_err() { WRITE_FAULT[idx].store(true, Ordering::Release); }
    res
}

fn write_chunks<R: Mmio>(r: &R, slot: MmcSlot, turn: &Turn<'_>, lba: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
    let idx = slot as usize;
    let st  = slot_state(idx);
    if !usable(idx) { return Err(()); }

    if !in_range(&st, lba, count) {
        azos_records::kerr!("[MMC] slot {}: write of {} sectors at {} is past the card's {} sectors", idx, count, lba, st.capacity);
        return Err(());
    }
    let mut done = 0u32;
    while done < count {
        let n = (count - done).min(MAX_XFER_BLOCKS);
        bounce_in(idx, &buf[done as usize * 512..(done + n) as usize * 512]);
        let addr = card_addr(st.is_sdhc, lba + done as u64).ok_or(())?;
        let r1 = xfer_chunk(r, idx, turn, true, addr, n)?;
        // Finish the committed data phase; abandoning it would leave DAT inhibit set.
        if r1 & R1_ERRORS != 0 {
            azos_records::kerr!("[MMC] slot {}: write lba {} status {:#010x} (error bits {:#010x})",
                idx, lba + done as u64, r1, r1 & R1_ERRORS);
            return Err(());
        }
        done += n;
    }
    Ok(())
}

/// Poll CMD13 through `prg` and `rcv` until `tran` and READY_FOR_DATA.
/// Fail on command or R1 errors, unexpected states, or `FLUSH_TIMEOUT_US`.
fn wait_card_ready<R: Mmio>(r: &R, idx: usize, turn: &Turn<'_>, rca: u32, extra_errors: u32) -> Result<u32, FlushError> {
    let deadline = deadline_after_us(FLUSH_TIMEOUT_US);
    loop {
        let Some(resp) = send_cmd_on(r, idx, Some(turn), CMD_SEND_STATUS, rca << 16, RESP_R1) else {
            azos_records::kprintln!("[MMC] slot {}: flush: CMD13 did not complete", idx);
            return Err(FlushError::Io);
        };
        let st = resp[0];
        FLUSH_STATUS_READS.fetch_add(1, Ordering::AcqRel);
        if st & (R1_ERRORS | extra_errors) != 0 {
            azos_records::kerr!("[MMC] slot {}: flush: card status {:#010x} carries error bits {:#010x}",
                idx, st, st & (R1_ERRORS | extra_errors));
            return Err(FlushError::Io);
        }
        let state = (st >> R1_STATE_SHIFT) & R1_STATE_MASK;
        match state {
            STATE_TRAN if st & R1_READY_FOR_DATA != 0 => return Ok(st),
            STATE_TRAN | STATE_PRG | STATE_RCV => {}
            _ => {
                azos_records::kprintln!("[MMC] slot {}: flush: card in state {} (status {:#010x}), not tran",
                    idx, state, st);
                return Err(FlushError::Io);
            }
        }
        if now() >= deadline {
            azos_records::kprintln!("[MMC] slot {}: flush: card still busy after {} us (last {:#010x})",
                idx, FLUSH_TIMEOUT_US, st);
            return Err(FlushError::Io);
        }
        // Polled commands need a pause; interrupt-mode commands provide their own.
        if !irq_mode(idx) && !cfg!(feature = "mmc-no-poll-pause-canary") {
            pause_us(STATUS_POLL_GAP_US);
        }
    }
}

/// CMD24's DAT0 release alone does not establish durability. Confirm `tran` and READY_FOR_DATA with CMD13.
/// Issue CMD6 only with `cache_on`. A latched write failure or timeout returns `Err(Io)`.
pub fn mmc_flush(slot: MmcSlot) -> Result<(), FlushError> {
    let base = slot_base(slot);
    if base == 0 { return Err(FlushError::Io); }
    flush_on(&hw(base), slot)
}

pub fn flush_on<R: Mmio>(r: &R, slot: MmcSlot) -> Result<(), FlushError> {
    let idx  = slot as usize;
    let turn = MMC_QUEUES[idx].submit();
    let st   = slot_state(idx);
    if !usable(idx) { return Err(FlushError::Io); }
    if cfg!(feature = "mmc-flush-canary") { return Ok(()); }
    if WRITE_FAULT[idx].swap(false, Ordering::AcqRel) {
        azos_records::kerr!("[MMC] slot {}: flush: a write failed since the last flush", idx);
        return Err(FlushError::Io);
    }

    let mut status = wait_card_ready(r, idx, &turn, st.rca, 0)?;

    if st.cache_on {
        // SWITCH, access = Write Byte (0b11), index 32 (FLUSH_CACHE), value 1.
        let arg = (0b11u32 << 24) | (32 << 16) | (1 << 8);
        // R1b completes after DAT0 release, when the cache is written out.
        let Some(resp) = send_cmd_on(r, idx, Some(&turn), CMD_SWITCH, arg, RESP_R1B) else {
            azos_records::kprintln!("[MMC] slot {}: flush: CMD6 FLUSH_CACHE did not complete", idx);
            return Err(FlushError::Io);
        };
        if resp[0] & (R1_ERRORS | R1_SWITCH_ERROR) != 0 {
            azos_records::kprintln!("[MMC] slot {}: flush: CMD6 status {:#010x}", idx, resp[0]);
            return Err(FlushError::Io);
        }
        status = wait_card_ready(r, idx, &turn, st.rca, R1_SWITCH_ERROR)?;
    }

    FLUSH_LAST_STATUS.store(status, Ordering::Release);
    Ok(())
}
