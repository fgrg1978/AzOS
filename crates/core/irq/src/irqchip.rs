// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLIC, or AIA (APLIC in MSI mode plus per-hart IMSIC) when [`select_aia`] saw an S-level pair in the DTB.
//! A PLIC access on that machine is a fault.
//! With nothing selected, every call takes the PLIC path. The boot hart writes this once, before interrupts and before secondary harts, and it is only read afterwards.

use azos_arch::{Cpu as _, Interrupts as _, WiredLines as _};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::irq::aplic::{self, Aplic};
use azos_arch::irq::imsic::{self, GroupLayout};
use azos_arch::irq::plic;

use crate::msi_domain::PoolDomain;
use crate::msi_pending::{MsiPending, Reach};
use crate::MsiDomain;
use crate::user_msi::UserMsi;

static AIA: AtomicBool = AtomicBool::new(false);
static APLIC_BASE: AtomicUsize = AtomicUsize::new(0);
static APLIC_NUM_SOURCES: AtomicU32 = AtomicU32::new(0);
static IMSIC_BASE: AtomicUsize = AtomicUsize::new(0);
static IMSIC_NUM_IDS: AtomicU32 = AtomicU32::new(0);
static IMSIC_STRIDE: AtomicUsize = AtomicUsize::new(0);
/// The message identities above the APLIC's wired range: one block per MSI-X function, handed back when its driver exits.
/// Each is an interrupt number of the descriptor table, so none lies past `IRQ_DESC_MAX`.
pub static IMSIC_DOMAIN: PoolDomain<MSI_WORDS> = PoolDomain::new(0, msi_target_addr, imsic_quiet);

/// Sources [`wire_aia_source`] routed, one bit each (1..1023). [`complete`] re-arms only these.
/// An MSI-X identity has no APLIC source.
static WIRED: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// Identities [`claim`] counts on the AIA path (Kconfig `IRQ_MSI_IDS_MAX`). QEMU's IMSIC implements 255.
/// Past this array they are still delivered, just not counted.
pub const COUNTED_IDS: usize = azos_limits::IRQ_MSI_IDS_MAX;
static DELIVERED: [AtomicU32; COUNTED_IDS] = [const { AtomicU32::new(0) }; COUNTED_IDS];

/// Identities [`enable_irq`] and [`disable_irq`] asked of another hart's IMSIC file. That hart's [`init`] writes them while it comes
/// up, and [`msi_ipi_work`] once it runs. Indexed by logical CPU.
static MSI_PENDING: MsiPending<{ azos_limits::NR_CPUS }, MSI_WORDS> = MsiPending::new();
const MSI_WORDS: usize = azos_limits::IRQ_MSI_IDS_MAX.div_ceil(64);

/// No hart has a request for `id` still to apply.
fn imsic_quiet(id: u32) -> bool {
    (0..azos_limits::NR_CPUS as u32).all(|hart| !MSI_PENDING.pending(hart, id))
}

/// AIA path: S-domain APLIC at `aplic_base` (`aplic_num_sources` sources) and the S-level IMSIC files in `imsic`.
pub fn select_aia(aplic_base: usize, aplic_num_sources: u32, imsic: GroupLayout) {
    APLIC_BASE.store(aplic_base, Ordering::Relaxed);
    APLIC_NUM_SOURCES.store(aplic_num_sources, Ordering::Relaxed);
    IMSIC_BASE.store(imsic.base, Ordering::Relaxed);
    IMSIC_NUM_IDS.store(imsic.num_ids, Ordering::Relaxed);
    MSI_PENDING.set_limit(imsic.num_ids.saturating_add(1));
    IMSIC_STRIDE.store(imsic.hart_stride, Ordering::Relaxed);
    // Source n is identity n.
    let next = aplic_num_sources + 1;
    let first = next + imsic::reserve_ipi(next, MSI_PENDING.limit());
    IMSIC_DOMAIN.pool.open(first, MSI_PENDING.limit().min(azos_limits::IRQ_DESC_MAX as u32).saturating_sub(first));
    AIA.store(true, Ordering::Release);
}

#[inline(always)]
pub fn is_aia() -> bool {
    AIA.load(Ordering::Relaxed)
}

/// S-domain APLIC MMIO base when AIA is selected. Boot maps the 32 KiB before [`init_aia_domain`].
/// The kernel reaches its own IMSIC file through CSRs.
pub fn aplic_mmio_base() -> Option<usize> {
    if is_aia() {
        Some(APLIC_BASE.load(Ordering::Relaxed))
    } else {
        None
    }
}

fn imsic_group() -> GroupLayout {
    GroupLayout {
        base: IMSIC_BASE.load(Ordering::Relaxed),
        num_ids: IMSIC_NUM_IDS.load(Ordering::Relaxed),
        hart_stride: IMSIC_STRIDE.load(Ordering::Relaxed),
    }
}

/// S-level IMSIC guest files, `(identities, files per hart)`.
/// Both 0 when AIA is not selected or the group has no guest files.
pub fn imsic_guest_files() -> (u32, u32) {
    if !is_aia() {
        return (0, 0);
    }
    let g = imsic_group();
    (g.num_ids, g.guest_files())
}

fn aplic() -> Aplic {
    Aplic::new(APLIC_BASE.load(Ordering::Relaxed))
}

/// This hart: `plic::init(hart)`, or its IMSIC file plus the identities other harts queued in [`enable_irq`].
pub fn init(hart: u32) {
    if is_aia() {
        imsic::init();
        MSI_PENDING.hart_init(hart, |id| imsic_write(id, true));
        MSI_PENDING.drain(hart, imsic_write);
    } else {
        plic::init(hart, crate::user_irq::owned);
    }
}

/// APLIC domain init, MSI mode, enabled. No-op on the PLIC path.
pub fn init_aia_domain() {
    if is_aia() {
        aplic().init();
    }
}

/// Pending external interrupt of the current hart, or 0 if none.
#[inline]
pub fn claim(hart: u32) -> u32 {
    if is_aia() {
        let id = imsic::claim();
        if let Some(c) = DELIVERED.get(id as usize) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        id
    } else {
        plic::claim(hart)
    }
}

/// PLIC writes the completion. On AIA the claim already cleared it.
/// A wired level source is re-armed, so a line still asserted raises a new MSI.
#[inline]
pub fn complete(hart: u32, irq: u32) {
    if is_aia() {
        if is_wired(irq) {
            aplic().retrigger_level(irq);
        }
    } else {
        azos_arch::ARCH.line_complete(hart, irq);
    }
}

/// This hart, up: its IMSIC file takes the wired sources below `lines`, whose identity is their number. `false` for a hart the PLIC
/// has no S-mode context for.
pub fn open_hart(hart: u32, lines: u32) -> bool {
    if is_aia() {
        (1..lines).for_each(|id| imsic_write(id, true));
        return true;
    }
    plic::has_s_context(hart)
}

fn is_wired(source: u32) -> bool {
    match WIRED.get((source / 64) as usize) {
        Some(w) => w.load(Ordering::Relaxed) & (1u64 << (source % 64)) != 0,
        None => false,
    }
}

/// Enable `irq` for `hart`. On AIA the bit lives in that hart's IMSIC file: another hart that is not up yet applies the request in its
/// [`init`] (an MSI-X vector routed before the CPU started), one that is up in its IPI handler ([`msi_ipi_work`]), so the identity is
/// enabled a moment after this returns. `false` when the hart or the identity is outside the counted range.
pub fn enable_irq(hart: u32, irq: u32) -> bool {
    // A line the kernel enables for itself is never ring 3's to bind.
    crate::user_irq::mark_kernel(irq);
    if is_aia() {
        imsic_set(hart, irq, true)
    } else {
        plic::enable_irq(hart, irq);
        true
    }
}

pub fn disable_irq(hart: u32, irq: u32) {
    if is_aia() {
        let _ = imsic_set(hart, irq, false);
    } else {
        plic::disable_irq(hart, irq);
    }
}

/// Enable or disable `irq` in `hart`'s IMSIC file: here when it is this hart's, else by the mailbox and, for a hart already up, an IPI.
fn imsic_set(hart: u32, irq: u32, on: bool) -> bool {
    // IRQs off across the hart test and the file write. A tick could move a ring-3 bind and enable the line in the wrong file.
    let prev = azos_arch::ARCH.disable_all();
    let done = if hart == azos_arch::ARCH.hart_id() as u32 {
        MSI_PENDING.set_own(hart, irq, on, imsic_write);
        true
    } else {
        let reach = if on { MSI_PENDING.request(hart, irq) } else { MSI_PENDING.cancel(hart, irq) };
        if reach == Reach::Ipi {
            azos_arch::ARCH.send_ipi(hart as usize);
        }
        reach != Reach::Refused
    };
    azos_arch::ARCH.restore(prev);
    done
}

/// This hart's IPI handler: applies the enables and disables other harts asked of its IMSIC file.
#[inline]
pub fn msi_ipi_work() {
    if is_aia() {
        // The drain writes the file of the hart it names: no move between the id read and the writes.
        let prev = azos_arch::ARCH.disable_all();
        MSI_PENDING.drain(azos_arch::ARCH.hart_id() as u32, imsic_write);
        azos_arch::ARCH.restore(prev);
    }
}

/// Enable or disable `id` in this hart's IMSIC file.
fn imsic_write(id: u32, on: bool) {
    if on { imsic::enable(id) } else { imsic::disable(id) }
}

/// Mask wired `irq` the kernel enabled for `hart`, from any hart, and hand it back to ring 3.
/// On AIA the APLIC source is domain-global. The IMSIC identity is disabled only on `hart`.
/// On the PLIC, `hart`'s context enable is reachable from every hart.
pub fn release_wired(hart: u32, irq: u32) {
    if is_aia() {
        aia_source_enable(irq, false);
    }
    disable_irq(hart, irq);
    crate::user_irq::unmark_kernel(irq);
}

/// AIA only. Route wired APLIC `source` to `hart`, identity equal to the source number.
/// The `sourcecfg` read-back, or `None` on the PLIC path.
pub fn wire_aia_source(source: u32, hart: u32) -> Option<u32> {
    if !is_aia() || source == 0 || source > APLIC_NUM_SOURCES.load(Ordering::Relaxed) {
        return None;
    }
    crate::user_irq::mark_kernel(source);
    let readback = aplic().wire_source(source, hart, source);
    if let Some(w) = WIRED.get((source / 64) as usize) {
        w.fetch_or(1u64 << (source % 64), Ordering::Relaxed);
    }
    Some(readback)
}

/// AIA only. Route wired `source` to `hart` for a ring-3 bind: trigger `edge`, identity equal to the source, enabled.
/// Does not mark the line the kernel's.
/// A level source is re-armed by [`complete`] and by the unmask. `setipnum` on an edge source raises it unconditionally.
/// `None` off AIA, outside the domain, or when firmware did not delegate it (the read-back is not the mode written).
pub fn wire_aia_user_source(source: u32, hart: u32, edge: bool) -> Option<u32> {
    if !is_aia() || source == 0 || source > APLIC_NUM_SOURCES.load(Ordering::Relaxed) {
        return None;
    }
    let sm = if edge { aplic::SOURCECFG_SM_EDGE_RISE } else { aplic::SOURCECFG_SM_LEVEL_HIGH };
    let readback = aplic().wire_source_sm(source, hart, source, sm);
    if readback != sm {
        return None;
    }
    if let Some(w) = WIRED.get((source / 64) as usize) {
        if edge {
            w.fetch_and(!(1u64 << (source % 64)), Ordering::Relaxed);
        } else {
            w.fetch_or(1u64 << (source % 64), Ordering::Relaxed);
        }
    }
    Some(readback)
}

/// AIA only. S-domain APLIC source count, or 0 off AIA.
pub fn aia_num_sources() -> u32 {
    if is_aia() { APLIC_NUM_SOURCES.load(Ordering::Relaxed) } else { 0 }
}

/// AIA only. Enable or disable wired `source` from any hart.
/// Enabling a level source re-arms it, so a line still asserted is forwarded now. No-op off AIA.
pub fn aia_source_enable(source: u32, on: bool) {
    if !is_aia() {
        return;
    }
    let a = aplic();
    a.set_enabled(source, on);
    if on && is_wired(source) {
        a.retrigger_level(source);
    }
}

/// One past the highest IMSIC identity the kernel tracks: the IMSIC's own count, at most the build's ceiling.
pub fn msi_id_limit() -> u32 {
    MSI_PENDING.limit()
}

/// AIA only. Reserve `n` consecutive MSI identities above the wired range.
/// The first, or `None` when not on AIA or the IMSIC (or the ceiling) has too few.
pub fn alloc_msi_ids(n: u32) -> Option<u32> {
    if !is_aia() || n == 0 {
        return None;
    }
    IMSIC_DOMAIN.alloc(n, 0).map(|range| range.first)
}

/// AIA only. Give back the block [`alloc_msi_ids`] handed out, whole, once its device is quiet: its MSI-X vectors masked and
/// nothing pending. `hart` is the file the identities were enabled in. The block is retired first, so a block that is not exactly one
/// handed out (`false`) disables nothing, and is held until its identities are disabled there and no hart has a request for them left.
pub fn free_msi_ids(first: u32, n: u32, hart: u32) -> bool {
    is_aia() && IMSIC_DOMAIN.pool.free_with(first, n, |id| {
        let _ = imsic_set(hart, id, false);
    })
}

/// AIA only. Identities in blocks handed out and not given back, the ring-3 window included.
pub fn msi_ids_held() -> u32 {
    IMSIC_DOMAIN.pool.held_count()
}

/// One window of identities for ring-3 MSI handlers, taken from the IMSIC on first use.
pub const USER_MSI_IDS: u32 = crate::user_msi::IDS;

static USER_MSI: UserMsi = UserMsi::new();

/// AIA only. An identity for a ring-3 MSI handler.
/// `None` off AIA, when the window is spent, or when it could not be taken from the IMSIC.
pub fn user_msi_alloc() -> Option<u32> {
    if !is_aia() {
        return None;
    }
    USER_MSI.alloc(|| alloc_msi_ids(USER_MSI_IDS), |hart, id| MSI_PENDING.pending(hart, id))
}

/// Hand back an identity [`user_msi_alloc`] gave out: disabled in every file that held it, and not reissued until each has applied
/// that. An id outside the window is ignored.
pub fn user_msi_free(id: u32) {
    USER_MSI.free(id, |hart, id| {
        let _ = imsic_set(hart, id, false);
    });
}

/// AIA only. Enable a ring-3 identity in `hart`'s file, from any hart, and disable it in the file it was in before.
/// `false` for an identity not handed out, a hart outside the table, or off AIA.
pub fn user_msi_enable(id: u32, hart: u32) -> bool {
    if !is_aia() {
        return false;
    }
    // Recorded before the write, so a free that races it asks this hart too. A failed write leaves a harmless extra disable.
    let Some(stale) = USER_MSI.place(id, hart) else { return false };
    if !imsic_set(hart, id, true) {
        return false;
    }
    for old in stale.iter() {
        let _ = imsic_set(old as u32, id, false);
    }
    true
}

/// Whether [`user_msi_alloc`] currently holds `id`. The interrupt handler checks this before the kernel's own MSI handlers.
#[inline]
pub fn user_msi_owned(id: u32) -> bool {
    USER_MSI.owned(id)
}

/// AIA only. Address a device writes so the identity becomes pending in `hart`'s S-level IMSIC file.
pub fn msi_target_addr(hart: u32) -> Option<u64> {
    if is_aia() {
        azos_arch::irq::imsic_file(hart).map(|f| f.addr)
    } else {
        None
    }
}

/// How many times [`claim`] returned `id`. AIA path only.
pub fn delivered(id: u32) -> u32 {
    DELIVERED.get(id as usize).map_or(0, |c| c.load(Ordering::Relaxed))
}
