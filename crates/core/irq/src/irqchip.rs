// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLIC, or AIA (APLIC in MSI mode plus per-hart IMSIC) when [`select_aia`] saw an S-level pair in the DTB.
//! A PLIC access on that machine is a fault.
//! With nothing selected, every call takes the PLIC path. The boot hart writes this once, before interrupts and before secondary harts, and it is only read afterwards.

use azos_arch::{Cpu as _, Interrupts as _};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::irq::aplic::{self, Aplic};
use azos_arch::irq::imsic::{self, GroupLayout};
use azos_arch::irq::plic;

use crate::msi_pending::MsiPending;

static AIA: AtomicBool = AtomicBool::new(false);
static APLIC_BASE: AtomicUsize = AtomicUsize::new(0);
static APLIC_NUM_SOURCES: AtomicU32 = AtomicU32::new(0);
static IMSIC_BASE: AtomicUsize = AtomicUsize::new(0);
static IMSIC_NUM_IDS: AtomicU32 = AtomicU32::new(0);
static IMSIC_STRIDE: AtomicUsize = AtomicUsize::new(0);
/// Next free MSI identity, above the APLIC's wired range.
static NEXT_MSI_ID: AtomicU32 = AtomicU32::new(0);

/// Sources [`wire_aia_source`] routed, one bit each (1..1023). [`complete`] re-arms only these.
/// An MSI-X identity has no APLIC source.
static WIRED: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// Identities [`claim`] counts on the AIA path. QEMU's IMSIC implements 255.
/// Past this array they are still delivered, just not counted.
pub const COUNTED_IDS: usize = 256;
static DELIVERED: [AtomicU32; COUNTED_IDS] = [const { AtomicU32::new(0) }; COUNTED_IDS];

/// Identities [`enable_irq`] queued for another hart's IMSIC file. That hart's [`init`] writes them.
/// Indexed by logical CPU.
static MSI_PENDING: MsiPending<{ azos_limits::NR_CPUS }> = MsiPending::new();

/// AIA path: S-domain APLIC at `aplic_base` (`aplic_num_sources` sources) and the S-level IMSIC files in `imsic`.
pub fn select_aia(aplic_base: usize, aplic_num_sources: u32, imsic: GroupLayout) {
    APLIC_BASE.store(aplic_base, Ordering::Relaxed);
    APLIC_NUM_SOURCES.store(aplic_num_sources, Ordering::Relaxed);
    IMSIC_BASE.store(imsic.base, Ordering::Relaxed);
    IMSIC_NUM_IDS.store(imsic.num_ids, Ordering::Relaxed);
    IMSIC_STRIDE.store(imsic.hart_stride, Ordering::Relaxed);
    NEXT_MSI_ID.store(aplic_num_sources + 1, Ordering::Relaxed);
    AIA.store(true, Ordering::Release);
}

#[inline(always)]
pub fn is_aia() -> bool {
    AIA.load(Ordering::Relaxed)
}

/// S-domain APLIC MMIO base when AIA is selected. Boot maps the 32 KiB before [`init_aia_domain`].
/// The kernel reaches its own IMSIC file through CSRs only.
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
        MSI_PENDING.hart_init(hart, imsic::enable);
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
        plic::complete(hart, irq);
    }
}

fn is_wired(source: u32) -> bool {
    match WIRED.get((source / 64) as usize) {
        Some(w) => w.load(Ordering::Relaxed) & (1u64 << (source % 64)) != 0,
        None => false,
    }
}

/// Enable `irq` for `hart`. On AIA the bit lives in that hart's IMSIC file, so another hart's request waits for its [`init`] (an MSI-X vector routed before the CPU started).
/// `false` when that hart has already run [`init`], or the identity is outside the counted range.
pub fn enable_irq(hart: u32, irq: u32) -> bool {
    // A line the kernel enables for itself is never ring 3's to bind.
    crate::user_irq::mark_kernel(irq);
    if is_aia() {
        // IRQs off across the hart test and the file write. A tick could move a ring-3 bind and enable the line in the wrong file.
        let prev = azos_arch::ARCH.disable_all();
        let done = if hart == azos_arch::ARCH.hart_id() as u32 {
            imsic::enable(irq);
            true
        } else {
            MSI_PENDING.request(hart, irq)
        };
        azos_arch::ARCH.restore(prev);
        done
    } else {
        plic::enable_irq(hart, irq);
        true
    }
}

pub fn disable_irq(hart: u32, irq: u32) {
    if is_aia() {
        // IRQs off for the same window as `enable_irq`.
        let prev = azos_arch::ARCH.disable_all();
        if hart == azos_arch::ARCH.hart_id() as u32 {
            imsic::disable(irq);
        } else {
            MSI_PENDING.cancel(hart, irq);
        }
        azos_arch::ARCH.restore(prev);
    } else {
        plic::disable_irq(hart, irq);
    }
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

/// AIA only. Reserve `n` consecutive MSI identities above the wired range.
/// The first, or `None` when not on AIA or the IMSIC has too few.
pub fn alloc_msi_ids(n: u32) -> Option<u32> {
    if !is_aia() || n == 0 {
        return None;
    }
    let first = NEXT_MSI_ID.fetch_add(n, Ordering::Relaxed);
    if first + n - 1 > IMSIC_NUM_IDS.load(Ordering::Relaxed) {
        return None;
    }
    Some(first)
}

/// One window of identities for ring-3 MSI handlers, taken from the IMSIC on first use and returned with the binding.
pub const USER_MSI_IDS: u32 = 32;

/// First identity of the window (0 until [`user_msi_alloc`] takes it). The next word is one bit per handed-out identity.
static USER_MSI_FIRST: AtomicU32 = AtomicU32::new(0);
static USER_MSI_USED: AtomicU32 = AtomicU32::new(0);

/// AIA only. An identity for a ring-3 MSI handler.
/// `None` off AIA, when the window is spent, or when it could not be taken from the IMSIC.
pub fn user_msi_alloc() -> Option<u32> {
    if !is_aia() {
        return None;
    }
    if USER_MSI_FIRST.load(Ordering::Acquire) == 0 {
        let first = alloc_msi_ids(USER_MSI_IDS)?;
        // A concurrent first use already took the window. Those identities are the ones in use, and ours go unused.
        let _ = USER_MSI_FIRST.compare_exchange(0, first, Ordering::AcqRel, Ordering::Acquire);
    }
    let first = USER_MSI_FIRST.load(Ordering::Acquire);
    let mut used = USER_MSI_USED.load(Ordering::Acquire);
    loop {
        let bit = (!used).trailing_zeros();
        if bit >= USER_MSI_IDS {
            return None;
        }
        match USER_MSI_USED.compare_exchange(used, used | 1 << bit, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(first + bit),
            Err(now) => used = now,
        }
    }
}

/// Hand back an identity [`user_msi_alloc`] gave out. An id outside the window is ignored.
pub fn user_msi_free(id: u32) {
    let first = USER_MSI_FIRST.load(Ordering::Acquire);
    if first != 0 && id >= first && id - first < USER_MSI_IDS {
        USER_MSI_USED.fetch_and(!(1u32 << (id - first)), Ordering::AcqRel);
    }
}

/// Whether [`user_msi_alloc`] currently holds `id`. The interrupt handler checks this before the kernel's own MSI handlers.
#[inline]
pub fn user_msi_owned(id: u32) -> bool {
    let first = USER_MSI_FIRST.load(Ordering::Acquire);
    first != 0
        && id >= first
        && id - first < USER_MSI_IDS
        && USER_MSI_USED.load(Ordering::Acquire) & (1 << (id - first)) != 0
}

/// AIA only. Address a device writes so the identity becomes pending in `hart`'s S-level IMSIC file.
pub fn msi_target_addr(hart: u32) -> Option<u64> {
    if is_aia() {
        Some(imsic_group().msi_target_addr(hart) as u64)
    } else {
        None
    }
}

/// How many times [`claim`] returned `id`. AIA path only.
pub fn delivered(id: u32) -> u32 {
    DELIVERED.get(id as usize).map_or(0, |c| c.load(Ordering::Relaxed))
}
