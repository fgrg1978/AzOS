// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GICv3, and the entry point for every interrupt-controller access.
//!
//! A selected GICv2 or BCM2836 pair takes the hardware path; the ring-3
//! line bitmaps below are shared. Distributor, redistributor, and `ICC_*`
//! system registers. `GICD_BASE` / `GICR_BASE` are the QEMU virt constants
//! (0x0800_0000, 64 KiB; 0x080A_0000, 128 KiB per PE). This module does not
//! read those windows from the device tree.

// MMIO bases (QEMU virt)

/// GIC distributor base for `qemu-system-aarch64 -M virt`.
#[path = "gic_fmt.rs"]
mod fmt;
pub use fmt::*;

pub const GICD_BASE: usize = 0x0800_0000;

/// GIC redistributor base for `qemu-system-aarch64 -M virt`.
/// Each PE occupies a 128 KiB stride from this base.
pub const GICR_BASE: usize = 0x080A_0000;

/// Stride (in bytes) between consecutive PE redistributor frames.
/// GICv3 packs RD_base (64 KiB) + SGI_base (64 KiB).
pub const GICR_STRIDE: usize = 0x2_0000;

/// Bounded poll count for the GICR_WAKER ChildrenAsleep wait.
/// Real silicon clears within a handful of cycles; QEMU virt
/// may not model the bit at all (see `init_redistributor`).
pub const GICR_WAKE_MAX_SPINS: u32 = 1_000_000;

// Distributor register offsets (GIC Architecture Specification, §12)

const GICD_CTLR:       usize = 0x0000;
const GICD_TYPER:      usize = 0x0004;
const GICD_IGROUPR0:   usize = 0x0080;
const GICD_ISENABLER0: usize = 0x0100;
const GICD_ICENABLER0: usize = 0x0180;
const GICD_IPRIORITYR0:usize = 0x0400;

/// GICD_CTLR.EnableGrp1NS — bit 1 (non-secure access).
const GICD_CTLR_ENABLE_GRP1_NS: u32 = 1 << 1;
/// GICD_CTLR.ARE_NS — Affinity Routing Enable, non-secure (bit 4).
/// Mandatory for GICv3 to use the ICC_* system-register interface.
const GICD_CTLR_ARE_NS: u32 = 1 << 4;
/// GICD_CTLR.RWP — Register Write Pending (read-only).
const GICD_CTLR_RWP: u32 = 1 << 31;

// Redistributor register offsets

/// Within RD_base (first 64 KiB of a PE's frame).
const GICR_CTLR:  usize = 0x0000;
const GICR_WAKER: usize = 0x0014;

/// GICR_WAKER.ProcessorSleep — bit 1.
const GICR_WAKER_PROCESSOR_SLEEP:  u32 = 1 << 1;
/// GICR_WAKER.ChildrenAsleep — bit 2 (read-only, mirrors above).
const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;

// SGI_base (second 64 KiB) holds PPI/SGI registers — offsets are
// added on top of `RD_base + 0x10000`.
const GICR_SGI_OFFSET:        usize = 0x1_0000;
const GICR_IGROUPR0:          usize = 0x0080;
const GICR_ISENABLER0:        usize = 0x0100;
const GICR_ICENABLER0:        usize = 0x0180;
const GICR_IPRIORITYR0:       usize = 0x0400;

/// `GICR_TYPER` — 64-bit, within `RD_base` (§12.11). Carries this frame's
/// PE affinity (for frame discovery) and topology flags (`Last`, `VLPIS`).
const GICR_TYPER: usize = 0x0008;
/// `GICR_TYPER.Last` (bit 4) — set on the final redistributor frame of a
/// contiguous series. A walk must stop here even short of its own cap.
const GICR_TYPER_LAST: u64 = 1 << 4;
/// `GICR_TYPER.VLPIS` (bit 1) — this frame implements virtual LPIs, which
/// doubles it from 2×64 KiB (RD_base + SGI_base) to 4×64 KiB (+ VLPI_base
/// + reserved). Not exercised by QEMU virt today, but a walk that assumed
/// every frame is `GICR_STRIDE` apart would silently misparse a system
/// that mixes VLPI-capable and plain redistributors — reading each
/// frame's own stride from its own TYPER avoids that regardless.
const GICR_TYPER_VLPIS: u64 = 1 << 1;

// Pure decode/encode: integers only. A `target_arch = "aarch64"` gate is
// not enough — the host Mac is aarch64 at EL0, where an EL1 `mrs` is illegal.

/// `GICR_TYPER` affinity as [`crate::cpu::affinity_key`]. TYPER has
/// `Aff0=[39:32]`, `Aff1=[47:40]`, `Aff2=[55:48]`, `Aff3=[63:56]`: MPIDR's
/// four bytes shifted up 32, with Aff1 and Aff2 swapped. A canary catches
/// that transposition.
pub const fn typer_affinity_key(typer: u64) -> u32 {
    (((typer >> 32) & 0xFF) as u32)
        | ((((typer >> 40) & 0xFF) as u32) << 8)
        | ((((typer >> 48) & 0xFF) as u32) << 16)
        | ((((typer >> 56) & 0xFF) as u32) << 24)
}

/// `GICR_TYPER.Last` (bit 4).
pub const fn typer_is_last(typer: u64) -> bool {
    typer & GICR_TYPER_LAST != 0
}

/// Byte stride from this frame's `RD_base` to the NEXT frame's `RD_base`,
/// read from THIS frame's own `TYPER.VLPIS` rather than assumed uniform.
pub const fn typer_frame_stride(typer: u64) -> usize {
    if typer & GICR_TYPER_VLPIS != 0 {
        GICR_STRIDE * 2
    } else {
        GICR_STRIDE
    }
}

/// `ICC_SGI1R_EL1` for affinity `target_affinity` (an [`crate::cpu::affinity_key`])
/// and SGI `intid` (0..=15).
///
/// `[15:0]` TargetList (bit N = Aff0 low nibble), `[23:16]` Aff1,
/// `[27:24]` INTID, `[39:32]` Aff2, `[40]` IRM (0 here), `[47:44]` RS
/// (`Aff0 == RS*16 + N`), `[55:48]` Aff3.
/// [`crate::cpu::Mpidr::sgi_to_self_aff0`] omits RS, so Aff0 >= 16 misses.
pub const fn sgi1r_encode(target_affinity: u32, intid: u8) -> u64 {
    let aff0 = (target_affinity & 0xFF) as u64;
    let aff1 = ((target_affinity >> 8) & 0xFF) as u64;
    let aff2 = ((target_affinity >> 16) & 0xFF) as u64;
    let aff3 = ((target_affinity >> 24) & 0xFF) as u64;
    let target_list: u64 = 1u64 << (aff0 & 0xF);
    let rs: u64 = aff0 >> 4;
    target_list
        | (aff1 << 16)
        | ((intid as u64 & 0xF) << 24)
        | (aff2 << 32)
        | (rs << 44)
        | (aff3 << 48)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_read32(addr: usize) -> u32 {
    azos_arch_api::mmio::read32(addr)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_write32(addr: usize, val: u32) {
    azos_arch_api::mmio::write32(addr, val);
}

/// Wait for any pending distributor register write to complete.
/// Reading GICD_CTLR.RWP clears once the in-flight write is
/// visible to all PEs.
#[cfg(target_arch = "aarch64")]
fn gicd_wait_rwp() {
    unsafe {
        while mmio_read32(GICD_BASE + GICD_CTLR) & GICD_CTLR_RWP != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Initialise the distributor. Once, before any redistributor or CPU interface.
#[cfg(target_arch = "aarch64")]
pub fn init_distributor() {
    if super::bcm2836::active() {
        note_spi_limit_lines(super::bcm2836::INTID_LIMIT);
        return super::bcm2836::init_distributor();
    }
    if super::gicv2::active() {
        return super::gicv2::init_distributor();
    }
    unsafe {
        mmio_write32(GICD_BASE + GICD_CTLR, 0);
        gicd_wait_rwp();

        let typer = mmio_read32(GICD_BASE + GICD_TYPER);
        let it_lines = (typer & 0x1F) as usize;
        note_spi_limit(typer);

        for i in 1..=it_lines {
            let off = i * 4;
            mmio_write32(GICD_BASE + GICD_IGROUPR0 + off, 0xFFFF_FFFF);
            mmio_write32(GICD_BASE + GICD_ICENABLER0 + off, 0xFFFF_FFFF);
        }
        for i in 8..(8 + it_lines * 8) {
            mmio_write32(GICD_BASE + GICD_IPRIORITYR0 + i * 4, 0xA0A0_A0A0);
        }

        mmio_write32(
            GICD_BASE + GICD_CTLR,
            GICD_CTLR_ENABLE_GRP1_NS | GICD_CTLR_ARE_NS,
        );
        gicd_wait_rwp();
    }
}

/// Redistributor for hart index `cpu_id`: frame `cpu_id` at [`GICR_STRIDE`].
///
/// That is QEMU virt's flat `-smp N` layout (`Aff0 = i`, other affinity
/// fields 0). Silicon is not required to match it: [`find_redistributor`]
/// matches `GICR_TYPER` against an MPIDR, then [`init_redistributor_at`].
#[cfg(target_arch = "aarch64")]
pub fn init_redistributor(cpu_id: usize) {
    init_redistributor_at(GICR_BASE + cpu_id * GICR_STRIDE);
}

/// Wake and program the redistributor at `rd_base`. Without `GICR_WAKER`
/// the PE's SGI and PPI lines stay masked.
#[cfg(target_arch = "aarch64")]
pub fn init_redistributor_at(rd_base: usize) {
    let sgi_base = rd_base + GICR_SGI_OFFSET;

    unsafe {
        // QEMU virt may leave ChildrenAsleep stuck; an unbounded wait wedges boot.
        let mut waker = mmio_read32(rd_base + GICR_WAKER);
        waker &= !GICR_WAKER_PROCESSOR_SLEEP;
        mmio_write32(rd_base + GICR_WAKER, waker);
        let mut spins = 0u32;
        while mmio_read32(rd_base + GICR_WAKER) & GICR_WAKER_CHILDREN_ASLEEP != 0
            && spins < GICR_WAKE_MAX_SPINS
        {
            core::hint::spin_loop();
            spins += 1;
        }

        mmio_write32(sgi_base + GICR_IGROUPR0, 0xFFFF_FFFF);
        mmio_write32(sgi_base + GICR_ICENABLER0, 0xFFFF_FFFF);
        for i in 0..8 {
            mmio_write32(
                sgi_base + GICR_IPRIORITYR0 + i * 4,
                0xA0A0_A0A0,
            );
        }
        // Read only: LPIs are enabled later, not by this reset value.
        let _ = mmio_read32(rd_base + GICR_CTLR);
    }
}

/// CPU interface via `ICC_*`. After [`init_redistributor`] on this PE.
#[cfg(target_arch = "aarch64")]
pub fn init_cpu_interface() {
    if super::bcm2836::active() {
        return super::bcm2836::init_cpu_interface();
    }
    if super::gicv2::active() {
        return super::gicv2::init_cpu_interface();
    }
    unsafe {
        // SRE: GICv3 leaves the MMIO CPU interface (GICC_*) unmapped.
        let mut sre: u64;
        core::arch::asm!(
            "mrs {0}, ICC_SRE_EL1",
            out(reg) sre,
            options(nomem, nostack, preserves_flags),
        );
        sre |= 1;
        core::arch::asm!(
            "msr ICC_SRE_EL1, {0}",
            "isb",
            in(reg) sre,
            options(nomem, nostack, preserves_flags),
        );

        core::arch::asm!(
            "msr ICC_PMR_EL1, {0}",
            in(reg) 0xFFu64,
            options(nomem, nostack, preserves_flags),
        );

        // ICC_BPR1_EL1 = 0 — no preemption-priority grouping.
        core::arch::asm!(
            "msr ICC_BPR1_EL1, {0}",
            in(reg) 0u64,
            options(nomem, nostack, preserves_flags),
        );

        core::arch::asm!(
            "msr ICC_IGRPEN1_EL1, {0}",
            "isb",
            in(reg) 1u64,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Enable SPI `intid` (≥ 32). PPI and SGI use the redistributor.
#[cfg(target_arch = "aarch64")]
pub fn enable_spi(intid: u32) {
    debug_assert!(intid >= 32, "use enable_ppi for INTIDs below 32");
    if super::bcm2836::active() {
        return super::bcm2836::enable_spi(intid);
    }
    if super::gicv2::active() {
        return super::gicv2::enable_spi(intid);
    }
    let reg = (intid / 32) as usize * 4;
    let bit = 1u32 << (intid % 32);
    unsafe {
        mmio_write32(GICD_BASE + GICD_ISENABLER0 + reg, bit);
        gicd_wait_rwp();
    }
}

/// `GICD_ICFGR<n>`: 2 bits per INTID, 16 INTIDs per register (§12.9.9).
const GICD_ICFGR0: usize = 0x0C00;
/// `GICD_IROUTER<n>`: one 64-bit register per SPI, at `0x6000 + 8 * n`
/// (§12.9.22). Only meaningful with `GICD_CTLR.ARE_NS = 1`, which
/// [`init_distributor`] sets.
const GICD_IROUTER0: usize = 0x6000;

/// `GICD_IROUTER` value that targets exactly the PE whose `MPIDR_EL1` is
/// `mpidr`: Aff3 at [39:32], Aff2/Aff1/Aff0 at [23:0], `Interrupt_Routing_
/// Mode` (bit 31) clear — "this PE", not "any participating PE". The same
/// field layout as MPIDR itself, minus MPIDR's bits 24 (MT), 30 (U) and 31
/// (RES1), which are not affinity.
pub const fn irouter_for_mpidr(mpidr: u64) -> u64 {
    mpidr & 0xFF_00FF_FFFF
}

/// `GICD_ICFGR<intid / 16>` with INTID `intid`'s trigger field rewritten:
/// the upper bit of its 2-bit field is 1 for edge, 0 for level (§12.9.9);
/// the lower bit is RES0 for SPIs. Other INTIDs' fields are kept.
pub const fn icfgr_with_trigger(old: u32, intid: u32, edge: bool) -> u32 {
    let bit = 1u32 << (((intid % 16) * 2) + 1);
    if edge { old | bit } else { old & !bit }
}

/// Route SPI `intid` to the PE `mpidr` names and set its trigger, then
/// enable it. Must run after [`init_distributor`] (which leaves every SPI
/// disabled, Group 1 NS, priority 0xA0), and the caller must be ready to
/// take the interrupt: a level line whose device is already asserting
/// fires as soon as this returns and the PE unmasks IRQs.
///
/// `GICD_IROUTER`'s reset value is architecturally UNKNOWN; QEMU happens to
/// reset it to affinity 0.0.0.0, which is why never writing it would have
/// looked fine there.
///
/// A line routed here is the kernel's: [`user_spi_bind`] refuses it from then
/// on, so a `Cap<Irq>` naming the console line cannot mask it.
#[cfg(target_arch = "aarch64")]
pub fn route_spi(intid: u32, mpidr: u64, edge: bool) {
    debug_assert!((32..1020).contains(&intid), "route_spi takes an SPI INTID");
    spi_set(&KERNEL_SPI, intid);
    route_spi_raw(intid, mpidr, edge);
}

/// ICFGR/IROUTER write + enable, shared by the kernel's and ring 3's route.
/// `ICFGR` is a read-modify-write of a register sixteen INTIDs share; a bind
/// can run on any PE at any time, so the RMW is serialised by [`ROUTE_LOCK`],
/// held with IRQs masked (DAIF.I) so a holder is never preempted while a
/// same-hart task spins on it.
#[cfg(target_arch = "aarch64")]
fn route_spi_raw(intid: u32, mpidr: u64, edge: bool) {
    // The BCM2836 pair has no per-line target or trigger: the GPU's lines go
    // to one core together, every line is a level. Enabled where it is.
    if super::bcm2836::active() {
        return enable_spi(intid);
    }
    let v2 = super::gicv2::active();
    let cfg_reg = GICD_BASE + GICD_ICFGR0 + (intid / 16) as usize * 4;
    let daif: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, DAIF",
            "msr DAIFSet, #2",
            out(reg) daif,
            options(nostack, preserves_flags),
        );
    }
    while ROUTE_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    unsafe {
        if v2 {
            super::gicv2::program_route(intid, mpidr, edge);
        } else {
            let old = mmio_read32(cfg_reg);
            mmio_write32(cfg_reg, icfgr_with_trigger(old, intid, edge));
            mmio_write64(GICD_BASE + GICD_IROUTER0 + intid as usize * 8, irouter_for_mpidr(mpidr));
            gicd_wait_rwp();
        }
    }
    ROUTE_LOCK.store(false, Ordering::Release);
    unsafe {
        // Not `nomem`: a compiler barrier, so the release store above stays
        // inside the masked window.
        core::arch::asm!("msr DAIF, {0}", in(reg) daif, options(nostack, preserves_flags));
    }
    enable_spi(intid);
}

/// Give back an SPI the kernel routed for itself ([`route_spi`]): masked at
/// the distributor and no longer the kernel's, so ring 3 may be granted it.
#[cfg(target_arch = "aarch64")]
pub fn release_spi(intid: u32) {
    disable_spi(intid);
    spi_clear(&KERNEL_SPI, intid);
}

/// Disable (mask) SPI `intid` at the distributor and wait until the disable
/// has taken effect (`GICD_CTLR.RWP` covers `GICD_ICENABLER` writes, §12.9.4):
/// once this returns the line cannot be signalled to any PE again until
/// [`enable_spi`], whatever the device does.
#[cfg(target_arch = "aarch64")]
pub fn disable_spi(intid: u32) {
    if super::bcm2836::active() {
        return super::bcm2836::disable_spi(intid);
    }
    if super::gicv2::active() {
        return super::gicv2::disable_spi(intid);
    }
    let reg = (intid / 32) as usize * 4;
    let bit = 1u32 << (intid % 32);
    unsafe {
        mmio_write32(GICD_BASE + GICD_ICENABLER0 + reg, bit);
        gicd_wait_rwp();
    }
}

// Mask-until-ACK: `handle_irq` masks (`GICD_ICENABLER`), EOIs, then wakes;
// `DEVICE_IRQ_ACK` unmasks (`GICD_ISENABLER`). Two bitmaps, kernel-routed
// and ring-3-bound. Atomics: `handle_irq` reads `USER_SPI` on every SPI.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Lines the kernel routed for itself ([`route_spi`]).
static KERNEL_SPI: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// Lines a ring-3 driver bound ([`user_spi_bind`]). Cleared when the line's
/// last binding goes at task exit ([`user_spi_release`], through
/// `irq_bind`'s release hook), which masks the line first.
static USER_SPI: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// SPIs whose trigger the device tree gives ([`note_dtb_trigger`]), and of
/// those, the edge-triggered ones. Written once at boot, before any bind.
static DTB_DESCRIBED: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
static DTB_EDGE: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// Serialises the `GICD_ICFGR` read-modify-write in `route_spi_raw`.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
static ROUTE_LOCK: AtomicBool = AtomicBool::new(false);

/// Whether `intid` is a line ring 3 may bind at all: an SPI (32..=1019).
/// SGIs/PPIs are per-PE (the kernel's IPI and timer), 1020..1023 are special
/// INTIDs, and LPIs are ITS-routed with no distributor enable bit.
pub const fn user_spi_in_range(intid: u32) -> bool {
    intid >= 32 && intid < 1020
}

fn spi_set(map: &[AtomicU32; 32], intid: u32) {
    if let Some(w) = map.get((intid / 32) as usize) {
        w.fetch_or(1 << (intid % 32), Ordering::AcqRel);
    }
}

fn spi_clear(map: &[AtomicU32; 32], intid: u32) {
    if let Some(w) = map.get((intid / 32) as usize) {
        w.fetch_and(!(1 << (intid % 32)), Ordering::AcqRel);
    }
}

fn spi_test(map: &[AtomicU32; 32], intid: u32) -> bool {
    match map.get((intid / 32) as usize) {
        Some(w) => w.load(Ordering::Acquire) & (1 << (intid % 32)) != 0,
        None => false,
    }
}

/// Record the trigger the device tree gives SPI `intid` (boot, from
/// `azos_dtb::dtb_irq_triggers`): [`user_spi_bind`] programs it.
pub fn note_dtb_trigger(intid: u32, edge: bool) {
    if !user_spi_in_range(intid) {
        return;
    }
    spi_set(&DTB_DESCRIBED, intid);
    if edge {
        spi_set(&DTB_EDGE, intid);
    } else {
        spi_clear(&DTB_EDGE, intid);
    }
}

/// The trigger the device tree gave `intid`: `Some(true)` edge, `Some(false)`
/// level, `None` when it described no such SPI.
pub fn dtb_trigger(intid: u32) -> Option<bool> {
    if spi_test(&DTB_DESCRIBED, intid) {
        Some(spi_test(&DTB_EDGE, intid))
    } else {
        None
    }
}

/// One past the largest INTID the distributor implements:
/// `32 * (GICD_TYPER.ITLinesNumber + 1)`, capped at 1020 ([`note_spi_limit`],
/// from `init_distributor`). 1020 until then. An SPI at or past it has
/// RAZ/WI enable, route and configuration registers: a bind of it would
/// answer 0 with a line nothing can deliver.
static SPI_LIMIT: AtomicU32 = AtomicU32::new(1020);

/// Record [`SPI_LIMIT`] from a `GICD_TYPER` value.
pub fn note_spi_limit(typer: u32) {
    note_spi_limit_lines(32 * ((typer & 0x1F) + 1));
}

/// [`note_spi_limit`] for a controller that says its line count another way
/// (the BCM2836 pair: [`super::bcm2836::INTID_LIMIT`]).
pub fn note_spi_limit_lines(lines: u32) {
    SPI_LIMIT.store(lines.min(1020), Ordering::Relaxed);
}

/// Whether the distributor implements SPI `intid` ([`SPI_LIMIT`]).
pub fn user_spi_implemented(intid: u32) -> bool {
    user_spi_in_range(intid) && intid < SPI_LIMIT.load(Ordering::Relaxed)
}

/// Whether ring 3 may take `intid`: an SPI the kernel did not route itself.
pub fn user_spi_bindable(intid: u32) -> bool {
    user_spi_in_range(intid) && !spi_test(&KERNEL_SPI, intid)
}

/// Whether a ring-3 driver bound `intid` (the `handle_irq` test).
#[inline]
pub fn user_spi_owned(intid: u32) -> bool {
    user_spi_in_range(intid) && spi_test(&USER_SPI, intid)
}

/// Record `intid` as ring-3 owned without touching the GIC. Host tests only
/// reach the bitmap through this; the kernel goes through [`user_spi_bind`].
pub fn user_spi_mark(intid: u32) -> bool {
    if !user_spi_bindable(intid) {
        return false;
    }
    spi_set(&USER_SPI, intid);
    true
}

/// Forget ring-3 ownership of `intid` without touching the GIC. Host tests
/// only reach the bitmap through this; the kernel goes through
/// [`user_spi_release`]. `false` when the line was not ring-3 owned.
pub fn user_spi_unmark(intid: u32) -> bool {
    if !user_spi_owned(intid) {
        return false;
    }
    spi_clear(&USER_SPI, intid);
    true
}

/// Hand `intid` back from ring 3 when its last binding went (task exit,
/// `irq_bind::irq_unbind_all` → the release hook): mask it at the
/// distributor, then forget the ownership. Mask first: `handle_irq` on
/// another PE that still sees the line owned masks it again (harmless); one
/// that already sees it unowned finds it masked, so it cannot be taken again
/// unmasked with nobody left to ACK. A line not ring-3 owned is left alone.
#[cfg(target_arch = "aarch64")]
pub fn user_spi_release(intid: u32) {
    if !user_spi_owned(intid) {
        return;
    }
    disable_spi(intid);
    let _ = user_spi_unmark(intid);
}

/// Take `intid` for ring 3: mark it owned, route it to the PE `mpidr` names
/// with the trigger the device tree gave it ([`dtb_trigger`]; level when the
/// tree does not describe the line), and enable it. `false` (nothing written) for a line outside
/// the SPI range, one the kernel routed for itself, or one past the SPIs the
/// distributor implements ([`user_spi_implemented`]; the syscall then answers
/// `NoDevice` and drops its binding). Enables on every call:
/// a bind is "ready to receive", so a line left masked by a driver that died
/// before its ACK is live again for the next one.
///
/// Mask-until-ACK is sound for both triggers: a masked (disabled) SPI still
/// latches its pending state at the distributor, so an edge that arrives
/// while ring 3 has not ACKed is forwarded by the ACK's enable, not lost.
/// QEMU `virt`'s PL031 (`<0 2 4>`) is level; its virtio-mmio SPIs are edge.
#[cfg(target_arch = "aarch64")]
pub fn user_spi_bind(intid: u32, mpidr: u64) -> bool {
    if !user_spi_implemented(intid) || !user_spi_mark(intid) {
        return false;
    }
    route_spi_raw(intid, mpidr, dtb_trigger(intid).unwrap_or(false));
    true
}

/// Read back what [`route_spi`] wrote, for the boot line that proves it:
/// `(GICD_IROUTER<intid>, edge, enabled)`.
#[cfg(target_arch = "aarch64")]
pub fn spi_state(intid: u32) -> (u64, bool, bool) {
    if super::bcm2836::active() {
        return super::bcm2836::spi_state(intid);
    }
    if super::gicv2::active() {
        return super::gicv2::spi_state(intid);
    }
    unsafe {
        let router = azos_arch_api::mmio::read64(GICD_BASE + GICD_IROUTER0 + intid as usize * 8);
        let cfg = mmio_read32(GICD_BASE + GICD_ICFGR0 + (intid / 16) as usize * 4);
        let en = mmio_read32(GICD_BASE + GICD_ISENABLER0 + (intid / 32) as usize * 4);
        (router, cfg & (1 << (((intid % 16) * 2) + 1)) != 0, en & (1 << (intid % 32)) != 0)
    }
}

/// The EL1 VIRTUAL timer's PPI (`CNTV_*`) — the kernel's tick and one-shot
/// deadline line, on every core (GICv3 PPI 11, INTID 27; Linux's
/// `ARCH_TIMER_VIRT_PPI`). The kernel programs `CNTV_CVAL_EL0`/`CNTV_CTL_EL0`
/// and reads `CNTVCT_EL0`, never the physical timer, so this and nothing else
/// is the line to enable and to dispatch on.
pub const PPI_VIRT_TIMER: u32 = 27;

/// The EL1 PHYSICAL timer's PPI (INTID 30). No longer the kernel's tick; kept
/// as a name so the one-clock canary (`a64clk-ppi-canary`: enable this line
/// while `CNTV_*` is programmed) and the docs have something to point at.
pub const PPI_EL1_PHYS_TIMER: u32 = 30;

/// Enable a per-PE SGI (intid 0..15) or PPI (intid 16..31)
/// on `cpu_id`'s redistributor. Same index-assumption caveat as
/// [`init_redistributor`]; see [`enable_ppi_at`] for the address-based
/// form the affinity-walk SMP path uses.
#[cfg(target_arch = "aarch64")]
pub fn enable_ppi(cpu_id: usize, intid: u32) {
    if super::bcm2836::active() {
        return super::bcm2836::enable_ppi(intid);
    }
    if super::gicv2::active() {
        return super::gicv2::enable_ppi(intid);
    }
    enable_ppi_at(GICR_BASE + cpu_id * GICR_STRIDE, intid);
}

/// Enable a per-PE SGI (intid 0..15) or PPI (intid 16..31) on the
/// redistributor frame whose `RD_base` is `rd_base`.
#[cfg(target_arch = "aarch64")]
pub fn enable_ppi_at(rd_base: usize, intid: u32) {
    debug_assert!(intid < 32, "use enable_spi for INTIDs >= 32");
    // A GICv2 has no redistributor: `rd_base` (0 from `smp::secondary_init`)
    // is not read, the register is the calling CPU's own banked copy.
    if super::bcm2836::active() {
        return super::bcm2836::enable_ppi(intid);
    }
    if super::gicv2::active() {
        return super::gicv2::enable_ppi(intid);
    }
    let sgi_base = rd_base + GICR_SGI_OFFSET;
    let bit = 1u32 << intid;
    unsafe {
        mmio_write32(sgi_base + GICR_ISENABLER0, bit);
    }
}

/// Disable a per-PE SGI or PPI on the redistributor frame whose `RD_base` is
/// `rd_base`, and wait for the write to take effect (`GICR_CTLR.RWP`): when
/// this returns the line cannot reach the CPU interface. The hypervisor entry
/// uses it for the virtual timer's PPI while the guest's timer interrupt is
/// listed for the guest instead (`ext/hv/inject.rs`).
#[cfg(target_arch = "aarch64")]
pub fn disable_ppi_at(rd_base: usize, intid: u32) {
    debug_assert!(intid < 32, "use disable_spi for INTIDs >= 32");
    if super::bcm2836::active() {
        return super::bcm2836::disable_ppi(intid);
    }
    let sgi_base = rd_base + GICR_SGI_OFFSET;
    unsafe {
        mmio_write32(sgi_base + GICR_ICENABLER0, 1u32 << intid);
        let mut spins = 0;
        while mmio_read32(rd_base + GICR_CTLR) & GICR_CTLR_RWP != 0 && spins < GICR_WAKE_MAX_SPINS {
            core::hint::spin_loop();
            spins += 1;
        }
    }
}

// Redistributor-frame discovery + SGI send — the SMP building blocks.

/// Safety bound on [`find_redistributor`]'s walk: one frame per CPU this
/// build can run (Kconfig `NR_CPUS`). Finite because an unbounded walk that
/// never sees `TYPER.Last` (firmware bug, or a caller that under-mapped the
/// MMIO window) would otherwise read off the end of whatever IS mapped.
pub const GICR_WALK_MAX_FRAMES: usize = azos_limits::NR_CPUS;

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_read64(addr: usize) -> u64 {
    azos_arch_api::mmio::read64(addr)
}

/// Walk redistributor frames from `GICR_BASE`, reading each one's own
/// `GICR_TYPER` (never assuming a uniform stride or index == core id —
/// see [`typer_affinity_key`]/[`typer_frame_stride`]'s docs), and return
/// the `RD_base` of the frame whose affinity matches `target_affinity`
/// (pack with [`crate::cpu::affinity_key`] /
/// [`crate::cpu::mpidr_affinity_key`]).
///
/// `max_frames` bounds the walk to however many frames the caller has
/// actually MMIO-mapped — capped further by [`GICR_WALK_MAX_FRAMES`].
/// Stops early at the frame with `TYPER.Last` set. Returns `None` if the
/// walk exhausts its bound or reaches `Last` without a match.
#[cfg(target_arch = "aarch64")]
pub fn find_redistributor(target_affinity: u32, max_frames: usize) -> Option<usize> {
    let mut rd_base = GICR_BASE;
    for _ in 0..max_frames.min(GICR_WALK_MAX_FRAMES) {
        let typer = unsafe { mmio_read64(rd_base + GICR_TYPER) };
        if typer_affinity_key(typer) == target_affinity {
            return Some(rd_base);
        }
        if typer_is_last(typer) {
            break;
        }
        rd_base += typer_frame_stride(typer);
    }
    None
}

/// Send SGI `intid` (0..=15) to the PE identified by `target_affinity`
/// (pack with [`crate::cpu::affinity_key`] / [`sgi1r_encode`]'s own
/// caller contract). The receiving PE picks it up via [`iar1`] and must
/// [`eoir1`] it — same acknowledge/EOI path as any other Group-1
/// interrupt; SGIs need no separate receive primitive.
///
/// `dsb ishst` orders any store this PE made before the send (e.g.
/// writing a payload the target will read once woken) ahead of the SGI
/// itself being observable — without it, nothing stops the interrupt
/// from being delivered before the store the handler depends on has left
/// this PE's write buffer, which racing on `send_sgi` used for anything
/// beyond a bare wakeup would hit.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn send_sgi(target_affinity: u32, intid: u8) {
    if super::bcm2836::active() {
        return super::bcm2836::send_sgi(target_affinity, intid);
    }
    if super::gicv2::active() {
        return super::gicv2::send_sgi(target_affinity, intid);
    }
    let val = sgi1r_encode(target_affinity, intid);
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "msr ICC_SGI1R_EL1, {0}",
            "isb",
            in(reg) val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Acknowledge the highest-priority pending Group 1 interrupt
/// and return its INTID. The companion `eoir1` MUST be called
/// after handling.
#[cfg(target_arch = "aarch64")]
pub fn iar1() -> u32 {
    if super::bcm2836::active() {
        return super::bcm2836::iar();
    }
    if super::gicv2::active() {
        return super::gicv2::iar();
    }
    let id: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, ICC_IAR1_EL1",
            out(reg) id,
            options(nomem, nostack, preserves_flags),
        );
    }
    id as u32
}

/// Signal end-of-interrupt for `intid` returned by `iar1`.
#[cfg(target_arch = "aarch64")]
pub fn eoir1(intid: u32) {
    if super::bcm2836::active() {
        return super::bcm2836::eoir(intid);
    }
    if super::gicv2::active() {
        return super::gicv2::eoir(intid);
    }
    unsafe {
        core::arch::asm!(
            "msr ICC_EOIR1_EL1, {0}",
            in(reg) intid as u64,
            options(nomem, nostack, preserves_flags),
        );
    }
}

// LPIs (Locality-specific Peripheral Interrupts) — the redistributor half
// of ITS-routed MSI/MSI-X delivery ([`crate::irq::its`]
// carries the ITS-side half: command queue, device/ITT tables). An LPI is
// never a Group-0/1 SPI/PPI/SGI: it has no GICD_* or GICR_I{S,C}ENABLER0
// bit, no priority register in the fixed 0..1019 range — its only enable
// gate is the config-table byte [`propbaser_value`] points at, and its
// only mask is `GICR_CTLR.EnableLPIs` below. `iar1`/`eoir1` are unchanged:
// an LPI's INTID (>= [`LPI_INTID_BASE`]) comes back from `ICC_IAR1_EL1`
// exactly like any other Group 1 interrupt, and `ICC_EOIR1_EL1` still
// ends it — this section only adds what makes that INTID arrive at all.
//
// # Memory attributes for the LPI tables — Normal WB Inner-Shareable, not
// Device
//
// GICR_PROPBASER/PENDBASER's own cacheability/shareability fields tell the
// redistributor HOW to access the table; they say nothing about how the
// CPU wrote it, so the two must agree or one side sees stale data. This
// driver picks Normal, Write-Back, Inner-Shareable (`GIC_BASER_CACHE_
// RaWaWb` = 7, `GIC_BASER_InnerShareable` = 1 in the ARM GIC architecture
// spec's own naming) for three reasons: (1) it is what QEMU's ITS/GICv3
// emulation actually assumes — it accesses guest RAM through the same
// coherent path as the vCPU, so a Device-memory or non-cacheable table
// would only add overhead, not correctness; (2) the kernel's own identity
// map already puts every RAM page at `MAIR_IDX_NORMAL` with `SH[1:0] =
// 0b11` (Inner Shareable — see `mmu/mod.rs`'s own comment on that constant),
// so a LPI table backed by an ordinary `static` needs NO special mapping,
// just a barrier; (3) `send_sgi` already establishes the precedent in
// this same file: `dsb ishst` before the doorbell, not a cache clean —
// Inner-Shareable Normal memory is coherent within the ordering domain a
// `dsb ish*` closes, so the CPU-write-then-ITS-read handoff needs only
// that barrier, never `dc civac`/`dc cvac`. A real board whose ITS is
// NOT in the same inner-shareable domain as the CPUs (rare — GICv3 ITS is
// specified to be a coherent observer) would need Device-nGnRE tables
// and explicit cache maintenance instead; nothing here detects that case.
//
// # Why `id_bits` is fixed at 13, not computed from the LPI count in use
//
// `GICR_PROPBASER.IDbits` sizes the WHOLE table (`2^(id_bits+1)` one-byte
// entries covering INTID 0..2^(id_bits+1)-1), not just the LPIs this
// driver programs — and LPIs start at INTID 8192, so `id_bits` must be at
// least 13 (`2^14 = 16384` entries) just to have ONE valid LPI slot ---
// picking anything smaller is not a valid size to shrink, it is a
// mis-sized table an ITS would refuse or read out of bounds. 13 is
// therefore both the minimum and this driver's choice — using it is not
// "assuming few LPIs", it is "as small as the architecture allows".

/// GICR_TYPER.PLPIS (bit 0) — this redistributor frame implements
/// physical LPIs at all. A frame without it has no GICR_PROPBASER/
/// PENDBASER worth writing — callers must check this before
/// [`enable_lpis_at`].
pub const fn typer_supports_plpis(typer: u64) -> bool {
    typer & 1 != 0
}

/// GICR_TYPER's "Processor Number" field, bits `[23:8]` — NOT the
/// affinity field [`typer_affinity_key`] decodes at `[63:32]`. This is
/// what an ITS with `GITS_TYPER.PTA == 0` (`its::typer_pta`) wants as a
/// collection's target: [`crate::irq::its::cmd_mapc`]'s `target` argument is
/// this value shifted left by 16 (the position `its_encode_target`'s
/// `>> 16` / `[51:16]` field puts it at) — [`crate::irq::its::collection_target_cpu_number`]
/// does that shift so no caller hand-rolls it twice.
pub const fn typer_cpu_number(typer: u64) -> u16 {
    ((typer >> 8) & 0xffff) as u16
}

/// Enable LPIs on the redistributor frame at `rd_base`: program
/// PROPBASER/PENDBASER, wait RWP, then set `GICR_CTLR.EnableLPIs`.
///
/// **Order matters and is architecturally mandated**: PROPBASER/PENDBASER
/// must be written WHILE `EnableLPIs == 0` (a redistributor is permitted
/// to ignore the write otherwise) — this function sets them first,
/// unconditionally, rather than trusting a caller to have left LPIs
/// disabled. `prop_table_pa`/`pend_table_pa` must already be zeroed (this
/// function does not zero them — the caller's `static` init does) and
/// satisfy PROPBASER's 4 KiB / PENDBASER's 64 KiB alignment respectively
/// (see the two `*_value` functions' docs); an unaligned pointer is
/// silently truncated by the register's own address-field mask, not
/// rejected — a caller passing one gets a wrong table, not a fault.
#[cfg(target_arch = "aarch64")]
pub fn enable_lpis_at(rd_base: usize, prop_table_pa: u64, pend_table_pa: u64) {
    unsafe {
        mmio_write64(rd_base + GICR_PROPBASER_OFF, propbaser_value(prop_table_pa, LPI_ID_BITS));
        mmio_write64(rd_base + GICR_PENDBASER_OFF, pendbaser_value(pend_table_pa, true));

        let mut spins = 0u32;
        while mmio_read32(rd_base + GICR_CTLR) & GICR_CTLR_RWP != 0 && spins < GICR_WAKE_MAX_SPINS {
            core::hint::spin_loop();
            spins += 1;
        }

        let ctlr = mmio_read32(rd_base + GICR_CTLR);
        mmio_write32(rd_base + GICR_CTLR, ctlr | GICR_CTLR_ENABLE_LPIS);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_write64(addr: usize, val: u64) {
    azos_arch_api::mmio::write64(addr, val);
}
