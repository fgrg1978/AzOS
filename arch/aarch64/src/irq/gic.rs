// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `GICD_BASE` / `GICR_BASE` are the QEMU virt constants. This module does not read them from the device tree.

#[path = "gic_fmt.rs"]
mod fmt;
pub use fmt::*;

pub const GICD_BASE: usize = 0x0800_0000;

/// Each PE occupies a 128 KiB stride from here on QEMU virt. Silicon is not required to.
pub const GICR_BASE: usize = 0x080A_0000;

/// RD_base (64 KiB) + SGI_base (64 KiB). A VLPI frame is twice this. See [`typer_frame_stride`].
pub const GICR_STRIDE: usize = 0x2_0000;

/// QEMU virt may leave `ChildrenAsleep` stuck. An unbounded wait wedges boot.
pub const GICR_WAKE_MAX_SPINS: u32 = 1_000_000;

const GICD_CTLR:       usize = 0x0000;
const GICD_TYPER:      usize = 0x0004;
const GICD_IGROUPR0:   usize = 0x0080;
const GICD_ISENABLER0: usize = 0x0100;
const GICD_ICENABLER0: usize = 0x0180;
const GICD_IPRIORITYR0:usize = 0x0400;

const GICD_CTLR_ENABLE_GRP1_NS: u32 = 1 << 1;
/// Affinity routing. The `ICC_*` registers stay unusable until this is set.
const GICD_CTLR_ARE_NS: u32 = 1 << 4;
const GICD_CTLR_RWP: u32 = 1 << 31;

const GICR_CTLR:  usize = 0x0000;
const GICR_WAKER: usize = 0x0014;

const GICR_WAKER_PROCESSOR_SLEEP:  u32 = 1 << 1;
const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;

const GICR_SGI_OFFSET:        usize = 0x1_0000;
const GICR_IGROUPR0:          usize = 0x0080;
const GICR_ISENABLER0:        usize = 0x0100;
const GICR_ICENABLER0:        usize = 0x0180;
const GICR_IPRIORITYR0:       usize = 0x0400;

const GICR_TYPER: usize = 0x0008;
/// Last redistributor. Stop the walk here even if the frame cap has room left.
const GICR_TYPER_LAST: u64 = 1 << 4;
/// VLPI frame: 4×64 KiB, twice [`GICR_STRIDE`]. Read it on every frame.
const GICR_TYPER_VLPIS: u64 = 1 << 1;

// Host macOS is aarch64 at EL0, where an EL1 `mrs` is illegal, so these stay const.

/// Aff0 `[39:32]`, Aff1 `[47:40]`, Aff2 `[55:48]`, Aff3 `[63:56]`.
/// Packed in that order, so the key is `typer >> 32`, matching [`crate::cpu::affinity_key`].
pub const fn typer_affinity_key(typer: u64) -> u32 {
    (((typer >> 32) & 0xFF) as u32)
        | ((((typer >> 40) & 0xFF) as u32) << 8)
        | ((((typer >> 48) & 0xFF) as u32) << 16)
        | ((((typer >> 56) & 0xFF) as u32) << 24)
}

pub const fn typer_is_last(typer: u64) -> bool {
    typer & GICR_TYPER_LAST != 0
}

pub const fn typer_frame_stride(typer: u64) -> usize {
    if typer & GICR_TYPER_VLPIS != 0 {
        GICR_STRIDE * 2
    } else {
        GICR_STRIDE
    }
}

/// `[47:44]` is RS (`Aff0 == RS*16 + N`).
/// [`crate::cpu::Mpidr::sgi_to_self_aff0`] leaves RS at 0, so an Aff0 of 16 or more misses.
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

/// `GICD_CTLR.RWP` stays set until the write is visible to every PE.
#[cfg(target_arch = "aarch64")]
fn gicd_wait_rwp() {
    unsafe {
        while mmio_read32(GICD_BASE + GICD_CTLR) & GICD_CTLR_RWP != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Once, before any redistributor or CPU interface.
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

/// QEMU virt numbers redistributors by `Aff0`. Other machines need [`find_redistributor`].
#[cfg(target_arch = "aarch64")]
pub fn init_redistributor(cpu_id: usize) {
    init_redistributor_at(GICR_BASE + cpu_id * GICR_STRIDE);
}

/// Without `GICR_WAKER` the PE's SGI and PPI lines stay masked.
#[cfg(target_arch = "aarch64")]
pub fn init_redistributor_at(rd_base: usize) {
    let sgi_base = rd_base + GICR_SGI_OFFSET;

    unsafe {
        // QEMU virt can leave ChildrenAsleep stuck, so the wait is capped.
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

        let _ = mmio_read32(rd_base + GICR_CTLR);
    }
}

/// After [`init_redistributor`] on this PE.
#[cfg(target_arch = "aarch64")]
pub fn init_cpu_interface() {
    if super::bcm2836::active() {
        return super::bcm2836::init_cpu_interface();
    }
    if super::gicv2::active() {
        return super::gicv2::init_cpu_interface();
    }
    unsafe {
        // GICv3 leaves the MMIO CPU interface unmapped. SRE turns on the system-register one.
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

        // Binary point 0: every implemented priority bit stays in the preemption group.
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

/// 2 bits per INTID, 16 INTIDs per register (§12.9.9).
const GICD_ICFGR0: usize = 0x0C00;
/// One 64-bit register per SPI at `0x6000 + 8 * n` (§12.9.22). Needs `ARE_NS`.
const GICD_IROUTER0: usize = 0x6000;

/// Aff3 at [39:32], Aff2/Aff1/Aff0 at [23:0], bit 31 clear. Drops MPIDR bits 24 (MT), 30 (U) and 31 (RES1).
pub const fn irouter_for_mpidr(mpidr: u64) -> u64 {
    mpidr & 0xFF_00FF_FFFF
}

/// Upper bit of the 2-bit field is edge (§12.9.9). The lower bit is RES0 for SPIs.
pub const fn icfgr_with_trigger(old: u32, intid: u32, edge: bool) -> u32 {
    let bit = 1u32 << (((intid % 16) * 2) + 1);
    if edge { old | bit } else { old & !bit }
}

/// After [`init_distributor`]. Reset `IROUTER` is UNKNOWN, so the route is written here.
/// A level line already asserted fires as soon as IRQs unmask. The kernel owns the line from here.
#[cfg(target_arch = "aarch64")]
pub fn route_spi(intid: u32, mpidr: u64, edge: bool) {
    debug_assert!((32..1020).contains(&intid), "route_spi takes an SPI INTID");
    spi_set(&KERNEL_SPI, intid);
    route_spi_raw(intid, mpidr, edge);
}

/// `ICFGR` covers 16 INTIDs, so this takes [`ROUTE_LOCK`].
/// Taken with DAIF.I set, so a same-hart task cannot preempt the holder and then spin on the lock.
#[cfg(target_arch = "aarch64")]
fn route_spi_raw(intid: u32, mpidr: u64, edge: bool) {
    // BCM2836 has no per-line target and no trigger bit. GPU lines share one
    // core, and every line is level, so enabling is the whole route.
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
        // No `nomem`: the release store stays inside the masked window.
        core::arch::asm!("msr DAIF, {0}", in(reg) daif, options(nostack, preserves_flags));
    }
    enable_spi(intid);
}

#[cfg(target_arch = "aarch64")]
pub fn release_spi(intid: u32) {
    disable_spi(intid);
    spi_clear(&KERNEL_SPI, intid);
}

/// `GICD_CTLR.RWP` covers the `ICENABLER` write (§12.9.4).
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

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static KERNEL_SPI: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// Cleared at task exit by [`user_spi_release`], which masks first.
static USER_SPI: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// Written once at boot, before any bind.
static DTB_DESCRIBED: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
static DTB_EDGE: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code, reason = "only the aarch64 build routes interrupts through the lock"))]
static ROUTE_LOCK: AtomicBool = AtomicBool::new(false);

/// 1020..1023 are special INTIDs. LPIs have no distributor enable bit.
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

pub fn dtb_trigger(intid: u32) -> Option<bool> {
    if spi_test(&DTB_DESCRIBED, intid) {
        Some(spi_test(&DTB_EDGE, intid))
    } else {
        None
    }
}

/// At or past this, enable, route and config are RAZ/WI. A bind answers 0 for a line nothing delivers.
static SPI_LIMIT: AtomicU32 = AtomicU32::new(1020);

pub fn note_spi_limit(typer: u32) {
    note_spi_limit_lines(32 * ((typer & 0x1F) + 1));
}

pub fn note_spi_limit_lines(lines: u32) {
    SPI_LIMIT.store(lines.min(1020), Ordering::Relaxed);
}

pub fn user_spi_implemented(intid: u32) -> bool {
    user_spi_in_range(intid) && intid < SPI_LIMIT.load(Ordering::Relaxed)
}

pub fn user_spi_bindable(intid: u32) -> bool {
    user_spi_in_range(intid) && !spi_test(&KERNEL_SPI, intid)
}

#[inline]
pub fn user_spi_owned(intid: u32) -> bool {
    user_spi_in_range(intid) && spi_test(&USER_SPI, intid)
}

pub fn user_spi_mark(intid: u32) -> bool {
    if !user_spi_bindable(intid) {
        return false;
    }
    spi_set(&USER_SPI, intid);
    true
}

pub fn user_spi_unmark(intid: u32) -> bool {
    if !user_spi_owned(intid) {
        return false;
    }
    spi_clear(&USER_SPI, intid);
    true
}

/// Mask first. A PE that already sees the line unowned must not take it unmasked.
#[cfg(target_arch = "aarch64")]
pub fn user_spi_release(intid: u32) {
    if !user_spi_owned(intid) {
        return;
    }
    disable_spi(intid);
    let _ = user_spi_unmark(intid);
}

/// Enables on every call. A driver that died before ACK left the line masked.
/// A disabled SPI keeps its pending bit, so the later enable still sees the edge.
#[cfg(target_arch = "aarch64")]
pub fn user_spi_bind(intid: u32, mpidr: u64) -> bool {
    if !user_spi_implemented(intid) || !user_spi_mark(intid) {
        return false;
    }
    route_spi_raw(intid, mpidr, dtb_trigger(intid).unwrap_or(false));
    true
}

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

/// The kernel programs `CNTV_*` and reads `CNTVCT_EL0`, so this is the tick line.
pub const PPI_VIRT_TIMER: u32 = 27;

/// Name for the one-clock canary (`a64clk-ppi-canary`: enable this line while `CNTV_*` is programmed).
pub const PPI_EL1_PHYS_TIMER: u32 = 30;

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

#[cfg(target_arch = "aarch64")]
pub fn enable_ppi_at(rd_base: usize, intid: u32) {
    debug_assert!(intid < 32, "use enable_spi for INTIDs >= 32");
    // GICv2 has no redistributor. `rd_base` (0 from `smp::secondary_init`)
    // is ignored; the enable hits this CPU's banked register.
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

/// Waits out `GICR_CTLR.RWP`, so the line cannot reach the CPU interface after this returns.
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

/// Caps the walk. Without `TYPER.Last`, an unbounded walk reads off the mapped window.
pub const GICR_WALK_MAX_FRAMES: usize = azos_limits::NR_CPUS;

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn mmio_read64(addr: usize) -> u64 {
    azos_arch_api::mmio::read64(addr)
}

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

/// `dsb ishst` publishes this PE's stores before the SGI is observable.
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

/// The caller has to pass this INTID to `eoir1`.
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

// LPI tables are Normal write-back, inner shareable (`RaWaWb` 7, inner shareable 1). A `dsb ish*` publishes them.
// `IDbits` 13 is the minimum. LPIs start at INTID 8192.

/// Physical LPIs. PROPBASER and PENDBASER are useful only when this is set.
pub const fn typer_supports_plpis(typer: u64) -> bool {
    typer & 1 != 0
}

/// Processor number, bits `[23:8]`. Affinity is the other field, at `[63:32]`.
/// An ITS with `PTA == 0` uses this value shifted left 16.
pub const fn typer_cpu_number(typer: u64) -> u16 {
    ((typer >> 8) & 0xffff) as u16
}

/// Write PROPBASER and PENDBASER while `EnableLPIs` is still 0. Once that bit is set, the redistributor may ignore them.
/// An unaligned physical address is truncated and the write still succeeds. The caller zeroes both tables.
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
