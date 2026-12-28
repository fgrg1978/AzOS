// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GICv2 (GIC-400). Distributor plus a banked CPU interface. GIC Architecture Specification v2.0 §4–§5.
//!
//! An SPI's target is a CPU-interface byte in `GICD_ITARGETSR`, not an MPIDR. [`eoir`] must write an SGI's sender back.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[cfg(target_arch = "aarch64")]
use azos_arch_api::qos::{Mapped, Regs};

const GICD_CTLR: usize = 0x000;
const GICD_TYPER: usize = 0x004;
const GICD_ISENABLER0: usize = 0x100;
const GICD_ICENABLER0: usize = 0x180;
const GICD_IPRIORITYR0: usize = 0x400;
/// One byte per INTID. INTIDs 0..31 are banked and read back this CPU's interface bit.
const GICD_ITARGETSR0: usize = 0x800;
const GICD_ICFGR0: usize = 0xC00;
const GICD_SGIR: usize = 0xF00;
/// `GICD_ICPIDR2`. Architecture revision is bits `[7:4]`. 0xFFE8 is the GICv3 offset, past a GICv2 window.
pub const GICD_PIDR2: usize = 0xFE8;

const GICC_CTLR: usize = 0x00;
const GICC_PMR: usize = 0x04;
const GICC_IAR: usize = 0x0C;
const GICC_EOIR: usize = 0x10;

/// Priorities below this are signalled. `0xF0` leaves the lowest few out; the distributor default is `0xA0`.
const GICC_PMR_ALL: u32 = 0xF0;
const DEFAULT_PRIORITY_WORD: u32 = u32::from_ne_bytes([super::gic::LINE_PRIORITY; 4]);

/// Eight CPU interfaces, one target-mask bit each.
pub const MAX_INTERFACES: usize = 8;

/// `GICD_SGIR`: mask at `[23:16]`, INTID at `[3:0]`, `TargetListFilter` 0, `NSATT` 0.
pub const fn sgir_encode(target_mask: u8, intid: u8) -> u32 {
    ((target_mask as u32) << 16) | (intid as u32 & 0xF)
}

/// INTID only. The sending CPU interface sits above these bits.
pub const fn iar_intid(iar: u32) -> u32 {
    iar & 0x3FF
}

/// Sending CPU interface of an SGI, `GICC_IAR` `[12:10]`.
pub const fn iar_source(iar: u32) -> u8 {
    ((iar >> 10) & 0x7) as u8
}

/// `GICC_EOIR`. An SGI puts the sender back in `[12:10]`: two senders are two interrupts.
pub const fn eoir_encode(intid: u32, source: u8) -> u32 {
    if intid < 16 { intid | ((source as u32 & 0x7) << 10) } else { intid }
}

/// `GICD_PIDR2` `[7:4]`: 2, 3 or 4.
pub const fn pidr2_arch_rev(pidr2: u32) -> u32 {
    (pidr2 >> 4) & 0xF
}

/// `GICD_PIDR2` of a GICv3 distributor.
pub const GICD_PIDR2_V3: usize = 0xFFE8;

/// The distributor's revision is one the driver of the controller the device tree named can drive: 2 under the GICv2
/// driver, 3 or 4 (a GICv4 is a GICv3 to it) under the GICv3 one.
pub const fn revision_fits(named: u32, rev: u32) -> bool {
    match named {
        2 => rev == 2,
        3 => rev == 3 || rev == 4,
        _ => false,
    }
}

pub const fn itargetsr_offset(intid: u32) -> usize {
    GICD_ITARGETSR0 + intid as usize
}

/// Lowest nonzero byte of the banked `GICD_ITARGETSR0`. 0 means this CPU has no interface.
pub const fn own_interface_mask(itargetsr0: u32) -> u8 {
    let mut i = 0;
    while i < 4 {
        let b = ((itargetsr0 >> (8 * i)) & 0xFF) as u8;
        if b != 0 {
            return b;
        }
        i += 1;
    }
    0
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static GICD: AtomicUsize = AtomicUsize::new(0);
static GICD_SIZE: AtomicUsize = AtomicUsize::new(0);
static GICC: AtomicUsize = AtomicUsize::new(0);
static GICC_SIZE: AtomicUsize = AtomicUsize::new(0);

/// `1 << 40 | mask << 32 | affinity key`, so a reader never sees a mask without its key. 0 is free.
static IF_TABLE: [AtomicU64; MAX_INTERFACES] = [const { AtomicU64::new(0) }; MAX_INTERFACES];
/// Sender of the SGI this CPU acknowledged last. Written and read with interrupts masked.
static IF_SGI_SOURCE: [AtomicU32; MAX_INTERFACES] = [const { AtomicU32::new(0) }; MAX_INTERFACES];

pub const fn if_entry(key: u32, mask: u8) -> u64 {
    (1 << 40) | ((mask as u64) << 32) | key as u64
}

pub const fn if_entry_key(e: u64) -> Option<u32> {
    if e >> 40 & 1 == 0 { None } else { Some(e as u32) }
}

pub const fn if_entry_mask(e: u64) -> u8 {
    (e >> 32) as u8
}

/// Once, before any `irq::gic` call and before the windows are mapped.
pub fn select(gicd: usize, gicd_size: usize, gicc: usize, gicc_size: usize) {
    GICD.store(gicd, Ordering::Relaxed);
    GICD_SIZE.store(gicd_size, Ordering::Relaxed);
    GICC.store(gicc, Ordering::Relaxed);
    GICC_SIZE.store(gicc_size, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
}

#[inline(always)]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// `(distributor, CPU interface)`, each `(base, bytes)`, once [`select`] has run.
pub fn windows() -> [(usize, usize); 2] {
    [
        (GICD.load(Ordering::Relaxed), GICD_SIZE.load(Ordering::Relaxed)),
        (GICC.load(Ordering::Relaxed), GICC_SIZE.load(Ordering::Relaxed)),
    ]
}

fn slot_of(key: u32) -> Option<usize> {
    IF_TABLE.iter().position(|s| if_entry_key(s.load(Ordering::Acquire)) == Some(key))
}

/// `false` when all eight interfaces are taken. A second register keeps the slot.
pub fn register_interface(key: u32, mask: u8) -> bool {
    if slot_of(key).is_some() {
        return true;
    }
    IF_TABLE.iter().any(|s| {
        s.compare_exchange(0, if_entry(key, mask), Ordering::AcqRel, Ordering::Relaxed).is_ok()
    })
}

pub fn interface_mask(key: u32) -> Option<u8> {
    slot_of(key).map(|i| if_entry_mask(IF_TABLE[i].load(Ordering::Acquire)))
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn window(n: usize) -> Mapped {
    let (base, len) = windows()[n];
    // SAFETY: a window [`select`] was given: the boot maps it as device memory before the first access, for good.
    unsafe { Mapped::new(base, len) }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn gicd() -> Mapped {
    window(0)
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn gicc() -> Mapped {
    window(1)
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn my_key() -> u32 {
    crate::cpu::read_mpidr().affinity_key()
}

/// Revision from `GICD_PIDR2`. The distributor window has to be mapped already.
#[cfg(target_arch = "aarch64")]
pub fn hardware_arch_rev() -> u32 {
    pidr2_arch_rev(gicd().read32(GICD_PIDR2))
}

/// Once, before [`init_cpu_interface`]. `GICD_CTLR` bit 0 is the non-secure enable.
#[cfg(target_arch = "aarch64")]
pub fn init_distributor() {
    let d = gicd();
    d.write32(GICD_CTLR, 0);
    let typer = d.read32(GICD_TYPER);
    let it_lines = (typer & 0x1F) as usize;
    super::gic::note_spi_limit(typer);
    for i in 1..=it_lines {
        d.write32(GICD_ICENABLER0 + i * 4, 0xFFFF_FFFF);
    }
    for i in 8..(8 + it_lines * 8) {
        d.write32(GICD_IPRIORITYR0 + i * 4, DEFAULT_PRIORITY_WORD);
    }
    d.write32(GICD_CTLR, 1);
}

/// Runs on the calling CPU. The SGI/PPI bank and the interface bit both belong to it.
#[cfg(target_arch = "aarch64")]
pub fn init_cpu_interface() {
    let d = gicd();
    let c = gicc();
    let mask = own_interface_mask(d.read32(GICD_ITARGETSR0));
    debug_assert!(mask != 0, "GICD_ITARGETSR0 gave this CPU no interface");
    let _ = register_interface(my_key(), mask);
    d.write32(GICD_ICENABLER0, 0xFFFF_FFFF);
    for i in 0..8 {
        d.write32(GICD_IPRIORITYR0 + i * 4, DEFAULT_PRIORITY_WORD);
    }
    c.write32(GICC_PMR, GICC_PMR_ALL);
    c.write32(GICC_CTLR, 1);
}

/// SGI or PPI. The register is the calling CPU's bank.
#[cfg(target_arch = "aarch64")]
pub fn enable_ppi(intid: u32) {
    debug_assert!(intid < 32, "use enable_spi for INTIDs >= 32");
    gicd().write32(GICD_ISENABLER0, 1 << intid);
}

#[cfg(target_arch = "aarch64")]
pub fn enable_spi(intid: u32) {
    gicd().write32(GICD_ISENABLER0 + (intid / 32) as usize * 4, 1 << (intid % 32));
}

/// No register-write-pending bit: a `dsb` is what makes the disable visible.
#[cfg(target_arch = "aarch64")]
pub fn disable_spi(intid: u32) {
    gicd().write32(GICD_ICENABLER0 + (intid / 32) as usize * 4, 1 << (intid % 32));
    crate::sysregs::dsb_sy();
}

/// The byte of an INTID in the registers that hold one each (`GICD_IPRIORITYR`, `GICD_ITARGETSR`): its neighbours are other lines'.
#[cfg(target_arch = "aarch64")]
fn write_byte(off: usize, v: u8) {
    let (base, len) = windows()[0];
    assert!(off < len, "distributor register past its window");
    // SAFETY: as `window`, inside it; both registers take bytes.
    unsafe { azos_arch_api::mmio::write8(base + off, v) }
}

/// Target is that PE's interface, or the boot CPU's if it has none yet. Caller holds the route lock: `ICFGR` is shared by 16 INTIDs.
#[cfg(target_arch = "aarch64")]
pub fn program_route(intid: u32, mpidr: u64, edge: bool) {
    let d = gicd();
    let mask = interface_mask(crate::cpu::mpidr_affinity_key(mpidr))
        .or_else(|| IF_TABLE.first().and_then(|s| {
            let e = s.load(Ordering::Acquire);
            if_entry_key(e).map(|_| if_entry_mask(e))
        }))
        .unwrap_or(0);
    let cfg = GICD_ICFGR0 + (intid / 16) as usize * 4;
    d.write32(cfg, super::gic::icfgr_with_trigger(d.read32(cfg), intid, edge));
    write_byte(itargetsr_offset(intid), mask);
}

#[cfg(target_arch = "aarch64")]
pub fn set_priority(intid: u32, priority: u8) {
    write_byte(GICD_IPRIORITYR0 + intid as usize, priority);
}

/// `(interface mask, edge, enabled)`.
#[cfg(target_arch = "aarch64")]
pub fn spi_state(intid: u32) -> (u64, bool, bool) {
    let d = gicd();
    // `GICD_ITARGETSR` holds an INTID a byte.
    let targets = d.read32(itargetsr_offset(intid) & !3).to_ne_bytes();
    let cfg = d.read32(GICD_ICFGR0 + (intid / 16) as usize * 4);
    let en = d.read32(GICD_ISENABLER0 + (intid / 32) as usize * 4);
    (targets[intid as usize % 4] as u64, cfg & (1 << (((intid % 16) * 2) + 1)) != 0, en & (1 << (intid % 32)) != 0)
}

/// A CPU with no interface mask gets nothing.
#[cfg(target_arch = "aarch64")]
pub fn send_sgi(target_affinity: u32, intid: u8) {
    let Some(mask) = interface_mask(target_affinity) else { return };
    crate::sysregs::dsb_ishst();
    gicd().write32(GICD_SGIR, sgir_encode(mask, intid));
}

/// INTID, 1023 when none. An SGI's sender is kept for [`eoir`].
#[cfg(target_arch = "aarch64")]
pub fn iar() -> u32 {
    let raw = gicc().read32(GICC_IAR);
    let intid = iar_intid(raw);
    if intid < 16 {
        if let Some(i) = slot_of(my_key()) {
            IF_SGI_SOURCE[i].store(iar_source(raw) as u32, Ordering::Relaxed);
        }
    }
    intid
}

/// Priority drop and deactivation together (`EOImode` 0), sender put back for an SGI.
#[cfg(target_arch = "aarch64")]
pub fn eoir(intid: u32) {
    let source = if intid < 16 {
        slot_of(my_key()).map_or(0, |i| IF_SGI_SOURCE[i].load(Ordering::Relaxed) as u8)
    } else {
        0
    };
    gicc().write32(GICC_EOIR, eoir_encode(intid, source));
}
