// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One redirection entry per GSI. Chips come from the MADT, or `X86_IOAPIC_FALLBACK_BASE` at GSI 0. [`init`] masks every pin until something binds the line.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::firmware::acpi::MAX_IOAPICS;
use super::encode::{self, IOAPIC_EOI, IOAPIC_REGSEL, IOAPIC_WIN, RTE_LEVEL, RTE_MASKED};
use super::remap;
use crate::firmware::platform::platform;
use azos_arch_api::MSI_RID_NONE;

struct Chip {
    base: AtomicUsize,
    gsi_base: AtomicU32,
    pins: AtomicU32,
    /// Requester id from the DMAR or the IVRS (the IRTE source id, Linux set_ioapic_sid), [`MSI_RID_NONE`] if the table does not name it.
    rid: AtomicU32,
    /// Version 0x20 or later has the EOI register.
    eoi_reg: AtomicBool,
}

impl Chip {
    fn base(&self) -> usize {
        self.base.load(Ordering::Relaxed)
    }

    fn rid(&self) -> u32 {
        self.rid.load(Ordering::Relaxed)
    }

    fn eoi_reg(&self) -> bool {
        self.eoi_reg.load(Ordering::Relaxed)
    }
}

static CHIPS: [Chip; MAX_IOAPICS] = [const {
    Chip {
        base: AtomicUsize::new(0),
        gsi_base: AtomicU32::new(0),
        pins: AtomicU32::new(0),
        rid: AtomicU32::new(MSI_RID_NONE),
        eoi_reg: AtomicBool::new(false),
    }
}; MAX_IOAPICS];
static N_CHIPS: AtomicUsize = AtomicUsize::new(0);
/// IOREGSEL/IOWIN is a two-step access: one CPU at a time.
static LOCK: AtomicBool = AtomicBool::new(false);

struct Guard(u64);

fn lock() -> Guard {
    let f = crate::cpu::rflags();
    crate::cpu::cli();
    while LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    Guard(f)
}

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
        if self.0 & crate::cpu::RFLAGS_IF != 0 {
            crate::cpu::sti();
        }
    }
}

fn reg_read(base: usize, reg: u32) -> u32 {
    // SAFETY: the chip's IOREGSEL/IOWIN, mapped by `kernel_mmio_windows`. Callers hold LOCK.
    unsafe {
        core::ptr::write_volatile((base + IOAPIC_REGSEL) as *mut u32, reg);
        core::ptr::read_volatile((base + IOAPIC_WIN) as *const u32)
    }
}

fn mmio_write(addr: usize, v: u32) {
    // SAFETY: a register of the chip's page, mapped by `kernel_mmio_windows`. Callers hold LOCK.
    unsafe { core::ptr::write_volatile(addr as *mut u32, v) };
}

fn reg_write(base: usize, reg: u32, v: u32) {
    mmio_write(base + IOAPIC_REGSEL, reg);
    mmio_write(base + IOAPIC_WIN, v);
}

pub fn for_each_window(mut f: impl FnMut(usize)) {
    let p = platform();
    match p.madt().filter(|m| m.n_ioapics != 0) {
        Some(m) => m.ioapics().iter().for_each(|io| f(io.addr as usize)),
        None => f(azos_limits::X86_IOAPIC_FALLBACK_BASE),
    }
}

/// Register every IOAPIC and mask its pins. Returns the GSI count covered. Boot CPU, after the windows are mapped.
pub fn init() -> u32 {
    let p = platform();
    let mut n = 0;
    let mut add = |base: usize, gsi_base: u32, id: u8| {
        if n >= MAX_IOAPICS {
            return;
        }
        let _g = lock();
        let ver = reg_read(base, encode::IOAPIC_REG_VER);
        let pins = encode::ioapic_pins(ver);
        for pin in 0..pins {
            let r = encode::ioapic_rte_reg(pin);
            reg_write(base, r, RTE_MASKED as u32);
            reg_write(base, r + 1, 0);
        }
        CHIPS[n].base.store(base, Ordering::Relaxed);
        CHIPS[n].gsi_base.store(gsi_base, Ordering::Relaxed);
        CHIPS[n].pins.store(pins, Ordering::Relaxed);
        let rid = p.acpi.ioapic_rid(id).unwrap_or(MSI_RID_NONE);
        CHIPS[n].rid.store(rid, Ordering::Relaxed);
        CHIPS[n].eoi_reg.store(encode::ioapic_has_eoi(ver), Ordering::Relaxed);
        n += 1;
    };
    match p.madt().filter(|m| m.n_ioapics != 0) {
        Some(m) => m.ioapics().iter().for_each(|io| add(io.addr as usize, io.gsi_base, io.id)),
        None => add(azos_limits::X86_IOAPIC_FALLBACK_BASE, 0, 0),
    }
    N_CHIPS.store(n, Ordering::Release);
    (0..n).map(|i| CHIPS[i].pins.load(Ordering::Relaxed)).sum()
}

fn locate(gsi: u32) -> Option<(&'static Chip, u32)> {
    let n = N_CHIPS.load(Ordering::Acquire);
    CHIPS[..n].iter().find_map(|c| {
        let b = c.gsi_base.load(Ordering::Relaxed);
        let pins = c.pins.load(Ordering::Relaxed);
        (gsi >= b && gsi < b + pins).then(|| (c, gsi - b))
    })
}

/// One past the highest GSI (0 before [`init`]).
pub fn gsi_limit() -> u32 {
    let n = N_CHIPS.load(Ordering::Acquire);
    CHIPS[..n].iter()
        .map(|c| c.gsi_base.load(Ordering::Relaxed) + c.pins.load(Ordering::Relaxed))
        .max()
        .unwrap_or(0)
}

pub fn has_gsi(gsi: u32) -> bool {
    locate(gsi).is_some()
}

/// (level, active_low) when nobody says: MADT override, else virtio-mmio (level, active-high), else ISA below 16 and PCI above.
pub fn default_trigger(gsi: u32) -> (bool, bool) {
    let p = platform();
    if let Some(o) = p.madt().and_then(|m| m.isos().iter().copied().find(|o| o.gsi == gsi)) {
        let isa = o.bus == 0;
        return (o.level().unwrap_or(!isa), o.active_low().unwrap_or(!isa));
    }
    if p.virtio().iter().any(|d| d.gsi == gsi) {
        return (true, false);
    }
    if gsi < 16 { (false, false) } else { (true, true) }
}

/// The firmware says which requester every IOAPIC is: without it no table entry can be theirs.
pub fn all_named() -> bool {
    CHIPS[..N_CHIPS.load(Ordering::Acquire)].iter().all(|c| c.rid() != MSI_RID_NONE)
}

/// A level pin was written in the format whose end of interrupt the LAPIC's broadcast does not reach.
static DIRECT_EOI: AtomicBool = AtomicBool::new(false);

/// The RTE word of `gsi`'s pin. Under remapping the delivered vector sits in the table entry, and the RTE names the entry
/// (Linux intel_irq_remapping_prepare_irte, ioapic_setup_msg_from_msi).
fn rte_word(chip: &Chip, pin: u32, vector: u8, dest: u32, pol: encode::Trigger) -> Option<u64> {
    if !remap::on() {
        return encode::rte(vector, dest, pol.level, pol.active_low, pol.masked);
    }
    let pin8 = u8::try_from(pin).ok()?;
    let e = remap::route(chip.rid(), vector, dest)?;
    let w = encode::rte_of_entry(&e, pin8, pol, chip.eoi_reg());
    match w {
        None => remap::unroute(vector),
        Some(w) if pol.level && w & encode::RTE_REMAP_FORMAT != 0 => DIRECT_EOI.store(true, Ordering::Release),
        Some(_) => {}
    }
    w
}

/// Vector `IRQ_VECTOR_BASE + gsi` on APIC ID `dest`. `false` if no IOAPIC has it, the vector hits the system block, or the destination needs interrupt remapping that is not on.
/// With remapping on, also `false` for a pin the table cannot name, an unknown requester id, or a level pin on a chip without the EOI register.
pub fn route(gsi: u32, dest: u32, level: bool, active_low: bool, masked: bool) -> bool {
    let Some((chip, pin)) = locate(gsi) else { return false };
    let Some(vector) = encode::gsi_vector(super::apic::IRQ_VECTOR_BASE, gsi) else { return false };
    let Some(w) = rte_word(chip, pin, vector, dest, encode::Trigger { level, active_low, masked }) else { return false };
    let (base, r) = (chip.base(), encode::ioapic_rte_reg(pin));
    let _g = lock();
    // Masked while the halves disagree, then the low word (mask last).
    reg_write(base, r, RTE_MASKED as u32);
    reg_write(base, r + 1, (w >> 32) as u32);
    reg_write(base, r, w as u32);
    true
}

pub fn set_masked(gsi: u32, masked: bool) -> bool {
    let Some((chip, pin)) = locate(gsi) else { return false };
    let (base, r) = (chip.base(), encode::ioapic_rte_reg(pin));
    let _g = lock();
    let low = reg_read(base, r);
    reg_write(base, r, encode::rte_masked(low, masked));
    true
}

pub fn release(gsi: u32) {
    let Some((chip, pin)) = locate(gsi) else { return };
    let (base, r) = (chip.base(), encode::ioapic_rte_reg(pin));
    {
        let _g = lock();
        reg_write(base, r, RTE_MASKED as u32);
        reg_write(base, r + 1, 0);
    }
    if let Some(v) = encode::gsi_vector(super::apic::IRQ_VECTOR_BASE, gsi) {
        remap::unroute(v);
    }
}

pub fn entry(gsi: u32) -> Option<u64> {
    let (chip, pin) = locate(gsi)?;
    let (base, r) = (chip.base(), encode::ioapic_rte_reg(pin));
    let _g = lock();
    Some(reg_read(base, r) as u64 | (reg_read(base, r + 1) as u64) << 32)
}

/// (level, active_low) of a routed pin, as its entry says: the bits are the same in both formats. `None` for a pin nobody routed.
pub fn trigger(gsi: u32) -> Option<(bool, bool)> {
    let rte = entry(gsi).filter(|e| encode::rte_routed(*e as u32))?;
    Some((rte & RTE_LEVEL != 0, rte & encode::RTE_ACTIVE_LOW != 0))
}

/// After the LAPIC EOI of a level line under remapping: the LAPIC broadcast carries the delivered vector, but the RTE holds the pin,
/// so the IOAPIC is told directly (Linux ioapic_ir_ack_level). Nothing happens where the RTE holds the delivered vector: remapping off, or
/// AMD-Vi.
pub fn eoi(gsi: u32) {
    if !DIRECT_EOI.load(Ordering::Acquire) {
        return;
    }
    let Some((chip, pin)) = locate(gsi) else { return };
    if !chip.eoi_reg() {
        return;
    }
    let _g = lock();
    if reg_read(chip.base(), encode::ioapic_rte_reg(pin)) as u64 & RTE_LEVEL != 0 {
        mmio_write(chip.base() + IOAPIC_EOI, pin);
    }
}

/// Rewrite every routed pin into the remappable format with the vector, destination, trigger, polarity and mask it has now.
/// Call once when [`remap::on`] turns true, while no routed line is firing. `false` if a pin could not convert: that pin stays
/// masked in the compatibility format and the rest are still converted.
pub fn remap_live() -> bool {
    let n = N_CHIPS.load(Ordering::Acquire);
    let mut all = true;
    for chip in &CHIPS[..n] {
        let base = chip.base();
        for pin in 0..chip.pins.load(Ordering::Relaxed) {
            let r = encode::ioapic_rte_reg(pin);
            let (low, high) = {
                let _g = lock();
                let (low, high) = (reg_read(base, r), reg_read(base, r + 1));
                if encode::rte_routed(low) {
                    reg_write(base, r, low | RTE_MASKED as u32);
                }
                (low, high)
            };
            if !encode::rte_routed(low) {
                continue;
            }
            let Some(w) = rte_word(chip, pin, low as u8, encode::rte_dest(high), encode::Trigger::of(low)) else {
                all = false;
                continue;
            };
            let _g = lock();
            reg_write(base, r + 1, (w >> 32) as u32);
            reg_write(base, r, w as u32);
        }
    }
    all
}
