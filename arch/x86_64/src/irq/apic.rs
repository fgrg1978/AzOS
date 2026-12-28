// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x2APIC (MSRs 0x800+) or xAPIC MMIO. One mode for the machine, chosen once on the boot CPU.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use super::encode::{self, *};
use super::remap;
use crate::cpu;
use crate::firmware::platform::{cpuid, platform};

/// The IOAPIC GSI block's first vector (Kconfig `X86_IRQ_VECTOR_BASE`).
pub const IRQ_VECTOR_BASE: u8 = azos_limits::X86_IRQ_VECTOR_BASE as u8;
const _: () = assert!(
    azos_limits::X86_IRQ_VECTOR_BASE >= 48 && azos_limits::X86_IRQ_VECTOR_BASE < SYSTEM_VECTOR_FLOOR as usize,
    "X86_IRQ_VECTOR_BASE must sit above the remapped 8259s (48) and below the system vectors (0xE0)"
);

static X2APIC: AtomicBool = AtomicBool::new(false);
/// The xAPIC register window (identity-mapped by `kernel_mmio_windows`).
static XAPIC_BASE: AtomicUsize = AtomicUsize::new(0);

/// Boot CPU, before [`init_local`]. True means x2APIC. DMAR X2APIC_OPT_OUT can force xAPIC.
pub fn select_mode() -> (bool, encode::ApicWhy) {
    use azos_arch_api::isa::{x86_64::X2APIC as policy, ExtPolicy};
    let p = platform();
    let present = cpuid(1, 0).2 & (1 << 21) != 0;
    let max_id = p.apic_ids[..p.n_cpus].iter().copied().max().unwrap_or(0);
    let opt_out = p.acpi.dmar.is_some_and(|d| d.flags & 0b10 != 0);
    let (x2, why) = encode::apic_mode(!policy.allowed(), policy == ExtPolicy::Require, present, opt_out, max_id);
    X2APIC.store(x2, Ordering::Relaxed);
    XAPIC_BASE.store(p.lapic_pa as usize, Ordering::Relaxed);
    (x2, why)
}

#[inline]
pub fn x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

/// xAPIC page, or `None` in x2APIC mode.
pub fn mmio_window() -> Option<usize> {
    if x2apic() { None } else { Some(XAPIC_BASE.load(Ordering::Relaxed)) }
}

#[inline]
pub fn read(reg: u32) -> u32 {
    if x2apic() {
        cpu::rdmsr(x2apic_msr(reg)) as u32
    } else {
        let a = XAPIC_BASE.load(Ordering::Relaxed) + reg as usize;
        // SAFETY: an xAPIC register in the mapped LAPIC page.
        unsafe { core::ptr::read_volatile(a as *const u32) }
    }
}

#[inline]
pub fn write(reg: u32, v: u32) {
    if x2apic() {
        cpu::wrmsr(x2apic_msr(reg), v as u64);
    } else {
        let a = XAPIC_BASE.load(Ordering::Relaxed) + reg as usize;
        // SAFETY: an xAPIC register in the mapped LAPIC page.
        unsafe { core::ptr::write_volatile(a as *mut u32, v) };
    }
}

/// 32-bit in x2APIC mode, bits 31:24 in xAPIC mode.
pub fn id() -> u32 {
    if x2apic() { read(LAPIC_ID) } else { read(LAPIC_ID) >> 24 }
}

/// LINT0 stays masked (8259s are not wired). Timer stays masked until `timer::init_local`.
pub fn init_local(cpu: usize) {
    let base = cpu::rdmsr(APIC_BASE_MSR);
    if x2apic() {
        // xAPIC first, then x2APIC: the disabled -> x2APIC transition is
        // invalid.
        if base & APIC_BASE_EXTD == 0 {
            cpu::wrmsr(APIC_BASE_MSR, base | APIC_BASE_EN);
        }
        cpu::wrmsr(APIC_BASE_MSR, base | APIC_BASE_EN | APIC_BASE_EXTD);
    } else if base & APIC_BASE_EXTD != 0 {
        // Firmware left x2APIC on and Kconfig says n: x2APIC -> xAPIC must
        // pass through disabled (SDM 11.12.5).
        cpu::wrmsr(APIC_BASE_MSR, base & !(APIC_BASE_EN | APIC_BASE_EXTD));
        cpu::wrmsr(APIC_BASE_MSR, (base & !APIC_BASE_EXTD) | APIC_BASE_EN);
    } else {
        cpu::wrmsr(APIC_BASE_MSR, base | APIC_BASE_EN);
    }
    // Software-enable first: while SVR[8] is clear every LVT stays masked
    // and writes that unmask one are ignored (SDM 11.4.7.2).
    write(LAPIC_SVR, svr(SPURIOUS_VECTOR));
    write(LAPIC_TPR, 0);
    write(LAPIC_LVT_TIMER, lvt_timer(TIMER_VECTOR, TimerMode::OneShot, true));
    let mut lint = [LVT_MASKED; 2];
    let uid = platform().madt().and_then(|m| m.cpus().get(cpu)).map(|c| c.uid);
    if let Some(m) = platform().madt() {
        for n in m.nmis() {
            if n.applies_to(uid) {
                if let Some(slot) = lint.get_mut(n.lint as usize) {
                    // NMI is edge by definition; polarity from MPS INTI flags.
                    *slot = LVT_DM_NMI | if n.flags & 0b11 == 0b11 { LVT_ACTIVE_LOW } else { 0 };
                }
            }
        }
    }
    write(LAPIC_LVT_LINT0, lint[0]);
    write(LAPIC_LVT_LINT1, lint[1]);
    write(LAPIC_LVT_ERROR, ERROR_VECTOR as u32);
    // ESR is write-then-read; two writes clear a stale error.
    write(LAPIC_ESR, 0);
    write(LAPIC_ESR, 0);
    eoi();
}

#[inline(always)]
pub fn eoi() {
    write(LAPIC_EOI, 0);
}

/// End of a line interrupt: the local APIC first, then the IOAPIC for a remapped level pin.
pub fn eoi_line(line: u32) {
    eoi();
    super::ioapic::eoi(line);
}

/// `false` when `dest` does not fit this mode (above 255 in xAPIC).
pub fn send_raw(dest: u32, low: u32) -> bool {
    if x2apic() {
        // x2APIC ICR writes are not serializing. Order the announced stores before the IPI.
        // SAFETY: fences only.
        unsafe { core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags)) };
        cpu::wrmsr(x2apic_msr(LAPIC_ICR_LOW), icr_x2apic(dest, low));
        return true;
    }
    let Some(high) = icr_xapic_high(dest) else { return false };
    // Two registers: no interrupt (and no IPI from its handler) in between.
    let f = cpu::rflags();
    cpu::cli();
    wait_icr_idle();
    write(LAPIC_ICR_HIGH, high);
    write(LAPIC_ICR_LOW, low);
    wait_icr_idle();
    if f & cpu::RFLAGS_IF != 0 {
        cpu::sti();
    }
    true
}

fn wait_icr_idle() {
    while read(LAPIC_ICR_LOW) & ICR_DELIVERY_PENDING != 0 {
        core::hint::spin_loop();
    }
}

pub fn send_ipi(cpu: usize, vector: u8) -> bool {
    match platform().apic_id(cpu) {
        Some(dest) => send_raw(dest, icr_fixed(vector)),
        None => false,
    }
}

pub fn send_ipi_all_but_self(vector: u8) {
    send_raw(0, icr_fixed(vector) | ICR_ALL_BUT_SELF);
}

pub fn msi(cpu: usize, vector: u8) -> Option<(u64, u32)> {
    let dest = platform().apic_id(cpu)?;
    Some((encode::msi_address(dest)?, encode::msi_data(vector)))
}

/// The message `rid` writes to raise `vector` on `cpu`: compatibility format, or a remapping-table entry once remapping is on.
pub fn msi_for(rid: u32, cpu: usize, vector: u8) -> Option<(u64, u32)> {
    if !remap::on() {
        return msi(cpu, vector);
    }
    let e = remap::route(rid, vector, platform().apic_id(cpu)?)?;
    Some((e.address, e.data))
}

/// Remapped entries carry 32-bit destinations; the compatibility format stops at 255.
pub fn msi_reachable(cpu: usize) -> bool {
    if remap::on() { platform().apic_id(cpu).is_some() } else { msi(cpu, 0).is_some() }
}

/// Most MSI vectors handed out (Kconfig `X86_MSI_VECTORS`).
const MSI_MAX: usize = azos_limits::X86_MSI_VECTORS;
const _: () = assert!(MSI_MAX >= 1 && MSI_MAX <= 128, "X86_MSI_VECTORS is 1..=128");

/// 0 until the first [`msi_alloc`]: no MSI vector is owned.
static MSI_FIRST: AtomicU8 = AtomicU8::new(0);
static MSI_ROOM: AtomicU8 = AtomicU8::new(0);
static MSI_USED: AtomicU8 = AtomicU8::new(0);
/// Index is `vector - first`.
static MSI_HITS: [AtomicU32; MSI_MAX] = [const { AtomicU32::new(0) }; MSI_MAX];

/// First of `n` consecutive vectors: a run of returned ones first, else new ones. `None` if the block is spent or no IOAPIC is
/// registered yet. A returned vector is passed over until `settled(vector)`: no call of its last handler is inside.
pub fn msi_alloc(n: u8, settled: impl Fn(u8) -> bool) -> Option<u8> {
    if MSI_FIRST.load(Ordering::Acquire) == 0 {
        let limit = super::ioapic::gsi_limit();
        if limit == 0 {
            return None;
        }
        let (first, room) = encode::msi_block(IRQ_VECTOR_BASE, limit, MSI_MAX as u8);
        MSI_ROOM.store(room, Ordering::Relaxed);
        MSI_FIRST.store(first, Ordering::Release);
    }
    let first = MSI_FIRST.load(Ordering::Acquire);
    let room = MSI_ROOM.load(Ordering::Relaxed);
    if let Some(v) = take_freed(first, n, settled) {
        return Some(v);
    }
    MSI_USED
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            (n as u16 + used as u16 <= room as u16).then_some(used + n)
        })
        .ok()
        .map(|used| first + used)
}

/// Bit `vector - first`, for [`msi_alloc_one`] to hand out again.
static MSI_FREED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// `n` returned and settled vectors in a row inside one word of [`MSI_FREED`], taken whole.
fn take_freed(first: u8, n: u8, settled: impl Fn(u8) -> bool) -> Option<u8> {
    if first == 0 {
        return None;
    }
    for (w, freed) in MSI_FREED.iter().enumerate() {
        let mut cur = freed.load(Ordering::Acquire);
        while let Some(at) = encode::take_run(encode::settled_bits(cur, |b| settled(first + (w as u32 * 64 + b) as u8)), n as u32) {
            let mask = encode::run_mask(at, n as u32);
            match freed.compare_exchange(cur, cur & !mask, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(first + (w as u32 * 64 + at) as u8),
                Err(now) => cur = now,
            }
        }
    }
    None
}

/// A returned vector first, else a new one. Returned when the binding goes, so a restart does not spend the block.
pub fn msi_alloc_one(settled: impl Fn(u8) -> bool) -> Option<u8> {
    msi_alloc(1, settled)
}

/// A vector outside the block is ignored.
pub fn msi_free(vector: u8) {
    if msi_owns(vector) {
        remap::unroute(vector);
        release_identity(vector);
    }
}

/// Return an allocated vector once its owner has removed the hardware translation.
pub fn release_identity(vector: u8) {
    let first = MSI_FIRST.load(Ordering::Acquire);
    let i = vector.wrapping_sub(first) as usize;
    if first != 0 && vector >= first && i < MSI_MAX {
        MSI_FREED[i / 64].fetch_or(1u64 << (i % 64), Ordering::AcqRel);
    }
}

#[inline]
pub fn msi_owns(vector: u8) -> bool {
    let first = MSI_FIRST.load(Ordering::Acquire);
    first != 0 && vector >= first && (vector - first) < MSI_USED.load(Ordering::Acquire)
}

#[inline]
pub fn msi_note(vector: u8) {
    let first = MSI_FIRST.load(Ordering::Acquire);
    if let Some(h) = MSI_HITS.get(vector.wrapping_sub(first) as usize) {
        h.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn msi_delivered(vector: u8) -> u32 {
    let first = MSI_FIRST.load(Ordering::Acquire);
    MSI_HITS.get(vector.wrapping_sub(first) as usize).map_or(0, |h| h.load(Ordering::Relaxed))
}
