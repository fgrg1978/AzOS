// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// PLIC (Platform-Level Interrupt Controller) driver.
///
/// Manages external device interrupts on RISC-V. The window and each hart's
/// supervisor context are the device tree's ([`configure`]); without it, QEMU
/// `virt`'s.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::plic_map::{ContextMap, NO_CONTEXT, UNRESOLVED};
use crate::api_impl::RISCV64 as ARCH;
use crate::Interrupts;

/// QEMU `virt`'s PLIC window (the JH7110's too), until [`configure`].
const DEFAULT_BASE: usize = 0x0C00_0000;

static BASE: AtomicUsize = AtomicUsize::new(DEFAULT_BASE);

/// Each CPU's S-mode context (`plic_map`): the device tree's map for 64
/// harts, cached for the kernel's CPUs.
static MAP: ContextMap<64, { azos_limits::NR_CPUS }> = ContextMap::new();

/// The PLIC's MMIO window.
#[inline(always)]
pub fn base() -> usize {
    BASE.load(Ordering::Relaxed)
}

/// The PLIC the device tree describes: its window (0: none, and nothing is
/// ever written) and the `(hart id, S-mode context)` pairs of its
/// `interrupts-extended`. Boot hart, before the
/// device windows are mapped and before [`init`]. A hart the map leaves out
/// (the JH7110's S7 monitor core) has no S-mode context: every access for it
/// is skipped rather than aimed at a made-up context.
pub fn configure(base: usize, s_contexts: &[(u32, u16)]) {
    BASE.store(base, Ordering::Relaxed);
    MAP.configure(s_contexts);
}

/// Priority register for IRQ `n`. Write priority 0-7.
#[inline(always)]
fn priority_addr(irq: u32) -> usize {
    base().wrapping_add((irq as usize) << 2)
}

/// The S-mode PLIC context of logical CPU `cpu`; `None` when its hart has
/// none. QEMU `virt` gives every hart an M-mode then an S-mode context in hart
/// order (`2*hart + 1`); a device tree's map ([`configure`]) says it for
/// every other PLIC (the VF2's S7 monitor core takes context 0 alone, so its
/// U74 harts 1..4 have `2*hart`). The kernel's `cpu` is the logical CPU id;
/// `azos_percpu::hw_id` gives its hart.
#[inline(always)]
fn s_context(cpu: u32) -> Option<usize> {
    match cached(cpu) {
        UNRESOLVED => s_context_slow(cpu),
        NO_CONTEXT => None,
        c => Some(c as usize - 1),
    }
}

#[inline(always)]
fn cached(cpu: u32) -> u32 {
    MAP.cached(cpu)
}

#[cold]
#[inline(never)]
fn s_context_slow(cpu: u32) -> Option<usize> {
    MAP.resolve(cpu, azos_percpu::hw_id(cpu as usize))
}

/// Enable register base for a hart's S-mode context. `None` when the hart
/// has no S-mode context (see [`s_context`]) — every caller below must
/// treat that as "nothing to do", not fall back to a guessed context.
#[inline(always)]
fn enable_addr(hart: u32, irq: u32) -> Option<usize> {
    Some(enable_addr_of(base(), s_context(hart)?, irq))
}

/// The enable word of `irq` in `context`'s bank.
#[inline(always)]
fn enable_addr_of(base: usize, context: usize, irq: u32) -> usize {
    base.wrapping_add(0x2000).wrapping_add(context << 7).wrapping_add((irq as usize >> 5) << 2)
}

/// Threshold register for a hart's S-mode context.
#[inline(always)]
fn threshold_addr(hart: u32) -> Option<usize> {
    let context = s_context(hart)?;
    Some(base().wrapping_add(0x20_0000).wrapping_add(context << 12))
}

/// Claim/complete register for a hart's S-mode context.
#[inline(always)]
fn claim_addr(hart: u32) -> Option<usize> {
    Some(claim_addr_of(base(), s_context(hart)?))
}

/// The claim/complete register of `context`.
#[inline(always)]
fn claim_addr_of(base: usize, context: usize) -> usize {
    base.wrapping_add(0x20_0004).wrapping_add(context << 12)
}

#[inline(always)]
fn mmio_read32(addr: usize) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[inline(always)]
fn mmio_write32(addr: usize, val: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

/// The sources this kernel tracks (Kconfig `PLIC_MAX_SOURCES`): the tables
/// below are sized by it; which of them exist is [`init_global`]'s probe.
pub const MAX_IRQS: u32 = azos_limits::PLIC_MAX_SOURCES as u32;

/// Global half once ([`init_global`]), then this hart's context ([`init_hart`]).
///
/// Priorities are global. A second call must not rewrite them: ring 3 holds
/// its lines at priority 0 until ACK, and a rewrite would unmask them.
/// `ring3_owned` is `user_irq::owned`.
pub fn init(hart: u32, ring3_owned: fn(u32) -> bool) {
    init_global(ring3_owned);
    init_hart(hart);
}

/// Set once by [`init_global`]'s first call.
static GLOBAL_DONE: AtomicBool = AtomicBool::new(false);

const IMPL_WORDS: usize = (MAX_IRQS as usize).div_ceil(32);

/// Sources whose priority register is implemented, found by
/// [`init_global`]: the PLIC spec makes priority WARL and an unimplemented
/// source's register reads 0 whatever is written. QEMU `virt` has sources
/// 1..=95 (`riscv,ndev = <0x5f>`) against [`MAX_IRQS`] = 128.
static IMPLEMENTED: [AtomicU32; IMPL_WORDS] = [const { AtomicU32::new(0) }; IMPL_WORDS];

/// Once: priority 1 on every source ring 3 does not own, and the
/// implemented-source probe (priority is WARL; an unimplemented source reads
/// back 0). Before any ring-3 bind, so the read-back cannot race a mask.
pub fn init_global(ring3_owned: fn(u32) -> bool) {
    if GLOBAL_DONE.swap(true, Ordering::AcqRel) || base() == 0 {
        return;
    }
    for irq in 1..MAX_IRQS {
        if ring3_owned(irq) {
            continue;
        }
        set_priority(irq, 1);
        if mmio_read32(priority_addr(irq)) != 0 {
            IMPLEMENTED[(irq / 32) as usize].fetch_or(1 << (irq % 32), Ordering::Relaxed);
        }
    }
}

/// Threshold 0. OpenSBI leaves 7, which masks everything. Enable bits stay:
/// they are `user_irq::bind`'s routing. No-op with no S-mode context.
pub fn init_hart(hart: u32) {
    if let Some(addr) = threshold_addr(hart) {
        mmio_write32(addr, 0);
    }
}

/// Whether source `irq` exists on this PLIC ([`init_global`]'s probe).
/// `false` before the probe ran.
pub fn implemented(irq: u32) -> bool {
    if irq == 0 || irq >= MAX_IRQS {
        return false;
    }
    IMPLEMENTED[(irq / 32) as usize].load(Ordering::Relaxed) & (1 << (irq % 32)) != 0
}

/// Whether `hart` has an S-mode context ([`s_context`]): whether a line can
/// be routed to it at all.
pub fn has_s_context(hart: u32) -> bool {
    s_context(hart).is_some()
}

/// Set the priority (0-7) for an interrupt source.
pub fn set_priority(irq: u32, priority: u32) {
    if irq == 0 || irq >= MAX_IRQS || base() == 0 { return; }
    mmio_write32(priority_addr(irq), priority & 0x7);
}

/// One lock for every context's enable word: a bind and a completion can
/// both change the same 32-bit word. [`complete`] takes it from the
/// external-interrupt handler, so the lock also clears interrupts.
static ENABLE_LOCK: AtomicBool = AtomicBool::new(false);

fn with_enable_lock<R>(f: impl FnOnce() -> R) -> R {
    let saved = ARCH.disable_all();
    while ENABLE_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let r = f();
    ENABLE_LOCK.store(false, Ordering::Release);
    ARCH.restore(saved);
    r
}

/// Set or clear `irq`'s enable bit in `addr`'s word, under [`ENABLE_LOCK`].
fn toggle(addr: usize, irq: u32, on: bool) {
    let bit = 1u32 << (irq % 32);
    with_enable_lock(|| {
        let current = mmio_read32(addr);
        mmio_write32(addr, if on { current | bit } else { current & !bit });
    });
}

/// Enable a specific IRQ for a hart. No-op if `hart` has no S-mode context.
pub fn enable_irq(hart: u32, irq: u32) {
    if irq == 0 || irq >= MAX_IRQS { return; }
    let Some(addr) = enable_addr(hart, irq) else { return; };
    toggle(addr, irq, true);
}

/// Disable a specific IRQ for a hart. No-op if `hart` has no S-mode context.
pub fn disable_irq(hart: u32, irq: u32) {
    if irq == 0 || irq >= MAX_IRQS { return; }
    let Some(addr) = enable_addr(hart, irq) else { return; };
    toggle(addr, irq, false);
}

/// Claim the highest-priority pending interrupt. Returns 0 (none pending)
/// if `hart` has no S-mode context — same "nothing to claim" value the
/// real register returns when the queue is empty.
pub fn claim(hart: u32) -> u32 {
    match cached(hart) {
        UNRESOLVED => claim_cold(hart),
        NO_CONTEXT => 0,
        c => mmio_read32(claim_addr_of(base(), c as usize - 1)),
    }
}

/// [`claim`] on a CPU whose context is not resolved yet: out of line, so the
/// common path needs no frame.
#[cold]
#[inline(never)]
fn claim_cold(hart: u32) -> u32 {
    match claim_addr(hart) {
        Some(addr) => mmio_read32(addr),
        None => 0,
    }
}

/// Complete `irq` on `hart`.
///
/// The PLIC ignores a completion id that is not enabled for the target.
/// A ring-3 re-route (`user_irq::bind`) disables the old context while this
/// hart still has the source claimed; skipping the write then leaves it
/// claimed at the gateway forever. The disabled path enables, completes and
/// disables again, under [`ENABLE_LOCK`].
pub fn complete(hart: u32, irq: u32) {
    if irq == 0 || irq >= MAX_IRQS { return; }
    let context = match cached(hart) {
        UNRESOLVED => return complete_cold(hart, irq),
        NO_CONTEXT => return,
        c => c as usize - 1,
    };
    let base = base();
    let (addr, caddr) = (enable_addr_of(base, context, irq), claim_addr_of(base, context));
    let bit  = 1u32 << (irq % 32);
    if mmio_read32(addr) & bit != 0 {
        mmio_write32(caddr, irq);
    } else {
        complete_disabled(addr, caddr, irq);
    }
}

/// [`complete`] on a CPU whose context is not resolved yet: resolve it, then
/// complete. Out of line, as [`claim_cold`].
#[cold]
#[inline(never)]
fn complete_cold(hart: u32, irq: u32) {
    if s_context(hart).is_some() {
        complete(hart, irq);
    }
}

/// [`complete`]'s rare half, out of line.
#[inline(never)]
fn complete_disabled(addr: usize, caddr: usize, irq: u32) {
    let bit = 1u32 << (irq % 32);
    with_enable_lock(|| {
        let current = mmio_read32(addr);
        if current & bit != 0 {
            // Re-enabled meanwhile (a route back to this hart): plain write.
            mmio_write32(caddr, irq);
            return;
        }
        mmio_write32(addr, current | bit);
        mmio_write32(caddr, irq);
        mmio_write32(addr, current);
    });
}
