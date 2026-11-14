// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// PLIC (Platform-Level Interrupt Controller) driver.
///
/// Manages external device interrupts on RISC-V. The window and each hart's
/// supervisor context are the device tree's ([`configure`]); without it, QEMU
/// `virt`'s.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::api_impl::RISCV64 as ARCH;
use crate::Interrupts;

/// QEMU `virt`'s PLIC window (the JH7110's too), until [`configure`].
const DEFAULT_BASE: usize = 0x0C00_0000;

static BASE: AtomicUsize = AtomicUsize::new(DEFAULT_BASE);

/// The harts a configured context map holds.
const MAP_HARTS: usize = 64;

/// `(hart id << 16) | context` of every hart the device tree gives an S-mode
/// context, [`EMPTY`] past the last one.
static HART_CTX: [AtomicU32; MAP_HARTS] = [const { AtomicU32::new(EMPTY) }; MAP_HARTS];
const EMPTY: u32 = u32::MAX;

/// Whether [`configure`] gave the context map; QEMU `virt`'s formula
/// otherwise.
static CONFIGURED: AtomicBool = AtomicBool::new(false);

/// Each logical CPU's S-mode context plus one ([`UNRESOLVED`] until
/// [`s_context`] first resolved it, [`NO_CONTEXT`] for a hart with none): the
/// hot path's one load.
static CPU_CTX: [AtomicU32; azos_limits::NR_CPUS] = [const { AtomicU32::new(UNRESOLVED) }; azos_limits::NR_CPUS];
const UNRESOLVED: u32 = 0;
const NO_CONTEXT: u32 = u32::MAX;

/// The PLIC's MMIO window.
#[inline(always)]
pub fn base() -> usize {
    BASE.load(Ordering::Relaxed)
}

/// The PLIC the device tree describes: its window and the `(hart id,
/// S-mode context)` pairs of its `interrupts-extended`. Boot hart, before the
/// device windows are mapped and before [`init`]. A hart the map leaves out
/// (the JH7110's S7 monitor core) has no S-mode context: every access for it
/// is skipped rather than aimed at a made-up context.
pub fn configure(base: usize, s_contexts: &[(u32, u16)]) {
    BASE.store(base, Ordering::Relaxed);
    for (slot, &(hart, ctx)) in HART_CTX.iter().zip(s_contexts) {
        slot.store(hart << 16 | ctx as u32, Ordering::Relaxed);
    }
    for slot in HART_CTX.iter().skip(s_contexts.len()) {
        slot.store(EMPTY, Ordering::Relaxed);
    }
    for c in &CPU_CTX {
        c.store(UNRESOLVED, Ordering::Relaxed);
    }
    CONFIGURED.store(true, Ordering::Release);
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

/// `cpu`'s [`CPU_CTX`] word; [`NO_CONTEXT`] past the table.
#[inline(always)]
fn cached(cpu: u32) -> u32 {
    CPU_CTX.get(cpu as usize).map_or(NO_CONTEXT, |c| c.load(Ordering::Relaxed))
}

#[cold]
#[inline(never)]
fn s_context_slow(cpu: u32) -> Option<usize> {
    let hart = azos_percpu::hw_id(cpu as usize)?;
    let ctx = if CONFIGURED.load(Ordering::Acquire) {
        HART_CTX
            .iter()
            .map(|e| e.load(Ordering::Relaxed))
            .take_while(|&e| e != EMPTY)
            .find(|&e| (e >> 16) as usize == hart)
            .map(|e| (e & 0xFFFF) as usize)
    } else {
        Some(hart * 2 + 1)
    };
    CPU_CTX[cpu as usize].store(ctx.map_or(NO_CONTEXT, |c| c as u32 + 1), Ordering::Relaxed);
    ctx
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

// ---- MMIO helpers (same volatile pattern as UART) ----

#[inline(always)]
fn mmio_read32(addr: usize) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[inline(always)]
fn mmio_write32(addr: usize, val: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

// ---- Public API ----

/// The sources this kernel tracks (Kconfig `PLIC_MAX_SOURCES`): the tables
/// below are sized by it; which of them exist is [`init_global`]'s probe.
pub const MAX_IRQS: u32 = azos_limits::PLIC_MAX_SOURCES as u32;

/// Initialize the PLIC for `hart`: the global half once ([`init_global`]),
/// then this hart's own context ([`init_hart`]).
///
/// Every hart that takes supervisor external interrupts calls this (the boot
/// hart in its interrupt bring-up, each secondary in `secondary_main`).
/// Before, it rewrote every source's priority to 1 on each call: priorities
/// are global, so a second call — a secondary's init, or any later re-init —
/// unmasked the ring-3 lines `user_irq` holds masked at priority 0 until
/// their ACK.
///
/// `ring3_owned` says whether a source belongs to ring 3 (`user_irq::owned`,
/// which lives above this crate); see [`init_global`].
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

/// The global half of [`init`], effective ONCE: every source's priority to 1
/// ("may interrupt" at threshold 0) and the implemented-source probe. A
/// second call returns at once, and a source ring 3 owns is skipped even on
/// the first (its priority is `user_irq`'s mask: 0 until its ACK), which
/// `ring3_owned` tells.
///
/// Runs at boot before any ring-3 bind, so the probe's read-back cannot race
/// the external-interrupt handler's mask of a live line — which a read-back
/// at bind time would.
pub fn init_global(ring3_owned: fn(u32) -> bool) {
    if GLOBAL_DONE.swap(true, Ordering::AcqRel) {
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

/// The per-hart half of [`init`]: this hart's S-mode context accepts every
/// priority above 0 (threshold 0; OpenSBI leaves it at 7, "mask all"). The
/// context's enable bits are left alone: they are the routing
/// (`user_irq::bind`), and a re-init must not drop it. No-op when `hart` has
/// no S-mode context ([`s_context`]).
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
    if irq == 0 || irq >= MAX_IRQS { return; }
    mmio_write32(priority_addr(irq), priority & 0x7);
}

/// Serialises the read-modify-write of the enable words. Each context's
/// enable bits share 32-bit words, and they change at run
/// time from any hart: a ring-3 bind routes its line to the binding task's
/// hart (`user_irq::bind`), and [`complete`] toggles a bit a concurrent
/// re-route cleared. Linux holds `plic_handler::enable_lock` for the same
/// reason. Taken with interrupts off: [`complete`] takes it from the
/// external-interrupt handler.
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

/// Signal completion of interrupt handling.
///
/// # A source disabled for this context between claim and complete
///
/// Per the PLIC spec: "If the completion ID does not match an interrupt
/// source that is currently enabled for the target, the completion is
/// silently ignored." That happens when a ring-3 line is re-routed to
/// another hart (`user_irq::bind`, which disables the old context first)
/// while this hart has it claimed. Skipping the write — what this function
/// used to do — leaves the source claimed at the gateway forever: it never
/// interrupts again. Linux's `plic_irq_eoi` enables the source for this
/// context, writes the completion, and disables it again; so does this, under
/// [`ENABLE_LOCK`]. The common path (bit set) is unchanged: one read, one
/// write.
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
    // Re-read enable register from hardware (not a cached software flag).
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

/// [`complete`]'s rare half, out of line so the common path stays as it was.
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
