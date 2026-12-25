// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// PLIC for external interrupts. The window and each hart's supervisor context
/// come from the device tree ([`configure`]). With no tree, the layout is
/// QEMU `virt`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::plic_map::{ContextMap, NO_CONTEXT, UNRESOLVED};
use crate::api_impl::RISCV64 as ARCH;
use crate::Interrupts;
use azos_arch_api::SpinWait as _;

/// QEMU `virt`'s PLIC window. A boot with a device tree, or not on QEMU, always calls [`configure`].
const DEFAULT_BASE: usize = 0x0C00_0000;

static BASE: AtomicUsize = AtomicUsize::new(DEFAULT_BASE);

/// S-mode context for each CPU. The map holds 64 harts from the device tree;
/// the cache covers the kernel's CPUs.
static MAP: ContextMap<64, { azos_limits::NR_CPUS }> = ContextMap::new();

/// MMIO base of the window. Zero means there is no PLIC.
#[inline(always)]
pub fn base() -> usize {
    BASE.load(Ordering::Relaxed)
}

/// Window and `(hart id, S-mode context)` pairs from `interrupts-extended`.
/// A zero window means no PLIC, and nothing is written.
///
/// Boot hart, before device windows are mapped and before [`init`]. A hart
/// the map leaves out (the JH7110's S7 monitor core) has no S-mode context.
/// Accesses for it are skipped; a made-up context would be wrong.
pub fn configure(base: usize, s_contexts: &[(u32, u16)]) {
    BASE.store(base, Ordering::Relaxed);
    MAP.configure(s_contexts);
}

#[inline(always)]
fn priority_addr(irq: u32) -> usize {
    base().wrapping_add((irq as usize) << 2)
}

/// S-mode context of logical CPU `cpu`, or `None` when that hart has none.
///
/// QEMU `virt` gives every hart an M-mode context, then an S-mode one
/// (`2 * hart + 1`). Any other PLIC uses the map from [`configure`]. On the
/// VF2 the S7 monitor core takes context 0 alone, so U74 harts 1..4 have
/// `2 * hart`. `cpu` is the logical id; `azos_percpu::hw_id` is the hart.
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

/// `None` when the hart has no S-mode context. Callers skip the access.
/// Inventing a context would hit the wrong registers.
#[inline(always)]
fn enable_addr(hart: u32, irq: u32) -> Option<usize> {
    Some(enable_addr_of(base(), s_context(hart)?, irq))
}

#[inline(always)]
fn enable_addr_of(base: usize, context: usize, irq: u32) -> usize {
    base.wrapping_add(0x2000).wrapping_add(context << 7).wrapping_add((irq as usize >> 5) << 2)
}

#[inline(always)]
fn threshold_addr(hart: u32) -> Option<usize> {
    let context = s_context(hart)?;
    Some(base().wrapping_add(0x20_0000).wrapping_add(context << 12))
}

#[inline(always)]
fn claim_addr(hart: u32) -> Option<usize> {
    Some(claim_addr_of(base(), s_context(hart)?))
}

#[inline(always)]
fn claim_addr_of(base: usize, context: usize) -> usize {
    base.wrapping_add(0x20_0004).wrapping_add(context << 12)
}

#[inline(always)]
fn mmio_read32(addr: usize) -> u32 {
    // SAFETY: a register of the mapped PLIC window.
    unsafe { azos_arch_api::mmio::read32(addr) }
}

#[inline(always)]
fn mmio_write32(addr: usize, val: u32) {
    // SAFETY: as `mmio_read32`.
    unsafe { azos_arch_api::mmio::write32(addr, val) }
}

/// Sources this kernel tracks (`PLIC_MAX_SOURCES`). The tables are that big;
/// [`init_global`] finds which sources the chip actually implements.
pub const MAX_IRQS: u32 = azos_limits::PLIC_MAX_SOURCES as u32;

/// [`init_global`] once, then [`init_hart`] for this hart.
///
/// Priorities are global. A second call must not write them again: ring 3
/// holds its lines at priority 0 until ACK, and a rewrite would unmask them.
/// `ring3_owned` is `user_irq::owned`.
pub fn init(hart: u32, ring3_owned: fn(u32) -> bool) {
    init_global(ring3_owned);
    init_hart(hart);
}

static GLOBAL_DONE: AtomicBool = AtomicBool::new(false);

const IMPL_WORDS: usize = (MAX_IRQS as usize).div_ceil(32);

/// Sources whose priority register exists. Priority is WARL, so an
/// unimplemented source reads back 0 whatever is written. QEMU `virt` has
/// sources 1..=95 (`riscv,ndev = <0x5f>`); [`MAX_IRQS`] is 128.
static IMPLEMENTED: [AtomicU32; IMPL_WORDS] = [const { AtomicU32::new(0) }; IMPL_WORDS];

/// Priority 1 goes on every source that ring 3 does not own. A non-zero read-back
/// means that register exists. Priority is WARL, so a missing source stays 0.
/// Run this before any ring-3 bind, or the read-back races a mask.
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

/// Threshold 0. OpenSBI leaves 7, which masks every source. Enable bits stay;
/// `user_irq::bind` owns the routing. A hart with no S-mode context has
/// nothing to program.
pub fn init_hart(hart: u32) {
    if let Some(addr) = threshold_addr(hart) {
        mmio_write32(addr, 0);
    }
}

/// Whether [`init_global`] found source `irq`. False until that probe has run.
pub fn implemented(irq: u32) -> bool {
    if irq == 0 || irq >= MAX_IRQS {
        return false;
    }
    IMPLEMENTED[(irq / 32) as usize].load(Ordering::Relaxed) & (1 << (irq % 32)) != 0
}

/// Whether a line can be routed to `hart` at all.
pub fn has_s_context(hart: u32) -> bool {
    s_context(hart).is_some()
}

/// Set `irq`'s priority. Only the low three bits are written (0-7).
pub fn set_priority(irq: u32, priority: u32) {
    if irq == 0 || irq >= MAX_IRQS || base() == 0 { return; }
    mmio_write32(priority_addr(irq), priority & 0x7);
}

/// One lock for every context's enable word. A bind and a completion can both
/// update that same 32-bit register. [`complete`] takes the lock from the
/// external-interrupt handler, so the section also runs with interrupts off.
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
    ARCH.order_device_writes(true);
    ENABLE_LOCK.store(false, Ordering::Release);
    ARCH.restore(saved);
    r
}

fn toggle(addr: usize, irq: u32, on: bool) {
    let bit = 1u32 << (irq % 32);
    with_enable_lock(|| {
        let current = mmio_read32(addr);
        mmio_write32(addr, if on { current | bit } else { current & !bit });
    });
}

/// Enable `irq` for `hart`. A hart with no S-mode context is skipped.
pub fn enable_irq(hart: u32, irq: u32) {
    if irq == 0 || irq >= MAX_IRQS { return; }
    let Some(addr) = enable_addr(hart, irq) else { return; };
    toggle(addr, irq, true);
}

/// Disable `irq` for `hart`. Same skip as [`enable_irq`] when the hart has
/// no S-mode context.
pub fn disable_irq(hart: u32, irq: u32) {
    if irq == 0 || irq >= MAX_IRQS { return; }
    let Some(addr) = enable_addr(hart, irq) else { return; };
    toggle(addr, irq, false);
}

/// Highest-priority pending source, or 0 when the queue is empty. A hart
/// with no S-mode context returns 0 too, which is what an empty claim
/// register reads.
pub fn claim(hart: u32) -> u32 {
    match cached(hart) {
        UNRESOLVED => claim_cold(hart),
        NO_CONTEXT => 0,
        c => mmio_read32(claim_addr_of(base(), c as usize - 1)),
    }
}

/// Context not in the cache yet. Out of line, so the common path needs no frame.
#[cold]
#[inline(never)]
fn claim_cold(hart: u32) -> u32 {
    match claim_addr(hart) {
        Some(addr) => mmio_read32(addr),
        None => 0,
    }
}

/// The PLIC ignores a completion id that is not enabled for the target.
/// A ring-3 re-route (`user_irq::bind`) disables the old context while this
/// hart still has the source claimed. Skipping the write leaves it claimed
/// at the gateway forever. The disabled path enables, completes, and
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

/// Context not in the cache yet. Resolve it out of line, then complete.
#[cold]
#[inline(never)]
fn complete_cold(hart: u32, irq: u32) {
    if s_context(hart).is_some() {
        complete(hart, irq);
    }
}

/// Rare half of [`complete`], for a source disabled on this context.
#[inline(never)]
fn complete_disabled(addr: usize, caddr: usize, irq: u32) {
    let bit = 1u32 << (irq % 32);
    with_enable_lock(|| {
        let current = mmio_read32(addr);
        if current & bit != 0 {
            // Enabled again while we waited (routed back to this hart): write the completion.
            mmio_write32(caddr, irq);
            return;
        }
        mmio_write32(addr, current | bit);
        mmio_write32(caddr, irq);
        mmio_write32(addr, current);
    });
}
