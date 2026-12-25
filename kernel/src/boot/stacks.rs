// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot-stack depth from the paint pattern `boot.S` writes, and aarch64 interrupt-stack arming.

use crate::*;

/// Must match the `li t2` value `boot.S` paints before the first call.
const BOOT_STACK_PAINT: u64 = 0x5354_414B_5354_414B;

/// Lowest word that no longer holds `BOOT_STACK_PAINT`. A word in the red zone is an overflow into the last statics.
pub(crate) fn boot_stack_report() {
    let redzone = &raw const _stack_redzone as usize;
    let start   = &raw const _stack_start as usize;
    let end     = &raw const _stack_end as usize;
    let deepest = (redzone..end)
        .step_by(8)
        .find(|&a| unsafe { core::ptr::read_volatile(a as *const u64) } != BOOT_STACK_PAINT)
        .unwrap_or(end);
    if deepest == redzone {
        // The bottom word is written: the overflow went through the red zone, so how far is unknown.
        azos_records::kerr!("[MM] Boot stack FAILED: overflowed through its {} KiB red zone ({} KiB stack)",
            (start - redzone) >> 10, (end - start) >> 10);
    } else if deepest < start {
        azos_records::kerr!("[MM] Boot stack FAILED: overflowed {} KiB into its {} KiB red zone ({} KiB stack)",
            (start - deepest) >> 10, (start - redzone) >> 10, (end - start) >> 10);
    } else {
        kprintln!("[MM] Boot stack: {} of {} KiB used", (end - deepest) >> 10, (end - start) >> 10);
    }
}

/// Magic word, then publish. Before `cpu` can take an interrupt.
pub(crate) fn arm_irq_stack(cpu: usize, base: usize) {
    // SAFETY: `base` is the bottom of a stack nothing runs on yet.
    unsafe { (base as *mut u64).write_volatile(IRQ_STACK_MAGIC) };
    AZOS_IRQ_STACK_BASE[cpu].store(base, core::sync::atomic::Ordering::Release);
}


#[inline]
pub(crate) fn irq_stack_base(cpu: usize) -> usize {
    AZOS_IRQ_STACK_BASE.get(cpu).map_or(0, |b| b.load(core::sync::atomic::Ordering::Relaxed))
}

/// True while the magic word is intact, and for a CPU with no stack.
#[inline]
pub(crate) fn irq_stack_magic_intact(cpu: usize) -> bool {
    let base = irq_stack_base(cpu);
    // SAFETY: an armed stack is mapped for the kernel's lifetime.
    base == 0 || unsafe { (base as *const u64).read_volatile() } == IRQ_STACK_MAGIC
}

/// Static: armed before interrupts, which is before the per-CPU areas exist.
pub(crate) fn boot_irq_stack_base() -> usize {
    (&raw const boot_irq_stack) as usize
}

/// Before IRQs are unmasked. A first interrupt before this would check an unpublished bound.
#[cfg(target_arch = "aarch64")]
pub(crate) fn aarch64_irq_stacks_arm() {
    use azos_arch::{Cpu, ARCH};
    let cpu = ARCH.percpu_base();
    let base0 = boot_irq_stack_base();
    arm_irq_stack(cpu, base0);
    entry::aarch64::set_irq_stack_bounds(base0, base0 + IRQ_STACK_SIZE);
}

// Interrupts stay masked while this CPU's interrupt stack is another word: the entry would run on it.
#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn irq_stack_overflow_is_seen() {
        use azos_arch::{Interrupts, ARCH};
        use core::sync::atomic::{AtomicU64, Ordering};
        let bottom = AtomicU64::new(0);
        let state = ARCH.disable_all();
        let cpu = azos_sched::smp::current_cpu_id();
        let own = irq_stack_base(cpu);
        if own == 0 {
            ARCH.restore(state);
            return Err("this CPU has no interrupt stack");
        }
        let running = irq_stack_magic_intact(cpu);
        arm_irq_stack(cpu, bottom.as_ptr() as usize);
        let armed = irq_stack_magic_intact(cpu);
        bottom.store(!IRQ_STACK_MAGIC, Ordering::Relaxed);
        let overwritten = irq_stack_magic_intact(cpu);
        arm_irq_stack(cpu, own);
        ARCH.restore(state);
        if !running || !armed {
            Err("an intact interrupt stack reads as overflowed")
        } else if overwritten {
            Err("an overwritten bottom word was not seen")
        } else {
            Ok(())
        }
    }
}
