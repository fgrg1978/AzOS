// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot-stack depth from the paint pattern `boot.S` writes, and aarch64 interrupt-stack arming.

use crate::*;

/// Must match the `li t2` value `boot.S` paints before the first call.
const BOOT_STACK_PAINT: u64 = 0x5354_414B_5354_414B;

/// Lowest word that no longer holds `BOOT_STACK_PAINT`. A word in the red zone is an overflow into the last statics.
pub(crate) fn boot_stack_report() {
    let redzone = unsafe { &_stack_redzone as *const u8 as usize };
    let start   = unsafe { &_stack_start   as *const u8 as usize };
    let end     = unsafe { &_stack_end     as *const u8 as usize };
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
#[cfg_attr(
    not(any(target_arch = "riscv64", feature = "boot-selftests")),
    expect(dead_code, reason = "stack checks run on RISC-V or in boot self-tests")
)]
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


#[cfg(all(target_arch = "aarch64", feature = "boot-selftests"))]
pub(crate) fn aarch64_irq_stack_intact() -> bool {
    use azos_arch::{Cpu, ARCH};
    irq_stack_magic_intact(ARCH.percpu_base())
}
