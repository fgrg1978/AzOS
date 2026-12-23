// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `preempt::depth` is the caller's own while the caller moves between harts.

use crate::preempt;
use core::sync::atomic::{AtomicU32, Ordering};

/// Which windows of a read the task loses its hart in (bit n: the nth), and how many there were.
static STRIKES: AtomicU32 = AtomicU32::new(0);
static WINDOWS: AtomicU32 = AtomicU32::new(0);

/// The task is switched out for one that opens a section at once, and goes on on the other hart, which ran nothing.
fn leaves_a_busy_hart() {
    use azos_arch::Interrupts;
    let n = WINDOWS.fetch_add(1, Ordering::Relaxed);
    if STRIKES.load(Ordering::Relaxed) >> n & 1 != 0 && azos_arch::ARCH.interrupts_enabled() {
        let other = 1 - azos_arch::Cpu::hart_id(&azos_arch::ARCH);
        core::mem::forget(preempt::critical_section());
        azos_arch::set_hart(other);
        preempt::force_zero_depth();
    }
    preempt::window_hook::arm(leaves_a_busy_hart);
}

/// A task with no section open reads 0 wherever it is moved while it looks, so no sleep of its is refused.
/// Mutants `depth-other-hart`, `depth-second-look-unmasked`.
#[test]
fn depth_is_the_callers_own() {
    let _g = crate::tests::guard();
    for strikes in 0..8u32 {
        for hart in [1, 0] {
            azos_arch::set_hart(hart);
            preempt::force_zero_depth();
        }
        STRIKES.store(strikes, Ordering::Relaxed);
        WINDOWS.store(0, Ordering::Relaxed);
        preempt::window_hook::arm(leaves_a_busy_hart);
        let seen = preempt::depth();
        preempt::window_hook::clear();
        assert_eq!(seen, 0, "moved in windows {strikes:#b}: the depth read is another task's");
        assert!(azos_arch::Interrupts::interrupts_enabled(&azos_arch::ARCH), "the look leaves interrupts as they were");
        assert!(preempt::may_block());
    }
    // Its own section is seen with interrupts on and off, and nothing moves it.
    let own = preempt::critical_section();
    assert_eq!((preempt::depth(), preempt::may_block()), (1, false));
    azos_arch::set_sie(false);
    assert_eq!(preempt::depth(), 1);
    azos_arch::set_sie(true);
    drop(own);
    for hart in [1, 0] {
        azos_arch::set_hart(hart);
        preempt::force_zero_depth();
    }
}
