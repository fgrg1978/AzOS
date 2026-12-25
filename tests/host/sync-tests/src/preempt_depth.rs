// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `preempt::depth` and the debt a guard pays are the caller's own while the caller moves between harts.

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

/// The tick switches the task out, which pays what its hart owed, and then a task woken there records a debt of its own.
fn tick_moves_the_task() {
    preempt::clear_need_resched();
    preempt::set_need_resched();
    azos_arch::set_hart(1 - azos_arch::Cpu::hart_id(&azos_arch::ARCH));
}

/// The same tick, wherever it can land once the section is over.
fn tick_in_any_window() {
    if azos_arch::Interrupts::interrupts_enabled(&azos_arch::ARCH) && !preempt::disabled() {
        tick_moves_the_task();
    } else {
        preempt::window_hook::arm(tick_in_any_window);
    }
}

fn flag_of(hart: usize) -> bool {
    azos_arch::set_hart(hart);
    preempt::need_resched()
}

/// A section that ends and loses its hart before it looks at the flag leaves the flag of that hart to the task there.
/// Mutant `resched-flag-other-cpu`.
#[test]
fn drop_spares_other_harts_debt() {
    let _g = crate::tests::guard();
    crate::tests::arm_callback();
    let own = preempt::critical_section();
    azos_arch::arm_on_sstatus_read(tick_moves_the_task);
    drop(own);
    let calls = crate::tests::CALLS.load(Ordering::Relaxed);
    assert_eq!(azos_arch::Cpu::hart_id(&azos_arch::ARCH), 1, "the task was moved inside the drop");
    assert_eq!((flag_of(0), flag_of(1)), (true, false), "the woken task keeps the debt recorded for it");
    assert_eq!(calls, 0, "the hart the task runs on owed nothing");
    for hart in [1, 0] {
        azos_arch::set_hart(hart);
        preempt::force_zero_depth();
    }
}

/// The flag is read and cleared on one hart: no tick lands between the two steps. Mutant `resched-debt-unmasked`.
#[test]
fn debt_taken_on_one_hart() {
    let _g = crate::tests::guard();
    crate::tests::arm_callback();
    let own = preempt::critical_section();
    preempt::set_need_resched();
    preempt::window_hook::arm(tick_in_any_window);
    drop(own);
    preempt::window_hook::clear();
    assert_eq!(azos_arch::Cpu::hart_id(&azos_arch::ARCH), 0, "a tick moved the task between the slot and its flag");
    assert_eq!(crate::tests::CALLS.load(Ordering::Relaxed), 1, "its own debt is paid once");
    assert!(!preempt::need_resched());
    assert!(azos_arch::Interrupts::interrupts_enabled(&azos_arch::ARCH), "interrupts are left as they were");
}
