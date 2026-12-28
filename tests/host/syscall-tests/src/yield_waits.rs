// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `task_yield` only counts: it does not move the clock. The block hook moves the clock to the sleep's deadline.
// CANARY: make `wait_until_ms` yield instead of sleeping: the test reads a clock that never moved.

use azos_drv_irqchip::clint::{get_time, set_time};
use azos_time::TIMER_FREQ;
use azos_sched::{BlockOutcome, WaitReason};

const TICKS_PER_MS: u64 = TIMER_FREQ / 1000;


pub(super) fn arm_sleep(mut on_wake: impl FnMut(u64) + Send + 'static) {
    azos_sched::shim_arm_yield();
    azos_sched::shim_arm_block_outcome(BlockOutcome::Returned);
    azos_sched::shim_set_block_hook(Some(Box::new(move |r| {
        if let WaitReason::Timer(deadline) = r {
            if deadline > get_time() {
                set_time(deadline);
            }
            on_wake(get_time());
        }
    })));
}

fn timer_blocks() -> usize {
    azos_sched::shim_take_blocks()
        .into_iter()
        .filter(|r| matches!(r, WaitReason::Timer(_)))
        .count()
}

/// A condition that turns true during the last step is reported, not timed out.
#[test]
fn wait_until_ms_reports_a_condition_met_in_the_last_step() {
    let _g = super::harness::serial();
    arm_sleep(|_| {});
    let mut looks = 0u32;
    let ok = crate::sleep::wait_until_ms(10, 5, || {
        looks += 1;
        get_time() >= 10 * TICKS_PER_MS
    });
    assert!(ok, "true at the deadline must count");
    assert_eq!(looks, 3, "at 0, 5 and 10 ms");
}
