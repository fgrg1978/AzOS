// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The rate is set after the timer is armed (CONFIG.INI, the power capability): each re-arm must read it.
// It reads the tick's own instant, not the comparator: a sleeper or a slice end armed sooner would hide an old rate.
// Canary `tick-rate-fixed`: `not ok`.

use azos_arch::{Interrupts, ARCH};
use azos_time::timer_arm::NOT_ARMED;
use azos_time::{now, sched_hz_get, sched_hz_set, TIMER_FREQ};

const TIMES_FASTER: u64 = 4;
const OLD_PERIODS: u64 = 10;

/// The farthest tick seen while this CPU stays busy, once the tick armed at the old rate has passed. `None`: no periodic tick was running.
fn farthest_tick(old: u64) -> Option<u64> {
    let start = now();
    let mut far = None;
    while now() < start + OLD_PERIODS * old {
        let prev = ARCH.disable_all();
        let due = azos_time::tick_due();
        let at = now();
        ARCH.restore(prev);
        if at > start + 2 * old && due != NOT_ARMED {
            far = far.max(Some(due.saturating_sub(at)));
        }
        core::hint::spin_loop();
    }
    far
}

azos_ktest::ktest_late! {
    fn tick_follows_the_rate_that_is_set() {
        let hz = sched_hz_get();
        let fast = hz * TIMES_FASTER;
        sched_hz_set(fast);
        if sched_hz_get() != fast {
            return azos_ktest::skip!("the configured rate leaves no room for one four times faster");
        }
        let far = farthest_tick(TIMER_FREQ / hz);
        sched_hz_set(hz);
        match far {
            None => Err("no periodic tick ran on a busy CPU"),
            Some(left) if left > TIMER_FREQ / fast => Err("the tick kept its old rate after the rate was set"),
            Some(_) => Ok(()),
        }
    }
}
