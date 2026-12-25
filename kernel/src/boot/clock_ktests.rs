// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A timeout in `TIMER_FREQ` ticks lasts that long by the raw counter, whatever rate the machine gives it (`CNTFRQ_EL0`, `timebase-frequency`).

use azos_arch::{Cpu as _, ARCH};
use azos_time::{counter_freq, TIMER_FREQ};

const TIMEOUT_MS: u64 = 50;
/// Far above a loaded host's delay, far below the 40-fold of an unscaled clock.
const LATEST_MS: u64 = 1000;

azos_ktest::ktest_late! {
    fn clock_timeout_holds_against_counter() {
        let hz = counter_freq();
        // A host pause lengthens one timeout; an unscaled clock, all of them.
        let (mut counter_ms, mut clock_ms) = (0, 0);
        for _ in 0..3 {
            let (c0, t0) = (azos_arch::timer::counter(), ARCH.now_ticks());
            azos_sched::task_block(azos_sched::WaitReason::Timer(t0 + TIMER_FREQ * TIMEOUT_MS / 1000));
            let (c1, t1) = (azos_arch::timer::counter(), ARCH.now_ticks());
            counter_ms = (c1 - c0) * 1000 / hz;
            clock_ms = (t1 - t0) * 1000 / TIMER_FREQ;
            if counter_ms <= LATEST_MS {
                break;
            }
        }
        azos_records::kprintln!(
            "# clock: counter {} Hz, clock {} Hz: a {} ms timeout took {} ms by the counter, {} ms by the clock",
            hz, TIMER_FREQ, TIMEOUT_MS, counter_ms, clock_ms
        );
        if counter_ms + 1 < TIMEOUT_MS {
            return Err("the timeout ended early by the counter");
        }
        if counter_ms > LATEST_MS {
            return Err("the timeout ran long by the counter");
        }
        if clock_ms.abs_diff(counter_ms) > 1 + counter_ms / 50 {
            return Err("the clock and the counter disagree about the time");
        }
        Ok(())
    }
}
