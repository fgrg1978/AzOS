// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One kernel task runs every installed [`azos_ext_api::Enforcer`] at its period. It latches and records. Choosing a motion is ring 3's.

use azos_time::{freq, now};

/// Real-time band with the system watchdog, below the effect loops it never preempts.
pub const ENFORCE_PRIORITY: u32 = azos_sched::WATCHDOG_PRIORITY;

/// Most enforcers the task tracks. Each manifest asserts its count at build time, and boot asserts the sum.
pub const MAX_ENFORCERS: usize = 8;

pub fn enforcer_count() -> usize {
    let mut n = 0;
    crate::providers::each_enforcer(|_| n += 1);
    n
}

/// Longest sleep, whatever the enforcers' periods: the hardware watchdog's feed stalls on this heartbeat after 400 ms, four of these.
const BEAT_MS: u64 = 100;

pub fn enforce_task(_: usize) {
    let mut due = [0u64; MAX_ENFORCERS];
    loop {
        azos_sched::rt::stop_turn();
        let t = now();
        let mut next = u64::MAX;
        let mut i = 0;
        crate::providers::each_enforcer(|e| {
            if i < MAX_ENFORCERS {
                if t >= due[i] {
                    (e.tick)(t);
                    due[i] = t + (freq() * e.period_ms.max(1) as u64 / 1000).max(1);
                }
                next = next.min(due[i]);
            }
            i += 1;
        });
        next = next.min(t + freq() * BEAT_MS / 1000);
        crate::watchdog::ran_here(crate::liveness::Loop::Enforcement);
        crate::watchdog::ENFORCE_HEARTBEAT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        azos_sched::task_block(azos_sched::WaitReason::Timer(next));
    }
}
