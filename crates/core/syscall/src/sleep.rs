// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Blocks on `WaitReason::Timer`. A deadline past the programmed tick waits for that tick. A later one is programmed in.

use azos_abi::time::ns_to_ticks_ceil;
use azos_time::{now as get_time, TIMER_FREQ};

/// A wake stamped for another reason blocks again. Preemption off would refuse every turn, so that caller spins.
fn block_until(deadline: u64) {
    use azos_sched::{task_block_killable, BlockOutcome, WaitReason};
    while get_time() < deadline {
        if task_block_killable(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
            // A forced kill ends the sleep. The task dies at its next syscall.
            if azos_sched::current_task_killed() {
                return;
            }
            while get_time() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}

/// Until `deadline_ns` on the counter, or that many nanoseconds from now with `SLEEP_RELATIVE`. 0 after a block, 1 if already past, `Invalid` for an unknown flag.
pub fn sys_sleep_until(deadline_ns: u64, flags: u64) -> i64 {
    if flags & !azos_abi::syscall_nr::SLEEP_RELATIVE != 0 {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    let deadline = if flags & azos_abi::syscall_nr::SLEEP_RELATIVE != 0 {
        get_time().saturating_add(ns_to_ticks_ceil(deadline_ns, TIMER_FREQ))
    } else {
        ns_to_ticks_ceil(deadline_ns, TIMER_FREQ)
    };
    if get_time() >= deadline {
        return 1;
    }
    block_until(deadline);
    0
}

pub fn ms_to_ticks(ms: u64) -> u64 {
    ns_to_ticks_ceil(ms.saturating_mul(1_000_000), TIMER_FREQ)
}

/// A `task_yield` loop only runs tasks at this priority or above, and a yield bound measures host CPU, not time.
pub fn sleep_ms(ms: u64) {
    sleep_until_tick(get_time().saturating_add(ms_to_ticks(ms)));
}

/// Same loop as `block_until`, copied so the `SYS_SLEEP_UNTIL` arm stays inlined (`sleep-until0`).
pub(crate) fn sleep_until_tick(deadline: u64) {
    use azos_sched::{task_block_outcome, BlockOutcome, WaitReason};
    while get_time() < deadline {
        if task_block_outcome(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
            while get_time() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}

/// `ready()` is asked before any sleep and once more after the deadline. `step_ms` is at least 1.
pub fn wait_until_ms(timeout_ms: u64, step_ms: u64, mut ready: impl FnMut() -> bool) -> bool {
    let deadline = get_time().saturating_add(ms_to_ticks(timeout_ms));
    let step = ms_to_ticks(step_ms.max(1));
    loop {
        if ready() {
            return true;
        }
        let t = get_time();
        if t >= deadline {
            return false;
        }
        sleep_until_tick(t.saturating_add(step).min(deadline));
    }
}

/// Should an interruptible wait end with `Interrupted` now? A stop request
/// (`SYS_STOP`), or, for a Linux task, a signal its mask does not block
/// (it is delivered at this call's return to user mode).
pub(crate) fn stop_requested() -> bool {
    if azos_sched::scheduler::current_stop_request().is_some() {
        return true;
    }
    #[cfg(feature = "personality-linux")]
    if azos_sched::scheduler::signal::current_deliverable() {
        return true;
    }
    false
}
