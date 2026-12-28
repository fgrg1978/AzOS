// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The task that settles the warrant tree after a close, an exit or the rest of a revoke, and closes the files and sockets a revoke took
//! back, so that no task's call pays for another's. It also ends a server group whose last serve capability reached its deadline.

use crate::kprintln;

use azos_caps::cap::serving;
use azos_sync::waitstat::Site;
use azos_syscall::file_lease;

static WORK: azos_sync::WaitQueue = azos_sync::WaitQueue::new();

fn wake() {
    if !WORK.is_empty() {
        WORK.wake_all();
    }
}

fn capsweep_task(_: usize) {
    loop {
        // No wake is lost: the debt is stored before `wake` asks whether anyone waits, which takes the queue's lock, and it is read
        // here under that lock.
        let file_end = file_lease::next_end();
        let serve_end = serving::next_end();
        let end = serve_end.min(file_end.unwrap_or(serving::NEVER));
        let nothing = || !azos_caps::cap_store::sweep_ready() && serving::next_end() == serve_end && file_lease::next_end() == file_end;
        // The end of a serve capability wakes nobody: the sleep is cut to it.
        let left = serving::time_left(end);
        if left == 0 {
            // Reached.
        } else if azos_caps::cap_store::withdrawn_waits() {
            // A step of a transfer that ends wakes nobody when no capability was asked for it.
            WORK.wait_if_for_ns(Site::Claim, left, nothing);
        } else if end != serving::NEVER || file_end.is_some() {
            WORK.wait_if_up_to(left, nothing);
        } else {
            WORK.wait_if(nothing);
        }
        file_lease::end_due();
        serving::end_due();
        azos_caps::cap_store::end_withdrawn();
        azos_caps::cap_store::sweep();
    }
}

/// Beside the RCU callback task: outside the real-time set, or on CPU 0 below every real-time task when that set is every CPU, so a
/// machine of one CPU sweeps in what its real-time tasks leave. Before any user task.
pub(crate) fn create_capsweep_task() {
    let (cpu, _) = azos_sync::qsbr::callback_placement();
    azos_sched::task_create_affinity("capsweep", capsweep_task, 0, azos_limits::RCU_CALLBACK_PRIORITY as u32, cpu as i8);
    azos_caps::cap_store::set_sweeper_hook(wake);
    kprintln!("[SCHED] Created capsweep task (prio {}, CPU {})", azos_limits::RCU_CALLBACK_PRIORITY, cpu);
}
