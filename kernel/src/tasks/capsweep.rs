// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The task that settles the warrant tree after a close, an exit or the rest of a revoke, so that no task's call pays for another's.

use crate::kprintln;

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
        WORK.wait_if(|| !azos_caps::cap_store::sweep_ready());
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
