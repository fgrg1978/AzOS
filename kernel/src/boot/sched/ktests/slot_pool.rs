// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The task pool's bookkeeping against a sweep of the pool: the free-slot set, the per-CPU count of band tasks pinned to a CPU, and the remote-wake bit a freed slot must not carry.
// Canary `bound-band-drift`: `not ok` (the unpin and the exit stay counted). Canary `slot-free-on-wake-list`: `not ok`.

use azos_sync::waitqueue::WaitQueue;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const BAND_PRIO: u32 = 9;
static Q: WaitQueue = WaitQueue::new();
static GO: AtomicBool = AtomicBool::new(false);
static TID: AtomicU32 = AtomicU32::new(0);

fn pinned(_: usize) {
    TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !GO.load(Ordering::Acquire) {
        Q.wait_if(|| !GO.load(Ordering::Acquire));
    }
}

azos_ktest::ktest_late! {
    fn bound_band_follows_pin_and_priority() {
        use azos_sched::scheduler::{bound_band_drift, bound_band_tasks, ktest_set_pin};
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        let before = bound_band_tasks(cpu);
        azos_sched::task_create_affinity("band-pin", pinned, 0, BAND_PRIO, cpu as i8);
        crate::ktest::wait("the pinned band task never started", || TID.load(Ordering::Acquire) != 0)?;
        let tid = TID.load(Ordering::Acquire);
        if bound_band_tasks(cpu) != before + 1 {
            return Err("a band task pinned at creation is not counted on its CPU");
        }
        crate::ktest::wait("the count and a sweep of the pool disagree", || bound_band_drift() == 0)?;
        ktest_set_pin(tid, -1);
        if bound_band_tasks(cpu) != before {
            return Err("an unpinned band task is still counted on the CPU it left");
        }
        ktest_set_pin(tid, cpu as i8);
        if bound_band_tasks(cpu) != before + 1 {
            return Err("a band task pinned again is not counted");
        }
        GO.store(true, Ordering::Release);
        Q.wake_all();
        crate::ktest::wait("an exited band task is still counted", || bound_band_tasks(cpu) == before)?;
        crate::ktest::wait("the count and a sweep of the pool disagree after the exit", || bound_band_drift() == 0)
    }
}

azos_ktest::ktest_late! {
    fn free_set_matches_the_pool() {
        crate::ktest::wait("the free-slot set and TASK_VALID disagree", || azos_sched::scheduler::slot_pool_drift() == 0)
    }
}

azos_ktest::ktest_late! {
    fn slot_free_sees_wake_list() {
        if azos_sched::scheduler::slot_free_on_wake_list() != 0 {
            return Err("a slot was freed while it sat on a remote-wake list");
        }
        if !azos_sched::scheduler::ktest_slot_free_probe() {
            return Err("a slot freed with its remote-wake bit set is not counted");
        }
        Ok(())
    }
}
