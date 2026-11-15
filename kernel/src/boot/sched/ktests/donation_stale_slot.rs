// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A priority boost resolves the target's slot, then takes its donation lock
// and raises it. If the target exits and its slot goes to a new task in
// between, the new task must keep its own priority: the donor's return can
// never find it, so a boost that landed would stay for that task's life. The
// hook frees and refills the slot inside the window. Canary
// `donation-stale-slot-canary` (the lock does not check the slot's TID):
// `not ok`.

use azos_sched::scheduler::idx_for_tid;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const PRIO: u32 = 20;
const BOOST: u32 = 14;
const TRIES: u32 = 8;
static GO: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
static OLD: AtomicU32 = AtomicU32::new(0);
static NEW: AtomicU32 = AtomicU32::new(0);

fn old(_: usize) {
    OLD.store(azos_sched::current_task_tid(), Ordering::Release);
    while !GO.load(Ordering::Acquire) {
        azos_sched::task_yield();
    }
}

fn new(_: usize) {
    NEW.store(azos_sched::current_task_tid(), Ordering::Release);
    while !DONE.load(Ordering::Acquire) {
        azos_sched::task_yield();
    }
}

azos_ktest::ktest_late! {
    fn donation_boost_leaves_a_reused_slot_alone() {
        for _ in 0..TRIES {
            for f in [&GO, &DONE] {
                f.store(false, Ordering::Release);
            }
            OLD.store(0, Ordering::Release);
            NEW.store(0, Ordering::Release);
            azos_sched::task_create("don-old", old, 0, PRIO);
            crate::ktest::wait("the old task never started", || OLD.load(Ordering::Acquire) != 0)?;
            let tid = OLD.load(Ordering::Acquire);
            let Some(slot) = idx_for_tid(tid) else { return Err("the old task has no slot") };
            let mut fail = None;
            azos_sched::scheduler::ktest_boost_between(tid, BOOST, || {
                GO.store(true, Ordering::Release);
                if let Err(e) = crate::ktest::wait("the old slot was never freed", || idx_for_tid(tid).is_none()) {
                    fail = Some(e);
                    return;
                }
                azos_sched::task_create("don-new", new, 0, PRIO);
                if let Err(e) = crate::ktest::wait("the new task never started", || NEW.load(Ordering::Acquire) != 0) {
                    fail = Some(e);
                }
            });
            if let Some(e) = fail {
                return Err(e);
            }
            let new_tid = NEW.load(Ordering::Acquire);
            let prio = azos_sched::scheduler::task_priority(new_tid);
            let same = idx_for_tid(new_tid) == Some(slot);
            DONE.store(true, Ordering::Release);
            crate::ktest::wait("the new task never exited", || idx_for_tid(new_tid).is_none())?;
            if !same {
                continue;
            }
            return if prio != Some(PRIO) {
                Err("a boost for an exited TID raised the slot's new task")
            } else {
                Ok(())
            };
        }
        Err("the old slot was never reused")
    }
}
