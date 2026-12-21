// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! First enqueue of a prepared spawn. Only its creator can publish it or cancel it.

use super::*;
use core::marker::PhantomData;

// Usually zero. Exit only walks the children when this task left a prepare unfinished.
static OUTSTANDING: [AtomicUsize; MAX_TASKS] = [const { AtomicUsize::new(0) }; MAX_TASKS];

pub(crate) struct HeldChild {
    idx: usize,
    tid: u32,
    // The parent owns both the token and writes to the child's user stack.
    _local: PhantomData<*mut ()>,
}

impl HeldChild {
    pub(crate) fn create(name: &str, priority: u32, affinity: i8, mut init: TaskInit) -> Option<Self> {
        let (parent, tid) = current_task_slot()?;
        init.parent = tid;
        let idx = lifecycle::try_task_create_in_state(
            name, crate::process::fork_child_entry, 0, priority, affinity, init, TaskState::Held,
        )?;
        OUTSTANDING[parent].fetch_add(1, Ordering::Relaxed);
        Some(Self { idx, tid: TASKS[idx].tid(), _local: PhantomData })
    }

    pub(crate) fn slot(&self) -> usize { self.idx }
    pub(crate) fn tid(&self) -> u32 { self.tid }

    pub(crate) fn release(&mut self, entry: u64, sp: u64, satp: u64, regs: &crate::task::UserRegs) -> bool {
        self.finished(publish_fork_ctx(self.idx, self.tid, ChildStart::Spawn, entry, sp, satp, regs))
    }

    pub(crate) fn cancel(&mut self) -> bool {
        self.finished(cancel_child(self.idx, self.tid, StopReason::RESOURCE))
    }

    fn finished(&mut self, enqueued: bool) -> bool {
        if enqueued {
            self.tid = 0;
            OUTSTANDING[my_idx()].fetch_sub(1, Ordering::Relaxed);
        }
        enqueued
    }
}

impl Drop for HeldChild {
    fn drop(&mut self) {
        if self.tid != 0 {
            self.cancel();
        }
    }
}

fn cancel_child(idx: usize, tid: u32, reason: StopReason) -> bool {
    fn exit(_: usize) {
        exit_if_forced();
        task_exit_with_code(-1);
    }
    finish_child(idx, tid, ChildStart::Cancel(reason), |task| task.entry_fn = exit as fn(usize) as usize)
}

pub(super) fn cancel_on_exit(parent: usize) {
    if OUTSTANDING[parent].load(Ordering::Relaxed) == 0 {
        return;
    }
    let owner = TASKS[parent].tid();
    for idx in 0..MAX_TASKS {
        if PARENT_TID[idx].load(Ordering::Relaxed) != owner {
            continue;
        }
        let Some(tid) = tid_for_idx(idx) else { continue };
        // finish_child rechecks parent, identity and Held together under the pool lock.
        if cancel_child(idx, tid, StopReason::PARENT_ENDED) {
            OUTSTANDING[parent].fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "ktest")]
pub fn ktest_spawn_held(tid: u32) -> bool {
    idx_for_tid(tid).is_some_and(|idx| {
        let task = &TASKS[idx];
        task.state_acquire() == TaskState::Held && !task.queued.load(Ordering::Acquire)
            && rt::ktest_running_on(idx).is_none()
    })
}
