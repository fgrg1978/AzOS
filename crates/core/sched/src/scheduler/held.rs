// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! First enqueue of a new process, fork or thread. Until its creator releases or cancels it, it is in no queue: nothing can run it or end it.

use super::*;
use core::marker::PhantomData;

// Usually zero. Exit only walks the children when this task left a prepare unfinished.
static OUTSTANDING: [AtomicUsize; MAX_TASKS] = [const { AtomicUsize::new(0) }; MAX_TASKS];
/// Who may release or cancel the task held in a slot. Not its parent: a thread has none, and a fork by a thread is its process's.
static CREATOR: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// The slot `idx` is being filled with a held task of the caller's. Under the pool lock: whoever sees it held sees its creator.
pub(super) fn made_by_caller(idx: usize) {
    CREATOR[idx].store(current_task_tid(), Ordering::Relaxed);
}

pub(crate) struct HeldChild {
    idx: usize,
    tid: u32,
    // The parent owns both the token and writes to the child's user stack.
    _local: PhantomData<*mut ()>,
}

impl HeldChild {
    pub(crate) fn create(name: &str, priority: u32, affinity: i8, init: TaskInit) -> Option<Self> {
        let (creator, _) = current_task_slot()?;
        let idx = lifecycle::try_task_create_in_state(
            name, crate::process::fork_child_entry, 0, priority, affinity, init, TaskState::Held,
        )?;
        OUTSTANDING[creator].fetch_add(1, Ordering::Relaxed);
        Some(Self { idx, tid: TASKS[idx].tid(), _local: PhantomData })
    }

    pub(crate) fn slot(&self) -> usize { self.idx }
    pub(crate) fn tid(&self) -> u32 { self.tid }

    pub(crate) fn release(&mut self, entry: u64, sp: u64, satp: u64, regs: &crate::task::UserRegs) -> bool {
        self.finished(publish_child(self.idx, self.tid, entry, sp, satp, regs))
    }

    pub(crate) fn cancel(&mut self) -> bool {
        self.finished(cancel_child(self.idx, self.tid, StopReason::RESOURCE))
    }

    /// [`Self::cancel`] a child the caller is about to answer for: it leaves no exit notice, so no `wait` presents it.
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    pub(crate) fn abandon(&mut self) -> bool {
        PARENT_TID[self.idx].store(0, Ordering::Relaxed);
        self.cancel()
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
    finish_child(idx, tid, ChildStart::Cancel(reason), |task| {
        task.entry_fn = exit as fn(usize) as usize;
        // The create answers an error, and the caller may free the word at once.
        let _ = crate::group::take_clear_tid(idx);
        // A thread its creator gives up ends alone: an exit of its own that is not marked so ends the process.
        if crate::group::lead_of_idx(idx) != 0 {
            crate::group::mark_thread_only(idx);
        }
    })
}

pub(super) fn cancel_on_exit(creator: usize) {
    if OUTSTANDING[creator].load(Ordering::Relaxed) == 0 {
        return;
    }
    let owner = TASKS[creator].tid();
    for idx in 0..MAX_TASKS {
        if CREATOR[idx].load(Ordering::Relaxed) != owner {
            continue;
        }
        let Some(tid) = tid_for_idx(idx) else { continue };
        // finish_child rechecks creator, identity and Held together under the pool lock.
        if cancel_child(idx, tid, StopReason::PARENT_ENDED) {
            OUTSTANDING[creator].fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// May the caller finish the child `tid` of slot `idx`? Under the pool lock.
pub(super) fn held_by(idx: usize, tid: u32, creator: u32) -> bool {
    slot_holds(idx, tid) && TASKS[idx].state() == TaskState::Held && CREATOR[idx].load(Ordering::Relaxed) == creator
}

#[cfg(feature = "ktest")]
pub fn ktest_spawn_held(tid: u32) -> bool {
    idx_for_tid(tid).is_some_and(|idx| {
        let task = &TASKS[idx];
        task.state_acquire() == TaskState::Held && !task.queued.load(Ordering::Acquire)
            && rt::ktest_running_on(idx).is_none()
    })
}
