// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::{on_this_hart, task_source, PerCpuSched, TaskDonation, Task, MAX_CPUS, MAX_TASKS, PER_CPU, TASK_VALID};
use crate::donation::DonationCell;
use crate::filter::SlotFilter;
use core::sync::atomic::{AtomicPtr, Ordering};

pub(super) struct TaskTable {
    slots: [AtomicPtr<Task>; MAX_TASKS],
}

pub(super) static TASKS: TaskTable = TaskTable {
    slots: [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_TASKS],
};

struct EmptyTask(Task);
// SAFETY: the unallocated-slot prototype is shared read-only.
unsafe impl Sync for EmptyTask {}
// SAFETY: all fields of the read-only prototype admit zero.
static EMPTY_TASK: EmptyTask = EmptyTask(unsafe { core::mem::zeroed() });

impl TaskTable {
    /// Slot `idx`'s task, allocated if this is its first use. `None` if the cache is empty.
    pub(super) fn ensure(&self, idx: usize) -> Option<*mut Task> {
        let slot = &self.slots[idx];
        let cur = slot.load(Ordering::Acquire);
        if !cur.is_null() {
            return Some(cur);
        }
        let new = task_source();
        if new.is_null() {
            return None;
        }
        // A second maker only happens if a writer skips `POOL_LOCK`. The loser stays in the retained cache.
        match slot.compare_exchange(core::ptr::null_mut(), new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Some(new),
            Err(won) => Some(won),
        }
    }

    /// Writer path. A valid slot already has a task.
    pub(super) fn get_mut(&self, idx: usize) -> *mut Task {
        self.ensure(idx).unwrap_or_else(|| panic!("task slot {} has no task and the cache is empty", idx))
    }

    pub(super) fn addr(&self, idx: usize) -> Option<usize> {
        let p = self.slots.get(idx)?.load(Ordering::Acquire);
        (!p.is_null()).then_some(p as usize)
    }

    pub(super) fn valid(&self, idx: usize, order: Ordering) -> bool {
        // SAFETY: only atomic loads and stores touch the fixed validity array.
        idx < MAX_TASKS && unsafe { TASK_VALID[idx].load(order) }
    }

    /// Full copies share the lock held by spawn and forced stop.
    pub(super) fn with_filter<R>(&self, idx: usize, f: impl FnOnce(&SlotFilter) -> R) -> Option<R> {
        if idx >= MAX_TASKS {
            return None;
        }
        let slot = TaskDonation::new(idx, 0);
        slot.lock();
        let result = self.get(idx, Ordering::Acquire).map(|t| f(&t.syscall_filter));
        slot.unlock();
        result
    }

    /// A validity snapshot. A slot can acquire a different occupant after this load.
    pub(super) fn get(&self, idx: usize, order: Ordering) -> Option<&Task> {
        self.valid(idx, order).then(|| &self[idx])
    }
}

impl core::ops::Index<usize> for TaskTable {
    type Output = Task;
    #[inline(always)]
    fn index(&self, idx: usize) -> &Task {
        let p = self.slots[idx].load(Ordering::Acquire);
        // SAFETY: a made task is never freed (retained cache, kept per slot).
        if p.is_null() { &EMPTY_TASK.0 } else { unsafe { &*p } }
    }
}

// SAFETY: the records are never replaced and all their fields are atomic.
pub(super) static CPU_SCHED: &[PerCpuSched; MAX_CPUS] = unsafe { &*(&raw const PER_CPU) };

#[inline(always)]
pub(super) fn with_current_filter<R>(read: impl FnOnce(Option<&SlotFilter>) -> R) -> R {
    let word = on_this_hart(|cpu| CPU_SCHED[cpu].current_filter.load(Ordering::Relaxed));
    // SAFETY: dispatch publishes zero or the filter in the current task's retained slot.
    read(unsafe { (word as *const SlotFilter).as_ref() })
}
