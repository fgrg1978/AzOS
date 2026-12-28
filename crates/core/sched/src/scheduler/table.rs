// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::{on_this_hart, task_source, PerCpuSched, TaskDonation, Task, MAX_CPUS, MAX_TASKS, PER_CPU, TASK_VALID};
use crate::donation::DonationCell;
use crate::filter::SlotFilter;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

pub(super) struct TaskTable {
    slots: [AtomicPtr<Task>; MAX_TASKS],
}

pub(super) static TASKS: TaskTable = TaskTable {
    slots: [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_TASKS],
};

// SAFETY: the unallocated-slot prototype is shared read-only.
// SAFETY: all fields of the read-only prototype admit zero.
static EMPTY_TASK: Task = unsafe { core::mem::zeroed() };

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

    #[inline(always)]
    pub(super) fn valid(&self, idx: usize, order: Ordering) -> bool {
        idx < MAX_TASKS && TASK_VALID[idx].load(order)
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

    /// An exec by the thread in `from` leaves its filter in the leader's slot `to`, whole: a wider one there does not outlive it.
    /// With no task in `from` the leader keeps what the exec's stop left it.
    #[cfg(any(test, feature = "personality-linux"))]
    pub(super) fn carry_filter(&self, from: usize, to: usize) {
        if let Some(filter) = self.with_filter(from, SlotFilter::snapshot) {
            self.with_filter(to, |slot| slot.store(&filter));
        }
    }

    /// A validity snapshot. A slot can acquire a different occupant after this load.
    #[inline(always)]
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
        if p.is_null() { &EMPTY_TASK } else { unsafe { &*p } }
    }
}

/// A build where a task's calls can go to a personality: the slot's word is then 0, and only the word says so.
pub(super) const PERSONALITY: bool = azos_limits::PERSONALITY_LINUX || azos_limits::PERSONALITY_FOREIGN;

/// What a switch to slot `idx` caches for its calls: the slot's published `word`, or the address of its filter where every call is
/// native. A thread switched out in foreign mode comes back in it.
#[inline(always)]
pub(super) fn switched_filter(idx: usize, word: &AtomicUsize) -> usize {
    if PERSONALITY {
        word.load(Ordering::Relaxed)
    } else {
        core::ptr::addr_of!(TASKS[idx].syscall_filter) as usize
    }
}

pub(super) static CPU_SCHED: &[PerCpuSched; MAX_CPUS] = &PER_CPU;

#[inline(always)]
pub(super) fn with_current_filter<R>(read: impl FnOnce(Option<&SlotFilter>) -> R) -> R {
    let word = on_this_hart(|cpu| CPU_SCHED[cpu].current_filter.load(Ordering::Relaxed));
    // SAFETY: dispatch publishes zero or the filter in the current task's retained slot.
    read(unsafe { (word as *const SlotFilter).as_ref() })
}
