// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a wait-graph boost lands: the slot's donation lock, a ready task's boost and restore, and the ring-3 floor.

use super::*;

/// Slot `idx` through its donation lock, while it still holds `tid`. `0` means whoever holds it, for slot reuse.
pub(super) struct TaskDonation {
    idx: usize,
    tid: u32,
    irq: core::cell::Cell<Option<azos_arch::InterruptState>>,
}

impl TaskDonation {
    pub(super) fn new(idx: usize, tid: u32) -> Self {
        TaskDonation { idx, tid, irq: core::cell::Cell::new(None) }
    }
}

impl crate::donation::DonationCell for TaskDonation {
    fn lock(&self) {
        let prev = azos_arch::ARCH.disable_all();
        while DONATION_LOCKS[self.idx]
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        self.irq.set(Some(prev));
    }
    /// Slot reuse writes the new TID and resets count and priorities under this lock. A holder that sees the old TID acts before the reset. One that sees the new TID does nothing.
    fn holds(&self) -> bool {
        self.tid == 0 || cfg!(feature = "donation-stale-slot-canary") || slot_holds(self.idx, self.tid)
    }
    fn unlock(&self) {
        DONATION_LOCKS[self.idx].store(false, Ordering::Release);
        if let Some(prev) = self.irq.take() {
            azos_arch::ARCH.restore(prev);
        }
    }
    fn count(&self) -> u32 {
        unsafe { task_ref(self.idx) }.donation_count.load(Ordering::Relaxed)
    }
    fn set_count(&self, c: u32) {
        unsafe { task_ref(self.idx) }.donation_count.store(c, Ordering::Relaxed)
    }
    fn prio(&self) -> u32 {
        unsafe { task_ref(self.idx) }.priority.load(Ordering::Relaxed)
    }
    /// The base, held up by the lenders and the wait graph's boost (`classes::pi_floor`).
    fn base(&self) -> u32 {
        let b = unsafe { task_ref(self.idx) }.base_priority.load(Ordering::Relaxed);
        b.min(classes::pi_floor(self.idx)).min(classes::lent_floor(self.idx))
    }
    fn lent(&self) -> u32 {
        classes::lent_count(self.idx)
    }
    fn apply_prio(&self, p: u32) {
        unsafe {
            let idx = self.idx;
            let task = task_ref(idx);
            let old = prio_bucket(task.priority.load(Ordering::Relaxed));
            // Only Ready sits in a priority queue. A blocked lessee still needs the field written, or it wakes at its old priority.
            let mut removed_from = if task.state() == TaskState::Ready {
                cpu_remove_anywhere(idx)
            } else {
                None
            };
            #[cfg(feature = "ktest")]
            ktest_boost_window(idx);
            task.priority.store(p, Ordering::Relaxed);
            hist_reaccount(idx);
            // An enqueue in progress read the old priority and linked the old bucket. Its queue lock is taken after the store, so a miss here reads the new priority.
            if removed_from.is_none()
                && prio_bucket(p) != old
                && !(azos_limits::CANARY_RUNTIME && CANARY_BOOST_STALE.load(Ordering::Relaxed))
            {
                removed_from = cpu_remove_stale(idx, old);
            }
            if let Some(q) = removed_from {
                // Same queue it left. `cpu_enqueue_locked` wakes that hart.
                if !cpu_enqueue_locked(q, idx) {
                    SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Runtime canary `pi-boost-stale-bucket`: a priority change does not look for an enqueue that read the old value.
static CANARY_BOOST_STALE: AtomicBool = AtomicBool::new(false);

pub fn canary_boost_stale_bucket() {
    CANARY_BOOST_STALE.store(true, Ordering::Relaxed);
}

/// Slot whose next `apply_prio` wakes it inside the window, plus 1.
#[cfg(feature = "ktest")]
static KTEST_BOOST_WAKE: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "ktest")]
unsafe fn ktest_boost_window(idx: usize) {
    if KTEST_BOOST_WAKE.load(Ordering::Relaxed) == idx + 1 {
        KTEST_BOOST_WAKE.store(0, Ordering::Relaxed);
        wq_wake_by_tid(unsafe { task_ref(idx) }.tid());
    }
}

/// `tid` is parked and its registers are saved.
#[cfg(feature = "ktest")]
pub fn ktest_parked(tid: u32) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    let t = unsafe { task_ref(idx) };
    t.state_acquire() == TaskState::Blocked && !t.context_saving.load(Ordering::Acquire)
}

/// Wake inside `apply_prio`'s window. The caller has interrupts masked, so nothing dispatches here. True if the task was in `to`'s list.
#[cfg(feature = "ktest")]
pub fn ktest_boost_during_wake(tid: u32, to: u32) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    let cpu = current_cpu_id();
    unsafe {
        let task = task_ref(idx);
        let before = task.priority.load(Ordering::Relaxed);
        KTEST_BOOST_WAKE.store(idx + 1, Ordering::Relaxed);
        boost_ready_task(tid, to);
        let _g = CpuLockIrqsOff::acquire(cpu);
        let found = cpu_remove(cpu, idx);
        if !found {
            let _ = cpu_remove_at(cpu, idx, prio_bucket(before));
        }
        cpu_enqueue(cpu, idx);
        found
    }
}

/// `between` runs after the slot is resolved and before the donation lock.
#[cfg(feature = "ktest")]
pub fn ktest_boost_between(tid: u32, new_prio: u32, between: impl FnOnce()) {
    if let Some(idx) = idx_for_tid(tid) {
        between();
        crate::donation::boost_locked(&TaskDonation::new(idx, tid), new_prio, || {});
    }
}

pub fn boost_ready_task(tid: u32, new_prio: u32) {
    // The donor's hart is not this task's queue. Count, priority and re-bucketing happen under the target's donation lock.
    if let Some(idx) = idx_for_tid(tid) {
        crate::donation::boost_locked(&TaskDonation::new(idx, tid), new_prio, || {});
    }
}

/// The graph reads `prio` as part of `tid`'s own attribute until [`unlend_ready_task`].
pub fn lend_ready_task(tid: u32, prio: u32) {
    if let Some(idx) = idx_for_tid(tid) {
        crate::donation::boost_locked(&TaskDonation::new(idx, tid), prio, || classes::lent_add(idx, prio));
        classes::lent_changed(idx);
    }
}

pub fn unlend_ready_task(tid: u32, prio: u32) {
    if let Some(idx) = idx_for_tid(tid) {
        crate::donation::restore_locked(&TaskDonation::new(idx, tid), || classes::lent_remove(idx, prio));
        classes::lent_changed(idx);
    }
}

/// `RT_PRIORITY_THRESHOLD` when the slot has an address space, else 0. A ktest build also floors the slot [`ktest_flag_ring3`] names.
pub(crate) fn ring3_floor_at(idx: usize) -> u32 {
    if idx >= MAX_TASKS {
        return 0;
    }
    if unsafe { task_ref(idx).aspace.is_some() } || ktest_ring3(idx) {
        crate::task::RT_PRIORITY_THRESHOLD
    } else {
        0
    }
}

#[inline(always)]
fn ktest_ring3(_idx: usize) -> bool {
    #[cfg(feature = "ktest")]
    {
        KTEST_RING3_SLOT.load(Ordering::Relaxed) == _idx
    }
    #[cfg(not(feature = "ktest"))]
    {
        false
    }
}

/// `None` clears it. A kernel probe task stands in for a ring-3 lock owner.
#[cfg(feature = "ktest")]
pub fn ktest_flag_ring3(idx: Option<usize>) {
    KTEST_RING3_SLOT.store(idx.unwrap_or(usize::MAX), Ordering::Relaxed);
}

pub fn set_pi_floor_recorder(f: fn(target_tid: u32)) {
    PI_FLOOR_RECORDER.set(f);
}

/// One record per target task, and only when the ring-3 floor bound the boost.
pub(super) fn note_pi_boost(idx: usize, floored: bool) {
    if !floored {
        return;
    }
    let target = unsafe { task_ref(idx) }.tid();
    if !slot_holds(idx, target) || FLOOR_RECORDED_TID[idx].swap(target, Ordering::Relaxed) == target {
        return;
    }
    if let Some(f) = PI_FLOOR_RECORDER.get() {
        f(target);
    }
}

pub fn restore_ready_task(tid: u32) {
    // Saturating count, so an unbalanced restore cannot wrap and pin the task. Under the donation lock, so a boost cannot land between the count write and the priority write.
    if let Some(idx) = idx_for_tid(tid) {
        crate::donation::restore_locked(&TaskDonation::new(idx, tid), || {});
    }
}
