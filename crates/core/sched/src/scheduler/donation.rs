// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a wait-graph boost lands: the slot lock, the one priority write, the CallTask edge and the ring-3 floor.

use super::*;

/// Slot `idx` through its slot lock, while it still holds `tid`. `0` means whoever holds it, for slot reuse.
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
        DONATION_ORDER.acquire(&DONATION_LOCKS[self.idx]);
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
        DONATION_ORDER.release(&DONATION_LOCKS[self.idx]);
        DONATION_LOCKS[self.idx].store(false, Ordering::Release);
        if let Some(prev) = self.irq.take() {
            azos_arch::ARCH.restore(prev);
        }
    }
    fn prio(&self) -> u32 {
        task_ref(self.idx).priority.load(Ordering::Relaxed)
    }
    /// The base, held up by the wait graph's boost (`classes::pi_floor`).
    fn base(&self) -> u32 {
        let b = task_ref(self.idx).base_priority.load(Ordering::Relaxed);
        b.min(classes::pi_floor(self.idx))
    }
    fn apply_prio(&self, p: u32) {
        unsafe {
            let idx = self.idx;
            let task = task_ref(idx);
            let was = task.priority.load(Ordering::Relaxed);
            let old = prio_bucket(was);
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
            if is_rt_priority(was) != is_rt_priority(p) {
                band_reaccount(idx);
            }
            // An enqueue in progress read the old priority and linked the old bucket. Its queue lock is taken after the store, so a miss here reads the new priority.
            if removed_from.is_none()
                && prio_bucket(p) != old
                && !(azos_limits::CANARY_RUNTIME && CANARY_BOOST_STALE.load(Ordering::Relaxed))
            {
                removed_from = cpu_remove_stale(idx, old);
            }
            if let Some(q) = removed_from {
                // Same queue it left. `cpu_enqueue_locked` wakes that hart.
                if !cpu_enqueue_locked::<false>(q, idx) {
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
fn ktest_boost_window(idx: usize) {
    if KTEST_BOOST_WAKE.load(Ordering::Relaxed) == idx + 1 {
        KTEST_BOOST_WAKE.store(0, Ordering::Relaxed);
        wq_wake_by_tid(task_ref(idx).tid());
    }
}

/// `tid` is parked and its registers are saved.
#[cfg(feature = "ktest")]
pub fn ktest_parked(tid: u32) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    let t = task_ref(idx);
    t.state_acquire() == TaskState::Blocked && !t.context_saving.load(Ordering::Acquire)
}

/// The floor of a waiter on `tid`, written as the graph writes it (`u32::MAX` takes it away).
#[cfg(feature = "ktest")]
pub fn ktest_graph_boost(tid: u32, prio: u32) {
    if let Some(idx) = idx_for_tid(tid) {
        classes::ktest_floor(idx, prio);
    }
}

/// A floor of `to` on `tid` with its wake inside `apply_prio`'s window. The caller has interrupts masked, so nothing dispatches here. True if the task was in `to`'s list.
#[cfg(feature = "ktest")]
pub fn ktest_boost_during_wake(tid: u32, to: u32) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    let cpu = current_cpu_id();
    unsafe {
        let task = task_ref(idx);
        let before = task.priority.load(Ordering::Relaxed);
        KTEST_BOOST_WAKE.store(idx + 1, Ordering::Relaxed);
        classes::ktest_floor(idx, to);
        let _g = CpuLockIrqsOff::acquire(cpu);
        let found = cpu_remove(cpu, idx);
        if !found {
            let _ = cpu_remove_at(cpu, idx, prio_bucket(before));
        }
        cpu_enqueue(cpu, idx);
        found
    }
}

/// A floor write that resolved `tid`'s slot before `between` ran: a stale writer. `between` runs after the slot is resolved and before the slot lock.
#[cfg(feature = "ktest")]
pub fn ktest_stale_floor(tid: u32, prio: u32, between: impl FnOnce()) {
    if let Some(idx) = idx_for_tid(tid) {
        between();
        classes::ktest_floor_raw(idx, prio);
        crate::donation::settle_locked(&TaskDonation::new(idx, tid));
        classes::ktest_floor_raw(idx, u32::MAX);
    }
}

/// An asynchronous publisher (`source`: a port, ring or request word) lends `server` its urgency, as priority only.
/// The level is held back by `port_ceiling` and by the server's floor (`classes::async_floor`): a server outside the real-time band is
/// never lent a level inside it, and one inside it is lent nothing. A fair publisher lends nothing. The lend ends at [`async_unlend`]
/// or after `bound_ns` (`0` = one fair slice), whichever comes first. A lend the source already holds on `server` keeps its first bound.
pub fn async_lend(
    server: u32,
    source: usize,
    publisher: azos_sync::waitgraph::PiAttr,
    port_ceiling: u32,
    bound_ns: u64,
) -> Result<(), azos_sync::waitgraph::AsyncError> {
    use azos_arch::Interrupts;
    use azos_sync::waitgraph::{self, AsyncError};

    let idx = live_idx_for_tid(server).ok_or(AsyncError::NoServer)?;
    let Some(attr) = classes::async_attr(idx, publisher, port_ceiling) else { return Ok(()) };
    let bound_ns = azos_sched_core::pi_attr::lend_bound_ns(bound_ns, azos_limits::FAIR_SLICE_US * 1000);
    let ticks = (bound_ns as u128 * azos_time::TIMER_FREQ as u128 / 1_000_000_000) as u64;
    let until = azos_time::now().saturating_add(ticks.max(1));
    waitgraph::async_lend_to(idx as u32, source, attr, until, || slot_holds(idx, server))?;
    let irq = azos_arch::ARCH.disable_all();
    let _ = azos_time::arm_if_earlier(until);
    azos_arch::ARCH.restore(irq);
    Ok(())
}

/// The server is back on `source`: the lend ends. True if `source` held one on it.
pub fn async_unlend(server: u32, source: usize) -> bool {
    match idx_for_tid(server) {
        Some(idx) => azos_sync::waitgraph::async_unlend(idx as u32, source),
        None => false,
    }
}

/// Ends the lends whose bound has passed. Each hart's tick calls it.
#[inline]
pub(crate) fn async_expire(now_ticks: u64) {
    azos_sync::waitgraph::async_expire(now_ticks);
}

/// Lend the current client's effective attribute to a live CallTask worker.
/// The caller keeps this edge across timer wakes, without holding any lock,
/// and retires it before starting another graph wait or returning. A client
/// still queued on another object is refused (`WaitError::Queued`, with a record).
#[inline]
pub fn lend_edge(task: u32, client: u32) -> Result<(), azos_sync::waitgraph::WaitError> {
    use azos_sync::waitgraph::{self, WaitError};

    let (client_idx, tid) = current_task_slot().ok_or(WaitError::NoOwner)?;
    if tid != client {
        return Err(WaitError::NoOwner);
    }
    let task_idx = live_idx_for_tid(task).ok_or(WaitError::NoOwner)?;
    azos_sync::lockdep::might_sleep("CallTask lend");
    waitgraph::lend_edge(&classes::PI_INLINE, task_idx as u32, client_idx as u32)?;
    // Exit can race the publication of a quiet edge.
    if slot_is_exiting(task_idx) || !slot_holds(task_idx, task) {
        waitgraph::unlend_edge(&classes::PI_INLINE, client_idx as u32);
        return Err(WaitError::NoOwner);
    }
    Ok(())
}

/// Retire the current client's CallTask edge, including after worker exit.
#[inline]
pub fn unlend_edge(client: u32) {
    if let Some((idx, tid)) = current_task_slot() {
        debug_assert_eq!(tid, client, "CallTask lend retired by another client");
        if tid == client {
            azos_sync::waitgraph::unlend_edge(&classes::PI_INLINE, idx as u32);
        }
    }
}

/// `RT_PRIORITY_THRESHOLD` when the slot has an address space, else 0. A ktest build also floors the slot [`ktest_flag_ring3`] names.
pub(crate) fn ring3_floor_at(idx: usize) -> u32 {
    if idx >= MAX_TASKS {
        return 0;
    }
    if task_ref(idx).aspace.is_some() || ktest_ring3(idx) {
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
    let target = task_ref(idx).tid();
    if !slot_holds(idx, target) || FLOOR_RECORDED_TID[idx].swap(target, Ordering::Relaxed) == target {
        return;
    }
    if let Some(f) = PI_FLOOR_RECORDER.get() {
        f(target);
    }
}
