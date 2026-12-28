// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The task pool's slots: which are free, how one is claimed and how one is given back. Every access to the free set is through a `PoolGuard`.

use super::*;

impl PoolGuard {
    /// The free slots of the pool, behind a lock of their own that only a `PoolGuard`'s holder takes: it is uncontended, and no `unsafe` stands in for the guard.
    pub(super) fn slots(&mut self) -> azos_sync::SpinLockGuard<'static, slot_bitmap::FreePool<SLOT_WORDS>> {
        static FREE: azos_sync::SpinLock<slot_bitmap::FreePool<SLOT_WORDS>> =
            azos_sync::SpinLock::new(slot_bitmap::FreePool::new(MAX_TASKS));
        FREE.lock()
    }

    /// Slots no task holds.
    pub(super) fn free_count(&mut self) -> usize {
        self.slots().count()
    }

    /// A fixture's slot: out of the free set, `TASK_VALID` set by the caller after the fence.
    #[cfg(any(feature = "ktest", feature = "sched-tick-probe"))]
    pub(super) fn claim_slot(&mut self, idx: usize) {
        self.slots().claim(idx);
    }

    /// The one place a slot stops being valid: `TASK_VALID` clears, then the slot is free for `alloc_slot`. The lock is held until the caller's cleanup ends, so no claim sees it before.
    /// A slot still on a remote-wake list would be woken as its next occupant: counted, and a ktest holds the count at zero.
    pub(super) unsafe fn slot_free(&mut self, idx: usize) {
        if ON_WAKE_LIST[idx].load(Ordering::Relaxed)
            && !(azos_limits::CANARY_RUNTIME && CANARY_WAKE_CHECK_SKIP.load(Ordering::Relaxed))
        {
            SLOT_FREE_ON_WAKE_LIST.fetch_add(1, Ordering::Relaxed);
        }
        TASK_VALID[idx].store(false, Ordering::Relaxed);
        band_reaccount(idx);
        runnable_reaccount(idx);
        self.slots().give(idx);
    }
}

/// `tid` is cleared to 0 (a value `NEXT_TID` never issues) before `TASK_VALID` publishes the slot. RVWMO reorders plain stores, so the Release fence is what orders that clear. A stale TID match wiped the new task's capability table.
/// The slot leaves the free set under the lock before its fields are reset; `TASK_VALID` is what publishes it, after the fence.
pub(super) unsafe fn alloc_slot(pool: &mut PoolGuard) -> Option<usize> {
    let i = pool.slots().lowest()?;
    if TASKS.ensure(i).is_none() {
        return None;
    }
    pool.slots().claim(i);
    task_mut(i).clear_tid();
    // Previous occupant's "exiting" bit. Release: who reads it cleared also reads the TID cleared above (`tid_scan::live_after`).
    TASK_EXITING[i].store(false, Ordering::Release);
    DOMAIN_DEPART[i].store(DEPART_NONE, Ordering::Relaxed);
    ORPHAN_ADOPTER[i].store(false, Ordering::Relaxed);
    EXIT_REPARENTS[i].store(false, Ordering::Relaxed);
    // A forced stop the previous occupant left counted is settled.
    stop_policy::forced_clear(&FORCED_ACCT[i], &FORCED_PENDING);
    core::sync::atomic::fence(Ordering::Release);
    TASK_VALID[i].store(true, Ordering::Relaxed);
    Some(i)
}


/// The slot sits on a remote-wake list: set before the push, cleared by the drain that takes it. A slot freed with it set would be woken as its next occupant.
pub(super) static ON_WAKE_LIST: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
static SLOT_FREE_ON_WAKE_LIST: AtomicU32 = AtomicU32::new(0);

/// The drain took the entry: the slot is on no list until its next push.
#[inline]
pub(super) fn off_wake_list(idx: usize) {
    if let Some(b) = ON_WAKE_LIST.get(idx) {
        b.store(false, Ordering::Relaxed);
    }
}

/// Slots freed while on a wake list. Must stay zero.
pub fn slot_free_on_wake_list() -> u32 {
    SLOT_FREE_ON_WAKE_LIST.load(Ordering::Relaxed)
}

/// Runtime canary `slot-free-on-wake-list`: `slot_free` does not look at the wake-list bit.
static CANARY_WAKE_CHECK_SKIP: AtomicBool = AtomicBool::new(false);

pub fn canary_slot_free_on_wake_list() {
    CANARY_WAKE_CHECK_SKIP.store(true, Ordering::Relaxed);
}

/// Ktest `slot_free_sees_wake_list`: a free slot marked as a push would, freed. Whether the count rose; the count and the slot go back as they were.
#[cfg(feature = "ktest")]
pub fn ktest_slot_free_probe() -> bool {
    let mut pool = PoolGuard::acquire();
    let Some(i) = pool.slots().lowest() else { return false };
    pool.claim_slot(i);
    ON_WAKE_LIST[i].store(true, Ordering::Relaxed);
    let before = SLOT_FREE_ON_WAKE_LIST.load(Ordering::Relaxed);
    // SAFETY: the slot is not valid and the lock is held.
    unsafe { pool.slot_free(i) };
    ON_WAKE_LIST[i].store(false, Ordering::Relaxed);
    let after = SLOT_FREE_ON_WAKE_LIST.swap(before, Ordering::Relaxed);
    after == before + 1
}

/// Slots whose bit in the free set and `TASK_VALID` do not say opposite things. Zero when the lock is quiet.
#[cfg(feature = "ktest")]
pub fn slot_pool_drift() -> usize {
    let mut pool = PoolGuard::acquire();
    (0..MAX_TASKS)
        .filter(|&i| pool.slots().is_free(i) == TASK_VALID[i].load(Ordering::Relaxed))
        .count()
}

