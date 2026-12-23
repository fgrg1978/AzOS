// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How many tasks of each Domain are ready or running, kept where the state changes instead of by a walk of the pool.

use super::*;
use crate::runnable_count::Runnable;

const _: () = assert!(crate::domain::NONE == crate::runnable_count::NONE);

/// A task counts while its slot is valid and its state is `Ready` or `Running`.
static RUNNABLE: Runnable<MAX_TASKS, { crate::domain::DOMAINS_MAX }> = Runnable::new(crate::domain::index);

/// The key `idx` should be counted under now.
#[inline(always)]
fn counted_key(idx: usize) -> crate::domain::Key {
    if !TASK_VALID[idx].load(Ordering::Relaxed) {
        return crate::domain::NONE;
    }
    let t = task_ref(idx);
    if crate::task::resident_competes(t.state()) { t.domain() } else { crate::domain::NONE }
}

/// As [`counted_key`], but a task that stops competing keeps its key while the canary is armed.
#[inline(always)]
fn wanted_key(idx: usize) -> crate::domain::Key {
    let k = counted_key(idx);
    if k == crate::domain::NONE && azos_limits::CANARY_RUNTIME && CANARY_RUNNABLE_LOST_LEAVE.load(Ordering::Relaxed) {
        return RUNNABLE.recorded(idx);
    }
    k
}

/// After a write to the slot's state word, its Domain or `TASK_VALID`.
pub(super) fn runnable_reaccount(idx: usize) {
    if idx < MAX_TASKS {
        RUNNABLE.reaccount(idx, || wanted_key(idx));
    }
}

/// Runtime canary `runnable-lost-leave`: a task that stops being ready or running stays counted.
static CANARY_RUNNABLE_LOST_LEAVE: AtomicBool = AtomicBool::new(false);

pub fn canary_runnable_lost_leave() {
    CANARY_RUNNABLE_LOST_LEAVE.store(true, Ordering::Relaxed);
}

/// [`runnable_reaccount`] for both tasks of a hand-off.
pub(super) fn runnable_reaccount_pair(a: usize, b: usize) {
    if a < MAX_TASKS && b < MAX_TASKS {
        RUNNABLE.reaccount_pair(a, b, || wanted_key(a), || wanted_key(b));
    }
}

/// Tasks of the Domain `key` names that are ready or running now. A task asleep for any reason is not. 0 for `NONE` and for a key that names no live Domain.
pub fn domain_runnable(key: crate::domain::Key) -> u32 {
    if key == crate::domain::NONE || crate::domain::live(key) == 0 {
        return 0;
    }
    RUNNABLE.read(key)
}

/// What a walk of the pool counts for the Domain `key` names: the answer the count has to give.
#[cfg(any(feature = "ktest", feature = "ipc-census"))]
fn domain_runnable_walk(key: crate::domain::Key) -> u32 {
    (0..MAX_TASKS)
        .filter(|&i| TASK_VALID[i].load(Ordering::Acquire) && task_domain(i) == key)
        .filter(|&i| crate::task::resident_competes(TASKS[i].state()))
        .count() as u32
}

/// Slots where the count and a walk of the pool disagree: a Domain's count against the tasks that are ready or running in it, and a task's record against its fields. Zero when the pool is quiet.
#[cfg(any(feature = "ktest", feature = "ipc-census"))]
pub fn domain_runnable_drift() -> usize {
    let bad_tasks = (0..MAX_TASKS).filter(|&i| RUNNABLE.recorded(i) != counted_key(i)).count();
    let bad_domains = (0..crate::domain::DOMAINS_MAX)
        .filter_map(|slot| crate::domain::slot_wakes(slot).map(|(key, _)| key))
        .filter(|&key| RUNNABLE.raw(key) != domain_runnable_walk(key))
        .count();
    bad_tasks + bad_domains
}
