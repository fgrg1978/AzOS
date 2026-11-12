// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pure half of a stop: who may stop whom (the Linux personality's
//! ancestry rule), and how a stop request is packed into its record word.
//!
//! **Authority is a relation, not a name.** A caller may stop a task only if
//! it is that task's ANCESTOR: the target's parent, its parent's parent, and
//! so on, at most [`MAX_ANCESTRY`] steps up. Kernel tasks are the parents of
//! every supervised ring-3 driver, so no ring-3 caller is ever an ancestor of
//! one. Pure, with the parent lookup a closure, so `tests/host/sched-wake-tests`
//! pulls it in with `#[path]`.

/// Steps up the parent chain an ancestor is looked for.
pub const MAX_ANCESTRY: usize = 8;

use azos_abi::ushell::StopReason;

/// Is `caller` an ancestor of `target`, within `max` steps, by `parent_of`
/// (0 = no parent)? A task is not its own ancestor.
pub fn is_ancestor(caller: u32, target: u32, parent_of: impl Fn(u32) -> u32, max: usize) -> bool {
    if caller == 0 || target == 0 || caller == target {
        return false;
    }
    let mut p = parent_of(target);
    for _ in 0..max {
        if p == 0 {
            return false;
        }
        if p == caller {
            return true;
        }
        p = parent_of(p);
    }
    false
}

/// A stop request, as one word: bit 25 force, bit 24 requested, bits 0..24
/// the reason word (`StopReason`: the native reason and the caller's tag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    /// End the task at its next return to user mode.
    pub force: bool,
    /// Why: kept until the task ends, and in the exit note of a forced stop.
    pub reason: StopReason,
}

const REASON: u32 = (1 << 24) - 1;
const REQUESTED: u32 = 1 << 24;
const FORCE: u32 = 1 << 25;

impl Stop {
    /// Pack into a word that is never 0.
    pub const fn encode(self) -> u32 {
        REQUESTED | if self.force { FORCE } else { 0 } | self.reason.word() & REASON
    }

    /// Unpack; `None` for 0 (no request).
    pub const fn decode(w: u32) -> Option<Stop> {
        if w & REQUESTED == 0 {
            return None;
        }
        match StopReason::from_word((w & REASON) as u64) {
            Some(reason) => Some(Stop { force: w & FORCE != 0, reason }),
            None => None,
        }
    }

    /// Combine with a request already pending: force sticks, and the first
    /// reason stays.
    pub const fn merge(old: Option<Stop>, new: Stop) -> Stop {
        match old {
            Some(o) => Stop { force: o.force || new.force, reason: o.reason },
            None => new,
        }
    }

    /// The exit note a forced stop ends the task with, as the exit path's `i32`.
    pub const fn exit_code(self) -> i32 {
        azos_abi::exit_note::ExitNote::Stopped { forced: true, reason: self.reason }.code()
    }
}

// ── Forced-stop accounting ────────────────────────────────────────────────
//
// The machine-wide count of forced stops not yet consumed is what the timer
// tick from user mode tests before looking at its own slot. It used to be
// adjusted beside the request word, and two paths leaked it: a forced stop
// recorded after the exit hook consumed the task's request (the task is
// still valid until its slot is freed, so the stop was counted and nothing
// ever consumed it), and a stop recorded in a slot whose previous task had
// left one counted. Either left every user-mode tick, machine-wide, on the
// slow path for good.
//
// Now each slot has one accounting word, and the count changes ONLY when a
// word enters or leaves the `counted` state, by compare-and-swap or swap:
// the count is always the number of slots whose word is `counted`, whatever
// the interleaving. The exit hook SEALS the word for its TID, so no stop
// recorded after it is counted; a slot reused by a new TID, or a stale
// `counted` word from an earlier TID, is replaced, never stacked.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const ACCT_COUNTED: u64 = 1 << 32;
const ACCT_SEALED: u64 = 2 << 32;

/// The accounting word of a slot with nothing counted.
pub const ACCT_NONE: u64 = 0;

const fn counted(tid: u32) -> u64 {
    ACCT_COUNTED | tid as u64
}

const fn sealed(tid: u32) -> u64 {
    ACCT_SEALED | tid as u64
}

const fn is_counted(w: u64) -> bool {
    w >> 32 == 1
}

/// A forced stop for `tid` was recorded in this slot: count it, unless it
/// already is or `tid`'s exit sealed the slot. A `counted` word left by an
/// earlier TID is taken over (the count stays). Returns whether `pending`
/// went up.
pub fn forced_count(word: &AtomicU64, pending: &AtomicU32, tid: u32) -> bool {
    let want = counted(tid);
    let mut cur = word.load(Ordering::Acquire);
    loop {
        if cur == want || cur == sealed(tid) {
            return false;
        }
        match word.compare_exchange_weak(cur, want, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                if is_counted(cur) {
                    return false;
                }
                pending.fetch_add(1, Ordering::AcqRel);
                return true;
            }
            Err(now) => cur = now,
        }
    }
}

/// `tid`'s forced stop is being consumed (it is about to end): uncount it.
/// Returns whether `pending` went down.
pub fn forced_uncount(word: &AtomicU64, pending: &AtomicU32, tid: u32) -> bool {
    if word.compare_exchange(counted(tid), ACCT_NONE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        pending.fetch_sub(1, Ordering::AcqRel);
        return true;
    }
    false
}

/// `tid` is exiting (its exit hook): settle whatever the slot has counted,
/// and count no stop recorded for `tid` from now on.
pub fn forced_seal(word: &AtomicU64, pending: &AtomicU32, tid: u32) {
    #[cfg(feature = "forced-seal-skip-canary")]
    {
        let _ = forced_uncount(word, pending, tid);
        return;
    }
    #[cfg(not(feature = "forced-seal-skip-canary"))]
    if is_counted(word.swap(sealed(tid), Ordering::AcqRel)) {
        pending.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The slot is handed to another task (allocation, or a TID moved out of it
/// by an exec): settle whatever it holds.
pub fn forced_clear(word: &AtomicU64, pending: &AtomicU32) {
    if is_counted(word.swap(ACCT_NONE, Ordering::AcqRel)) {
        pending.fetch_sub(1, Ordering::AcqRel);
    }
}
