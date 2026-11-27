// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A caller may stop a task only as its ancestor, at most [`MAX_ANCESTRY`] steps. Kernel tasks parent every supervised driver, so ring 3 is never their ancestor.

pub const MAX_ANCESTRY: usize = 8;

use azos_abi::ushell::StopReason;

/// `parent_of` returns 0 for no parent. A task is not its own ancestor.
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

/// Bit 25 force, bit 24 requested, bits 0..24 the `StopReason` word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    /// End the task at its next return to user mode.
    pub force: bool,
    pub reason: StopReason,
}

const REASON: u32 = (1 << 24) - 1;
const REQUESTED: u32 = 1 << 24;
const FORCE: u32 = 1 << 25;

impl Stop {
    /// Never 0: bit 24 is always set.
    pub const fn encode(self) -> u32 {
        REQUESTED | if self.force { FORCE } else { 0 } | self.reason.word() & REASON
    }

    pub const fn decode(w: u32) -> Option<Stop> {
        if w & REQUESTED == 0 {
            return None;
        }
        match StopReason::from_word((w & REASON) as u64) {
            Some(reason) => Some(Stop { force: w & FORCE != 0, reason }),
            None => None,
        }
    }

    /// Force sticks. The first reason stays.
    pub const fn merge(old: Option<Stop>, new: Stop) -> Stop {
        match old {
            Some(o) => Stop { force: o.force || new.force, reason: o.reason },
            None => new,
        }
    }

    pub const fn exit_code(self) -> i32 {
        azos_abi::exit_note::ExitNote::Stopped { forced: true, reason: self.reason }.code()
    }
}

// The count changes only when a word enters or leaves `counted`. Exit seals the word, so a stop recorded after that is not counted. A reused slot replaces a stale word, never stacks it.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const ACCT_COUNTED: u64 = 1 << 32;
const ACCT_SEALED: u64 = 2 << 32;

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

/// Count unless this TID is already counted or sealed. A previous TID's `counted` word is taken over and the count stays. Returns whether `pending` went up.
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

/// Returns whether `pending` went down.
pub fn forced_uncount(word: &AtomicU64, pending: &AtomicU32, tid: u32) -> bool {
    if word.compare_exchange(counted(tid), ACCT_NONE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        pending.fetch_sub(1, Ordering::AcqRel);
        return true;
    }
    false
}

/// Settle what the slot has counted. No later stop for `tid` is counted.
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

/// The slot is going to another task. Settle whatever it holds.
pub fn forced_clear(word: &AtomicU64, pending: &AtomicU32) {
    if is_counted(word.swap(ACCT_NONE, Ordering::AcqRel)) {
        pending.fetch_sub(1, Ordering::AcqRel);
    }
}
