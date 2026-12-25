// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The calls that ask a capability first and act later: a change of a file system by a name, a transfer on an open file, a send. A call
//! that passed its check goes on when the capability is taken back, so the revoke may not say that all ended before the call has.
//!
//! A task says which capabilities its call uses ([`uses`]) before it asks them, or under the lock it asks them under. When one of them
//! goes, whoever frees it lists the call ([`super::below`]); most calls end with none gone and take no lock for this.

use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};

use azos_sched::domain::{self, NONE};
use azos_sched::task::MAX_TASKS;

use super::below::{self, What};
use super::{domain_key_of, ending, wref};
use crate::cap::CapHandle;

/// Capabilities one call uses at most: the folder it names beneath, and those that judge what a rename removes, replaces and makes.
const USES: usize = 4;
const CALLS: usize = MAX_TASKS * USES;

/// By task slot: the capabilities its call uses, as the references of their slots; 0 none.
static USED: [AtomicU64; CALLS] = [const { AtomicU64::new(0) }; CALLS];
/// Whether that use is listed; from [`IN_REST`] on, the record it is counted in. Written under the list's lock.
static SEEN: [AtomicU16; CALLS] = [const { AtomicU16::new(0) }; CALLS];
const LISTED: u16 = 1;
const IN_REST: u16 = 2;
/// The task's call is under way.
static ACTIVE: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
/// By table: the uses of its capabilities under way.
static IN_TABLE: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

const fn key_of(r: u64) -> u32 {
    (r >> 32) as u32
}

/// A call of the running task, until it is dropped. A call inside another is part of it.
#[must_use = "the call is over when this is dropped"]
pub struct Call {
    slot: Option<usize>,
}

impl Call {
    pub fn begin() -> Self {
        let slot = azos_sched::current_task_slot().map(|(i, _)| i).filter(|&i| ACTIVE.get(i).is_some_and(|a| !a.load(Ordering::Relaxed)));
        if let Some(i) = slot {
            ACTIVE[i].store(true, Ordering::Relaxed);
        }
        Call { slot }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            left(slot);
        }
    }
}

/// The task in `slot` goes, or its call is over: it acts on nothing any more.
pub fn left(slot: usize) {
    if !ACTIVE.get(slot).is_some_and(|a| a.load(Ordering::Relaxed)) {
        return;
    }
    let mut waited_for = false;
    for at in slot * USES..(slot + 1) * USES {
        let r = USED[at].swap(0, Ordering::SeqCst);
        if r == 0 {
            break;
        }
        IN_TABLE[domain::index(key_of(r))].fetch_sub(1, Ordering::AcqRel);
        if SEEN[at].load(Ordering::SeqCst) != 0 {
            below::over(What::Call(at), || in_rest(SEEN[at].swap(0, Ordering::SeqCst)));
            waited_for = true;
        }
    }
    ACTIVE[slot].store(false, Ordering::Relaxed);
    if waited_for {
        ending::one_over();
    }
}

/// The call of the running task uses the capability `handle` of `tid`. Before the capability is asked, or under its table's lock.
pub fn uses(tid: u32, handle: CapHandle) {
    let Some((slot, _)) = azos_sched::current_task_slot().filter(|&(i, _)| ACTIVE.get(i).is_some_and(|a| a.load(Ordering::Relaxed))) else { return };
    let key = domain_key_of(tid);
    if key == NONE || domain::index(key) >= MAX_TASKS {
        return;
    }
    let r = wref(key, handle);
    let mine = &USED[slot * USES..(slot + 1) * USES];
    if mine.iter().any(|u| u.load(Ordering::Relaxed) == r) {
        return;
    }
    let Some(free) = mine.iter().find(|u| u.load(Ordering::Relaxed) == 0) else {
        // More than any call uses.
        below::no_room(slot * USES + USES - 1, r);
        return;
    };
    IN_TABLE[domain::index(key)].fetch_add(1, Ordering::SeqCst);
    free.store(r, Ordering::SeqCst);
    // Without the table's lock: either who frees the slot sees this, or the check that follows sees the slot gone.
    fence(Ordering::SeqCst);
}

/// Does a call use a capability of the table of `key`? After the slot was cleared.
fn in_table(key: u32) -> bool {
    fence(Ordering::SeqCst);
    IN_TABLE.get(domain::index(key)).is_some_and(|n| n.load(Ordering::SeqCst) != 0)
}

/// Does a call use the capability at `link`, which is gone?
pub(super) fn uses_of(link: u64) -> bool {
    in_table(key_of(link)) && USED.iter().any(|u| u.load(Ordering::SeqCst) == link)
}

fn in_rest(seen: u16) -> Option<usize> {
    seen.checked_sub(IN_REST).map(usize::from)
}

/// The record the call at the place `at` is counted in. This and the next under the lock of the list.
pub(super) fn rest_of(at: usize) -> Option<usize> {
    in_rest(SEEN[at].load(Ordering::SeqCst))
}

pub(super) fn set_rest(at: usize, r: usize) {
    SEEN[at].store(IN_REST + r as u16, Ordering::SeqCst);
}

/// `list` each use `mine` accepts, unless its call ended. Under the lock of the list. A call that ends after it was marked here waits
/// for that lock, and one that ended before is not listed.
fn each(mine: impl Fn(u64) -> bool, mut list: impl FnMut(usize, u64)) {
    for (at, used) in USED.iter().enumerate() {
        let r = used.load(Ordering::SeqCst);
        if r == 0 || !mine(r) {
            continue;
        }
        SEEN[at].fetch_max(LISTED, Ordering::SeqCst);
        if used.load(Ordering::SeqCst) == r {
            list(at, r);
        }
    }
}

pub(super) fn each_using(link: u64, mut list: impl FnMut(usize)) {
    if in_table(key_of(link)) {
        each(|r| r == link, |at, _| list(at));
    }
}

/// Each use of a capability of the table of `key`, those that are gone too.
pub(super) fn each_in(key: u32, list: impl FnMut(usize, u64)) {
    if in_table(key) {
        each(|r| key_of(r) == key, list);
    }
}
