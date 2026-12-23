// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Delete is not revoke.
//!
//! Deleting a capability (a close, an exit, a spawn's undo) frees its own slot and nothing else: what was derived from it stays alive
//! and is re-parented to the freed slot's own parent (a root's children become roots), keeping its rights, deadline, quota and
//! caveats. Only an explicit revoke ([`CapTable::revoke`](super::CapTable::revoke), `SYS_CAP_REVOKE`) frees a subtree.
//!
//! A slot only knows its parent, so its children are found by scanning, after the table's lock is released (`cap_store::sweep`). The
//! freed slot's identity and its own parent are therefore kept in a ROW, `(freed ref, new parent)`, until a pass of the sweep found no
//! child left naming it. While a row stands the freed ref still counts as an ancestor (`cap_store::warrant_step` follows it), so
//! neither the lazy chain walk nor the sweep's dead-parent test mistakes a deleted link for a revoked one.
//!
//! Every table has [`OWN_ROWS`] rows of its own, part of what its Domain is charged, and the tables share [`SHARED_ROWS`] more, which
//! an exit needs for each of its slots with children. A Domain that fills the shared ones takes no row another Domain's close needs.
//! Rows outlive their table's owner: a reference names the table for good. A delete that finds no row revokes instead (fails closed:
//! the children go, never survive unchecked) and writes a `Rule::CapRevoke` record (`Revoked::ForwardFull`). It cannot be refused: the
//! exit wipe, an exec's drop and a kernel undo have no one to answer.
//!
//! The order a delete keeps, so that no observer sees a freed slot without its row, and no sweep retires a row for a slot it saw
//! alive:
//!   1. [`forward_push`]: the row is in the table, PENDING, while the slot is still alive (a lookup is only made for a slot found
//!      dead, so nobody reads it yet; a sweep never retires a pending row);
//!   2. the slot word is cleared;
//!   3. [`forward_commit`]: the row takes its sequence number and the sweep is owed. Every row with `seq <= mark` of a sweep therefore
//!      names a slot that was dead before that sweep began, and every pass of it sees so.
//!
//! Two harts are needed to break the order: push the row after the slot is cleared (a sweep on another hart finds the child's parent
//! dead and no row, and frees it), or give the row its sequence number at the push (a sweep that saw the slot alive retires the row,
//! and the next one frees the child). A lookup takes the rows' lock whatever the hint says, for the same reason. That lock is a leaf:
//! a row is pushed under the freed slot's table lock.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_sync::spinlock::SpinLock;

use super::{revocation_cleared, MAX_CAPS_PER_TASK, SWEEP_PENDING};
use crate::cap_store::{each_rows, rows_of};

/// Rows of each table's own: enough for the closes between two sweeps.
pub const OWN_ROWS: usize = {
    let n = MAX_CAPS_PER_TASK / 16;
    if n < 2 { 2 } else if n > 16 { 16 } else { n }
};

/// Rows the tables share: one table wipe at an exit pushes a row per slot that has children, and the sweep that follows empties them.
const SHARED_ROWS: usize = 2 * MAX_CAPS_PER_TASK;

/// The slot `from` (a warrant reference) was deleted and what was derived from it now hangs under `to` (0: a root).
#[derive(Clone, Copy)]
struct Row {
    from: u64,
    to: u64,
    /// The push counter once the row is committed; [`PENDING`] before.
    seq: u64,
}

/// The `seq` of a row whose slot is not freed yet: past every sweep's mark, so none retires it.
const PENDING: u64 = u64::MAX;

pub struct Rows<const N: usize> {
    rows: SpinLock<[Row; N]>,
    /// Rows in use: a retire skips a pool with none. Changed under the lock.
    used: AtomicU32,
}

static SHARED: Rows<SHARED_ROWS> = Rows::EMPTY;
/// Rows in use in every pool: the hint `admit_warrant` asks before it looks for a parent to settle. Never an early-out of a lookup,
/// which a row pushed a moment ago must not miss.
static STANDING: AtomicU32 = AtomicU32::new(0);
/// Rows ever committed.
static COMMITTED: AtomicU64 = AtomicU64::new(0);

impl<const N: usize> Rows<N> {
    pub const EMPTY: Self = Rows { rows: SpinLock::new([Row { from: 0, to: 0, seq: 0 }; N]), used: AtomicU32::new(0) };

    fn push(&self, from: u64, to: u64) -> bool {
        let mut rows = self.rows.lock();
        let Some(row) = rows.iter_mut().find(|r| r.from == 0) else { return false };
        *row = Row { from, to, seq: PENDING };
        self.used.fetch_add(1, Ordering::Relaxed);
        STANDING.fetch_add(1, Ordering::Release);
        true
    }

    /// Commit the pending rows `mine` accepts; was there one?
    fn commit(&self, mine: impl Fn(u64) -> bool) -> bool {
        let mut any = false;
        for row in self.rows.lock().iter_mut().filter(|r| r.from != 0 && r.seq == PENDING && mine(r.from)) {
            // Release: a sweep whose mark covers the row finds the pool in use.
            row.seq = COMMITTED.fetch_add(1, Ordering::Release) + 1;
            any = true;
        }
        any
    }

    fn lookup(&self, from: u64) -> Option<u64> {
        self.rows.lock().iter().find(|r| r.from == from).map(|r| r.to)
    }

    pub(crate) fn retire(&self, mark: u64) {
        if self.used.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut n = 0;
        let mut rows = self.rows.lock();
        for r in rows.iter_mut().filter(|r| r.from != 0 && r.seq <= mark) {
            r.from = 0;
            n += 1;
        }
        self.used.fetch_sub(n, Ordering::Relaxed);
        STANDING.fetch_sub(n, Ordering::Release);
    }
}

/// The children of the slot `from`, about to be deleted, will hang under `to`: a pending row. `false` (nothing recorded) when neither
/// its table's own rows nor the shared ones have room.
pub(crate) fn forward_push(from: u64, to: u64) -> bool {
    rows_of(from).is_some_and(|r| r.push(from, to)) || SHARED.push(from, to)
}

/// The slot `from` was freed: its pending row takes effect and the sweep is owed.
pub(crate) fn forward_commit(from: u64) {
    let mine = |r| r == from;
    let _ = rows_of(from).is_some_and(|r| r.commit(mine)) || SHARED.commit(mine);
    SWEEP_PENDING.store(true, Ordering::Release);
}

/// Every slot of the domain `key` named by a pending row was freed (a table wipe): all those rows take effect and the sweep is owed.
pub(crate) fn forward_commit_domain(key: u32) {
    let mine = |r: u64| (r >> 32) as u32 == key;
    if let Some(r) = rows_of(u64::from(key) << 32) {
        r.commit(mine);
    }
    SHARED.commit(mine);
    SWEEP_PENDING.store(true, Ordering::Release);
}

/// The delete (or move) of slot `from` of domain `key` found no row to spare: the record that its children are revoked (for a table
/// wipe, `to` is how many slots were). Canary `forward-full-silent-canary`: no record.
pub(crate) fn forward_full_record(key: u32, from: u64, to: u64) {
    if !cfg!(feature = "forward-full-silent-canary") {
        azos_decision::record(azos_decision::Rule::CapRevoke, azos_decision::Verdict::Deny, key, [from, to, azos_decision::numbers::Revoked::ForwardFull.code()]);
    }
}

/// A delete found no row to spare: its children are revoked instead, as an explicit revoke of the slot would owe (the revocation
/// window and the sweep). Called after the slot was freed. Fails closed.
pub(crate) fn forward_refused() {
    revocation_cleared();
    SWEEP_PENDING.store(true, Ordering::Release);
}

/// Where the children of the deleted slot `from` hang now, if a row says so. Takes the rows' locks: it is only asked for a reference
/// found dead.
pub(crate) fn forward_lookup(from: u64) -> Option<u64> {
    rows_of(from).and_then(|r| r.lookup(from)).or_else(|| SHARED.lookup(from))
}

/// Is any row standing? The hint of `admit_warrant`.
#[inline(always)]
pub(crate) fn forwards_standing() -> bool {
    STANDING.load(Ordering::Acquire) != 0
}

/// The commit counter a sweep that starts now covers: every row committed up to it is in its table.
pub(crate) fn forward_mark() -> u64 {
    COMMITTED.load(Ordering::Acquire)
}

/// Drop the rows committed up to `mark`: called by a sweep after a pass that found no child naming a freed slot.
pub(crate) fn forward_retire(mark: u64) {
    each_rows(|r| r.retire(mark));
    SHARED.retire(mark);
}
