// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Serve capabilities of an endpoint, watched where the slots clear (Kconfig
//! `IPC_GROUP_MAX` above 1).
//!
//! A **serve capability** is a `Cap<Endpoint>` with `READ` whose `OP_MASK`
//! names the serve class (`invoke::CLASS_SERVE`). The tasks of a
//! Domain share its table, so the Domain holds the right to join a group, not
//! one task, and a group member needs no capability of its own after it
//! joined: it stays a member while the table holds one.
//!
//! Every slot is cleared at `clear_at` (delete, revoke and its sweep, a move
//! out of the table, an exec's `delete_where`); a table wipe is a Domain's end,
//! whose tasks leave their groups as they exit. A cleared `READ` endpoint
//! capability calls the hook (`endpoint::serve_gone`) under the table's lock;
//! the hook only marks the endpoint when it has a group, and takes no other
//! lock. Whether the table still holds another serve capability, and the
//! removal of the members when it does not, run later from [`flush`], which
//! `cap_store` calls after it releases the table lock.
//!
//! A deadline clears no slot, so the end of a group's last serve capability is watched ([`ends_at`]): the sweeping task sleeps no
//! longer than [`time_left`] and has every group checked then ([`end_due`]).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use azos_abi::invoke::CLASS_SERVE;

use super::{caveat, now_ns, ty, CapPerms, CapSlotCell, CapTable};

/// `fn(resource) -> bool`: a `READ` capability to the endpoint `resource`
/// names was cleared; `true` when the endpoint has a group and is marked.
pub type GoneHook = fn(u32) -> bool;
/// Check the marked endpoints, or every one with a group (no table lock held).
pub type FlushHook = fn(every: bool);

azos_common::ro_hook! {
    static GONE: GoneHook;
}
azos_common::ro_hook! {
    static FLUSH: FlushHook;
}
/// Some endpoint is marked: one load is the whole cost of [`flush`] otherwise.
static PENDING: AtomicBool = AtomicBool::new(false);
/// An end no clock reaches: a serve capability without a deadline.
pub const NEVER: u64 = u64::MAX;
/// The first end among the serve capabilities that groups last by.
static NEXT_END: AtomicU64 = AtomicU64::new(NEVER);

/// Register the hooks. Boot, once, before the first user task (host suites per
/// test). Unregistered, a member keeps serving after its capability went.
pub fn set_hooks(gone: GoneHook, flush: FlushHook) {
    GONE.set(gone);
    FLUSH.set(flush);
}

/// Is a slot word `w` a capability that may receive on an endpoint?
#[inline(always)]
const fn receives(w: u64) -> bool {
    CapSlotCell::w_ty_is(w, ty::ENDPOINT) && CapSlotCell::w_perms(w).contains(CapPerms::READ)
}

/// Tell the hook the slot holding word `w` was just cleared. Table lock held.
#[inline]
pub(super) fn gone(w: u64) {
    if !receives(w) {
        return;
    }
    if let Some(f) = GONE.get() {
        if f(CapSlotCell::w_resource(w)) {
            PENDING.store(true, Ordering::Release);
        }
    }
}

/// Check the endpoints marked since the last flush. Called with no table lock
/// held (the check takes the endpoint pool). One load when nothing is marked.
#[inline]
pub fn flush() {
    if !PENDING.load(Ordering::Acquire) || !PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if let Some(f) = FLUSH.get() {
        f(false);
    }
}

/// A group lasts until `end` (monotonic ns) by what its Domain holds now. The sweeping task is woken when that is before what it sleeps for.
pub fn ends_at(end: u64) {
    if end < NEXT_END.fetch_min(end, Ordering::AcqRel) {
        crate::cap_store::wake_sweeper();
    }
}

/// The first end watched, [`NEVER`] for none.
pub fn next_end() -> u64 {
    NEXT_END.load(Ordering::Acquire)
}

/// Nanoseconds until `end`.
pub fn time_left(end: u64) -> u64 {
    end.saturating_sub(now_ns())
}

/// Once the first end watched is reached, check every group; what each lasts by then is watched again. The sweeping task, no lock held.
pub fn end_due() {
    let end = next_end();
    if end == NEVER || time_left(end) != 0 {
        return;
    }
    // Taken before the groups are read: whoever watches an end has its group out first, so an end taken here with this one is read again.
    NEXT_END.swap(NEVER, Ordering::AcqRel);
    if let Some(f) = FLUSH.get() {
        f(true);
    }
}

impl CapTable {
    /// Until when this table holds a usable serve capability to the endpoint
    /// `r` (its packed reference, index and generation), the last of them:
    /// `READ`, not past its deadline, not derived from a revoked capability,
    /// with the serve class in its `OP_MASK`. [`NEVER`] when one has no
    /// deadline, `None` without any. A capability without a mask names no
    /// per-kind class. Charges nothing. O(`MAX_CAPS_PER_TASK`).
    pub fn serves_until(&self, r: u32) -> Option<u64> {
        let revoking = super::revocation_in_flight();
        self.live()
            .filter_map(|(i, c)| {
                let w = c.word();
                let held = receives(w) && CapSlotCell::w_resource(w) == r && self.usable(i, w, revoking);
                if held { self.serve_end(i, w) } else { None }
            })
            .max()
    }

    /// When the warrant of slot `i`, whose word is `w`, ends: its deadline or
    /// that of a caveat, the first. `None` unless a mask names the serve class.
    fn serve_end(&self, i: usize, w: u64) -> Option<u64> {
        if !CapSlotCell::w_expires(w) {
            return None;
        }
        let cell = self.warrant(i);
        let caveats = self.caveats_of(i, CapSlotCell::w_generation(w), cell.meta.load(Ordering::Relaxed))?;
        if caveats.op_mask()? >> CLASS_SERVE & 1 == 0 {
            return None;
        }
        let own = Some(cell.expiry.load(Ordering::Relaxed)).filter(|&e| e != 0);
        let set = caveats.as_slice().iter().filter(|c| c.kind == caveat::EXPIRY).map(|c| c.arg);
        Some(set.chain(own).min().unwrap_or(NEVER))
    }
}
