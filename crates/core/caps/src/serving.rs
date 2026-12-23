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

use core::sync::atomic::{AtomicBool, Ordering};

use azos_abi::invoke::CLASS_SERVE;

use super::{ty, CapPerms, CapSlotCell, CapTable};

/// `fn(resource) -> bool`: a `READ` capability to the endpoint `resource`
/// names was cleared; `true` when the endpoint has a group and is marked.
pub type GoneHook = fn(u32) -> bool;
/// Check the marked endpoints (no table lock held).
pub type FlushHook = fn();

azos_common::ro_hook! {
    static GONE: GoneHook;
}
azos_common::ro_hook! {
    static FLUSH: FlushHook;
}
/// Some endpoint is marked: one load is the whole cost of [`flush`] otherwise.
static PENDING: AtomicBool = AtomicBool::new(false);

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
        f();
    }
}

impl CapTable {
    /// Does this table hold a usable serve capability to the endpoint `r` (its
    /// packed reference, index and generation): `READ`, not past its deadline,
    /// not derived from a revoked capability, with the serve class in its
    /// `OP_MASK`? A capability without a mask names no per-kind class. Charges
    /// nothing. O(`MAX_CAPS_PER_TASK`).
    pub fn holds_serve(&self, r: u32) -> bool {
        let revoking = super::revocation_in_flight();
        self.live().any(|(i, c)| {
            let w = c.word();
            receives(w) && CapSlotCell::w_resource(w) == r && self.usable(i, w, revoking) && self.names_serve(i, w)
        })
    }

    /// The warrant of slot `i`, whose word is `w`, has a mask naming the serve class.
    fn names_serve(&self, i: usize, w: u64) -> bool {
        if !CapSlotCell::w_expires(w) {
            return false;
        }
        let meta = self.warrant(i).meta.load(Ordering::Relaxed);
        self.caveats_of(i, CapSlotCell::w_generation(w), meta)
            .and_then(|c| c.op_mask())
            .is_some_and(|m| m >> CLASS_SERVE & 1 != 0)
    }
}
