// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rings named by capability, and the errors the syscalls translate.

use super::*;

// ──────────────────────────────────────────────────────────────────────────
// Cap<IoRing> typed wrappers
// ──────────────────────────────────────────────────────────────────────────
//
// Same mechanical pattern as the Port and Shm batches: the typed
// entry validates the cap against the caller's `CapTable`, then
// delegates to the existing integer-handle logic. `io_ring_create_cap`
// follows the Shm "creates + grants atomically" shape — on
// cap-table exhaustion the ring is rolled back so callers never
// observe a half-created state.

/// Errors returned by the typed `io_ring_*_cap` functions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IoRingCapError {
    /// Capability dereference failed (stale / wrong kind / missing perms).
    Cap(crate::cap::CapError),
    /// Out of memory or no free ring slot.
    NoMem,
    /// Ring doesn't exist or has been destroyed.
    Closed,
    /// Cap-table slot table is full — the ring was rolled back.
    Full,
    /// Underlying `io_ring_submit` returned a negative status; see
    /// [`IO_ERR_INVALID_PARAM`] / [`IO_ERR_NO_OPS`].
    SubmitError(i32),
    /// The submit executed nothing: an entry was pending and the completion
    /// queue had no room for its completion. Drain the CQ and submit again.
    CqFull,
    /// The page's reserved tail ([`azos_abi::io_ring::RingTail`]) is set: the
    /// submit consumed nothing.
    ReservedTail,
    /// A pass is running on the ring, or it holds a parked entry or a registered buffer: ask again.
    Busy,
    /// The ring has its list of handles already.
    Restricted,
}

impl From<crate::cap::CapError> for IoRingCapError {
    fn from(e: crate::cap::CapError) -> Self {
        Self::Cap(e)
    }
}

/// Typed `io_ring_create`: allocates a ring and mints a `Cap<IoRing>`
/// into `tid`'s cap-table. Returns the cap and the physical address
/// of the ring page. On cap-table exhaustion the ring is rolled back.
pub fn io_ring_create_cap(
    tid: u32,
) -> Result<(crate::cap::Cap<crate::cap::targets::IoRing>, u64), IoRingCapError> {
    io_ring_create_cap_ref(tid, &RING_GEOMETRY).map(|(cap, _, phys, _)| (cap, phys))
}

/// A ring for `tid` that no capability names yet: its packed reference, the physical address of its page and its wrap epoch. Until
/// [`io_ring_name`] nobody else can find it, so the caller maps and records it ([`io_ring_record_user_va`]) with no destroy under it.
/// [`io_ring_destroy_mapped_created`] undoes it.
pub fn io_ring_create_unnamed(tid: u32, geo: &Geometry) -> Result<(u32, u64, u32), IoRingCapError> {
    create_core(tid as usize, geo).map(|(r, phys, epoch)| (r, phys as u64, epoch)).ok_or(IoRingCapError::NoMem)
}

/// Mint the `Cap<IoRing>` of ring `r` into `tid`'s table: from here any thread of its process can destroy the ring.
/// `RW_DELEGATE`: the creator may copy and gift its own ring.
pub fn io_ring_name(tid: u32, r: u32) -> Result<crate::cap::Cap<crate::cap::targets::IoRing>, IoRingCapError> {
    objref::grant_packed::<crate::cap::targets::IoRing>(tid, crate::cap::CapPerms::RW_DELEGATE, r).ok_or(IoRingCapError::Full)
}

/// [`io_ring_create_cap`] for a ring laid out as `geo` ([`ring_geometry`]), also answering the packed reference the capability
/// stores and the wrap epoch. For a ring that stays unmapped: one to map is made with [`io_ring_create_unnamed`].
pub fn io_ring_create_cap_ref(
    tid: u32,
    geo: &Geometry,
) -> Result<(crate::cap::Cap<crate::cap::targets::IoRing>, u32, u64, u32), IoRingCapError> {
    create_granted(tid, geo, |r| io_ring_name(tid, r).ok())
}

/// Create a ring for `tid`, then `grant` its reference. A refused grant
/// destroys the ring it drew, and only that incarnation, so cap-table
/// exhaustion is not a leak. The ring was created microseconds ago and never
/// submitted, so the `in_flight` refusal cannot fire here.
pub(super) fn create_granted(
    tid: u32,
    geo: &Geometry,
    grant: impl FnOnce(u32) -> Option<crate::cap::Cap<crate::cap::targets::IoRing>>,
) -> Result<(crate::cap::Cap<crate::cap::targets::IoRing>, u32, u64, u32), IoRingCapError> {
    let (r, phys_addr, epoch) = io_ring_create_unnamed(tid, geo)?;
    match grant(r) {
        Some(cap) => Ok((cap, r, phys_addr, epoch)),
        None => {
            let _ = destroy_in_epoch(r, Some(epoch));
            Err(IoRingCapError::Full)
        }
    }
}

// **There is no typed submit that takes a `&CapTable`.** `io_ring_submit_cap`
// resolved the capability and ran the pass with the caller's table borrowed,
// which means inside `cap_store::with_table`; with an op table registered,
// each entry's capability check (`ring_dev_ok`) takes that same table's lock,
// so the pass deadlocked on its first entry. `SYS_RING_ENTER` resolves
// the reference in a hold of its own — WRITE, without the containment step,
// which is applied per write entry in `dispatch_sqe` —
// and calls [`io_ring_submit_ref`] after the hold.

/// Typed `io_ring_destroy`: validates the cap (requires `WRITE`), frees the
/// ring + its backing page, **and revokes the cap**.
///
/// **WHY the revoke is here (W3-F5):** ring ids are allocated first-free-slot
/// and destroying a ring does not touch the cap-table slot's generation —
/// the only thing `CapTable::get` validates. A cap left live after its ring
/// is gone therefore keeps resolving to the same id, and the next
/// `io_ring_create` hands that id to whoever asks next: task A destroys ring
/// 0, task B creates and receives ring 0, and A's stale cap now submits into
/// B's ring. The previous doc told callers to revoke separately; no caller
/// did.
///
/// Returns `Closed` if the ring could not be destroyed because a submit pass
/// is in flight — the cap is left intact so the caller can retry.
///
/// **Not contained.** Destroying is a release, so it resolves through
/// `CapTable::get_uncontained`: it still needs `WRITE`, and it stays live
/// while degraded-mode containment is armed, the way closing a socket does.
/// Submitting — which executes the ring's queued writes —
/// stays contained. There is no untyped destroy.
pub fn io_ring_destroy_cap(
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::IoRing>,
) -> Result<(), IoRingCapError> {
    let r = table.get_uncontained(cap, crate::cap::CapPerms::WRITE)?;
    io_ring_destroy_ref(r)?;
    table.delete(cap);
    Ok(())
}
