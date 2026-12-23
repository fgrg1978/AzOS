// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The in-flight claim: one pass per ring, and what its release owes.

use super::*;

/// Claim a ring for a submit pass: validates it, marks `in_flight`, and
/// returns `(phys_addr, owner_tid, owner_privileged)`.
///
/// Returns `None` when the ring is inactive or already in flight. The caller
/// **must** pair this with [`release_ring`] on every exit path.
pub(super) fn claim_ring(ring_id: u32) -> Option<(usize, u32, bool)> {
    if ring_id as usize >= MAX_IO_RINGS { return None; }
    let mut rings = IO_RINGS.lock_irqsave();
    claim_locked(&mut rings[ring_slot(ring_id)])
}

/// [`claim_ring`] through a packed reference: the generation is compared inside
/// the lock the claim takes. Answers the slot index with the claim; `Stale` for
/// a reference to another ring, `MissingPerms` for another holder, and
/// `Busy` for an owner whose ring is in flight with no `worker` to run what it submits; `CqFull`
/// when the worker could run none of it.
pub(super) fn claim_ring_ref(caller_tid: u32, r: u32, worker: bool) -> Result<RefClaim, IoRingCapError> {
    let mut rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    let st = &mut rings[i];
    // The device checks use the owner's authority. Refuse before claiming
    // or waking a poller, in the same hold that validates the reference.
    if st.owner_task != caller_tid as usize {
        return Err(IoRingCapError::Cap(CapError::MissingPerms));
    }
    if st.poller_tid != 0 {
        return Ok(RefClaim::Polled { poller: st.poller_tid });
    }
    if let Some(claim) = claim_locked(st) {
        return Ok(RefClaim::Claimed(i as u32, claim));
    }
    if !worker {
        return Err(IoRingCapError::Busy);
    }
    // The pass in flight may have read `sq_tail` already, and the owner is not told when it ends: often it is the
    // worker's own, posting a completion.
    let (tail, unread) = published(st);
    if tail != SQ_HEAD[i].load(Ordering::Acquire) && unread >= geometry_of(i).cq_entries {
        return Err(IoRingCapError::CqFull);
    }
    owe_pass(i, tail);
    st.kick_on_release = true;
    Ok(RefClaim::Owed)
}

/// What [`claim_ring_ref`] found.
pub(super) enum RefClaim {
    /// `(slot, (phys, owner TID, owner privileged))`, claim taken.
    Claimed(u32, (usize, u32, bool)),
    /// An SQ poller runs the ring; nothing was claimed.
    Polled { poller: u32 },
    /// Another pass holds the claim: the worker runs what was submitted after it.
    Owed,
}

/// The claim body, table lock held.
pub(super) fn claim_locked(state: &mut IoRingState) -> Option<(usize, u32, bool)> {
    if !state.active || state.in_flight { return None; }
    state.in_flight = true;
    #[cfg(test)]
    CLAIM_GAP.run(true);
    Some((
        state.phys_addr,
        // `owner_task` is a TID stored widened to usize; narrow it back for
        // the handle table, saturating rather than truncating so a sentinel
        // `usize::MAX` can never alias a real TID.
        state.owner_task.min(u32::MAX as usize) as u32,
        state.owner_privileged,
    ))
}

#[cfg(test)]
pub(super) static CLAIM_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// Release a claim taken by [`claim_ring`].
///
/// Also completes a **deferred destroy**: if the owning task died mid-pass,
/// [`io_ring_release_all`] left the slot `active = false, orphaned = true`
/// with its page intact, because freeing it there would have pulled the page
/// out from under the very pass this call is ending. This is the exactly-once
/// exit point of every claim, so it is the one place where the page is
/// provably no longer referenced.
///
/// Hot-path cost: one bool read inside a lock this function already takes —
/// no extra acquisition, no extra branch on the submit fast path beyond a
/// predictable not-taken test.
pub(super) fn release_ring(ring_id: u32) {
    release_ring_with(ring_id, None, false);
}

/// [`release_ring`], recording the SQ poller the pass started, if it did.
///
/// A poller started by a pass whose ring was orphaned meanwhile (its owner
/// died mid-pass) is woken instead: its first pass finds the ring gone and it
/// exits.
///
/// `completed`: the pass wrote at least one completion. The ring's port link
/// is read in this same hold and that port is signalled after it
/// (`port::port_signal_ring`), handing the task that serves the port the urgency of the ring's
/// owner, never of the task that ran the pass; a link the port no longer answers to is
/// cleared. A ring with no link pays one branch.
pub(super) fn release_ring_with(ring_id: u32, started: Option<(u32, u32)>, completed: bool) {
    if ring_id as usize >= MAX_IO_RINGS { return; }
    let mut orphan_poller = 0;
    let mut signal: Option<(PortLink, u32, usize)> = None;
    let reap_again;
    let debt;
    let kick;
    // Only an orphaned ring has anything to drain: the hot path of every pass's
    // release carries a tag, not the pin list.
    let mut drain: Option<Drain> = None;
    {
        let mut rings = IO_RINGS.lock_irqsave();
        let state = &mut rings[ring_id as usize];
        state.in_flight = false;
        reap_again = (core::mem::take(&mut state.reap_again) && !state.orphaned)
            .then(|| LAYOUT.pack(ring_id, state.generation));
        // On every release: a later submit may have run what the worker was already woken for.
        debt = if state.orphaned { Debt::None } else { settle(ring_id as usize) };
        kick = (core::mem::take(&mut state.kick_on_release) && debt == Debt::Left).then_some(state.owner_task as u32);
        if state.orphaned {
            let (phys, pages) = (state.phys_addr, state.pages);
            uncharge_owner(state);
            // SAFETY: the pass whose claim this is has ended, under the lock.
            drain = Some(unsafe { vacate_resources(ring_id as usize) });
            // The slot becomes reusable here, so this is where its generation is
            // cleared (`empty()`), not at the owner's exit.
            *state = IoRingState::empty();
            free_ring(phys, pages);
            orphan_poller = started.map_or(0, |(t, _)| t);
        } else {
            if let Some((tid, idle_ms)) = started {
                state.poller_tid = tid;
                state.sqpoll_idle_ms = idle_ms;
            }
            if completed && !state.link.is_none() {
                signal = Some((state.link, LAYOUT.pack(ring_id, state.generation), state.owner_task));
            }
        }
    }
    sqpoll_wake(orphan_poller);
    if debt == Debt::Paid && worker_done_with(ring_id as usize) {
        crate::lend::unlend_ring(WORKER.load(Ordering::Relaxed), ring_id as usize);
    }
    if let Some(d) = drain {
        d.finish();
    }
    if let Some((link, r, owner)) = signal {
        let urge = owner_urge(owner as u32);
        if !crate::port::port_signal_ring(link, r, crate::lend::Hand::Now(urge)) {
            io_ring_clear_link(r, link);
        }
    }
    if let Some(r) = reap_again {
        // A flush ended while this claim was held (`io_ring_flush_posted`).
        post_parked(ring_id as usize, ParkedWake::Deferred(r));
    }
    if let Some(owner_tid) = kick {
        // The worker or a submit found this ring in flight.
        if let Some(ops) = ops_table() {
            kick_for(ops, ring_id, owner_tid);
        }
    }
}
