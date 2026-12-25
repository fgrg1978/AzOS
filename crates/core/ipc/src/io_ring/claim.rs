// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The in-flight claim: one pass per ring, and what its release owes.

use super::*;

/// Every slot's parked entries and registered buffers, kernel-side (never on the shared page, which ring 3 can
/// rewrite). Slot `i`'s are reached through slot `i`'s [`Claim`], or through [`idle_sets`] with the slot's table entry
/// borrowed under the lock while no claim exists, never both.
struct SlotSets(core::cell::UnsafeCell<[(ParkedSet, RegBufSet); MAX_IO_RINGS]>);
// SAFETY: see the type's doc: a claim is made under the table lock only while none exists, and `idle_sets` refuses a
// slot in flight.
unsafe impl Sync for SlotSets {}
static SETS: SlotSets = SlotSets(core::cell::UnsafeCell::new([(ParkedSet::EMPTY, RegBufSet::EMPTY); MAX_IO_RINGS]));

/// # Safety
/// Nothing else reaches slot `i`'s sets while the borrow lives.
unsafe fn sets_at<'a>(i: usize) -> (&'a mut ParkedSet, &'a mut RegBufSet) {
    let (p, b) = &mut (*SETS.0.get())[i];
    (p, b)
}

/// The in-flight claim of one ring slot: the right to its page, its SQ head, its parked entries and its registered
/// buffers outside the table lock. [`claim_locked`] makes the only one; [`Claim::release`] ends it and settles the
/// worker's debt in the same lock hold. A claim dropped without it is released all the same.
#[must_use = "a claim keeps its ring in flight until it is released"]
pub(super) struct Claim {
    slot: u32,
    phys: usize,
    owner_tid: u32,
    owner_privileged: bool,
}

impl Claim {
    pub(super) fn slot(&self) -> u32 {
        self.slot
    }

    /// The ring page, which the claim keeps allocated.
    pub(super) fn phys(&self) -> usize {
        self.phys
    }

    pub(super) fn owner_tid(&self) -> u32 {
        self.owner_tid
    }

    pub(super) fn owner_privileged(&self) -> bool {
        self.owner_privileged
    }

    /// The slot's parked entries and registered buffers.
    pub(super) fn sets(&mut self) -> (&mut ParkedSet, &mut RegBufSet) {
        // SAFETY: this claim is its slot's only one, and `idle_sets` refuses the slot while it lives.
        unsafe { sets_at(self.slot as usize) }
    }

    pub(super) fn parked(&mut self) -> &mut ParkedSet {
        self.sets().0
    }

    /// End the claim ([`release_slot`]). `started`: the SQ poller the pass started; `completed`: the pass wrote at
    /// least one completion.
    pub(super) fn release(self, started: Option<(u32, u32)>, completed: bool) {
        let slot = core::mem::ManuallyDrop::new(self).slot;
        release_slot(slot, started, completed);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        release_slot(self.slot, None, false);
    }
}

/// Slot `state`'s sets; `None` while a pass holds its claim. `&mut` of a table entry is only had under the table lock,
/// where no claim can be made. `state` is the live slot it names, or one just stamped with its index.
pub(super) fn idle_sets(state: &mut IoRingState) -> Option<(&mut ParkedSet, &mut RegBufSet)> {
    if state.in_flight || state.ring_id as usize >= MAX_IO_RINGS {
        return None;
    }
    // SAFETY: no claim of the slot exists while it is not in flight, and none can be made while `state` is borrowed.
    Some(unsafe { sets_at(state.ring_id as usize) })
}

/// Slot `i`'s sets for a host test, between passes.
#[cfg(test)]
pub(super) fn sets_for_tests(i: usize) -> (&'static mut ParkedSet, &'static mut RegBufSet) {
    // SAFETY: host tests call this under the suite's serial lock with no pass running.
    unsafe { sets_at(i) }
}

/// Claim a ring for a submit pass: validates it and marks `in_flight`.
///
/// Returns `None` when the ring is inactive or already in flight.
pub(super) fn claim_ring(ring_id: u32) -> Option<Claim> {
    if ring_id as usize >= MAX_IO_RINGS { return None; }
    let mut rings = IO_RINGS.lock_irqsave();
    claim_locked(&mut rings[ring_slot(ring_id)])
}

/// [`claim_ring`] through a packed reference: the generation is compared inside
/// the lock the claim takes. `Stale` for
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
        return Ok(RefClaim::Claimed(claim));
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
    Claimed(Claim),
    /// An SQ poller runs the ring; nothing was claimed.
    Polled { poller: u32 },
    /// Another pass holds the claim: the worker runs what was submitted after it.
    Owed,
}

/// The claim body, table lock held. An active slot's `ring_id` is its index.
pub(super) fn claim_locked(state: &mut IoRingState) -> Option<Claim> {
    if !state.active || state.in_flight { return None; }
    state.in_flight = true;
    #[cfg(test)]
    CLAIM_GAP.run(true);
    Some(Claim {
        slot: state.ring_id,
        phys: state.phys_addr,
        // `owner_task` is a TID stored widened to usize; narrow it back for
        // the handle table, saturating rather than truncating so a sentinel
        // `usize::MAX` can never alias a real TID.
        owner_tid: state.owner_task.min(u32::MAX as usize) as u32,
        owner_privileged: state.owner_privileged,
    })
}

#[cfg(test)]
pub(super) static CLAIM_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// The end of every claim, reached only through [`Claim::release`] or its drop.
///
/// Also completes a **deferred destroy**: if the owning task died mid-pass,
/// [`io_ring_release_all`] left the slot `active = false, orphaned = true`
/// with its page intact, because freeing it there would have pulled the page
/// out from under the very pass this call is ending. This is the exactly-once
/// exit point of every claim, so it is the one place where the page is
/// provably no longer referenced.
///
/// Records the SQ poller the pass `started`, if it did. A poller started by a pass whose ring was orphaned meanwhile
/// (its owner died mid-pass) is woken instead: its first pass finds the ring gone and it exits.
///
/// `completed`: the pass wrote at least one completion. The ring's port link
/// is read in this same hold and that port is signalled after it
/// (`port::port_signal_ring`), handing the task that serves the port the urgency of the ring's
/// owner, never of the task that ran the pass; a link the port no longer answers to is
/// cleared. A ring with no link pays one branch.
///
/// The worker's debt is settled in the same hold that clears `in_flight`. What the worker was lent for the ring is
/// never ended here: only the worker ends its own lends ([`io_ring_worker_pass`]), so a release that races a later
/// hand-off cannot end the lend that hand-off made. A release that leaves the worker nothing to do wakes it to end one.
fn release_slot(ring_id: u32, started: Option<(u32, u32)>, completed: bool) {
    if ring_id as usize >= MAX_IO_RINGS { return; }
    let mut orphan_poller = 0;
    let mut signal: Option<(PortLink, u32, usize)> = None;
    let reap_again;
    let waited_for;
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
        let debt = if state.orphaned { Debt::None } else { settle(ring_id as usize) };
        waited_for = core::mem::take(&mut state.kick_on_release);
        kick = (waited_for && debt == Debt::Left).then_some(state.owner_task as u32);
        if state.orphaned {
            let (phys, pages) = (state.phys_addr, state.pages);
            uncharge_owner(state);
            drain = Some(vacate_resources(state));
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
    // The worker or a submit found this ring in flight.
    if waited_for {
        if let Some(ops) = ops_table() {
            match kick {
                Some(owner_tid) => kick_for(ops, ring_id, owner_tid),
                // Nothing is owed, but the worker may sleep with what it was lent for this ring: it ends it.
                None if LENT[ring_id as usize].load(Ordering::SeqCst) => kick_worker(ops),
                None => {}
            }
        }
    }
}
