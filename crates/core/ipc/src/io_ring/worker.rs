// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The hand-off worker: entries whose pass may not block.

use super::*;
use crate::lend::{self, Urge};

/// Slot `i` was handed off: a pass that may not block stopped at a file entry
/// and the worker owes the ring a pass ([`io_ring_worker_pass`]).
pub(super) static HANDOFF: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];
/// The `sq_tail` the handing-off pass saw: the worker runs up to it and no
/// further, so it executes only what ring 3 SUBMITTED (running published but
/// unsubmitted entries is the SQ poller's privilege, which topology gates).
pub(super) static HANDOFF_TAIL: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];

/// Entries from `head` to `tail`, both counters that wrap: 0 for a tail the head has passed. Exact while
/// they are less than 2^31 apart, which [`owe_pass`] keeps a debt to.
pub(super) fn entries_to(tail: u32, head: u32) -> u32 {
    (tail.wrapping_sub(head) as i32).max(0) as u32
}

/// The worker owes slot `i` a pass over what was submitted up to `tail`: no more than a submit would run,
/// whatever ring 3 wrote there. The table lock is held.
pub(super) fn owe_pass(i: usize, tail: u32) {
    let head = SQ_HEAD[i].load(Ordering::SeqCst);
    let tail = head.wrapping_add(tail.wrapping_sub(head).min(geometry_of(i).sq_entries));
    let owed = HANDOFF_TAIL[i].load(Ordering::SeqCst);
    // A debt the worker has not taken may reach further: a pass hands off the tail it began with.
    let further = HANDOFF[i].load(Ordering::SeqCst) && entries_to(owed, tail) > 0;
    HANDOFF_TAIL[i].store(if further { owed } else { tail }, Ordering::SeqCst);
    HANDOFF[i].store(true, Ordering::SeqCst);
}

/// What the worker owes a ring once a pass over it has ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Debt {
    None,
    /// It was owed a pass, and this one reached what was submitted.
    Paid,
    Left,
}

/// Strike off slot `i`'s debt what the pass that ends ran. The table lock is held.
pub(super) fn settle(i: usize) -> Debt {
    if !HANDOFF[i].load(Ordering::SeqCst) {
        return Debt::None;
    }
    if entries_to(HANDOFF_TAIL[i].load(Ordering::SeqCst), SQ_HEAD[i].load(Ordering::SeqCst)) > 0 {
        return Debt::Left;
    }
    HANDOFF[i].store(false, Ordering::SeqCst);
    Debt::Paid
}

/// Has the worker nothing left to do for slot `i`, so that what it was lent for it ends?
pub(super) fn worker_done_with(i: usize) -> bool {
    [&HANDOFF, &BLOCK_PARKED, &CHILD_ENDED].iter().all(|hints| !hints[i].load(Ordering::SeqCst))
}

#[cfg(test)]
pub(super) static HANDOFF_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// The worker's TID, from its first pass on: who a hand-off lends its ring owner's urgency.
pub(super) static WORKER: AtomicU32 = AtomicU32::new(0);

/// The urgency of a ring's owner by its own class and priority, never one a lend holds it at and
/// never anything the ring's page says.
pub(super) fn owner_urge(owner_tid: u32) -> Urge {
    azos_sched::idx_for_tid(owner_tid).map_or(lend::NONE, lend::urge_of)
}

/// Wake the worker for ring slot `i`, lent its owner's urgency from now, so the wait for a hart is not the worker's own.
pub(super) fn kick_for(ops: &IoRingOps, i: u32, owner_tid: u32) {
    lend_worker(i as usize, owner_tid);
    kick_worker(ops);
}

/// Lend the worker, about to be woken, the urgency of slot `i`'s owner.
pub(super) fn lend_worker(i: usize, owner_tid: u32) {
    if !cfg!(feature = "ioring-worker-unlent-canary") {
        lend::lend_ring(WORKER.load(Ordering::Relaxed), i, owner_urge(owner_tid));
    }
}

pub(super) fn kick_worker(ops: &IoRingOps) {
    if let Some(k) = ops.handoff_kick {
        k();
    }
}

/// The io_ring worker's pass (a kernel task outside the RT band, Kconfig
/// `IORING_WORKER`). Two jobs.
///
/// **Handed-off rings.** For every ring a pass handed off, claim it and run
/// the same pass (the owner's seccomp profile, capabilities, containment and
/// SQ order) from the entry the hand-off stopped at up to the `sq_tail` it saw,
/// with the block layer allowed: the file entries of every submitter under
/// Kconfig `IORING_ASYNC`, an RT task's block and fsync entries, a block entry
/// the request layer could not take. Completions go through the CQ and the
/// ring's port as any pass's do. A ring a pass holds is marked, and that
/// claim's release wakes the worker again. The ring of the most urgent owner goes
/// first, and its pass runs at that owner's urgency, held back by the scheduler as
/// any asynchronous lend: to one fair slice, and never into the real-time band.
///
/// **Queued block requests** (`IORING_ASYNC`). Nobody else drives them: a
/// submit only queues. The worker starts what is queued, sleeps until the
/// oldest request is over ([`IoRingOps::block_service`]), and posts the
/// completions of the rings that parked one, from here, so a completion does
/// not wait for the ring's next submit. Hand-offs that arrive meanwhile run
/// between two requests.
///
/// It also posts the waits of [`OP_DOMAIN_WAIT`] whose child ended ([`io_ring_child_ended`]).
///
/// Answers the rings it ran or posted.
pub fn io_ring_worker_pass() -> u32 {
    let Some(ops) = ops_table() else { return 0 };
    WORKER.store(azos_sched::current_task_tid(), Ordering::Relaxed);
    let mut ran = 0;
    loop {
        ran += handoff_sweep(ops);
        let more = (ops.block_service)();
        ran += sweep(&BLOCK_PARKED) + sweep(&CHILD_ENDED);
        if !more {
            return ran;
        }
    }
}

/// The handed-off ring to run next: the most urgent owner's, the lowest slot among equals. A ring in
/// `served` waits for the next sweep, so an owner that hands off without end does not keep the others out.
fn next_handoff(served: &[bool; MAX_IO_RINGS]) -> Option<usize> {
    const UNMARKED: u32 = u32::MAX;
    let mut owners = [UNMARKED; MAX_IO_RINGS];
    {
        let rings = IO_RINGS.lock_irqsave();
        for (i, o) in owners.iter_mut().enumerate() {
            if !served[i] && HANDOFF[i].load(Ordering::SeqCst) {
                // A free slot's owner is `usize::MAX`: TID 0 names nobody either.
                *o = u32::try_from(rings[i].owner_task).unwrap_or(0);
            }
        }
    }
    let rank = |tid: u32| match owner_urge(tid) {
        _ if cfg!(feature = "ioring-sweep-by-index-canary") => 0,
        lend::NONE => Urge::MAX,
        u => u,
    };
    owners.iter().enumerate().filter(|e| *e.1 != UNMARKED).min_by_key(|e| rank(*e.1)).map(|e| e.0)
}

/// The hand-off half of [`io_ring_worker_pass`].
pub(super) fn handoff_sweep(ops: &IoRingOps) -> u32 {
    let me = azos_sched::current_task_tid();
    let mut ran = 0;
    let mut served = [false; MAX_IO_RINGS];
    while let Some(i) = next_handoff(&served) {
        served[i] = true;
        #[cfg(test)]
        HANDOFF_GAP.run(true);
        let claim = {
            let mut rings = IO_RINGS.lock_irqsave();
            // A slot may have been vacated since the hint was observed.
            if !HANDOFF[i].swap(false, Ordering::SeqCst) {
                continue;
            }
            let st = &mut rings[i];
            if st.active && st.in_flight {
                HANDOFF[i].store(true, Ordering::SeqCst);
                st.kick_on_release = true;
            }
            claim_locked(st)
        };
        let Some((phys, owner_tid, owner_priv)) = claim else { continue };
        let upto = HANDOFF_TAIL[i].load(Ordering::SeqCst);
        let urge = if cfg!(feature = "ioring-worker-unlent-canary") { lend::NONE } else { owner_urge(owner_tid) };
        if urge != lend::NONE {
            // The hand-off's lend has aged while the worker waited: this pass gets a slice of its own.
            lend::unlend_ring(me, i);
            lend::lend_ring(me, i, urge);
        }
        // SAFETY: the claim was taken just above and is released below.
        let out = unsafe { run_pass(i as u32, None, phys, owner_tid, owner_priv, ops, false, true, Some(upto)) };
        release_ring_with(i as u32, None, out.n > 0);
        if urge != lend::NONE {
            lend::unlend_ring(me, i);
        }
        ran += 1;
    }
    ran
}

/// The completion half of [`io_ring_worker_pass`]: post what is over of the parked entries of every ring `hints` marks.
/// A ring the worker owes nothing more ends the lend it was woken with.
fn sweep(hints: &[AtomicBool; MAX_IO_RINGS]) -> u32 {
    let mut ran = 0;
    for (i, hint) in hints.iter().enumerate() {
        if hint.load(Ordering::SeqCst) && post_parked(i, ParkedWake::Sweep(hint)) {
            ran += 1;
            if worker_done_with(i) {
                lend::unlend_ring(azos_sched::current_task_tid(), i);
            }
        }
    }
    ran
}

/// Must the worker run entry `opcode`, not this pass? `may_block`: the pass is
/// a task that may wait for the device (not a real-time one). `worker`: this
/// pass is the worker's own, which runs everything.
///
/// A file entry goes to the worker under Kconfig `IORING_ASYNC` whoever
/// submits it ([`IoRingOps::file_inline`]: no file system work in a submit, the
/// file seam is synchronous so the worker is its queue), else only from a task
/// that may not block. An fsync only asks the flusher but still is file system
/// work: a real-time task leaves it to the worker. A block entry is queued by any
/// task when `IORING_ASYNC` is on (a copy and a queue slot), and decided entry
/// by entry ([`Step::Handoff`]) when the request layer cannot take it or, for a
/// read, the write-back cache must first write its range out
/// ([`BlockStart::Dirty`]); without `IORING_ASYNC` a task that may not block
/// leaves it to the worker.
#[inline(always)]
pub(super) fn needs_worker(ops: &IoRingOps, opcode: u16, may_block: bool, worker: bool) -> bool {
    match opcode {
        OP_FILE_READ | OP_FILE_WRITE => !may_block || (!worker && !(ops.file_inline)()),
        OP_FSYNC => !may_block,
        OP_BLOCK_READ | OP_BLOCK_WRITE => !may_block && !azos_limits::IORING_ASYNC,
        _ => false,
    }
}
