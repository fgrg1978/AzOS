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

/// Turns in a row in which slot `i`'s next block entry found no slot, 0 while none waits. The worker writes it, and the
/// ring's end; it counts only while the ring is handed off.
pub(super) static WAITED: [AtomicU8; MAX_IO_RINGS] = [const { AtomicU8::new(0) }; MAX_IO_RINGS];
/// The worker's last sweep left an entry that waits for a slot of the request layer. A submit then hands its block entries
/// over instead of taking that slot. Relaxed: a submit that reads the word before is one that came first.
pub(super) static LAYER_WAITED: AtomicBool = AtomicBool::new(false);

/// Does a handed-off ring's block entry wait for a slot?
fn any_held() -> bool {
    WAITED.iter().zip(&HANDOFF).any(|(w, h)| w.load(Ordering::Relaxed) != 0 && h.load(Ordering::SeqCst))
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

/// Slot `i` may hold a lend [`lend_worker`] made: set after the lend, before the kick, so the pass that kick wakes
/// ends it ([`end_lends`]). Only the worker ends what it was lent: a submitter that did could end a lend made after its
/// own debt was paid.
pub(super) static LENT: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];

/// Lend the worker, about to be woken, the urgency of slot `i`'s owner.
pub(super) fn lend_worker(i: usize, owner_tid: u32) {
    if !cfg!(feature = "ioring-worker-unlent-canary") {
        lend::lend_ring(WORKER.load(Ordering::Relaxed), i, owner_urge(owner_tid));
        LENT[i].store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(super) static UNLEND_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();
#[cfg(test)]
pub(super) static RELEND_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// What the worker, `me`, was lent for slot `i` ends; for a ring it still owes, a new lend begins. An owner marks
/// what it owes before it lends for it, so a lend this took away left its debt to be seen here.
fn end_lend(me: u32, i: usize) {
    LENT[i].store(false, Ordering::SeqCst);
    #[cfg(test)]
    UNLEND_GAP.run(true);
    lend::unlend_ring(me, i);
    let owner = {
        let rings = IO_RINGS.lock_irqsave();
        if worker_done_with(i) {
            return;
        }
        u32::try_from(rings[i].owner_task).unwrap_or(0)
    };
    #[cfg(test)]
    RELEND_GAP.run(true);
    lend_worker(i, owner);
}

/// The end of a worker pass: what it was lent for a ring it owes nothing more ends. A ring it still owes keeps its
/// lend for a later pass: the kick that follows the debt wakes it, or the release that finds the debt paid.
fn end_lends(me: u32) {
    for (i, lent) in LENT.iter().enumerate() {
        // Again: a debt may be paid while it is lent for, by a release that saw no lend to wake the worker for.
        while lent.load(Ordering::SeqCst) && worker_done_with(i) {
            end_lend(me, i);
        }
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
/// Kconfig `IORING_ASYNC` and their block entries the request layer does not
/// take, an RT task's block and fsync entries. Completions go through the CQ and the
/// ring's port as any pass's do. A ring a pass holds is marked, and that
/// claim's release wakes the worker again. The ring of the most urgent owner goes
/// first, and its pass runs at that owner's urgency, held back by the scheduler as
/// any asynchronous lend: to one fair slice, and never into the real-time band. After [`TURN`] entries of a
/// ring the most urgent is chosen again.
///
/// **Queued block requests** (`IORING_ASYNC`). Nobody else drives them: a
/// submit only queues. The worker starts what is queued, sleeps until the
/// oldest request is over ([`IoRingOps::block_service`]), and posts the
/// completions of the rings that parked one, from here, so a completion does
/// not wait for the ring's next submit. Hand-offs that arrive meanwhile run
/// between two requests.
///
/// **A block entry with no slot** is not waited for: it stays at the head of its ring, still owed, while the other
/// rings run, and is tried again after each request that ends. Among equals the ring that waited longest goes first.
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
        let more = (ops.block_service)(any_held());
        ran += sweep(&BLOCK_PARKED) + sweep(&CHILD_ENDED);
        if !more {
            end_lends(azos_sched::current_task_tid());
            return ran;
        }
    }
}

/// Entries of one ring the worker runs before it looks for the most urgent ring again: as many as the smallest ring holds, so a larger
/// one keeps it from the others no longer.
pub(super) const TURN: u32 = RING_SQ_SIZE as u32;

/// The turns a sweep gave each ring. A ring marked [`DONE`] waits for the next sweep, so an owner that hands off without end does not
/// keep the others out.
type Turns = [u8; MAX_IO_RINGS];
const DONE: u8 = u8::MAX;

/// The handed-off ring to run next: the most urgent owner's; among equals the one with fewer turns, then the
/// one held longer, then the lowest slot.
fn next_handoff(turns: &Turns) -> Option<usize> {
    const UNMARKED: u32 = u32::MAX;
    let mut owners = [UNMARKED; MAX_IO_RINGS];
    {
        let rings = IO_RINGS.lock_irqsave();
        for (i, o) in owners.iter_mut().enumerate() {
            if turns[i] != DONE && HANDOFF[i].load(Ordering::SeqCst) {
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
    owners.iter().enumerate().filter(|e| *e.1 != UNMARKED).min_by_key(|&(i, &tid)| (rank(tid), turns[i], u8::MAX - WAITED[i].load(Ordering::Relaxed))).map(|e| e.0)
}

/// The hand-off half of [`io_ring_worker_pass`]. A ring that owes more than [`TURN`] entries is run turn by turn, up to where its debt
/// stood at its first one.
pub(super) fn handoff_sweep(ops: &IoRingOps) -> u32 {
    let me = azos_sched::current_task_tid();
    let mut ran = 0;
    let mut turns: Turns = [0; MAX_IO_RINGS];
    let mut goal = [0u32; MAX_IO_RINGS];
    let mut layer_full = false;
    while let Some(i) = next_handoff(&turns) {
        let turn = core::mem::replace(&mut turns[i], DONE);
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
        let Some(mut claim) = claim else { continue };
        let owner_tid = claim.owner_tid();
        let (owed, head) = (HANDOFF_TAIL[i].load(Ordering::SeqCst), SQ_HEAD[i].load(Ordering::SeqCst));
        if turn == 0 {
            goal[i] = owed;
        }
        // The slot may hold another ring since the first turn: never past what this one was handed off for.
        let left = entries_to(owed, head).min(entries_to(goal[i], head));
        let upto = head.wrapping_add(left.min(TURN));
        let urge = if cfg!(feature = "ioring-worker-unlent-canary") { lend::NONE } else { owner_urge(owner_tid) };
        if urge != lend::NONE {
            // The hand-off's lend has aged while the worker waited: this pass gets a slice of its own.
            lend::unlend_ring(me, i);
            lend::lend_ring(me, i, urge);
        }
        let out = run_pass(&mut claim, None, ops, false, true, Some(upto));
        let turns_held = match out.held {
            None => 0,
            Some(_) if SQ_HEAD[i].load(Ordering::SeqCst) != head => 1,
            Some(_) => WAITED[i].load(Ordering::Relaxed).saturating_add(1),
        };
        WAITED[i].store(turns_held, Ordering::Relaxed);
        layer_full |= out.held == Some(Lacks::Layer);
        if out.held.is_some() {
            let _rings = IO_RINGS.lock_irqsave();
            owe_pass(i, owed);
        }
        // A pass that stopped short of its turn waits for its owner, as any pass does. The rest is owed still.
        if entries_to(owed, upto) > 0 && SQ_HEAD[i].load(Ordering::SeqCst) == upto {
            let _rings = IO_RINGS.lock_irqsave();
            owe_pass(i, owed);
            if left > TURN {
                turns[i] = (turn + 1).min(DONE - 1);
            }
        }
        claim.release(None, out.n > 0);
        if urge != lend::NONE {
            end_lend(me, i);
        }
        ran += u32::from(turn == 0);
    }
    LAYER_WAITED.store(layer_full, Ordering::Relaxed);
    ran
}

/// The completion half of [`io_ring_worker_pass`]: post what is over of the parked entries of every ring `hints` marks.
fn sweep(hints: &[AtomicBool; MAX_IO_RINGS]) -> u32 {
    let mut ran = 0;
    for (i, hint) in hints.iter().enumerate() {
        if hint.load(Ordering::SeqCst) && post_parked(i, ParkedWake::Sweep(hint)) {
            ran += 1;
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
