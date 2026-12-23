// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The SQ poller: permit, start, pass and park.

use super::*;

// ──────────────────────────────────────────────────────────────────────────
// SQ polling (SQPOLL)
// ──────────────────────────────────────────────────────────────────────────
//
// A kernel task per ring runs passes over the ring's SQ without a syscall.
// Off unless the signed topology gives the owner's row an idle time
// (`TaskSpec::sqpoll_idle_ms`), which the kernel records here with
// `io_ring_permit_sqpoll` when it seeds the task; the owner then asks for a
// poller in-band with `OP_SQPOLL_START`.
//
// **Zero syscalls is not zero checks.** A poller pass is the same `run_pass`
// a submit runs: every entry asks the owner's seccomp profile (read from the
// owner's slot, `IoRingOps::syscall_allowed`), the owner's capabilities
// (resolved in the owner's table since W3-F3), containment, and reaches
// the same op-table entry, so the motor layer's halt rule applies per entry.
// A refusal is recorded against the owner, as the typed call records it.
//
// The poller is spawned and woken through `SqpollHooks`, which the kernel
// registers (`azos_syscall::ioring_sqpoll`): this crate does not create
// tasks.

/// Most tasks the topology may permit an SQ poller.
pub const MAX_SQPOLL_PERMITS: usize = 8;

/// `(tid, idle_ms)` of every task permitted an SQ poller; `tid == 0` is free.
static SQPOLL_PERMITS: SpinLock<[(u32, u32); MAX_SQPOLL_PERMITS]> =
    SpinLock::new([(0, 0); MAX_SQPOLL_PERMITS]);

/// Permit task `tid` to start SQ pollers that park after `idle_ms` of an
/// empty queue; `idle_ms == 0` withdraws the permit. The kernel calls it from
/// the task's topology row (`sqpoll_idle_ms`). `false` when the table is full
/// or `tid` is 0. Withdrawn by [`io_ring_release_all`] when the task exits.
pub fn io_ring_permit_sqpoll(tid: u32, idle_ms: u32) -> bool {
    if tid == 0 || !azos_limits::IORING_SQPOLL {
        return false;
    }
    let mut t = SQPOLL_PERMITS.lock_irqsave();
    if let Some(e) = t.iter_mut().find(|e| e.0 == tid) {
        *e = if idle_ms == 0 { (0, 0) } else { (tid, idle_ms) };
        return true;
    }
    if idle_ms == 0 {
        return true;
    }
    match t.iter_mut().find(|e| e.0 == 0) {
        Some(e) => {
            *e = (tid, idle_ms);
            true
        }
        None => false,
    }
}

/// The idle time task `tid` is permitted, 0 for none.
pub(super) fn sqpoll_permit(tid: u32) -> u32 {
    if tid == 0 {
        return 0;
    }
    SQPOLL_PERMITS.lock_irqsave().iter().find(|e| e.0 == tid).map_or(0, |e| e.1)
}

pub(super) fn sqpoll_revoke_permit(tid: u32) {
    let _ = io_ring_permit_sqpoll(tid, 0);
}

/// How the kernel starts and wakes an SQ poller.
pub struct SqpollHooks {
    /// Create the poller task for the ring whose packed reference is `r`, at
    /// no higher a priority than `owner_tid`'s; its TID, or `None` if no task
    /// could be created.
    pub spawn: fn(r: u32, owner_tid: u32) -> Option<u32>,
    /// Wake poller `poller_tid` from its park, or make its next park return
    /// at once. Callable with no lock of this module held.
    pub wake: fn(poller_tid: u32),
}

/// The SQ poller hooks. Written by `io_ring_register_sqpoll` once at boot,
/// before any task runs (and by host tests under the crate-wide serial lock);
/// every later access copies the `Option<&'static _>` out.
static mut SQPOLL: Option<&'static SqpollHooks> = None;

/// Register the SQ poller hooks. The kernel calls it once at boot; until
/// then `OP_SQPOLL_START` answers `Unsupported`.
pub fn io_ring_register_sqpoll(h: &'static SqpollHooks) {
    // SAFETY: boot-time registration, before any task runs; no reader exists yet.
    unsafe { SQPOLL = Some(h); }
}

pub(super) fn sqpoll_wake(poller_tid: u32) {
    if poller_tid == 0 {
        return;
    }
    // SAFETY: a copy-out read of `SQPOLL`, which is not written while tasks run.
    if let Some(h) = unsafe { SQPOLL } {
        (h.wake)(poller_tid);
    }
}

/// [`OP_SQPOLL_START`] in a submit pass: `(poller TID, idle ms)` once the
/// poller exists and the page says so.
///
/// # Safety
/// `ring` is the claimed ring's page.
#[inline(never)]
pub(super) unsafe fn start_sqpoll(
    ring: *mut IoRing,
    r: Option<u32>,
    owner_tid: u32,
    owner_priv: bool,
) -> Result<(u32, u32), i32> {
    let (Some(r), Some(h)) = (r, SQPOLL) else { return Err(IO_ERR_INVALID_OP) };
    // A kernel-created ring has no topology row; neither does a stranger.
    let idle_ms = if owner_priv { 0 } else { sqpoll_permit(owner_tid) };
    if idle_ms == 0 {
        return Err(IO_ERR_SQPOLL_DENIED);
    }
    let tid = (h.spawn)(r, owner_tid).ok_or(IO_ERR_SQPOLL_NO_TASK)?;
    (*ring).sq_flags.fetch_or(SQ_F_SQPOLL, Ordering::SeqCst);
    Ok((tid, idle_ms))
}

/// What one poller pass found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SqpollPass {
    /// The ring is destroyed (or its owner died): the poller exits.
    Gone,
    /// Another pass holds the ring, or the pass that started this poller has
    /// not yet recorded it: try again.
    Busy,
    /// A pass ran.
    Done {
        /// The ring's owner: the poller follows its class and priority.
        owner: u32,
        /// Completions written (0 also for a pass that met a full CQ).
        ran: u32,
        /// The ring's idle time before its poller parks.
        idle_ms: u32,
        /// Earliest parked timer deadline, `u64::MAX` for none.
        next_deadline_ns: u64,
        /// A notify wait is parked, which only a later look completes.
        words: bool,
    },
}

/// Claim live ring `r` for its poller: `(slot, claim, idle_ms)`.
fn poller_claim(r: u32) -> Result<(u32, (usize, u32, bool), u32), SqpollPass> {
    let mut rings = IO_RINGS.lock_irqsave();
    let Ok(i) = live_index(&rings, r) else { return Err(SqpollPass::Gone) };
    let st = &mut rings[i];
    if st.poller_tid == 0 {
        return Err(SqpollPass::Busy);
    }
    let idle_ms = st.sqpoll_idle_ms;
    match claim_locked(st) {
        Some(c) => Ok((i as u32, c, idle_ms)),
        None => Err(SqpollPass::Busy),
    }
}

/// One pass of ring `r`'s SQ poller: the submit pass, run from the poller.
pub fn io_ring_sqpoll_pass(r: u32) -> SqpollPass {
    let Some(ops) = ops_table() else { return SqpollPass::Gone };
    let (i, (phys, owner_tid, owner_priv), idle_ms) = match poller_claim(r) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // SAFETY: `poller_claim` took the claim; released just below.
    let may_block = (ops.may_block)();
    let out = unsafe { run_pass(i, Some(r), phys, owner_tid, owner_priv, ops, true, may_block, None) };
    release_ring_with(i, None, out.n > 0);
    if out.handoff || out.blocks {
        kick_for(ops, i, owner_tid);
    }
    SqpollPass::Done {
        owner: owner_tid,
        ran: out.n.max(0) as u32,
        idle_ms,
        next_deadline_ns: out.next_deadline_ns,
        words: out.words,
    }
}

/// Ends a ring's poller, whose owner may no longer have one: the ring goes back to submits.
/// `false` while another pass holds the ring: ask again.
///
/// The page says `NEED_WAKEUP` from here on and no longer `SQPOLL`, so ring 3 enters after it
/// publishes. The passes here run what it published before it could read that, and what it published
/// during them, whose enter only woke a poller that is leaving.
#[must_use]
pub fn io_ring_sqpoll_retire(r: u32) -> bool {
    let Some(ops) = ops_table() else { return true };
    let mut claim = match poller_claim(r) {
        Ok((i, c, _)) => (i, c),
        Err(SqpollPass::Gone) => return true,
        Err(_) => return false,
    };
    let mut head = None;
    loop {
        let (i, (phys, owner_tid, owner_priv)) = claim;
        // SAFETY: the claim keeps the page alive until the release below.
        let out = unsafe {
            let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
            (*ring).sq_flags.fetch_or(SQ_F_NEED_WAKEUP, Ordering::SeqCst);
            (*ring).sq_flags.fetch_and(!SQ_F_SQPOLL, Ordering::SeqCst);
            core::sync::atomic::fence(Ordering::SeqCst);
            run_pass(i, Some(r), phys, owner_tid, owner_priv, ops, false, (ops.may_block)(), None)
        };
        let reached = SQ_HEAD[i as usize].load(Ordering::Relaxed);
        release_ring_with(i, Some(out.started.unwrap_or((0, 0))), out.n > 0);
        if out.handoff || out.blocks {
            kick_for(ops, i, owner_tid);
        }
        // A pass that moved nothing is stopped by a full CQ, a barrier or a hand-off: each has its own way on.
        if head.replace(reached) == Some(reached) {
            return true;
        }
        match claim_left(r).filter(|_| !cfg!(feature = "ioring-retire-leaves-entry-canary")) {
            Some(c) => claim = c,
            None => return true,
        }
    }
}

/// Where ring 3 has published up to, and the completions it has not read. `st` is a live slot of the locked table: its page is freed only under that lock.
pub(super) fn published(st: &IoRingState) -> (u32, u32) {
    let ring = azos_mm::addr::phys_to_virt(st.phys_addr) as *const IoRing;
    // SAFETY: the page is live, as above, and the words are atomics.
    unsafe {
        let read = (*ring).cq_head.load(Ordering::Acquire);
        ((*ring).sq_tail.load(Ordering::SeqCst), (*ring).cq_tail.load(Ordering::Acquire).wrapping_sub(read))
    }
}

/// The claim of a ring no poller runs that holds published entries no pass has taken.
fn claim_left(r: u32) -> Option<(u32, (usize, u32, bool))> {
    let mut rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r).ok()?;
    let st = &mut rings[i];
    if st.poller_tid != 0 || published(st).0 == SQ_HEAD[i].load(Ordering::Relaxed) {
        return None;
    }
    claim_locked(st).map(|c| (i as u32, c))
}

/// What a poller about to park found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SqpollPark {
    Gone,
    Busy,
    /// An entry arrived after all: do not park.
    NotIdle,
    /// [`SQ_F_NEED_WAKEUP`] is set and the SQ was empty after it was: park.
    /// A submit from here on wakes the poller, or stamps the wake so its park
    /// returns at once.
    Parked,
}

/// The poller's half of the park handshake: set [`SQ_F_NEED_WAKEUP`], fence,
/// and re-read `sq_tail`. Ring 3's half is the mirror image (publish
/// `sq_tail`, fence, read the flag); with both fences one side always sees the
/// other's store, so an entry published during the park is either seen here
/// or answered by ring 3's wake-up submit.
pub fn io_ring_sqpoll_prepare_park(r: u32) -> SqpollPark {
    let (i, (phys, _, _), _) = match poller_claim(r) {
        Ok(c) => c,
        Err(SqpollPass::Gone) => return SqpollPark::Gone,
        Err(_) => return SqpollPark::Busy,
    };
    // SAFETY: the claim keeps the page alive until `release_ring` below.
    let pending = unsafe {
        let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
        (*ring).sq_flags.fetch_or(SQ_F_NEED_WAKEUP, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        let pending = (*ring).sq_tail.load(Ordering::SeqCst) != SQ_HEAD[i as usize].load(Ordering::Relaxed);
        if pending {
            (*ring).sq_flags.fetch_and(!SQ_F_NEED_WAKEUP, Ordering::SeqCst);
        }
        pending
    };
    release_ring(i);
    if pending { SqpollPark::NotIdle } else { SqpollPark::Parked }
}

/// Unregister the SQ poller hooks and forget every permit (host tests).
#[cfg(test)]
pub fn __io_ring_sqpoll_reset_for_tests() {
    // SAFETY: host tests only, under the crate-wide serial lock; no pass is running.
    unsafe { SQPOLL = None; }
    *SQPOLL_PERMITS.lock_irqsave() = [(0, 0); MAX_SQPOLL_PERMITS];
}

/// `(poller_tid, sqpoll_idle_ms)` of a slot (host tests).
#[cfg(test)]
pub fn __io_ring_poller_for_tests(ring_id: u32) -> (u32, u32) {
    let rings = IO_RINGS.lock_irqsave();
    (rings[ring_id as usize].poller_tid, rings[ring_id as usize].sqpoll_idle_ms)
}
