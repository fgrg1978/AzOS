// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The fast call's kernel side.
//!
//! `crates/core/syscall`'s fast-call arms and the task-exit hook call this,
//! never `ep_queue` directly: a call queues on the endpoint it names
//! (`ep_queue.rs`).
//!
//! What lives here is what both need from the rest of the kernel: the
//! caller's and the server's task slots, the priority donation (lent before
//! the call is published, returned exactly once), the tracepoints, and, for a
//! call completed by its endpoint's death, the wake, the stranded capability
//! and the donation, all done with no queue lock held.

use crate::endpoint::Dest;
use crate::ep_queue::{self, Collected as QCollected, Reply as QReply};

/// "No donation rides on this exchange" in a call record's `donee` field (the
/// call edge's retire token). `u32::MAX` is never a TID (`NEXT_TID` skips it).
pub(crate) const NO_DONEE: u32 = u32::MAX;

/// Maximum number of 64-bit words in a fast IPC message.
pub const FAST_IPC_MAX_WORDS: usize = 4;

/// Words in a fast-call message.
pub const WORDS: usize = FAST_IPC_MAX_WORDS;

/// What a reply did (SYS_IPC_REPLY and its relatives).
///
/// `Refused` must not be read as "try again": the handle named no call this
/// replier may answer (never accepted, already answered, not its warrant),
/// and a retry cannot make it one. `Stale` is the handle of an exchange that
/// ended (its caller died or already collected); nothing was written. The
/// two are kept apart so a caller's log can tell a lost race from a misuse,
/// and nothing else may tell them apart: ring 3 sees one error either way,
/// or the reply would be an oracle over other tasks' calls.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FastIpcReply {
    /// Reply deposited. Wake `caller_tid`, which is blocked on
    /// `WaitReason::FastIpcClient(slot_idx)`.
    ///
    /// `slot_idx` is the caller's call record, returned rather than left for
    /// the caller to decode out of the handle, so the wait reason is keyed on
    /// one derivation only. The call's wait-graph edge is retired inside this
    /// crate.
    Woke { caller_tid: u32, slot_idx: usize },
    /// The handle names an exchange that ended. **Nothing was written.**
    Stale,
    /// Rejected for any other reason.
    Refused,
}

/// Answer to "should I block again, or give up?" — see [`wait_state`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FastIpcWait {
    /// The call is not this caller's any more. Blocking again would sleep
    /// forever: give up.
    Gone,
    /// The call is still this caller's and the server has not replied yet. A
    /// wake seen in this state is spurious; blocking again is correct and
    /// will not be lost.
    Waiting,
    /// The reply is deposited. [`collect`] will succeed.
    Ready,
}

/// A request a server took: `(handle, caller_tid, words, moved_cap)`.
pub type AcceptedReq = (u64, u32, [u64; WORDS], u32);

/// What a caller finds when it collects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Collected {
    /// The reply.
    Reply([u64; WORDS]),
    /// The call was completed without an answer: `code` is `PeerDied` or
    /// `Revoked`.
    Done(i64),
    /// Nothing yet, or not this caller's.
    Nothing,
}

/// What [`abandon`] took back.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Abandoned {
    /// No server took the request: a capability moved with it may go back.
    pub was_queued: bool,
}


// ── The call's donation as a wait-graph edge ───────────────────
//
// A call does not lend a counted donation: the caller blocks on its server's `IpcCall` node in the
// wait graph, so the server runs at the most urgent of its callers (the
// over-boost of two counted donations to one server is gone),
// a chain of calls inherits transitively, a call that would close a
// cycle is refused, and the ring-3 floor applies through the graph's
// `ClassPi::write_floor`. The record's donee stays the token that says who
// retires the call: whoever takes it unblocks instead of returning. The
// caller also leaves its own edge when it collects or abandons (the replier's
// unblock runs after the answer is published, so the caller may already be
// past it), so no donee leaves this file: `collect`, `abandon` and `reply`
// answer without one.

use azos_sync::waitgraph::{self, EdgeKind, PiWaiters, UnblockReason, WaitError};

/// One `IpcCall` node per server task slot.
static CALL_NODES: [PiWaiters; azos_limits::MAX_TASKS] =
    [const { PiWaiters::new(EdgeKind::IpcCall) }; azos_limits::MAX_TASKS];

/// The call edge's operations.
struct Edge;

impl Edge {
    /// At the call: `Some(donee)` (the server's TID when an edge was taken,
    /// else NO_DONEE), `None` when the edge would close a cycle (no call).
    #[inline]
    fn lend(caller_idx: usize, server_idx: usize, server: u32, donate: bool) -> Option<u32> {
        let node = match CALL_NODES.get(server_idx) {
            Some(n) if donate && runtime_edge_on() => n,
            _ => return Some(NO_DONEE),
        };
        // The node is the server slot's: its owner is set once and stays
        // (a lock-free read skips set_owner's lock on every later call).
        if node.owner() != Some(server_idx as waitgraph::TaskId) {
            node.set_owner(Some(server_idx as waitgraph::TaskId));
        }
        // Lock-free when the call boosts nothing (the common case): see
        // `waitgraph::block_on_lazy`.
        match waitgraph::block_on_lazy(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node) {
            Ok(()) => Some(server),
            Err(WaitError::Deadlock) => None,
            Err(_) => Some(NO_DONEE),
        }
    }

    /// The task in slot `caller_idx` leaves its own call edge, if it has one.
    #[inline]
    fn leave(caller_idx: usize) {
        use waitgraph::SchedPi;
        let Some(on) = azos_sched::classes::PI.blocked_on(caller_idx as waitgraph::TaskId) else { return };
        let base = CALL_NODES.as_ptr() as usize;
        let size = core::mem::size_of::<PiWaiters>().max(1);
        let off = on.addr().wrapping_sub(base);
        if off % size != 0 {
            return;
        }
        if let Some(node) = CALL_NODES.get(off / size) {
            waitgraph::unblock_lazy(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node, UnblockReason::ObjectGone);
        }
    }

    /// Someone else retires the call of record `caller_idx` whose token
    /// `donee` it took: the edge to `donee`'s node goes.
    #[inline]
    fn retire(caller_idx: usize, donee: u32) {
        if donee == NO_DONEE {
            return;
        }
        let Some(s) = azos_sched::idx_for_tid(donee) else { return };
        if let Some(node) = CALL_NODES.get(s) {
            waitgraph::unblock_lazy(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node, UnblockReason::Acquired);
        }
    }

    /// The fast path's call (Chain E): the edge [`Edge::lend`] would take,
    /// only when it is lazy (the call boosts nothing, carries no chain,
    /// closes no cycle): `Some(donee)` as `lend`'s, `None` with no edge (the
    /// ordinary path lends it). The graph lock only to set the node's owner,
    /// once per server slot, as `lend` does.
    #[inline(always)]
    fn lend_quiet(caller_idx: usize, server_idx: usize, server: u32) -> Option<u32> {
        let Some(node) = CALL_NODES.get(server_idx) else { return Some(NO_DONEE) };
        if !runtime_edge_on() {
            return Some(NO_DONEE);
        }
        // The node is the server slot's: its owner is set once and stays, as
        // in `lend` (the one graph-lock take of this path, once per server
        // slot, or again after a server died with callers on its node).
        if node.owner() != Some(server_idx as waitgraph::TaskId) {
            node.set_owner(Some(server_idx as waitgraph::TaskId));
        }
        waitgraph::block_on_quiet(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node).then_some(server)
    }

    /// [`Edge::lend_quiet`]'s edge to the server in slot `server_idx` goes
    /// again (the fast call was not made), or the replier `server_idx`
    /// retires it.
    #[inline(always)]
    fn retire_at(caller_idx: usize, server_idx: usize) {
        if let Some(node) = CALL_NODES.get(server_idx) {
            waitgraph::unblock_lazy(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node, UnblockReason::Acquired);
        }
    }

    /// The call of record `caller_idx` boosts nothing: its edge, if any, is
    /// lazy (a reply that would unboost takes the ordinary path).
    #[inline(always)]
    fn quiet(caller_idx: usize) -> bool {
        waitgraph::edge_is_quiet(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId)
    }
}

/// The server the task in slot `idx` is blocked calling: the slot whose call
/// node its wait-graph edge names (`CALL_NODES` is indexed by server slot),
/// `None` when it waits on anything else or nothing. Lock-free, as every
/// reader of an edge outside the graph lock is (`Edge::leave`): the pick's
/// proxy execution follows it (`azos_sched::rt::set_call_server_hook`), and
/// the worst a stale read does is one pick that runs the server a moment
/// longer on the caller's reservation.
pub fn call_server_of(idx: usize) -> Option<usize> {
    use waitgraph::SchedPi;
    let on = azos_sched::classes::PI.blocked_on(idx as waitgraph::TaskId)?;
    let base = CALL_NODES.as_ptr() as usize;
    let size = core::mem::size_of::<PiWaiters>().max(1);
    let off = on.addr().wrapping_sub(base);
    let s = off / size;
    (off % size == 0 && s < CALL_NODES.len()).then_some(s)
}

/// Runtime canary `ipc-call-no-edge`: a call takes no wait-graph edge, so a
/// low-priority server answers at its own priority (ktest
/// `waitgraph_ipc_call_boosts_server`).
static CANARY_NO_EDGE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[inline(always)]
fn runtime_edge_on() -> bool {
    !CANARY_NO_EDGE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Arm `canary=ipc-call-no-edge` (boot, once).
#[inline]
pub fn canary_ipc_call_no_edge() {
    CANARY_NO_EDGE.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Why [`call`] made no call. Nothing is owed either way.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoCall {
    /// The server is the caller, gone or exiting, the endpoint changed since
    /// `dest` was looked up, or no record is free.
    Refused,
    /// The lent wait on the server would close a cycle of owners or put the
    /// caller behind more than Kconfig `PI_MAX_DEPTH` of them (its
    /// `wait-cycle` or `wait-depth` record is written).
    Deadlock,
}

/// Queue `caller_tid`'s call (task slot `caller_idx`, the current task) on
/// `dest` (lending the caller's priority to the
/// server when `donate`), and return its handle, or why it was not made.
#[inline]
pub fn call(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: u32, donate: bool,
) -> Result<u64, NoCall> {
    azos_trace::ipc_call(caller_tid, dest.owner, words[0] as u32);
    let server = dest.owner;
    // A self-call would block on a reply only the caller could send.
    if caller_tid == server {
        return Err(NoCall::Refused);
    }
    let server_idx = azos_sched::idx_for_tid(server).ok_or(NoCall::Refused)?;
    // The server's exit hook may have run with its slot not yet freed:
    // refuse a call nobody would answer.
    if azos_sched::scheduler::slot_is_exiting(server_idx) {
        return Err(NoCall::Refused);
    }
    // Lent before the call is published, recorded in the record in the same
    // hold of the queue lock: the server may accept and reply on another CPU
    // before this one runs its next instruction.
    let donee = Edge::lend(caller_idx, server_idx, server, donate).ok_or(NoCall::Deadlock)?;
    let Some((h, link)) = ep_queue::call_linked(
        caller_idx, caller_tid, dest.index(), dest.generation(), server, server_idx,
        words, moved_cap, donee,
    ) else {
        if donee != NO_DONEE {
            Edge::leave(caller_idx);
        }
        return Err(NoCall::Refused);
    };
    // A server that waits on a port for its calls (`PORT_SRC_CALLS`) is told
    // after the queue lock is released; a stale link signals nothing.
    if !link.is_none() {
        let _ = crate::port::port_signal(link, crate::port::PortSourceKind::Calls(dest.r));
    }
    Ok(h)
}

/// The server in task slot `server_idx` has another call queued
/// (`ep_queue::more_queued`): an accept reports it as `MSG_MORE`.
#[inline]
pub fn more_queued(server_idx: usize) -> bool {
    ep_queue::more_queued(server_idx)
}

/// A live-update rebind moves the donation of the queued call of the task
/// in slot `caller_idx`, lent to `old` (its donee), to the new server `new`
/// (task slot `new_idx`): the caller's call edge leaves its old server's
/// node and goes to `new`'s. Returns the call's new donee ([`NO_DONEE`] when
/// `new` takes none), or `None` when the edge would close a cycle or put the
/// caller behind too many owners: a call that closed one is refused
/// [`NoCall::Deadlock`], and `ep_queue::rebind` has `new`'s next accept answer
/// this one the same. Called by `ep_queue::rebind` under the endpoint's lock.
pub fn retarget_donation(caller_idx: usize, new: u32, new_idx: usize) -> Option<u32> {
    Edge::leave(caller_idx);
    Edge::lend(caller_idx, new_idx, new, true)
}

// ── The IPC fast path (Kconfig IPC_FASTPATH, Chain E stage a) ──────────────

/// The fast path, as far as this crate decides it: Kconfig IPC_FASTPATH.
/// A fast call records the edge the ordinary call would, and only a lazy one
/// (`waitgraph::block_on_quiet`: the call boosts nothing, carries no chain
/// and closes no cycle); a call the graph must act on keeps the ordinary
/// path, and so does a reply whose call's edge is no longer lazy.
pub const FAST_PATH: bool = azos_limits::IPC_FASTPATH;

/// The fast path's call (see `ep_queue::fast_call`): `caller_tid` (task slot
/// `caller_idx`) calls `dest`, served by the task in slot `server_idx`, with
/// `words`; `claim` takes the parked server. The handle, or `None` with
/// nothing done. The call's tracepoint is the one [`call`] records.
///
/// The caller's lazy edge to the server's node is
/// recorded first, before the call is published, as [`call`] lends it, and
/// the record keeps its token, so whoever ends the call (the reply, the
/// drain, the collect, the abandon) retires it as for an ordinary call. Not
/// quiet: `None` with no edge, for the ordinary path to lend it.
#[inline(always)]
pub fn fast_call(
    caller_idx: usize,
    caller_tid: u32,
    dest: Dest,
    server_idx: usize,
    words: [u64; WORDS],
    claim: impl ep_queue::Claim,
) -> Option<u64> {
    let donee = Edge::lend_quiet(caller_idx, server_idx, dest.owner)?;
    let Some(h) = ep_queue::fast_call(
        caller_idx, caller_tid, dest.index(), dest.generation(), dest.owner, server_idx, words, donee, claim,
    ) else {
        if donee != NO_DONEE {
            Edge::retire_at(caller_idx, server_idx);
        }
        return None;
    };
    azos_trace::ipc_call(caller_tid, dest.owner, words[0] as u32);
    Some(h)
}

/// The fast path's reply (see `ep_queue::fast_reply`): the caller's task
/// slot and TID, or `None` with nothing done. The reply's tracepoint is the
/// one [`reply`] records. Only a call whose edge is lazy
/// (or absent) is answered here, and the replier retires that edge before
/// the caller can run again, as [`reply`] does.
#[inline(always)]
pub fn fast_reply(
    handle: u64,
    replier: u32,
    replier_idx: usize,
    words: [u64; WORDS],
    claim: impl ep_queue::Claim,
) -> Option<(usize, u32)> {
    if !ep_queue::handle_rec(handle).is_some_and(Edge::quiet) {
        return None;
    }
    let (rec, caller, donee) = ep_queue::fast_reply(handle, replier, replier_idx, words, claim)?;
    if donee != NO_DONEE {
        if donee == replier {
            Edge::retire_at(rec, replier_idx);
        } else {
            Edge::retire(rec, donee);
        }
    }
    if azos_trace::ipc_on() {
        azos_trace::raw::ipc_reply(replier, caller, 0);
    }
    Some((rec, caller))
}

/// The call the fast path accepted for `server_tid` (task slot
/// `server_idx`) while it was parked in its accept: `(record, handle)`, read
/// with [`deposit_word`] and [`deposit_caller`]. Always `None` without the
/// fast path.
#[inline(always)]
pub fn take_deposit(server_idx: usize, server_tid: u32) -> Option<(usize, u64)> {
    if !FAST_PATH {
        return None;
    }
    ep_queue::take_deposit(server_idx, server_tid)
}

pub use crate::ep_queue::{deposit_caller, deposit_word, Claim};

/// The task slot of the caller of the call `handle` names (its record's
/// index), or `None` for no handle at all: a hint, read before any lock.
#[inline(always)]
pub fn handle_slot(handle: u64) -> Option<usize> {
    ep_queue::handle_rec(handle)
}

/// The current task, `server_tid` in task slot `server_idx`, takes its next
/// call (the v1 accept). A v2 call it finds is refused, not taken: its
/// caller is completed `MsgForm` and woken here (
/// N11c; see `ep_queue::take_locked`).
#[inline]
pub fn accept(server_idx: usize, server_tid: u32) -> Option<AcceptedReq> {
    ep_queue::accept::<true>(server_idx, server_tid, complete_one)
}

/// [`accept`] for the v2 accept (`SYS_IPC_ACCEPT`): every call is taken.
#[inline]
pub fn accept_v2(server_idx: usize, server_tid: u32) -> Option<AcceptedReq> {
    ep_queue::accept::<false>(server_idx, server_tid, complete_one)
}

#[inline(always)]
fn map_reply(r: QReply, replier: u32) -> FastIpcReply {
    let out = match r {
        QReply::Woke { caller, rec, donee } => {
            Edge::retire(rec, donee);
            FastIpcReply::Woke { caller_tid: caller, slot_idx: rec }
        }
        QReply::Stale => FastIpcReply::Stale,
        QReply::Refused => FastIpcReply::Refused,
    };
    if azos_trace::ipc_on() {
        let (caller, status) = match out {
            FastIpcReply::Woke { caller_tid, .. } => (caller_tid, 0),
            FastIpcReply::Stale => (0, 1),
            FastIpcReply::Refused => (0, 2),
        };
        azos_trace::raw::ipc_reply(replier, caller, status);
    }
    out
}

/// Answer the call `handle` names (see `ep_queue::reply` for the checks and
/// [`FastIpcReply`] for the outcomes).
#[inline]
pub fn reply(handle: u64, replier: u32, privileged: bool, words: [u64; WORDS]) -> FastIpcReply {
    map_reply(ep_queue::reply(handle, replier, privileged, words), replier)
}

/// [`reply`] and, when it delivered, [`accept`] for the current task, in task
/// slot `server_idx` — see `ep_queue::reply_then_accept` for the
/// donation's hand-back rule.
#[inline]
pub fn reply_then_accept(
    handle: u64,
    replier: u32,
    privileged: bool,
    words: [u64; WORDS],
    server_idx: usize,
) -> (FastIpcReply, Option<AcceptedReq>) {
    let (r, next) = ep_queue::reply_then_accept(handle, replier, privileged, words, server_idx, complete_one);
    (map_reply(r, replier), next)
}

/// `caller_tid` collects its answer to `handle`.
#[inline]
pub fn collect(handle: u64, caller_tid: u32) -> Collected {
    let out = match ep_queue::collect(handle, caller_tid) {
        QCollected::Reply(w, _) => Collected::Reply(w),
        QCollected::Done(code, _) => Collected::Done(i64::from(code)),
        QCollected::Nothing => return Collected::Nothing,
    };
    // The caller leaves its call edge.
    if let Some(idx) = azos_sched::idx_for_tid(caller_tid) {
        Edge::leave(idx);
    }
    out
}

/// Where `caller_tid`'s call `handle` stands.
#[inline]
pub fn wait_state(handle: u64, caller_tid: u32) -> FastIpcWait {
    match ep_queue::wait_state(handle, caller_tid) {
        1 => FastIpcWait::Waiting,
        2 => FastIpcWait::Ready,
        _ => FastIpcWait::Gone,
    }
}

static CANARY_NO_CANCEL_NOTICE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-cancel-notice-canary` runtime canary (boot only): a withdrawn call's server
/// is not told.
pub fn canary_no_cancel_notice() {
    CANARY_NO_CANCEL_NOTICE.store(true, core::sync::atomic::Ordering::Relaxed);
}

fn post_canceled(ep: usize, h: u64) {
    if !CANARY_NO_CANCEL_NOTICE.load(core::sync::atomic::Ordering::Relaxed) {
        crate::endpoint::post_call_notice(ep, h, CODE_CANCELED);
    }
}

/// `caller_tid` leaves its call `handle` without an answer.
///
/// The call is withdrawn and the record freed (the caller's next call needs
/// it); `was_queued` is exact: no server saw the request.
pub fn abandon(handle: u64, caller_tid: u32) -> Abandoned {
    // A call its server holds: the server is told it is cancelled (after the
    // withdrawal, so a reply that reads the notice finds the call over).
    let served = ep_queue::handle_rec(handle).and_then(ep_queue::in_service_call).filter(|&(_, h)| h == handle);
    let a = ep_queue::abandon(handle, caller_tid);
    if let Some((ep, h)) = served {
        post_canceled(ep, h);
    }
    if let Some(idx) = azos_sched::idx_for_tid(caller_tid) {
        Edge::leave(idx);
    }
    Abandoned { was_queued: a.was_queued }
}

/// `caller_tid`'s wait for call `handle` ran out its deadline: the call is
/// withdrawn as by [`abandon`], unless an answer already published, which
/// [`collect`] then delivers (`ep_queue::abandon_unanswered`).
pub fn abandon_unanswered(handle: u64, caller_tid: u32) -> Settled {
    let served = ep_queue::handle_rec(handle).and_then(ep_queue::in_service_call).filter(|&(_, h)| h == handle);
    let s = ep_queue::abandon_unanswered(handle, caller_tid);
    let ep_queue::Settled::Abandoned(a) = s else { return Settled::Answered };
    if let Some((ep, h)) = served {
        post_canceled(ep, h);
    }
    if let Some(idx) = azos_sched::idx_for_tid(caller_tid) {
        Edge::leave(idx);
    }
    Settled::Abandoned(Abandoned { was_queued: a.was_queued })
}

/// What [`abandon_unanswered`] found.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    Answered,
    Abandoned(Abandoned),
}

/// The task-exit hook's caller half: withdraw `tid`'s own call. (Its server
/// half is the endpoint's: `endpoint_release_all` / `endpoint_orphan_all`
/// complete every call on the endpoints `tid` served with `PeerDied`.)
pub fn release_all(tid: u32) {
    // Reply warrants `tid` was handed: their callers would
    // otherwise wait for an answer nobody holds the right to give.
    ep_queue::release_holder(tid, complete_one);
    let Some(idx) = azos_sched::idx_for_tid(tid) else { return };
    ep_queue::clear_hold(idx);
    let served = ep_queue::in_service_call(idx);
    let Some(c) = ep_queue::release_caller(idx, tid) else { return };
    // A call its server holds: cancelled for it (see [`abandon`]).
    if let Some((ep, h)) = served.filter(|&(_, h)| h == c.handle) {
        post_canceled(ep, h);
    }
    // A dying client leaves its call edge; nobody else is left to.
    Edge::leave(idx);
    // A request never delivered (queued, or refused by a v1 accept and not
    // collected): every capability moved with it is in the server's table
    // and belongs to nothing now. Revoked, not returned (the sender is the
    // one dying).
    for h in c.stranded() {
        crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle(h));
    }
}

/// The codes of a call notice (`PORT_EVENT_CALL_NOTICE`): withdrawn, and its
/// lent budget ran out.
const CODE_CANCELED: u16 = azos_abi::error::Status::Canceled as u16;
const CODE_TIMED_OUT: u16 = azos_abi::error::Status::TimedOut as u16;

/// The reservation the task in slot `holder` lent its call ran out while
/// its server worked on it (`azos_sched::rt`'s proxy execution,
/// `set_proxy_timeout_hook`): the server gets a timeout notice for the call.
/// From the pick or the tick, interrupts off, no run-queue lock held.
pub fn proxy_timed_out(holder: usize) {
    if let Some((ep, h)) = ep_queue::in_service_call(holder) {
        crate::endpoint::post_call_notice(ep, h, CODE_TIMED_OUT);
    }
}

/// The key of the call the server in slot `slot` is working on under a reply
/// warrant with a deadline (the handle of the warrant), or `u64::MAX` when it
/// works on none: what the scheduler meters a proxy's per-call budget by
/// (`azos_sched::rt::set_call_key_hook`). Lock-free.
pub fn call_key_of(slot: usize) -> u64 {
    let Some(tid) = azos_sched::tid_for_idx(slot) else { return u64::MAX };
    match ep_queue::held(slot, tid) {
        ep_queue::Held::Live { handle, .. } => handle,
        _ => u64::MAX,
    }
}

/// The call the server in slot `slot` works under a warrant with a deadline:
/// its endpoint, its handle and its caller's TID (`None` when it works on none).
pub fn in_service_of(slot: usize) -> Option<(usize, u64, u32)> {
    let tid = azos_sched::tid_for_idx(slot)?;
    let ep_queue::Held::Live { handle, .. } = ep_queue::held(slot, tid) else { return None };
    let (ep, caller) = ep_queue::endpoint_and_caller(handle)?;
    Some((ep, handle, caller))
}

/// Complete every call queued on endpoint slot `i` or in service there with
/// `code` (`PeerDied` when its server `server` died, `Revoked` when the
/// endpoint was destroyed), waking each caller. `endpoint.rs` calls this
/// with `ENDPOINTS` released.
pub fn drain_endpoint(i: usize, code: i32, server: u32) {
    ep_queue::drain(i, code, server, |c| {
        // Every capability a queued call moved (a v2 call's whole list).
        for h in c.stranded() {
            crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle(h));
        }
        // A dying server's own boost is not returned: the target is the task
        // being torn down (its slot zeroes the count when reused).
        if c.donee != NO_DONEE && !(code == ep_queue::PEER_DIED && c.donee == server) {
            retire_completed(&c);
        }
        // By TID, stamping a caller not yet blocked: the drain can land
        // between its call and its block.
        azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
    });
}

/// After a live swap's rebind, `ENDPOINTS` released: answer the calls it found
/// no donation for ([`ep_queue::complete_refused`]) `Deadlock`, waking each
/// caller. `server` is the successor, in whose table a refused call's
/// capabilities wait for the caller to take back.
pub fn complete_refused_endpoint(i: usize, server: u32) {
    ep_queue::complete_refused(i, server, complete_one);
}

/// One call a dead warrant holder strands, completed `PeerDied`, or one
/// the v1 accept refused, completed `MsgForm`: the caller is woken and
/// the donation (lent to the endpoint's server, alive) goes back. Nothing
/// is revoked: an accepted request's capabilities are delivered, and a
/// refused v2 call's are taken back by its caller (`azos_syscall::ipc_v2`),
/// or revoked by [`release_all`] when the caller exits first.
fn complete_one(c: ep_queue::Completed) {
    if c.donee != NO_DONEE {
        retire_completed(&c);
    }
    azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
}

/// A call completed by its endpoint (`c.donee` taken) leaves
/// its server's node. A dead server's is left to the caller's collect.
#[inline(always)]
fn retire_completed(c: &ep_queue::Completed) {
    if let Some(rec) = ep_queue::handle_rec(c.handle) {
        Edge::retire(rec, c.donee);
    }
}

// ── ABI v2 of the call ────────────────────────────────────────
//
// A v2 call is a v1 call with the badge stamped on the caller's record
// first; a v2 accept takes every call and also reads the badge, while the
// v1 accept refuses a v2 call (N11c: the one check `ep_queue::take_locked`
// adds to the v1 accept); and the reply warrant is the record's holder
// field, which v1 already checks.

pub use crate::ep_queue::Delegated;

/// [`call`] through an endpoint capability badged `badge` (v2).
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn call_v2(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: u32, donate: bool, badge: u32,
) -> Result<u64, NoCall> {
    ep_queue::stamp_badge(caller_idx, badge);
    let h = call(caller_idx, caller_tid, dest, words, moved_cap, donate);
    if h.is_err() {
        ep_queue::unstamp_badge(caller_idx);
    }
    h
}

/// The badge of the call `handle` (just accepted by `holder`): `Some` for
/// a v2 call, `None` for a v1 one.
#[inline]
pub fn accept_badge(handle: u64, holder: u32) -> Option<u32> {
    ep_queue::accept_badge(handle, holder)
}

/// Move the reply warrant of `handle` from `holder` to `to`; a `to` that is
/// not a live task (one mid-exit is not) has the call completed with `PeerDied` instead.
pub fn delegate(handle: u64, holder: u32, to: u32) -> Delegated {
    ep_queue::delegate(handle, holder, to, |t| azos_sched::live_idx_for_tid(t).is_some(), complete_one)
}

/// Answer `handle` as the holder of its reply warrant; a second answer is
/// refused (canary `ipc-reply-twice` lets it through).
pub fn reply_warrant(handle: u64, holder: u32, words: [u64; WORDS]) -> FastIpcReply {
    map_reply(ep_queue::reply_warrant(handle, holder, words), holder)
}

pub use crate::ep_queue::{Payload, V2_CAPS, V2_WORDS};

/// [`call_v2`] carrying the whole v2 message `msg`: its
/// first four words and first capability also fill the v1 record, which
/// the exit and drain paths read, and which a register-form accept delivers
/// when `fits_regs` (else it refuses the call, N11c).
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn call_v2_msg(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: u32, donate: bool, badge: u32,
    msg: &Payload, fits_regs: bool,
) -> Result<u64, NoCall> {
    ep_queue::stamp_msg(caller_idx, msg, fits_regs);
    let held_to = msg.deadline != 0;
    if held_to {
        ep_queue::stamp_ceiling(caller_idx, msg.deadline);
    }
    let h = call_v2(caller_idx, caller_tid, dest, words, moved_cap, donate, badge);
    if h.is_err() {
        ep_queue::unstamp_msg(caller_idx);
        if held_to {
            ep_queue::unstamp_ceiling(caller_idx);
        }
    }
    h
}

pub use crate::ep_queue::{ceiling_of, Held};

/// The deadline warrant the task in slot `slot` (TID `holder`) works under:
/// what a call it makes is held to (`azos_syscall::ipc_deadline`).
#[inline(always)]
pub fn held(slot: usize, holder: u32) -> Held {
    ep_queue::held(slot, holder)
}

/// `holder` (slot `slot`) accepted the deadline call `handle` with the
/// descriptor form: it works under that warrant.
pub fn hold(slot: usize, holder: u32, handle: u64) {
    ep_queue::hold(slot, holder, handle)
}

/// `holder` (slot `slot`) answered a deadline call with the descriptor form.
pub fn unhold(slot: usize) {
    ep_queue::unhold(slot)
}

/// The warrant `handle` moved from slot `from` to slot `to` (TID `to_tid`).
pub fn move_hold(from: usize, to: usize, to_tid: u32, handle: u64) {
    ep_queue::move_hold(from, to, to_tid, handle)
}

/// The v2 request of `handle`, just accepted by `holder`; `None` for v1.
#[inline]
pub fn accept_msg(handle: u64, holder: u32) -> Option<Payload> {
    ep_queue::accept_msg(handle, holder)
}

/// `(caller, is v2)` of the unanswered call whose warrant `holder` holds.
pub fn warrant_peer(handle: u64, holder: u32) -> Option<(u32, bool)> {
    ep_queue::warrant_peer(handle, holder)
}

/// Stage the v2 answer; [`reply_warrant`] publishes it.
pub fn stage_reply(handle: u64, holder: u32, p: &Payload) -> bool {
    ep_queue::stage_reply(handle, holder, p)
}

/// The v2 answer to `handle`, after [`collect`] returned its reply.
pub fn take_reply(caller_idx: usize, handle: u64) -> Option<Payload> {
    ep_queue::take_reply(caller_idx, handle)
}

/// `(pending, accepted, replied, in use)` (diagnostic).
pub fn census() -> (u32, u32, u32, u32) {
    let (p, a, r, d) = ep_queue::census();
    (p, a, r + d, p + a + r + d)
}

/// Every call in flight: `(slot, state 1..=3, caller, server)`.
pub fn slot_ids(out: &mut [(u8, u8, u32, u32)]) -> usize {
    ep_queue::ids(out)
}

