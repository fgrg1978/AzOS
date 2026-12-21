// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel side of a fast call. Syscall arms and the task-exit hook call this, never `ep_queue` directly. The donation is lent before the call is published and returned exactly once. A call completed by endpoint death wakes, drops the stranded capability, and returns the donation with no queue lock held.

use crate::endpoint::Dest;
use crate::ep_queue::{self, Collected as QCollected, Reply as QReply};

/// No donation on this exchange. Retire token in the call record's `donee`. `u32::MAX` is never a TID (`NEXT_TID` skips it).
pub(crate) const NO_DONEE: u32 = u32::MAX;

pub const FAST_IPC_MAX_WORDS: usize = 4;

/// Words in a fast-call message.
pub const WORDS: usize = FAST_IPC_MAX_WORDS;

/// What a reply did. `Refused` is not "try again": the handle named no call this replier may answer. `Stale` ended (caller died or already collected) and nothing was written. Ring 3 sees one error either way, or the reply would be an oracle over other tasks' calls.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FastIpcReply {
    /// Reply deposited. Wake `caller_tid`, blocked on `WaitReason::FastIpcClient(slot_idx)`. `slot_idx` is the caller's call record, so the wait reason has one derivation. The wait-graph edge is retired in this crate.
    Woke { caller_tid: u32, slot_idx: usize },
    /// The handle names an exchange that ended. **Nothing was written.**
    Stale,
    /// Rejected for any other reason.
    Refused,
}

/// Answer to "should I block again, or give up?" — see [`wait_state`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FastIpcWait {
    /// Not this caller's any more. Blocking again would sleep forever.
    Gone,
    /// Still this caller's, and the server has not replied. A wake here is spurious. Blocking again is not lost.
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
    /// Completed without an answer: `code` is `PeerDied` or `Revoked`.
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


// A call blocks on the server's `IpcCall` node, so the server runs at the most urgent caller. A cycle is refused. The ring-3 floor goes through `ClassPi::write_floor`. `donee` is who retires the edge. The caller also leaves it on collect or abandon, because the replier's unblock runs after the answer is published.

use azos_sync::waitgraph::{self, EdgeKind, PiWaiters, UnblockReason, WaitError};

/// One `IpcCall` node per server task slot.
static CALL_NODES: [PiWaiters; azos_limits::MAX_TASKS] =
    [const { PiWaiters::new(EdgeKind::IpcCall) }; azos_limits::MAX_TASKS];

struct Edge;

impl Edge {
    /// `Some(donee)` when an edge was taken (server TID, or [`NO_DONEE`]). `None` when the edge would close a cycle.
    #[inline]
    fn lend(caller_idx: usize, server_idx: usize, server: u32, donate: bool) -> Option<u32> {
        let node = match CALL_NODES.get(server_idx) {
            Some(n) if donate && runtime_edge_on() => n,
            _ => return Some(NO_DONEE),
        };
        // Owner is the server slot, set once. Later calls skip `set_owner`'s lock.
        if node.owner() != Some(server_idx as waitgraph::TaskId) {
            node.set_owner(Some(server_idx as waitgraph::TaskId));
        }
        // Lock-free when the call boosts nothing (`waitgraph::block_on_lazy`).
        match waitgraph::block_on_lazy(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node) {
            Ok(()) => Some(server),
            Err(WaitError::Deadlock) => None,
            Err(_) => Some(NO_DONEE),
        }
    }

    /// Slot `caller_idx` leaves its call edge, if it has one.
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

    /// Someone else retires record `caller_idx` after taking token `donee`. The edge to `donee`'s node goes.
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

    /// The edge [`Edge::lend`] would take, only when it is lazy (no boost, no chain, no cycle). `Some(donee)` as `lend`'s. `None` with no edge, and the ordinary path lends it. The graph lock is only to set the owner, once per server slot.
    #[inline(always)]
    fn lend_quiet(caller_idx: usize, server_idx: usize, server: u32) -> Option<u32> {
        let Some(node) = CALL_NODES.get(server_idx) else { return Some(NO_DONEE) };
        if !runtime_edge_on() {
            return Some(NO_DONEE);
        }
        // Owner is the server slot, set once, as in `lend`. Again after a server died with callers still on its node.
        if node.owner() != Some(server_idx as waitgraph::TaskId) {
            node.set_owner(Some(server_idx as waitgraph::TaskId));
        }
        waitgraph::block_on_quiet(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node).then_some(server)
    }

    /// Drop [`Edge::lend_quiet`]'s edge (the fast call was not made), or the replier in slot `server_idx` retires it.
    #[inline(always)]
    fn retire_at(caller_idx: usize, server_idx: usize) {
        if let Some(node) = CALL_NODES.get(server_idx) {
            waitgraph::unblock_lazy(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId, node, UnblockReason::Acquired);
        }
    }

    /// Record `caller_idx` boosts nothing, so its edge is lazy. A reply that would unboost takes the ordinary path.
    #[inline(always)]
    fn quiet(caller_idx: usize) -> bool {
        waitgraph::edge_is_quiet(&azos_sched::classes::PI_INLINE, caller_idx as waitgraph::TaskId)
    }
}

/// Server slot the task in `idx` is blocked calling, or `None`. Lock-free. A stale read costs one pick that runs the server a moment longer on the caller's reservation.
pub fn call_server_of(idx: usize) -> Option<usize> {
    use waitgraph::SchedPi;
    let on = azos_sched::classes::PI.blocked_on(idx as waitgraph::TaskId)?;
    let base = CALL_NODES.as_ptr() as usize;
    let size = core::mem::size_of::<PiWaiters>().max(1);
    let off = on.addr().wrapping_sub(base);
    let s = off / size;
    (off % size == 0 && s < CALL_NODES.len()).then_some(s)
}

/// Runtime canary `ipc-call-no-edge`: a call takes no wait-graph edge, so a low-priority server answers at its own priority (ktest `waitgraph_ipc_call_boosts_server`).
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
    /// The server is the caller, gone or exiting, the endpoint changed since `dest` was looked up, or no record is free.
    Refused,
    /// The lent wait would close a cycle or put the caller behind more than Kconfig `PI_MAX_DEPTH` owners (`wait-cycle` or `wait-depth` is written).
    Deadlock,
    /// The endpoint capability is badged and the register form carries no badge: the call is the descriptor form's.
    Badged,
}

/// Register-form call: [`queue_call`] through an unbadged capability. A badged one is refused, because a server would read the call as one that came through no badge at all.
#[inline]
pub fn call(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: u32, donate: bool,
) -> Result<u64, NoCall> {
    if dest.badge != 0 {
        return Err(NoCall::Badged);
    }
    queue_call(caller_idx, caller_tid, dest, words, moved_cap, donate)
}

/// Queue `caller_tid`'s call (slot `caller_idx`) on `dest`, lending priority when `donate`. The handle, or why it was not made.
#[inline]
fn queue_call(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: u32, donate: bool,
) -> Result<u64, NoCall> {
    azos_trace::ipc_call(caller_tid, dest.owner, words[0] as u32);
    let server = dest.owner;
    // A self-call would block on a reply only the caller could send.
    if caller_tid == server {
        return Err(NoCall::Refused);
    }
    let server_idx = azos_sched::idx_for_tid(server).ok_or(NoCall::Refused)?;
    // The exit hook may have run with the slot not yet freed. Nobody would answer.
    if azos_sched::scheduler::slot_is_exiting(server_idx) {
        return Err(NoCall::Refused);
    }
    // Lent before the call is published, under the same queue-lock hold. The server may accept and reply on another CPU first.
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
    // A server waiting on a port (`PORT_SRC_CALLS`) is told after the queue lock drops. A stale link signals nothing.
    if !link.is_none() {
        let _ = crate::port::port_signal(link, crate::port::PortSourceKind::Calls(dest.r));
    }
    Ok(h)
}

/// Another call is queued for slot `server_idx`. An accept reports it as `MSG_MORE`.
#[inline]
pub fn more_queued(server_idx: usize) -> bool {
    ep_queue::more_queued(server_idx)
}

/// Move the queued call's edge from its old server to `new` (slot `new_idx`). New donee, [`NO_DONEE`] if `new` takes none, or `None` on a cycle or a too-deep chain. `ep_queue::rebind` then has `new`'s next accept answer it [`NoCall::Deadlock`]. Called under the endpoint's lock.
pub fn retarget_donation(caller_idx: usize, new: u32, new_idx: usize) -> Option<u32> {
    Edge::leave(caller_idx);
    Edge::lend(caller_idx, new_idx, new, true)
}

/// Kconfig `IPC_FASTPATH`. A fast call records only a lazy edge (no boost, no chain, no cycle). Anything the graph must act on, including a reply whose edge is no longer lazy, stays on the ordinary path.
pub const FAST_PATH: bool = azos_limits::IPC_FASTPATH;

/// `caller_tid` (slot `caller_idx`) calls `dest`, served by slot `server_idx`. `claim` takes the parked server. Handle, or `None` with nothing done. The lazy edge is recorded before the call is published. `None` means no edge, and the ordinary path lends it.
#[inline(always)]
pub fn fast_call(
    caller_idx: usize,
    caller_tid: u32,
    dest: Dest,
    server_idx: usize,
    words: [u64; WORDS],
    claim: impl ep_queue::Claim,
) -> Option<u64> {
    if dest.badge != 0 {
        return None;
    }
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

/// Caller's slot and TID, or `None` with nothing done. Only a lazy or absent edge is answered here, and the replier retires it before the caller can run.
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

/// Call accepted for `server_tid` (slot `server_idx`) while parked: `(record, handle)`, read with [`deposit_word`] and [`deposit_caller`]. `None` without the fast path.
#[inline(always)]
pub fn take_deposit(server_idx: usize, server_tid: u32) -> Option<(usize, u64)> {
    if !FAST_PATH {
        return None;
    }
    ep_queue::take_deposit(server_idx, server_tid)
}

pub use crate::ep_queue::{deposit_caller, deposit_word, Claim};

/// Caller slot of `handle` (the record index), or `None`. A hint, read before any lock.
#[inline(always)]
pub fn handle_slot(handle: u64) -> Option<usize> {
    ep_queue::handle_rec(handle)
}

/// v1 accept: slot `server_idx` takes its next call. A v2 call is refused, not taken. Its caller is completed `MsgForm` and woken here (`ep_queue::take_locked`).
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

/// [`reply`] and, when it delivered, [`accept`] for slot `server_idx`. Donation hand-back is `ep_queue::reply_then_accept`.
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

/// Arm the `ipc-cancel-notice-canary` runtime canary (boot only): a withdrawn call's server is not told.
pub fn canary_no_cancel_notice() {
    CANARY_NO_CANCEL_NOTICE.store(true, core::sync::atomic::Ordering::Relaxed);
}

fn post_canceled(ep: usize, h: u64) {
    if !CANARY_NO_CANCEL_NOTICE.load(core::sync::atomic::Ordering::Relaxed) {
        crate::endpoint::post_call_notice(ep, h, CODE_CANCELED);
    }
}

/// `caller_tid` leaves call `handle` without an answer. The record is freed. `was_queued` is exact: no server saw the request.
pub fn abandon(handle: u64, caller_tid: u32) -> Abandoned {
    // If the server holds the call, it is told after the withdrawal, so a reply that reads the notice finds the call over.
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

/// Wait for the reply, retiring the donation on either collection or withdrawal.
pub fn wait_for_reply(
    handle: u64, caller: u32, park: impl FnMut(u32), expired: impl FnMut() -> bool,
) -> Result<ep_queue::Collected, (ep_queue::Abandoned, bool)> {
    let result = ep_queue::wait_for_reply(handle, caller, azos_limits::IPC_CALL_WAKE_RETRIES as u32, park, expired, post_canceled);
    if let Some(idx) = azos_sched::idx_for_tid(caller) {
        Edge::leave(idx);
    }
    result
}

/// Deadline ran out: withdraw as [`abandon`], unless an answer is already published, which [`collect`] delivers.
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

/// Task-exit, caller half: withdraw `tid`'s own call. The endpoint completes calls `tid` served with `PeerDied`.
pub fn release_all(tid: u32) {
    // Warrants `tid` held would leave callers waiting on an answer nobody can give.
    ep_queue::release_holder(tid, complete_one);
    let Some(idx) = azos_sched::idx_for_tid(tid) else { return };
    ep_queue::clear_hold(idx);
    let served = ep_queue::in_service_call(idx);
    let Some(c) = ep_queue::release_caller(idx, tid) else { return };
    // A call its server holds is cancelled for it (see [`abandon`]).
    if let Some((ep, h)) = served.filter(|&(_, h)| h == c.handle) {
        post_canceled(ep, h);
    }
    // A dying client leaves its call edge. Nobody else will.
    Edge::leave(idx);
    // Never delivered (queued, or refused by a v1 accept and not collected): capabilities moved with it are revoked, not returned. The sender is the one dying.
    for h in c.stranded() {
        crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle(h));
    }
}

/// Call-notice codes (`PORT_EVENT_CALL_NOTICE`): withdrawn, and the lent budget ran out.
const CODE_CANCELED: u16 = azos_abi::error::Status::Canceled as u16;
const CODE_TIMED_OUT: u16 = azos_abi::error::Status::TimedOut as u16;

/// The reservation slot `holder` lent ran out while its server worked the call. The server gets a timeout notice. From the pick or the tick, interrupts off, no run-queue lock held.
pub fn proxy_timed_out(holder: usize) {
    if let Some((ep, h)) = ep_queue::in_service_call(holder) {
        crate::endpoint::post_call_notice(ep, h, CODE_TIMED_OUT);
    }
}

/// Handle of the deadline warrant slot `slot` is working, or `u64::MAX`. The scheduler meters a proxy's per-call budget by it. Lock-free.
pub fn call_key_of(slot: usize) -> u64 {
    let Some(tid) = azos_sched::tid_for_idx(slot) else { return u64::MAX };
    match ep_queue::held(slot, tid) {
        ep_queue::Held::Live { handle, .. } => handle,
        _ => u64::MAX,
    }
}

/// Deadline warrant slot `slot` is working: endpoint, handle, caller TID. `None` when it works on none.
pub fn in_service_of(slot: usize) -> Option<(usize, u64, u32)> {
    let tid = azos_sched::tid_for_idx(slot)?;
    let ep_queue::Held::Live { handle, .. } = ep_queue::held(slot, tid) else { return None };
    let (ep, caller) = ep_queue::endpoint_and_caller(handle)?;
    Some((ep, handle, caller))
}

/// Complete every call queued on endpoint `i` or in service there with `code` (`PeerDied` or `Revoked`) and wake each caller. Called with `ENDPOINTS` released.
pub fn drain_endpoint(i: usize, code: i32, server: u32) {
    ep_queue::drain(i, code, server, |c| {
        // Every capability a queued call moved, including a v2 call's whole list.
        for h in c.stranded() {
            crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle(h));
        }
        // A dying server's own boost is not returned. The slot zeroes the count when reused.
        if c.donee != NO_DONEE && !(code == ep_queue::PEER_DIED && c.donee == server) {
            retire_completed(&c);
        }
        // By TID, so a caller not yet blocked still matches. The drain can land between the call and the block.
        azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
    });
}

/// After a live swap's rebind, `ENDPOINTS` released: complete calls that found no donation with `Deadlock` and wake each caller. `server` is the successor. Refused capabilities wait in its table for the caller to take back.
pub fn complete_refused_endpoint(i: usize, server: u32) {
    ep_queue::complete_refused(i, server, complete_one);
}

/// One stranded call (`PeerDied`) or one a v1 accept refused (`MsgForm`). The caller is woken and the donation, lent to a live server, goes back. Nothing is revoked: an accepted request's capabilities are delivered, and a refused v2 call's go back to its caller, or [`release_all`] revokes them if the caller exits first.
fn complete_one(c: ep_queue::Completed) {
    if c.donee != NO_DONEE {
        retire_completed(&c);
    }
    azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
}

/// A completed call whose `donee` was taken leaves its server's node. A dead server's edge waits for the caller's collect.
#[inline(always)]
fn retire_completed(c: &ep_queue::Completed) {
    if let Some(rec) = ep_queue::handle_rec(c.handle) {
        Edge::retire(rec, c.donee);
    }
}

// A v2 call stamps the badge on the caller's record first. A v2 accept takes every call. A v1 accept refuses a v2 call. The reply warrant is the record's holder, which v1 already checks.

pub use crate::ep_queue::Delegated;

/// [`queue_call`] through an endpoint capability badged `badge` (v2).
#[inline]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
pub fn call_v2(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: u32, donate: bool, badge: u32,
) -> Result<u64, NoCall> {
    ep_queue::stamp_badge(caller_idx, badge);
    let h = queue_call(caller_idx, caller_tid, dest, words, moved_cap, donate);
    if h.is_err() {
        ep_queue::unstamp_badge(caller_idx);
    }
    h
}

/// Badge of `handle` just accepted by `holder`. `Some` for v2, `None` for v1.
#[inline]
pub fn accept_badge(handle: u64, holder: u32) -> Option<u32> {
    ep_queue::accept_badge(handle, holder)
}

/// Move the reply warrant of `handle` from `holder` to `to`. A `to` that is not live (mid-exit is not) completes the call with `PeerDied`.
pub fn delegate(handle: u64, holder: u32, to: u32) -> Delegated {
    ep_queue::delegate(handle, holder, to, |t| azos_sched::live_idx_for_tid(t).is_some(), complete_one)
}

/// Answer `handle` as the holder of its reply warrant; a second answer is
/// refused (canary `ipc-reply-twice` lets it through).
pub fn reply_warrant(handle: u64, holder: u32, words: [u64; WORDS]) -> FastIpcReply {
    map_reply(ep_queue::reply_warrant(handle, holder, words), holder)
}

pub use crate::ep_queue::{Payload, V2_CAPS, V2_WORDS};

/// [`call_v2`] with the whole v2 message. The first four words and first capability also fill the v1 record, which exit, drain, and a register-form accept read. `fits_regs` false refuses the call.
#[inline]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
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

/// Deadline warrant slot `slot` (TID `holder`) works under. A call it makes is held to that.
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

