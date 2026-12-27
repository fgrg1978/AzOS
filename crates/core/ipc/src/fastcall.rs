// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel side of a fast call. Syscall arms and the task-exit hook call this, never `ep_queue` directly. The donation is lent before the call is published and returned exactly once. A call completed by endpoint death wakes, drops the stranded capability, and returns the donation with no queue lock held.

use crate::endpoint::{refund_if_refused, Dest};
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
pub type AcceptedReq = ep_queue::Accepted;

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


// A call blocks on the server's `IpcCall` node, so the server runs at the most urgent caller. A cycle is refused. The ring-3 floor goes through `ClassPi::write_floor`. `donee` is who retires the edge. Whoever ends the call for its caller retires it before the end is published ([`retire_edge`]); the caller leaves what is left on collect or abandon.

use azos_sched::idx_for_tid;
use azos_sync::preempt::{critical_section, PreemptGuard};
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

    /// Slot `caller_idx` leaves its call edge, if it has one: the node is the one the edge names, wherever its server's task is by now.
    /// Run by the caller, or for it while it cannot make another call.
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

/// TID of the task the call of slot `idx` waits on, by the call record and not by the wait graph: the endpoint's stamped owner while the call is queued, the accepting task once served. Lock-free but for a try-lock of the queue.
pub fn call_owner_of(idx: usize) -> Option<u32> {
    ep_queue::call_owner(idx)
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

/// Why a call was not made. Nothing is owed either way: the `QUOTA` use `dest` carries is given back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoCall {
    /// The server is the caller, gone or exiting, the endpoint changed since `dest` was looked up, or no record is free.
    Refused,
    /// The lent wait would close a cycle or put the caller behind more than Kconfig `PI_MAX_DEPTH` owners (`wait-cycle` or `wait-depth` is written).
    Deadlock,
    /// The endpoint capability is badged and the register form carries no badge: the call is the descriptor form's.
    Badged,
}

impl NoCall {
    /// What the `ipc-trace` line of a call that was not made says: each reason its own word.
    pub const fn told(self) -> &'static str {
        if cfg!(feature = "ipc-trace-one-word-canary") {
            return "NO SLOT (or bad tid)";
        }
        match self {
            NoCall::Refused => "NO SLOT (or bad tid)",
            NoCall::Deadlock => "DEADLOCK (wait cycle or too deep)",
            NoCall::Badged => "BADGED (descriptor form only)",
        }
    }
}

/// Register-form call: [`queue_call`] through an unbadged capability. A badged one is refused, because a server would read the call as one that came through no badge at all. A refused call gives back the use [`crate::endpoint::charge_dest`] took.
#[inline]
pub fn call(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: azos_abi::cap::HandleWord, donate: bool,
) -> Result<u64, NoCall> {
    let h = if dest.badge != 0 {
        Err(NoCall::Badged)
    } else {
        queue_call(caller_idx, caller_tid, dest, words, moved_cap, donate)
    };
    refund_if_refused(caller_tid, &dest, h)
}

/// Queue `caller_tid`'s call (slot `caller_idx`) on `dest`, lending priority when `donate`. The handle, or why it was not made.
#[inline]
fn queue_call(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: azos_abi::cap::HandleWord, donate: bool,
) -> Result<u64, NoCall> {
    azos_trace::ipc_call(caller_tid, dest.owner, words[0] as u32);
    if dest.grouped {
        return queue_group_call(caller_idx, caller_tid, dest, words, moved_cap, donate);
    }
    let server = dest.owner;
    // A self-call would block on a reply only the caller could send.
    if caller_tid == server {
        return Err(NoCall::Refused);
    }
    let server_idx = idx_for_tid(server).ok_or(NoCall::Refused)?;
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

/// What [`ep_queue::pick_member`] reads of a member from the scheduler.
#[inline]
fn member_state((tid, idx): ep_queue::Server) -> ep_queue::MemberState {
    if azos_sched::scheduler::slot_is_exiting(idx) {
        ep_queue::MemberState::Gone
    } else if azos_sched::scheduler::ipc_fast_parked(idx, tid, azos_sched::WaitReason::FastIpcServer(tid)) {
        ep_queue::MemberState::Parked(azos_sched::task_priority(tid).unwrap_or(u32::MAX))
    } else {
        ep_queue::MemberState::Running
    }
}

/// [`queue_call`] on an endpoint with a server group: the member is picked, the caller lends to it, and the call is queued for it with every member's ready bit set. The pick is re-checked under the queue lock; a member that left meanwhile refuses the call, as a changed endpoint does.
fn queue_group_call(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: azos_abi::cap::HandleWord, donate: bool,
) -> Result<u64, NoCall> {
    let owner_idx = azos_sched::idx_for_tid(dest.owner).ok_or(NoCall::Refused)?;
    let mut m = [(0u32, 0usize); ep_queue::GROUP_MAX];
    let n = ep_queue::servers(dest.index(), dest.generation(), owner_idx, &mut m);
    let (server, server_idx) = ep_queue::pick_member(&m[..n], caller_idx, caller_tid, member_state).ok_or(NoCall::Refused)?;
    let donee = Edge::lend(caller_idx, server_idx, server, donate).ok_or(NoCall::Deadlock)?;
    let Some((h, link)) = ep_queue::call_group(
        caller_idx, caller_tid, dest.index(), dest.generation(), dest.owner, owner_idx, (server, server_idx),
        words, moved_cap, donee,
    ) else {
        if donee != NO_DONEE {
            Edge::leave(caller_idx);
        }
        return Err(NoCall::Refused);
    };
    if !link.is_none() {
        let _ = crate::port::port_signal(link, crate::port::PortSourceKind::Calls(dest.r));
    }
    Ok(h)
}

/// Wake what serves the call just queued under `handle`, without blocking: `server_tid` for a call on a plain endpoint. For a call on a group endpoint, one member that is parked in its accept: the one the call was queued for, else the most urgent other. A parked member is woken by at most one caller (the wake is the claim), so callers that arrive together take different members. When none could be woken, every other member is stamped: one of them may be between its last look at the queue and its sleep, or all are busy, and a busy one finds the call when it returns to its accept (every member's ready bit is set). At most `IPC_GROUP_MAX` wakes.
pub fn wake_call(server_tid: u32, handle: u64) {
    let Some(caller_idx) = handle_slot(handle) else { return };
    match ep_queue::named_pending(caller_idx) {
        None => {
            azos_sched::wait::wake_fast_ipc_server(server_tid);
        }
        Some(chosen) => wake_group(chosen, caller_idx),
    }
}

fn wake_group(chosen: u32, caller_idx: usize) {
    if azos_sched::wait::wake_fast_ipc_server(chosen) {
        return;
    }
    let mut m = [0u32; ep_queue::GROUP_MAX];
    let n = ep_queue::group_of_call(caller_idx, &mut m);
    wake_members(chosen, &m[..n]);
}

/// Wake one member of `tids` that is parked in its accept, the most urgent first, skipping `skip`. When none could be woken, stamp every one of them: it may be between its last look at the queue and its sleep, or busy and about to look. At most `IPC_GROUP_MAX` wakes.
pub fn wake_members(skip: u32, tids: &[u32]) {
    let mut tried = 0u32;
    for _ in 0..tids.len() {
        let mut best: Option<(usize, u32)> = None;
        for (k, &tid) in tids.iter().enumerate() {
            if tid == skip || tried & (1 << k) != 0 {
                continue;
            }
            let Some(idx) = azos_sched::idx_for_tid(tid) else { continue };
            if let ep_queue::MemberState::Parked(p) = member_state((tid, idx)) {
                if !matches!(best, Some((_, b)) if p >= b) {
                    best = Some((k, p));
                }
            }
        }
        let Some((k, _)) = best else { break };
        tried |= 1 << k;
        if azos_sched::wait::wake_fast_ipc_server(tids[k]) {
            return;
        }
    }
    for &tid in tids.iter().filter(|&&t| t != skip) {
        azos_sched::wait::wake_fast_ipc_server(tid);
    }
}

/// [`wake_call`], then the caller blocks on its answer in one step, switching straight to a server that was parked on this hart. A call on a group endpoint wakes through [`wake_call`] and blocks as any later turn of its wait does.
pub fn call_handoff(server_tid: u32, handle: u64) {
    if handle_slot(handle).and_then(ep_queue::named_pending).is_some() {
        wake_call(server_tid, handle);
        azos_sched::task_block_unless_killed(azos_sched::WaitReason::FastIpcClient(handle));
    } else {
        azos_sched::scheduler::fast_ipc_call_handoff(server_tid, handle);
    }
}

/// A revoke took the task `tid` of slot `server_idx` out of a server group and no accept has told it.
#[inline]
pub fn serve_lost(server_idx: usize, tid: u32) -> bool {
    ep_queue::serve_lost(server_idx, tid)
}

/// [`serve_lost`], spending the notice: the accept that answers `Revoked`.
#[inline]
pub fn take_serve_lost(server_idx: usize, tid: u32) -> bool {
    ep_queue::take_serve_lost(server_idx, tid)
}

/// Wake each of `tids` out of its accept, parked or about to be.
pub fn wake_each(tids: &[u32]) {
    for &tid in tids {
        azos_sched::wait::wake_fast_ipc_server(tid);
    }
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

/// Task `tid` replaced its image: what the old one had accepted is answered as a dead server's calls are.
pub fn image_replaced(tid: u32) {
    if let Some(slot) = idx_for_tid(tid) {
        ep_queue::release_image(tid, slot, complete_one);
    }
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
    if dest.badge != 0 || dest.grouped {
        return None;
    }
    fast_call_any(caller_idx, caller_tid, dest, server_idx, words, None, claim)
}

/// [`fast_call`] for a descriptor-form call `msg` through a capability badged `badge`: the message and the badge are stamped on the caller's record as [`call_v2_msg`] stamps them (`ep_queue::fast_call_v2`), so a register-form accept takes what a descriptor accept reads. Handle, or `None` with nothing done and nothing stamped.
#[inline(always)]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
pub fn fast_call_v2(
    caller_idx: usize,
    caller_tid: u32,
    dest: Dest,
    server_idx: usize,
    words: [u64; WORDS],
    badge: u32,
    msg: &Payload,
    claim: impl ep_queue::Claim,
) -> Option<u64> {
    if dest.grouped {
        return None;
    }
    fast_call_any(caller_idx, caller_tid, dest, server_idx, words, Some((badge, msg)), claim)
}

#[inline(always)]
fn fast_call_any(
    caller_idx: usize,
    caller_tid: u32,
    dest: Dest,
    server_idx: usize,
    words: [u64; WORDS],
    v2: Option<(u32, &Payload)>,
    claim: impl ep_queue::Claim,
) -> Option<u64> {
    let donee = Edge::lend_quiet(caller_idx, server_idx, dest.owner)?;
    let (ep, gen) = (dest.index(), dest.generation());
    let made = match v2 {
        None => ep_queue::fast_call(caller_idx, caller_tid, ep, gen, dest.owner, server_idx, words, donee, claim),
        Some((badge, msg)) => {
            ep_queue::fast_call_v2(caller_idx, caller_tid, ep, gen, dest.owner, server_idx, words, donee, badge, msg, claim)
        }
    };
    let Some(h) = made else {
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
            Edge::leave(rec);
        }
    }
    if azos_trace::ipc_on() {
        azos_trace::raw::ipc_reply(replier, caller, 0);
    }
    Some((rec, caller))
}

/// Call accepted for `server_tid` (slot `server_idx`) while parked: `(record, handle)`, read with [`deposit_word`], [`deposit_caller`] and [`deposit_endpoint`]. `None` without the fast path.
#[inline(always)]
pub fn take_deposit(server_idx: usize, server_tid: u32) -> Option<(usize, u64)> {
    if !FAST_PATH {
        return None;
    }
    ep_queue::take_deposit(server_idx, server_tid)
}

pub use crate::ep_queue::{deposit_caller, deposit_endpoint, deposit_word, Claim};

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

/// [`accept`] for the v2 accept (`SYS_IPC_ACCEPT`): every call is taken that moves no more capabilities than [`declare_takes`] said.
#[inline]
pub fn accept_v2(server_idx: usize, server_tid: u32) -> Option<AcceptedReq> {
    ep_queue::accept::<false>(server_idx, server_tid, complete_one)
}

#[inline(always)]
fn map_reply(r: QReply, replier: u32) -> FastIpcReply {
    let out = match r {
        QReply::Woke { caller, rec, .. } => FastIpcReply::Woke { caller_tid: caller, slot_idx: rec },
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

/// The CPU is kept from an answer to the wake of its caller. The answer ends the boost the caller lent (its edge goes before the
/// answer shows): a replier that lost the CPU in between, held back by its Domain's ceiling or behind more urgent work, would
/// leave the answered caller asleep. `woke` runs for a delivered answer, before the wake, which is by TID: a caller that has not
/// blocked yet is stamped and does not sleep. Canary `ipc-reply-late-wake-canary`: preemption comes back before the wake.
#[inline]
fn answer_waking(handle: u64, answer: impl FnOnce() -> FastIpcReply, woke: impl FnOnce(u32)) -> FastIpcReply {
    let mut whole = Some(critical_section());
    let r = answer();
    if let FastIpcReply::Woke { caller_tid, .. } = r {
        woke(caller_tid);
        wake_answered(&mut whole, caller_tid, handle);
    }
    drop(whole);
    r
}

#[inline(always)]
fn wake_answered(whole: &mut Option<PreemptGuard>, caller_tid: u32, handle: u64) {
    if cfg!(feature = "ipc-reply-late-wake-canary") {
        // A tick lands here: the replier, no longer boosted, goes before the wake.
        azos_sync::preempt::set_need_resched();
        *whole = None;
    }
    azos_sched::wait::wake_fast_ipc_client_tid(caller_tid, handle);
}

/// [`reply`], then the wake of the caller it answered ([`answer_waking`]).
#[inline]
pub fn reply_waking(handle: u64, replier: u32, privileged: bool, words: [u64; WORDS], woke: impl FnOnce(u32)) -> FastIpcReply {
    answer_waking(handle, || reply(handle, replier, privileged, words), woke)
}

/// [`reply_warrant`], then the wake of the caller it answered ([`answer_waking`]).
#[inline]
pub fn reply_warrant_waking(handle: u64, holder: u32, words: [u64; WORDS], woke: impl FnOnce(u32)) -> FastIpcReply {
    answer_waking(handle, || reply_warrant(handle, holder, words), woke)
}

/// [`reply`] and, when it delivered, [`accept`] for slot `server_idx`. Donation hand-back is `ep_queue::reply_then_accept`.
/// A delivered answer that took a next call has given the donation back, so its caller is woken here, as [`answer_waking`]
/// does. Without a next call the donation stays in the answered record until its caller collects, and the wake is the
/// caller's of this function (the hand-off of its block).
#[inline]
pub fn reply_then_accept(
    handle: u64,
    replier: u32,
    privileged: bool,
    words: [u64; WORDS],
    server_idx: usize,
) -> (FastIpcReply, Option<AcceptedReq>) {
    let mut whole = Some(critical_section());
    let (r, next) = ep_queue::reply_then_accept(handle, replier, privileged, words, server_idx, complete_one);
    let r = map_reply(r, replier);
    if let (FastIpcReply::Woke { caller_tid, .. }, true) = (r, next.is_some()) {
        wake_answered(&mut whole, caller_tid, handle);
    }
    drop(whole);
    (r, next)
}

/// `caller_tid` collects its answer to `handle`.
#[inline]
pub fn collect(handle: u64, caller_tid: u32) -> Collected {
    let out = match ep_queue::collect(handle, caller_tid) {
        QCollected::Reply(w, _) => Collected::Reply(w),
        QCollected::Done(code, _) => Collected::Done(i64::from(code)),
        QCollected::Nothing => return Collected::Nothing,
    };
    if let Some(idx) = idx_for_tid(caller_tid) {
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
        crate::endpoint::post_call_notice(ep, h, CODE_CANCELED, crate::lend::Hand::Now(crate::lend::publisher()));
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
    if let Some(idx) = idx_for_tid(caller_tid) {
        Edge::leave(idx);
    }
    Abandoned { was_queued: a.was_queued }
}

/// Wait for the reply, retiring the donation on either collection or withdrawal.
pub fn wait_for_reply(
    handle: u64, caller: u32, park: impl FnMut(u32), expired: impl FnMut() -> bool,
) -> Result<ep_queue::Collected, (ep_queue::Abandoned, bool)> {
    let result = ep_queue::wait_for_reply(handle, caller, azos_limits::IPC_CALL_WAKE_RETRIES as u32, park, expired, post_canceled);
    if let Some(idx) = idx_for_tid(caller) {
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
    if let Some(idx) = idx_for_tid(caller_tid) {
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

pub use crate::ep_queue::declare_takes;

/// The most capabilities the server `tid` takes with a message ([`declare_takes`]).
pub fn server_takes(tid: u32) -> u8 {
    idx_for_tid(tid).map_or(ep_queue::TAKES_ANY, ep_queue::takes)
}

/// Task-exit, caller half: withdraw `tid`'s own call. The endpoint completes calls `tid` served with `PeerDied`.
pub fn release_all(tid: u32) {
    // Warrants `tid` held would leave callers waiting on an answer nobody can give.
    ep_queue::release_holder(tid, complete_one);
    ep_queue::leave_all(tid);
    let Some(idx) = idx_for_tid(tid) else { return };
    ep_queue::clear_hold(idx);
    ep_queue::retained::closed(idx, tid);
    ep_queue::declare_takes(idx, ep_queue::TAKES_ANY);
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
        crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle::from_word(h).unwrap_or(azos_abi::cap::CAP_NULL));
    }
}

/// Call-notice codes (`PORT_EVENT_CALL_NOTICE`): withdrawn, and the lent budget ran out.
const CODE_CANCELED: u16 = azos_abi::error::Status::Canceled as u16;
const CODE_TIMED_OUT: u16 = azos_abi::error::Status::TimedOut as u16;

/// The reservation slot `holder` lent ran out while its server worked the call. The server gets a timeout notice. From the pick or the tick, interrupts off, no run-queue lock held.
pub fn proxy_timed_out(holder: usize) {
    if let Some((ep, h)) = ep_queue::in_service_call(holder) {
        crate::endpoint::post_call_notice(ep, h, CODE_TIMED_OUT, crate::lend::Hand::Later(crate::lend::urge_of(holder)));
    }
}

pub use crate::ep_queue::{declare_reply_caps, reply_takes};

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

/// Complete every call queued on endpoint `i` or in service there with `code` (`PeerDied` or `Revoked`) and wake each caller, while no server came after the one of `turn`. Called with `ENDPOINTS` released.
pub fn drain_endpoint(i: usize, turn: u32, code: i32, server: u32) {
    ep_queue::drain(i, turn, code, server, |c| {
        // Every capability a queued call moved, including a v2 call's whole list.
        for h in c.stranded() {
            crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle::from_word(h).unwrap_or(azos_abi::cap::CAP_NULL));
        }
        // By TID, so a caller not yet blocked still matches. The drain can land between the call and the block.
        azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
    });
}

/// Complete the calls `server` had in service on endpoint `i` with `code` and wake each caller; the queued calls stay. Called with `ENDPOINTS` released.
pub fn drain_served_endpoint(i: usize, code: i32, server: u32) {
    ep_queue::drain_served(i, code, server, |c| {
        for h in c.stranded() {
            crate::cap_store::delete_moved(c.server, azos_abi::cap::CapHandle::from_word(h).unwrap_or(azos_abi::cap::CAP_NULL));
        }
        azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
    });
}

/// After a live swap's rebind, `ENDPOINTS` released: complete calls that found no donation with `Deadlock` and wake each caller. `server` is the successor. Refused capabilities wait in its table for the caller to take back.
pub fn complete_refused_endpoint(i: usize, server: u32) {
    ep_queue::complete_refused(i, server, complete_one);
}

/// One stranded call (`PeerDied`) or one a v1 accept refused (`MsgForm`). The caller is woken. Nothing is revoked: an accepted request's capabilities are delivered, and a refused v2 call's go back to its caller, or [`release_all`] revokes them if the caller exits first.
fn complete_one(c: ep_queue::Completed) {
    azos_sched::wait::wake_fast_ipc_client_tid(c.caller, c.handle);
}

/// `ep_queue`'s step before it publishes the end of record `rec`'s call: its edge goes. Queue lock held, then the graph's.
#[inline(always)]
pub(crate) fn retire_edge(rec: usize, _donee: u32) {
    Edge::leave(rec);
}

// A v2 call stamps the badge on the caller's record first. A v2 accept takes every call. A v1 accept refuses a v2 call. The reply warrant is the record's holder, which v1 already checks.

pub use crate::ep_queue::Delegated;

/// [`queue_call`] through an endpoint capability badged `badge` (v2), its message stamped.
#[inline]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
fn call_v2(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: azos_abi::cap::HandleWord, donate: bool, badge: u32,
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

/// [`call_v2`] with the whole v2 message. The first four words and first capability also fill the v1 record, which exit, drain, and a register-form accept read. `fits_regs` false refuses the call. A refused call gives back the use [`crate::endpoint::charge_dest`] took.
#[inline]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
pub fn call_v2_msg(
    caller_idx: usize, caller_tid: u32, dest: Dest, words: [u64; WORDS], moved_cap: azos_abi::cap::HandleWord, donate: bool, badge: u32,
    msg: &Payload, fits_regs: bool,
) -> Result<u64, NoCall> {
    ep_queue::stamp_msg(caller_idx, msg, fits_regs);
    let held_to = msg.deadline != 0;
    if held_to {
        ep_queue::stamp_ceiling(caller_idx, msg.deadline);
    }
    let h = refund_if_refused(caller_tid, &dest, call_v2(caller_idx, caller_tid, dest, words, moved_cap, donate, badge));
    if h.is_err() {
        ep_queue::unstamp_msg(caller_idx);
        if held_to {
            ep_queue::unstamp_ceiling(caller_idx);
        }
    }
    h
}

pub use crate::ep_queue::{ceiling_of, Held};

/// The ceiling `tid` in `slot` keeps for a call whose caller left, 0 for none.
#[inline(always)]
pub fn retained_ceiling(slot: usize, tid: u32) -> u64 {
    ep_queue::retained::ceiling(slot, tid)
}

/// `tid` tried to answer `handle` and it was no longer a call it held: the ceiling kept for that call ends.
pub fn retained_answered(tid: u32, handle: u64) {
    if let Some(idx) = azos_sched::idx_for_tid(tid) {
        ep_queue::retained::answered(idx, tid, handle);
    }
}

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
pub fn unhold(slot: usize, holder: u32) {
    ep_queue::unhold(slot, holder)
}

/// The warrant `handle` moved from slot `from` (TID `from_tid`) to slot `to` (TID `to_tid`).
pub fn move_hold(from: usize, from_tid: u32, to: usize, to_tid: u32, handle: u64) {
    ep_queue::move_hold(from, from_tid, to, to_tid, handle)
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

/// The unanswered call `handle` names, when `holder` holds its reply warrant, and what it says of itself.
pub fn served(handle: u64, holder: u32) -> Option<ep_queue::Served> {
    ep_queue::served(handle, holder)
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

