// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-endpoint call queues.
//!
//! The fast call (`SYS_IPC_CALL`) is queued on the endpoint it names,
//! not in one machine-wide table:
//!
//! * **One call record per task slot** (`MAX_TASKS` of them). A caller
//!   blocks for its reply, so a task has at most one call in flight, and the
//!   record is its own: nothing is allocated, nothing can run out before the
//!   tasks do.
//! * **Per endpoint, a send queue**: the calls no server has taken, oldest
//!   first, singly linked through the records, under that endpoint's own
//!   `SpinLock`, always taken with interrupts off (`lock_irqsave`, or
//!   `lock_irqs_off` on the fast path, whose interrupts are already off), so an
//!   interrupt handler may complete a call. A call a server has taken is on
//!   no list: its record's tag names the endpoint and says ACCEPTED, which is
//!   how the endpoint's death finds it. A server's death or the endpoint's
//!   destruction completes every call queued there or in service with a code
//!   (`drain`); the accept and the reply do no list work for it.
//! * **Per task slot, a ready mask**: bit `e` set while endpoint `e`, served
//!   by that task, has calls queued. `accept` takes no argument (ABI
//!   unchanged): it finds work in O(1) from the mask instead of scanning.
//!
//! A record's identity is one atomic word, `tag` = generation (48 bits) |
//! endpoint index | state. Every other field of a record is written only
//! under the lock of the endpoint its tag names, or by the owning caller
//! while the record is free. A reader that holds an endpoint lock and finds a
//! tag naming that endpoint may read the rest; a tag naming another endpoint
//! means the record is someone else's business. The handle given to both
//! sides of a call is `generation << REC_BITS | record`: a reply or a collect
//! with a handle whose generation is gone finds nothing to touch.
//!
//! Lock order: `ENDPOINTS` (control plane, `endpoint.rs`) → one endpoint
//! queue lock → the wait graph's lock. Two queue locks are never held
//! together, and nothing wakes, blocks or touches a capability table under a
//! queue lock: those are returned to the caller (`Completed`) and done after
//! the lock is released. The caller's wait edge is the exception: whoever ends
//! a call for its caller drops the edge first (`end_call`).
//!
//! This file names no kernel crate but `azos_sync`, `azos_sched` and `azos_limits`, and
//! `fastcall::retire_edge`, all
//! behind the `target_os = "none"` switch, so `tests/host/ipc-fast-tests`
//! runs its tests on the host with the substitutes at the bottom.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};

use azos_abi::ipc_msg::endpoint_word;

use crate::port_link::{LinkSet, PortLink};

#[path = "ep_queue/retained.rs"]
pub mod retained;
#[path = "ep_queue/group.rs"]
mod group;
pub use group::*;

#[cfg(target_os = "none")]
use azos_sync::SpinLock;
#[cfg(not(target_os = "none"))]
use self::host::SpinLock;

#[cfg(target_os = "none")]
use crate::fastcall::retire_edge;
#[cfg(not(target_os = "none"))]
use self::host::retire_edge;

/// Endpoints (Kconfig `IPC_ENDPOINTS`); the endpoint pool in `endpoint.rs`
/// has the same size.
#[cfg(target_os = "none")]
pub const EPS: usize = azos_limits::IPC_ENDPOINTS;
#[cfg(not(target_os = "none"))]
pub const EPS: usize = 32;

/// Tasks that serve one endpoint at most (Kconfig `IPC_GROUP_MAX`): its owner
/// and the tasks that joined it. At 1 an endpoint has its one server and
/// carries no member table.
#[cfg(target_os = "none")]
pub const GROUP_MAX: usize = azos_limits::IPC_GROUP_MAX;
#[cfg(not(target_os = "none"))]
pub const GROUP_MAX: usize = 4;

const _: () = assert!(GROUP_MAX >= 1);

/// Call records: one per task slot (Kconfig `MAX_TASKS`). The host build has
/// more than 64, the old table's size, so its tests can queue past it.
#[cfg(target_os = "none")]
pub const RECS: usize = azos_limits::MAX_TASKS;
#[cfg(not(target_os = "none"))]
pub const RECS: usize = 160;

/// Words in a message (the fast call's four registers).
pub const WORDS: usize = 4;

/// "No donation rides on this call" (same value as `fastcall::NO_DONEE`).
pub const NO_DONEE: u32 = u32::MAX;
/// A queued call whose donation a live swap could not move: the new server's
/// wait would close a cycle or run past `PI_MAX_DEPTH`. Never a TID, and never
/// leaves this file: the next accept answers the call [`DEADLOCK`], and every
/// other end of the call reads it as [`NO_DONEE`] ([`take_donee`]).
pub const DONEE_REFUSED: u32 = u32::MAX - 1;

/// An endpoint with no serving task (same value as `endpoint::UNCLAIMED`).
pub const UNCLAIMED: u32 = u32::MAX;

/// `Queue::owner` while the endpoint is in a live-update handover
/// ([`begin_handover`]): `Handover(old, new)`, with `old` and `new` in the
/// queue's own fields. A value no task has (a task id is never this), and
/// one no caller passes as an owner: every hot-path check `q.owner == x`
/// (the fast call, the accept) fails on it with no extra load, so during a
/// handover nothing is delivered to either server; only the ordinary
/// [`call`] looks behind it, on the miss.
const HANDOVER: u32 = u32::MAX - 1;

const NIL: u32 = u32::MAX;

/// Bits of a handle that carry the record index: enough for `RECS`.
pub const REC_BITS: u32 = bits_for(RECS);
const REC_MASK: u64 = (1u64 << REC_BITS) - 1;
/// Generation bits of a record. 2^48 calls by ONE task before a held handle
/// can match again: 8.9 years at one call per microsecond.
pub const GEN_BITS: u32 = 48;
const GEN_MASK: u64 = (1u64 << GEN_BITS) - 1;

const fn bits_for(n: usize) -> u32 {
    let mut b = 1;
    while (1usize << b) < n {
        b += 1;
    }
    b
}

const _: () = assert!(EPS >= 1 && EPS <= 255, "an endpoint index is 8 bits of a tag");
const _: () = assert!(RECS >= 1 && RECS < NIL as usize);
const _: () = assert!(core::mem::size_of::<Rec>() == 64, "a call record is 64 B: the v1 path indexes it by a shift");
const _: () = assert!(REC_BITS + GEN_BITS <= 63, "a handle is a non-negative i64");

// ── Record tag ──────────────────────────────────────────────────────────────

const S_FREE: u64 = 0;
const S_PENDING: u64 = 1;
const S_ACCEPTED: u64 = 2;
const S_REPLIED: u64 = 3;
const S_DONE: u64 = 4;
/// The endpoint field of a free record.
const EP_NONE: u64 = 0xFF;

#[inline(always)]
const fn tag(gen: u64, ep: u64, state: u64) -> u64 {
    (gen << 16) | (ep << 8) | state
}
#[inline(always)]
const fn tag_gen(t: u64) -> u64 { t >> 16 }
#[inline(always)]
const fn tag_ep(t: u64) -> usize { ((t >> 8) & 0xFF) as usize }
#[inline(always)]
const fn tag_state(t: u64) -> u64 { t & 0xFF }

/// The handle of record `rec`'s call in generation `gen`.
#[inline(always)]
pub const fn make_handle(rec: usize, gen: u64) -> u64 {
    ((gen & GEN_MASK) << REC_BITS) | (rec as u64 & REC_MASK)
}

/// The record a handle names, or `None` for a value this file never issues
/// (bit 63 set, or an index past `RECS`).
#[inline(always)]
pub const fn handle_rec(h: u64) -> Option<usize> {
    if h > i64::MAX as u64 {
        return None;
    }
    let i = (h & REC_MASK) as usize;
    if i < RECS { Some(i) } else { None }
}

#[inline(always)]
const fn handle_gen(h: u64) -> u64 {
    (h >> REC_BITS) & GEN_MASK
}

// ── State ───────────────────────────────────────────────────────────────────

struct Rec {
    tag: AtomicU64,
    caller: AtomicU32,
    /// The task that accepted the call (0 before).
    server: AtomicU32,
    words: [AtomicU64; WORDS],
    /// Handle the capability moved with the request took in the server's
    /// table, 0 for none. A record: the move happened in the caller's trap.
    moved_cap: AtomicU32,
    /// The task the caller's priority was lent to for this call, or
    /// [`NO_DONEE`]. Taken (reset) by whichever retires the call first.
    donee: AtomicU32,
    /// The completion code of a call in state DONE.
    status: AtomicI32,
    /// The next record in the endpoint's send queue (`NIL` at the tail).
    next: AtomicU32,
}

/// N11, per record: the badge of the endpoint capability a v2 call
/// went through, valid only while `gen` is the record tag's generation (a
/// v1 call never writes either, so it reads as unbadged, never as the badge
/// of an earlier call). Beside the records, not in them: a `Rec` stays 64 B,
/// so the v1 path's record address is still a shift.
struct Badge {
    badge: AtomicU32,
    gen: AtomicU64,
}

static BADGES: [Badge; RECS] = [const { Badge { badge: AtomicU32::new(0), gen: AtomicU64::new(NO_BADGE_GEN) } }; RECS];

impl Rec {
    const fn new() -> Self {
        Rec {
            tag: AtomicU64::new(tag(0, EP_NONE, S_FREE)),
            caller: AtomicU32::new(0),
            server: AtomicU32::new(0),
            words: [const { AtomicU64::new(0) }; WORDS],
            moved_cap: AtomicU32::new(0),
            donee: AtomicU32::new(NO_DONEE),
            status: AtomicI32::new(0),
            next: AtomicU32::new(NIL),
        }
    }
}

struct Queue {
    /// Generation of the endpoint open in this slot; 0 = closed.
    gen: u32,
    /// The serving task, [`UNCLAIMED`], or [`HANDOVER`].
    owner: u32,
    /// While `owner` is [`HANDOVER`]: the server being replaced, still the
    /// one the callers resolved, and the one that finishes its calls in
    /// service; and the server that takes the endpoint over at [`rebind`].
    old: u32,
    new: u32,
    /// The send queue: singly linked through `Rec::next`, oldest first.
    send_head: u32,
    send_tail: u32,
    /// The port source the serving task bound this endpoint's calls to
    /// (`PORT_SRC_CALLS`), [`PortLink::NONE`] for none: a call that finds
    /// the queue empty hands it back for the port to be signalled.
    link: PortLink,
    /// During a live update: the successor's call link, bound before the
    /// rebind, which makes it `link` ([`rebind`]); an abort drops it.
    next_link: PortLink,
    /// Queued calls a rebind marked [`DONEE_REFUSED`] and no accept has
    /// answered yet (an upper bound: a call withdrawn first leaves it high
    /// until the queue empties). Zero is the accept's whole check.
    refused: u32,
    /// Tasks of the owner's Domain that joined its server group, oldest
    /// first, `n_joined` of them. The owner is not in the table: the hot
    /// paths compare `owner` and read this only when that compare fails.
    joined: [Member; GROUP_MAX - 1],
    n_joined: u8,
}

/// A task that joined an endpoint's server group, and its task slot (a hint
/// for the ready mask: the accept names the slot it runs in).
#[derive(Clone, Copy)]
struct Member {
    tid: u32,
    idx: u32,
}

impl Member {
    const NONE: Member = Member { tid: 0, idx: 0 };
}

impl Queue {
    const fn closed() -> Self {
        Queue {
            gen: 0, owner: UNCLAIMED, old: UNCLAIMED, new: UNCLAIMED, send_head: NIL, send_tail: NIL,
            link: PortLink::NONE, next_link: PortLink::NONE, refused: 0,
            joined: [Member::NONE; GROUP_MAX - 1], n_joined: 0,
        }
    }

    /// The group ends with the owner it grew around.
    fn clear_group(&mut self) {
        JOINED_TOTAL.fetch_sub(u32::from(self.n_joined), Ordering::Relaxed);
        self.n_joined = 0;
    }

    /// `tid` joined the group (the owner is not asked).
    #[inline(always)]
    fn joined(&self, tid: u32) -> bool {
        self.joined[..self.n_joined as usize].iter().any(|m| m.tid == tid)
    }

    /// `tid` is one of the tasks the endpoint's calls are for.
    #[inline(always)]
    fn serves(&self, tid: u32) -> bool {
        self.serving() == tid || self.joined(tid)
    }

    /// The task whose table the endpoint's queued calls moved their
    /// capabilities into: the owner, or the server being replaced.
    #[inline(always)]
    fn serving(&self) -> u32 {
        if self.owner == HANDOVER { self.old } else { self.owner }
    }
}

const RW: usize = EPS.div_ceil(64);

static RECORDS: [Rec; RECS] = [const { Rec::new() }; RECS];
static QUEUES: [SpinLock<Queue>; EPS] = [const { SpinLock::new(Queue::closed()) }; EPS];
/// Kernel memory one endpoint's call queue takes: its locked queue and its
/// owner word (what `endpoint.rs` charges the Domain that owns it).
pub const QUEUE_BYTES: usize = core::mem::size_of::<SpinLock<Queue>>() + core::mem::size_of::<AtomicU32>();
/// Per task slot: endpoints served by it with calls queued.
static READY: [[AtomicU64; RW]; RECS] = [const { [const { AtomicU64::new(0) }; RW] }; RECS];
/// `Queue::owner`, readable without the lock (the exit sweep's filter).
static OWNERS: [AtomicU32; EPS] = [const { AtomicU32::new(UNCLAIMED) }; EPS];

/// Gate canary `ipc-no-peer-died`: a server's death leaves its accepted
/// calls in service, so their callers are never completed.
static CANARY_NO_PEER_DIED: AtomicBool = AtomicBool::new(false);

/// Arm the `ipc-no-peer-died` canary (runtime `canary=` flag, boot only).
pub fn canary_no_peer_died() {
    CANARY_NO_PEER_DIED.store(true, Ordering::Relaxed);
}

/// Gate canary `port-calls-none`: a call that finds its queue empty hands
/// back no port link, so a server waiting on its port never hears of it.
static CANARY_CALLS_NONE: AtomicBool = AtomicBool::new(false);

/// Arm the `port-calls-none` canary (runtime `canary=` flag, boot only).
pub fn canary_port_calls_none() {
    CANARY_CALLS_NONE.store(true, Ordering::Relaxed);
}

/// Gate canary `ipc-reply-twice`: a reply on a warrant whose
/// call was already answered is delivered again instead of refused.
static CANARY_REPLY_TWICE: AtomicBool = AtomicBool::new(false);

/// Arm the `ipc-reply-twice` canary (runtime `canary=` flag, boot only).
pub fn canary_reply_twice() {
    CANARY_REPLY_TWICE.store(true, Ordering::Relaxed);
}

/// Runtime canary `ipc-v1-takes-v2`: the v1 accept takes a
/// v2 call as it did before the owner's decision of 10-10 (its first four
/// words and first capability; the rest stay unnamed in the server's
/// table), so the ktest `ipc_v2_call_refused_by_v1_accept` must fail.
static CANARY_V1_TAKES_V2: AtomicBool = AtomicBool::new(false);

/// Arm the `ipc-v1-takes-v2` canary (runtime `canary=` flag, boot only).
pub fn canary_v1_takes_v2() {
    CANARY_V1_TAKES_V2.store(true, Ordering::Relaxed);
}

/// `badge_gen` of a record no v2 call stamped (no generation reaches it).
const NO_BADGE_GEN: u64 = u64::MAX;

/// Records whose reply warrant was delegated to a task that is not the
/// endpoint's server: the exit sweep looks for a dead holder only when
/// this is not 0. It may over-count, never under-count: a delegated call
/// answered through the v1 reply, withdrawn by its caller, or drained is
/// not subtracted, and every later exit then pays one pass over the
/// records (RECS loads). Wrapping below 0 also only means a pass.
static DELEGATED: AtomicU32 = AtomicU32::new(0);

/// Tasks that joined a server group, over all endpoints. An exit with none
/// skips the passes that look for a member ([`leave_all`], [`release_holder`]).
static JOINED_TOTAL: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
fn rec(i: usize) -> &'static Rec {
    &RECORDS[i]
}

#[inline(always)]
fn ready_word(idx: usize, ep: usize) -> Option<&'static AtomicU64> {
    READY.get(idx).and_then(|r| r.get(ep / 64))
}

#[inline(always)]
fn ready_set(idx: usize, ep: usize) {
    if let Some(w) = ready_word(idx, ep) {
        w.fetch_or(1u64 << (ep % 64), Ordering::Release);
    }
}

#[inline(always)]
fn ready_clear(idx: usize, ep: usize) {
    if let Some(w) = ready_word(idx, ep) {
        let bit = 1u64 << (ep % 64);
        if w.load(Ordering::Relaxed) & bit != 0 {
            w.fetch_and(!bit, Ordering::Relaxed);
        }
    }
}

/// Task slot `idx` serves an endpoint with calls queued (its ready mask).
#[inline(always)]
fn ready_any(idx: usize) -> bool {
    READY.get(idx).is_some_and(|m| m.iter().any(|w| w.load(Ordering::Acquire) != 0))
}

/// The server in task slot `idx` has a call queued on an endpoint it serves
/// (lock-free; what an accept reports as `MSG_MORE`).
#[inline]
pub fn more_queued(idx: usize) -> bool {
    ready_any(idx)
}

// ── Intrusive lists (under the queue lock) ──────────────────────────────────

#[inline(always)]
fn push_send(q: &mut Queue, i: usize) {
    rec(i).next.store(NIL, Ordering::Relaxed);
    if q.send_tail == NIL {
        q.send_head = i as u32;
    } else {
        rec(q.send_tail as usize).next.store(i as u32, Ordering::Relaxed);
    }
    q.send_tail = i as u32;
}

/// Take the oldest queued record (the common case: O(1)).
#[inline(always)]
fn pop_send(q: &mut Queue) -> usize {
    let i = q.send_head as usize;
    let n = rec(i).next.load(Ordering::Relaxed);
    q.send_head = n;
    if n == NIL {
        q.send_tail = NIL;
    }
    i
}

/// Remove record `i` from anywhere in the send queue: a caller withdrawing
/// a call no server took (`abandon`, the exit sweep). O(queue length); not
/// on the call path.
fn unlink_send(q: &mut Queue, i: usize) {
    if q.send_head == i as u32 {
        pop_send(q);
        return;
    }
    let mut p = q.send_head;
    while p != NIL {
        let n = rec(p as usize).next.load(Ordering::Relaxed);
        if n == i as u32 {
            let after = rec(i).next.load(Ordering::Relaxed);
            rec(p as usize).next.store(after, Ordering::Relaxed);
            if q.send_tail == i as u32 {
                q.send_tail = p;
            }
            return;
        }
        p = n;
    }
}

/// Take record `r`'s donee, leaving none: what the call's end retires.
#[inline(always)]
fn take_donee(r: &Rec) -> u32 {
    match r.donee.swap(NO_DONEE, Ordering::Relaxed) {
        DONEE_REFUSED => NO_DONEE,
        d => d,
    }
}

/// Publish the end of record `i`'s call, `tag`, with its wait edge to `donee` already gone. The caller collects without
/// the lock and may call again at once: an edge dropped later would be its next call's.
/// Adds to the queue lock's hold: nothing but a swap and a store for a lazy edge; for a queued one the wait for the wait
/// graph's lock and one hold of it, at most Kconfig `PI_MAX_DEPTH` walk steps of O(log `MAX_TASKS`) (`LOCK_MAX_HOLD_US`).
/// Canary `ipc-late-retire-canary`: the edge is dropped after.
#[inline(always)]
fn end_call(i: usize, donee: u32, tag: u64) {
    let late = cfg!(feature = "ipc-late-retire-canary");
    if donee != NO_DONEE && !late {
        retire_edge(i, donee);
    }
    rec(i).tag.store(tag, Ordering::Release);
    if donee != NO_DONEE && late {
        retire_edge(i, donee);
    }
}

/// End record `i`'s call: back to free, one generation on, so every handle
/// issued for it stops matching. Under the lock of the endpoint its tag
/// names (or by its caller while it is not on a list).
#[inline(always)]
fn free(i: usize, gen: u64) {
    let r = rec(i);
    r.donee.store(NO_DONEE, Ordering::Relaxed);
    r.moved_cap.store(0, Ordering::Relaxed);
    r.tag.store(tag(gen.wrapping_add(1) & GEN_MASK, EP_NONE, S_FREE), Ordering::Release);
}

// ── Endpoint lifecycle (called by `endpoint.rs` under `ENDPOINTS`) ─────────

/// Endpoint slot `ep` now holds the endpoint of generation `gen`, served by
/// `owner` (or [`UNCLAIMED`]).
pub fn open(ep: usize, gen: u32, owner: u32) {
    let Some(l) = QUEUES.get(ep) else { return };
    let mut q = l.lock_irqsave();
    *q = Queue::closed();
    q.gen = gen;
    q.owner = owner;
    OWNERS[ep].store(owner, Ordering::Relaxed);
}

/// The endpoint in slot `ep` (generation `gen`) is now served by `owner`
/// ([`UNCLAIMED`] when its server died and it is kept for a successor).
pub fn set_owner(ep: usize, gen: u32, owner: u32) {
    let Some(l) = QUEUES.get(ep) else { return };
    let mut q = l.lock_irqsave();
    if q.gen == gen {
        // Only a change of server drops the link: a grant to the same server
        // leaves its binding. Canary `call-link-drop-canary` (host): it
        // always drops it.
        if q.owner != owner || cfg!(feature = "call-link-drop-canary") {
            q.link = PortLink::NONE;
            q.clear_group();
        }
        q.owner = owner;
        OWNERS[ep].store(owner, Ordering::Relaxed);
    }
}

/// The endpoint in slot `ep` is gone: no call is queued or accepted on it
/// from now on. Its calls are completed by [`drain`].
pub fn close(ep: usize) {
    let Some(l) = QUEUES.get(ep) else { return };
    let mut q = l.lock_irqsave();
    q.gen = 0;
    q.owner = UNCLAIMED;
    q.link = PortLink::NONE;
    q.next_link = PortLink::NONE;
    q.clear_group();
    OWNERS[ep].store(UNCLAIMED, Ordering::Relaxed);
}

/// Why [`set_call_link`] stored nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallLinkError {
    /// The endpoint in slot `ep` is not of generation `gen` any more.
    Stale,
    /// The caller does not serve it.
    NotOwner,
}

/// Store `link` as the port source the calls queued on endpoint slot `ep`
/// (generation `gen`) are reported to, for its serving task `server` only;
/// during a live update, for the successor too, whose link is kept apart and
/// becomes the endpoint's at the rebind ([`rebind`] hands it back to signal
/// for the calls queued meanwhile). The rules of
/// `endpoint::endpoint_set_link`: stored when there is no link, the link
/// names the same port, or it equals `replace`; `Busy(current)` otherwise.
/// `Stored { ready }`: a call the binder may take is queued already, so it
/// signals once itself (never for a successor: it takes none before the
/// rebind).
pub fn set_call_link(ep: usize, gen: u32, server: u32, link: PortLink, replace: PortLink) -> Result<LinkSet, CallLinkError> {
    let l = QUEUES.get(ep).ok_or(CallLinkError::Stale)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 {
        return Err(CallLinkError::Stale);
    }
    let successor = q.owner == HANDOVER && q.new == server;
    if q.owner != server && !successor {
        return Err(CallLinkError::NotOwner);
    }
    let cur = if successor { q.next_link } else { q.link };
    if cur.is_none() || cur.port == link.port || cur == replace {
        if successor {
            q.next_link = link;
        } else {
            q.link = link;
        }
        return Ok(LinkSet::Stored { ready: !successor && q.send_head != NIL });
    }
    Ok(LinkSet::Busy(cur))
}

/// Clear the call link of endpoint slot `ep` (generation `gen`) if it is
/// still `link`.
pub fn clear_call_link(ep: usize, gen: u32, link: PortLink) {
    let Some(l) = QUEUES.get(ep) else { return };
    let mut q = l.lock_irqsave();
    if q.gen == gen {
        if q.link == link {
            q.link = PortLink::NONE;
        }
        if q.next_link == link {
            q.next_link = PortLink::NONE;
        }
    }
}

/// The endpoint slot `ep` is served by `tid` right now (lock-free filter).
pub fn served_by(ep: usize, tid: u32) -> bool {
    OWNERS.get(ep).is_some_and(|o| o.load(Ordering::Relaxed) == tid)
}

// ── Live update: the endpoint changes server without a drain ───────────────

/// Why a handover step was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandoverError {
    /// The slot holds no endpoint of that generation: closed, reused, or a
    /// rebind carrying the generation of an endpoint that is gone.
    Stale,
    /// `old` is not the endpoint's server, or the successor is not a task
    /// (the sentinels) or is `old` itself.
    NotOwner,
    /// The endpoint is not in a handover, or it is one to another successor.
    NotInHandover,
    /// A handover is under way already, or the endpoint has a server group
    /// (a group is not handed over).
    Busy,
    /// `n` calls of the old server are still in service; [`represent`] them
    /// or wait for their replies.
    InService(usize),
}

/// Test-only canaries (host build): each breaks one check of the handover on
/// purpose, so a test can show the property it guards turns red.
#[cfg(test)]
static BREAK: [AtomicBool; 9] = [const { AtomicBool::new(false) }; 9];
const BREAK_GEN: usize = 0;
const BREAK_IN_SERVICE: usize = 1;
const BREAK_QUIESCE: usize = 2;
const BREAK_REPRESENT: usize = 3;
const BREAK_RETARGET: usize = 4;
const BREAK_REFUSAL: usize = 5;
const BREAK_REFUSED_HEAD: usize = 6;
const BREAK_TAKER_EDGE: usize = 7;
#[cfg(test)]
const BREAK_TAKER_CYCLE: usize = 8;

#[inline(always)]
fn broken(_k: usize) -> bool {
    #[cfg(test)]
    {
        BREAK[_k].load(Ordering::Relaxed)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Calls of `server` in service on endpoint `ep` (state ACCEPTED, the
/// record names `server`). Under the endpoint's lock when called from the
/// steps below; a lock-free count otherwise.
fn count_in_service(ep: usize, server: u32) -> usize {
    RECORDS
        .iter()
        .filter(|r| {
            let t = r.tag.load(Ordering::Acquire);
            tag_ep(t) == ep && tag_state(t) == S_ACCEPTED && r.server.load(Ordering::Relaxed) == server
        })
        .count()
}

/// How many calls `server` has in service on endpoint `ep` right now: what
/// the supervisor waits to reach 0 before [`rebind`] (or [`represent`]s).
pub fn in_service(ep: usize, server: u32) -> usize {
    count_in_service(ep, server)
}

/// Start the handover of endpoint slot `ep` (generation `gen`) from `old`
/// to `new`: `Handover(old, new)`.
///
/// From here: a call queues as before (the callers still resolve `old`; the
/// endpoint's identity word is unchanged until the rebind) but is delivered
/// to nobody: not the fast call (its owner check misses), not `old`'s
/// accept, not `new`'s. The calls `old` has in service are its own to
/// complete: it keeps replying to them. Nothing is drained, no call ends.
pub fn begin_handover(ep: usize, gen: u32, old: u32, new: u32) -> Result<(), HandoverError> {
    let l = QUEUES.get(ep).ok_or(HandoverError::Stale)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 {
        return Err(HandoverError::Stale);
    }
    if q.owner == HANDOVER || q.n_joined != 0 {
        return Err(HandoverError::Busy);
    }
    if q.owner != old || old == UNCLAIMED || old == HANDOVER {
        return Err(HandoverError::NotOwner);
    }
    if new == old || new == UNCLAIMED || new == HANDOVER || new == 0 {
        return Err(HandoverError::NotOwner);
    }
    q.owner = HANDOVER;
    q.old = old;
    q.new = new;
    Ok(())
}

/// Hand the calls `old` has in service back to the queue, to be served by
/// the successor: each goes back to PENDING at the head of the send queue
/// (before the calls that arrived during the handover, which came later),
/// in record order. Returns `(re-presented, left in service)`.
///
/// A call is left in service, and `old` must reply to it, when it moved a
/// capability into `old`'s table (the successor takes that table over, but a
/// capability already delivered is not the request it is re-presented as),
/// when it is a v2 call (its capability list is `old`'s; a plain v2 call
/// without capabilities is re-presented), or when `old` has staged its
/// answer. A re-presented call is delivered a second time: the server must
/// treat a call as at-least-once across a handover. The old server's reply
/// to it is refused (the call is PENDING again). A priority donation the call
/// carries stays pointed at `old` (the record's `donee`): it is returned when
/// the successor's reply or the caller's collect ends the call, to a task that
/// may be gone by then. Open: Level 1 does not move it.
pub fn represent(ep: usize, gen: u32, old: u32) -> Result<(usize, usize), HandoverError> {
    let l = QUEUES.get(ep).ok_or(HandoverError::Stale)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 {
        return Err(HandoverError::Stale);
    }
    if q.owner != HANDOVER || q.old != old {
        return Err(HandoverError::NotInHandover);
    }
    if broken(BREAK_REPRESENT) {
        return Ok((0, 0));
    }
    let (mut moved, mut kept) = (0usize, 0usize);
    // Pushed to the front one by one: walk the records high to low so the
    // lowest record index ends up first.
    for i in (0..RECS).rev() {
        let r = rec(i);
        let t = r.tag.load(Ordering::Relaxed);
        if tag_ep(t) != ep || tag_state(t) != S_ACCEPTED || r.server.load(Ordering::Relaxed) != old {
            continue;
        }
        let g = tag_gen(t);
        let v2 = BADGES[i].gen.load(Ordering::Relaxed) == g;
        let pinned = r.moved_cap.load(Ordering::Relaxed) != 0
            || (v2 && {
                let m = &V2MSGS[i];
                m.gen.load(Ordering::Relaxed) != g || (m.counts.load(Ordering::Relaxed) >> 8) & 0xff != 0
            });
        if pinned {
            kept += 1;
            continue;
        }
        r.server.store(0, Ordering::Relaxed);
        r.tag.store(tag(g, ep as u64, S_PENDING), Ordering::Release);
        r.next.store(q.send_head, Ordering::Relaxed);
        if q.send_head == NIL {
            q.send_tail = i as u32;
        }
        q.send_head = i as u32;
        moved += 1;
    }
    Ok((moved, kept))
}

/// Finish the handover: endpoint slot `ep` (generation `gen`) is served by
/// `new` from now on, `old` is out. The flip is one update under the
/// endpoint's lock, with no drain and without a new generation: every
/// capability to the endpoint, every queued call and every handle stays
/// valid. `old_idx` and `new_idx` are the two servers' task slots (their
/// ready masks): `old`'s bit for `ep` is cleared, and `new`'s is set when
/// calls are queued, so its next accept finds them.
///
/// Refused while `old` still has calls in service (`InService(n)`): they
/// would be left with a server nobody answers for ([`represent`] them, or
/// wait for the replies), and with a generation other than the endpoint's.
///
/// `retarget(caller_idx, donee)` moves the priority donation of every queued
/// call whose donee is `old` (a re-presented call included) to the successor:
/// it returns the call's new donee, [`NO_DONEE`] for none, `None` when the
/// successor's wait would deadlock: that call is then answered [`DEADLOCK`] by
/// the successor's next accept, as a call that closed the cycle is refused. It runs under the
/// endpoint's lock, so no call queues, is answered or is withdrawn meanwhile,
/// and the flip and the donations change together; it takes the wait graph's
/// lock (queue lock, then graph lock, as nothing takes them the other way).
///
/// The successor's call link ([`set_call_link`] during the handover) becomes
/// the endpoint's; answered when calls are queued, for the caller to signal
/// once the locks are released (their queueing found the old server's link
/// or none, so nothing told the successor's port).
pub fn rebind(
    ep: usize, gen: u32, new: u32, old_idx: usize, new_idx: usize, mut retarget: impl FnMut(usize, u32) -> Option<u32>,
) -> Result<PortLink, HandoverError> {
    let l = QUEUES.get(ep).ok_or(HandoverError::Stale)?;
    let mut q = l.lock_irqsave();
    rebind_refusal(&q, ep, gen, new)?;
    let old = q.old;
    let mut p = q.send_head;
    while p != NIL {
        let r = rec(p as usize);
        if r.donee.load(Ordering::Relaxed) == old && !broken(BREAK_RETARGET) {
            match retarget(p as usize, old) {
                Some(d) => r.donee.store(d, Ordering::Relaxed),
                // Canary: the refusal is dropped, the call queues without a donation.
                None if broken(BREAK_REFUSAL) => r.donee.store(NO_DONEE, Ordering::Relaxed),
                None => {
                    r.donee.store(DONEE_REFUSED, Ordering::Relaxed);
                    q.refused += 1;
                }
            }
        }
        p = r.next.load(Ordering::Relaxed);
    }
    q.owner = new;
    q.old = UNCLAIMED;
    q.new = UNCLAIMED;
    q.link = if cfg!(feature = "call-link-drop-canary") { PortLink::NONE } else { q.next_link };
    q.next_link = PortLink::NONE;
    OWNERS[ep].store(new, Ordering::Relaxed);
    ready_clear(old_idx, ep);
    if q.send_head != NIL && !broken(BREAK_QUIESCE) {
        ready_set(new_idx, ep);
    }
    Ok(if q.send_head != NIL { q.link } else { PortLink::NONE })
}

/// After [`rebind`], with no lock held: answer [`DEADLOCK`] every call it left
/// marked [`DONEE_REFUSED`] on endpoint slot `ep`, now served by `server`, one
/// record per hold of the queue lock, handing each to `done` (which must wake
/// its caller). The successor's accept answers a marked call too, if it gets
/// there first; this makes the answer not depend on the successor's accepting,
/// which it may be unable to do. Returns how many.
pub fn complete_refused(ep: usize, server: u32, mut done: impl FnMut(Completed)) -> usize {
    let Some(l) = QUEUES.get(ep) else { return 0 };
    let mut n = 0;
    loop {
        let c = {
            let mut q = l.lock_irqsave();
            if q.refused == 0 {
                break;
            }
            let mut p = q.send_head;
            while p != NIL && rec(p as usize).donee.load(Ordering::Relaxed) != DONEE_REFUSED {
                p = rec(p as usize).next.load(Ordering::Relaxed);
            }
            if p == NIL {
                q.refused = 0;
                break;
            }
            unlink_send(&mut q, p as usize);
            q.refused -= 1;
            rec(p as usize).server.store(server, Ordering::Relaxed);
            complete_locked(p as usize, ep, DEADLOCK, server, false, NO_DONEE)
        };
        n += 1;
        done(c);
    }
    n
}

/// Would [`rebind`] refuse slot `ep` now? The same answer, nothing changed:
/// the endpoint layer asks it of every endpoint before it flips the first
/// one, so a set of endpoints moves to the successor whole or not at all.
/// The answer holds while the caller keeps `ENDPOINTS`: the generation and
/// the handover change only under it, and nothing accepts during a handover
/// (`take_locked` wants `owner == server`), so the calls in service only fall.
pub fn rebind_check(ep: usize, gen: u32, new: u32) -> Result<(), HandoverError> {
    let l = QUEUES.get(ep).ok_or(HandoverError::Stale)?;
    let q = l.lock_irqsave();
    rebind_refusal(&q, ep, gen, new)
}

/// [`rebind`]'s refusals: one test for it and for [`rebind_check`].
fn rebind_refusal(q: &Queue, ep: usize, gen: u32, new: u32) -> Result<(), HandoverError> {
    // Canary: the generation is not compared, so a rebind aimed at an
    // earlier endpoint of this slot flips the present one.
    if (q.gen != gen && !broken(BREAK_GEN)) || q.gen == 0 {
        return Err(HandoverError::Stale);
    }
    if q.owner != HANDOVER || q.new != new {
        return Err(HandoverError::NotInHandover);
    }
    let n = count_in_service(ep, q.old);
    if n != 0 && !broken(BREAK_IN_SERVICE) {
        return Err(HandoverError::InService(n));
    }
    Ok(())
}

/// Give up a handover that has not been rebound: `old` serves again, the
/// queued calls are delivered to it as if nothing had happened.
pub fn abort_handover(ep: usize, gen: u32, old_idx: usize) -> Result<(), HandoverError> {
    let l = QUEUES.get(ep).ok_or(HandoverError::Stale)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 {
        return Err(HandoverError::Stale);
    }
    if q.owner != HANDOVER {
        return Err(HandoverError::NotInHandover);
    }
    q.owner = q.old;
    q.old = UNCLAIMED;
    q.new = UNCLAIMED;
    q.next_link = PortLink::NONE;
    if q.send_head != NIL {
        ready_set(old_idx, ep);
    }
    Ok(())
}

/// Endpoint slot `ep` is in a handover to `new` (the endpoint layer's check
/// that a claim is the designated successor's).
pub fn handing_over_to(ep: usize, new: u32) -> bool {
    QUEUES.get(ep).is_some_and(|l| {
        let q = l.lock_irqsave();
        q.owner == HANDOVER && q.new == new
    })
}

/// One call completed with a code by [`drain`], for the caller of `drain`
/// to act on with no lock held: wake `caller` on `handle`, and revoke `moved_cap` in
/// `server`'s table unless it is 0 (the request was never delivered, so the
/// capability moved with it belongs to nothing). `donee` is the server the
/// call lent to, or [`NO_DONEE`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Completed {
    pub caller: u32,
    pub handle: u64,
    pub donee: u32,
    pub server: u32,
    pub moved_cap: azos_abi::cap::HandleWord,
    /// A v2 call's capabilities (`v2_caps[..n_v2_caps]`, the handles they
    /// took in `server`'s table; `v2_caps[0]` is `moved_cap`), for the same
    /// revocation: a v2 call moves up to `V2_CAPS`, not one. 0 for a v1 call
    /// and wherever `moved_cap` is 0.
    pub n_v2_caps: u8,
    pub v2_caps: [azos_abi::cap::HandleWord; V2_CAPS],
}

impl Completed {
    /// Every capability stranded in `server`'s table that the sweep must
    /// revoke: the v2 call's list, or the v1 call's one `moved_cap`.
    pub fn stranded(&self) -> impl Iterator<Item = azos_abi::cap::HandleWord> + '_ {
        let v1 = (self.n_v2_caps == 0 && self.moved_cap != 0).then_some(self.moved_cap);
        self.v2_caps.iter().take(self.n_v2_caps as usize).copied().filter(|&h| h != 0).chain(v1)
    }
}

/// The capabilities of record `i`'s v2 request of generation `gen`, taken
/// once (the request slot is retired, so no second sweep revokes them
/// again): `(count, handles in the server's table)`; `(0, _)` for a v1 call.
/// Under the record's endpoint lock, before the record is freed.
fn take_v2_caps(i: usize, gen: u64) -> (u8, [azos_abi::cap::HandleWord; V2_CAPS]) {
    let mut caps = [0; V2_CAPS];
    let Some(m) = V2MSGS.get(i) else { return (0, caps) };
    if m.gen.load(Ordering::Relaxed) != gen {
        return (0, caps);
    }
    let p = get_msg(m);
    m.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
    caps = p.caps;
    (p.n_caps, caps)
}

/// Complete every call queued on, or accepted from, endpoint slot `ep` with
/// `code` (a negative `Status` value), one record per hold of the lock,
/// handing each to `done` after the lock is released. `server` is the task
/// that served the endpoint (for a stranded capability). Returns how many.
///
/// Called after [`close`] (`Revoked`, or `PeerDied` when the server died)
/// or after [`set_owner`] to `UNCLAIMED` (`PeerDied`): no call can be
/// queued or accepted on `ep` meanwhile, so this ends. The queued calls are
/// the send queue; the calls in service are found by their tags (endpoint
/// `ep`, state ACCEPTED), one pass over the records with no lock held but
/// the endpoint's, per record found: an in-service call is on no list, which
/// keeps the accept and the reply free of list work.
pub fn drain(ep: usize, code: i32, server: u32, mut done: impl FnMut(Completed)) -> usize {
    let Some(l) = QUEUES.get(ep) else { return 0 };
    let dying = if code == PEER_DIED { server } else { NO_DONEE };
    let mut n = 0usize;
    // The queued calls.
    loop {
        let c = {
            let mut q = l.lock_irqsave();
            if q.send_head == NIL {
                break;
            }
            let i = pop_send(&mut q);
            complete_locked(i, ep, code, server, true, dying)
        };
        n += 1;
        done(c);
    }
    // The calls in service. Canary `ipc-no-peer-died`: left in service.
    if code == PEER_DIED && CANARY_NO_PEER_DIED.load(Ordering::Relaxed) {
        return n;
    }
    for (i, r) in RECORDS.iter().enumerate() {
        let t = r.tag.load(Ordering::Acquire);
        if tag_ep(t) != ep || tag_state(t) != S_ACCEPTED {
            continue;
        }
        let c = {
            let _q = l.lock_irqsave();
            let t = r.tag.load(Ordering::Relaxed);
            if tag_ep(t) != ep || tag_state(t) != S_ACCEPTED {
                continue;
            }
            complete_locked(i, ep, code, server, false, dying)
        };
        n += 1;
        done(c);
    }
    n
}

/// End record `i`'s call with `code` (state DONE), under `ep`'s lock. An edge to `dying` stays for the caller's collect.
#[inline]
fn complete_locked(i: usize, ep: usize, code: i32, server: u32, pending: bool, dying: u32) -> Completed {
    let r = rec(i);
    let t = r.tag.load(Ordering::Relaxed);
    r.status.store(code, Ordering::Relaxed);
    let donee = take_donee(r);
    let moved = if pending { r.moved_cap.swap(0, Ordering::Relaxed) } else { 0 };
    // A queued v2 call's every capability, not only the first (`moved`).
    let (n_v2_caps, v2_caps) = if pending { take_v2_caps(i, tag_gen(t)) } else { (0, [0; V2_CAPS]) };
    end_call(i, if donee == dying { NO_DONEE } else { donee }, tag(tag_gen(t), ep as u64, S_DONE));
    Completed {
        caller: r.caller.load(Ordering::Relaxed),
        handle: make_handle(i, tag_gen(t)),
        donee,
        server,
        moved_cap: moved as azos_abi::cap::HandleWord,
        n_v2_caps,
        v2_caps,
    }
}

/// `PeerDied`: the serving task died with the call queued or in service.
pub const PEER_DIED: i32 = azos_abi::error::Status::PeerDied.to_syscall_ret() as i32;
/// `Deadlock`: a live swap found the call's donation to the successor closing
/// a cycle, or deeper than `PI_MAX_DEPTH`.
pub const DEADLOCK: i32 = azos_abi::error::Status::Deadlock.to_syscall_ret() as i32;
/// `Revoked`: the endpoint was destroyed with the call queued or in
/// service.
pub const REVOKED: i32 = azos_abi::error::Status::Revoked.to_syscall_ret() as i32;

/// `MsgForm`: a v2 call taken by the v1 accept, refused there (owner
/// decision 10-10): the server never sees it, and the caller gives every
/// capability it moved back to itself (`azos_syscall::ipc_v2`).
pub const V1_ACCEPT: i32 = azos_abi::error::Status::MsgForm.to_syscall_ret() as i32;

// ── The call ────────────────────────────────────────────────────────────────

/// Queue `caller`'s call (task slot `caller_idx`) on endpoint slot `ep`,
/// which must still hold generation `gen` served by `owner` (task slot
/// `owner_idx`). Returns the call's handle, or `None`: the endpoint is gone
/// or changed server, or the caller's record is still in a call.
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
#[inline]
pub fn call(
    caller_idx: usize,
    caller: u32,
    ep: usize,
    gen: u32,
    owner: u32,
    owner_idx: usize,
    words: [u64; WORDS],
    moved_cap: azos_abi::cap::HandleWord,
    donee: u32,
) -> Option<u64> {
    call_linked(caller_idx, caller, ep, gen, owner, owner_idx, words, moved_cap, donee).map(|(h, _)| h)
}

/// [`call`], also answering the port link to signal once the queue lock is
/// released: the endpoint's call link when this call found its queue empty
/// ([`set_call_link`]), [`PortLink::NONE`] otherwise. Canaries
/// `port-calls-canary` (host) and `canary=port-calls-none` (boot): never a
/// link.
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
#[inline]
pub fn call_linked(
    caller_idx: usize,
    caller: u32,
    ep: usize,
    gen: u32,
    owner: u32,
    owner_idx: usize,
    words: [u64; WORDS],
    moved_cap: azos_abi::cap::HandleWord,
    donee: u32,
) -> Option<(u64, PortLink)> {
    call_in::<false>(caller_idx, caller, ep, gen, owner, owner_idx, (owner, owner_idx), words, moved_cap, donee)
}

/// [`call_linked`] on an endpoint that has a server group, for the member `chosen` (TID and slot): it must still be the owner or in the group, or the call is not queued. The call is stamped with the member it is for (the one its caller lent to and wakes), and every member's ready bit is set, so a member that runs before the chosen one takes it too.
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
#[inline]
pub fn call_group(
    caller_idx: usize,
    caller: u32,
    ep: usize,
    gen: u32,
    owner: u32,
    owner_idx: usize,
    chosen: Server,
    words: [u64; WORDS],
    moved_cap: azos_abi::cap::HandleWord,
    donee: u32,
) -> Option<(u64, PortLink)> {
    call_in::<true>(caller_idx, caller, ep, gen, owner, owner_idx, chosen, words, moved_cap, donee)
}

#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
#[inline(always)]
fn call_in<const GROUP: bool>(
    caller_idx: usize,
    caller: u32,
    ep: usize,
    gen: u32,
    owner: u32,
    owner_idx: usize,
    chosen: Server,
    words: [u64; WORDS],
    moved_cap: azos_abi::cap::HandleWord,
    donee: u32,
) -> Option<(u64, PortLink)> {
    let r = RECORDS.get(caller_idx)?;
    let l = QUEUES.get(ep)?;
    let t = r.tag.load(Ordering::Relaxed);
    if tag_state(t) != S_FREE {
        return None;
    }
    let g = tag_gen(t);
    let mut q = l.lock_irqsave();
    // A handover is looked behind only on a miss: the callers resolved the
    // server being replaced (the endpoint's identity word names it until the
    // rebind publishes the successor), or, across that flip, the successor;
    // their calls queue for the successor.
    if q.gen != gen || gen == 0 || (q.owner != owner && !(q.owner == HANDOVER && (q.old == owner || q.new == owner))) {
        return None;
    }
    if GROUP && chosen.0 != owner && !q.joined(chosen.0) {
        return None;
    }
    r.caller.store(caller, Ordering::Relaxed);
    r.server.store(if GROUP { chosen.0 } else { 0 }, Ordering::Relaxed);
    for (d, s) in r.words.iter().zip(words) {
        d.store(s, Ordering::Relaxed);
    }
    r.moved_cap.store(azos_abi::cap::handle_cell(moved_cap), Ordering::Relaxed);
    r.donee.store(donee, Ordering::Relaxed);
    r.tag.store(tag(g, ep as u64, S_PENDING), Ordering::Relaxed);
    let was_empty = q.send_head == NIL;
    push_send(&mut q, caller_idx);
    let link = if was_empty
        && !q.link.is_none()
        && !cfg!(feature = "port-calls-canary")
        && !CANARY_CALLS_NONE.load(Ordering::Relaxed)
    {
        q.link
    } else {
        PortLink::NONE
    };
    if GROUP {
        ready_set(owner_idx, ep);
        ready_set(chosen.1, ep);
        for m in &q.joined[..q.n_joined as usize] {
            ready_set(m.idx as usize, ep);
        }
    } else if was_empty {
        ready_set(owner_idx, ep);
    }
    drop(q);
    Some((make_handle(caller_idx, g), link))
}

/// A request a server took: `(handle, caller, words, moved_cap, endpoint)`, the
/// last as [`endpoint_word`] names it.
pub type Accepted = (u64, u32, [u64; WORDS], azos_abi::cap::HandleWord, u64);

/// The word of endpoint slot `ep` at generation `gen`.
#[inline(always)]
const fn word_of(ep: usize, gen: u32) -> u64 {
    endpoint_word(ep as u32, gen)
}

/// Record `i` (tag `t`, under its endpoint's lock) holds a descriptor-form
/// call that a register-form accept must refuse: [`stamp_badge`] wrote its
/// generation before [`call`] published it, and every free advances the
/// generation, so a register-form call never matches; and its message does
/// not fit the registers ([`stamp_msg`]). The canary is read only for a v2
/// record.
#[inline(always)]
fn v1_refuses(i: usize, t: u64) -> bool {
    if CHAIN && CEILINGS.get(i).is_some_and(|c| c.gen.load(Ordering::Relaxed) == tag_gen(t)) {
        return !CANARY_V1_TAKES_V2.load(Ordering::Relaxed);
    }
    BADGES.get(i).is_some_and(|b| b.gen.load(Ordering::Relaxed) == tag_gen(t))
        && !V2MSGS.get(i).is_some_and(|m| {
            m.gen.load(Ordering::Relaxed) == tag_gen(t) && m.counts.load(Ordering::Relaxed) & FITS_REGS != 0
        })
        && !CANARY_V1_TAKES_V2.load(Ordering::Relaxed)
}

/// What a server that declared nothing takes: every message.
pub const TAKES_ANY: u8 = u8::MAX;

/// The most capabilities the server thread of each slot takes with one message, from its last descriptor
/// accept. The slot's own thread writes it before it looks at a queue.
static TAKES: [AtomicU8; RECS] = [const { AtomicU8::new(TAKES_ANY) }; RECS];

pub fn declare_takes(server_idx: usize, caps: u8) {
    if let Some(t) = TAKES.get(server_idx) {
        t.store(caps, Ordering::Release);
    }
}

#[inline]
pub fn takes(server_idx: usize) -> u8 {
    TAKES.get(server_idx).map_or(TAKES_ANY, |t| t.load(Ordering::Acquire))
}

/// The capabilities the queued call `i` (tag `t`) moved.
#[inline(always)]
fn carries(i: usize, t: u64) -> u8 {
    let one = (rec(i).moved_cap.load(Ordering::Relaxed) != 0) as u8;
    match V2MSGS.get(i) {
        Some(m) if m.gen.load(Ordering::Relaxed) == tag_gen(t) => one.max((m.counts.load(Ordering::Relaxed) >> 8) as u8),
        _ => one,
    }
}

/// Under `q` (endpoint slot `ep`): take the oldest queued call for server
/// `server` (task slot `server_idx`), or clear `ep`'s ready bit when there is
/// none for it.
///
/// `V1` is the v1 accept (110, 580): a v2 call it pops is not taken but
/// completed [`V1_ACCEPT`] (state DONE) into `refused`, for the caller of
/// this function to wake once the lock is released. The v2 accept (`V1 =
/// false`) takes every call.
#[inline(always)]
fn take_locked<const V1: bool>(
    q: &mut Queue, ep: usize, server_idx: usize, server: u32, refused: &mut Option<Completed>,
) -> Option<Accepted> {
    if q.gen == 0 || (q.owner != server && !q.joined(server)) || q.send_head == NIL {
        ready_clear(server_idx, ep);
        return None;
    }
    let i = pop_send(q);
    if q.send_head == NIL {
        ready_clear(server_idx, ep);
    }
    let r = rec(i);
    let t = r.tag.load(Ordering::Relaxed);
    if q.refused != 0 {
        if r.donee.load(Ordering::Relaxed) == DONEE_REFUSED {
            q.refused -= 1;
            // As the v1 accept's refusal: the server never saw the call, and
            // what it moved stays for the caller to take back.
            r.server.store(server, Ordering::Relaxed);
            *refused = Some(complete_locked(i, ep, DEADLOCK, server, false, NO_DONEE));
            return None;
        }
        if q.send_head == NIL {
            q.refused = 0;
        }
    }
    if V1 && v1_refuses(i, t) || !V1 && carries(i, t) > takes(server_idx) {
        // `pending = false`: the moved capabilities stay where they are (the
        // server's table) for the caller to take back, not to be revoked.
        // The record names that table, for a caller that exits before it
        // collects ([`release_caller`] revokes them then).
        r.server.store(server, Ordering::Relaxed);
        *refused = Some(complete_locked(i, ep, V1_ACCEPT, server, false, NO_DONEE));
        return None;
    }
    if q.n_joined != 0 && !retarget_to_taker(r, i, server) {
        r.donee.store(DONEE_REFUSED, Ordering::Relaxed);
        r.server.store(server, Ordering::Relaxed);
        *refused = Some(complete_locked(i, ep, DEADLOCK, server, false, NO_DONEE));
        return None;
    }
    r.server.store(server, Ordering::Relaxed);
    r.tag.store(tag(tag_gen(t), ep as u64, S_ACCEPTED), Ordering::Relaxed);
    retained::end(server_idx);
    let mut w = [0u64; WORDS];
    for (d, s) in w.iter_mut().zip(r.words.iter()) {
        *d = s.load(Ordering::Relaxed);
    }
    let moved = r.moved_cap.load(Ordering::Relaxed) as azos_abi::cap::HandleWord;
    Some((make_handle(i, tag_gen(t)), r.caller.load(Ordering::Relaxed), w, moved, word_of(ep, q.gen)))
}

/// Move the priority donation of the queued or accepted call of slot `i` to `server`: its new donee, `None` when the edge would close a cycle. Under the queue lock, as [`rebind`]'s retarget.
#[cfg(not(test))]
#[inline(always)]
fn move_edge(i: usize, server: u32) -> Option<u32> {
    crate::fastcall::retarget_donation(i, server, azos_sched::idx_for_tid(server)?)
}

/// A test has no wait graph: the edge moves to `server`, or closes a cycle under [`BREAK_TAKER_CYCLE`].
#[cfg(test)]
fn move_edge(_i: usize, server: u32) -> Option<u32> {
    (!broken(BREAK_TAKER_CYCLE)).then_some(server)
}

/// A call queued for one member of a group and taken by another: its caller's priority goes to the one that serves it. Under the queue lock, as [`rebind`]'s retarget. `false` when the new edge would close a cycle; the call is then answered [`DEADLOCK`]. A call with no donation, or taken by the member it names, is left alone.
#[inline(always)]
fn retarget_to_taker(r: &Rec, i: usize, server: u32) -> bool {
    let named = r.server.load(Ordering::Relaxed);
    let d = r.donee.load(Ordering::Relaxed);
    if named == 0 || named == server || d == NO_DONEE || d == DONEE_REFUSED || broken(BREAK_TAKER_EDGE) {
        return true;
    }
    match move_edge(i, server) {
        Some(n) => {
            r.donee.store(n, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// Server `server` (task slot `server_idx`) takes its oldest queued call on
/// the lowest-numbered endpoint it serves that has one. O(1) when nothing is
/// queued: one load of its ready mask.
///
/// `V1`: the v1 accept, which refuses a v2 call (see [`take_locked`]);
/// `refused` is called once for each, with no queue lock held, and must
/// wake its caller (and return its donation). The scan then goes on.
#[inline]
pub fn accept<const V1: bool>(server_idx: usize, server: u32, mut refused: impl FnMut(Completed)) -> Option<Accepted> {
    let masks = READY.get(server_idx)?;
    for (w, word) in masks.iter().enumerate() {
        let mut m = word.load(Ordering::Acquire);
        while m != 0 {
            let ep = w * 64 + m.trailing_zeros() as usize;
            m &= m - 1;
            loop {
                let mut c = None;
                let a = take_ep::<V1>(ep, server_idx, server, &mut c);
                if a.is_some() {
                    return a;
                }
                match c {
                    // The next call queued here may be one to take.
                    Some(c) => refused(c),
                    None => break,
                }
            }
        }
    }
    None
}

/// [`take_locked`] on endpoint slot `ep`, with its lock. Out of line: the
/// lock's code inlined into [`accept`]'s loop made that loop save every
/// callee-saved register on entry.
#[inline(never)]
fn take_ep<const V1: bool>(ep: usize, server_idx: usize, server: u32, refused: &mut Option<Completed>) -> Option<Accepted> {
    let l = QUEUES.get(ep)?;
    let mut q = l.lock_irqsave();
    take_locked::<V1>(&mut q, ep, server_idx, server, refused)
}

/// Outcome of a reply (same meaning as `fastcall::FastIpcReply`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reply {
    /// Delivered: wake `caller` on the handle; `donee` is the call edge's
    /// token, which the replier retires unless it is [`NO_DONEE`].
    Woke { caller: u32, rec: usize, donee: u32 },
    /// The call this server accepted under that handle is over.
    Stale,
    /// Anything else: not a handle of an accepted call of this server.
    Refused,
}

/// Lock the endpoint record `i`'s tag names and check, under it, that the
/// tag still names it. `None` for a free record or one past `EPS`.
#[inline(always)]
fn lock_rec(i: usize) -> Option<(usize, u64, impl core::ops::DerefMut<Target = Queue> + 'static)> {
    let r = rec(i);
    for _ in 0..2 {
        let t = r.tag.load(Ordering::Acquire);
        let ep = tag_ep(t);
        let l = QUEUES.get(ep)?;
        let q = l.lock_irqsave();
        let t2 = r.tag.load(Ordering::Relaxed);
        if tag_ep(t2) == ep {
            return Some((ep, t2, q));
        }
        // The record moved to another endpoint between the load and the
        // lock: its call ended and a new one began. Look again.
    }
    None
}

/// The checks and the deposit of a reply, under the lock of the endpoint
/// record `i`'s tag `t` names. With `keep_donee`, the donation stays in the
/// record for the client to return when it collects (and `Woke` reports
/// none). Without it the client's edge is dropped before the answer shows.
#[inline(always)]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
fn reply_locked(_q: &mut Queue, i: usize, t: u64, g: u64, replier: u32, privileged: bool, words: [u64; WORDS], keep_donee: bool) -> Reply {
    let r = rec(i);
    if tag_state(t) != S_ACCEPTED {
        return Reply::Refused;
    }
    if !privileged && r.server.load(Ordering::Relaxed) != replier {
        return Reply::Refused;
    }
    // Last, after ownership: only the call's own server learns that its
    // handle is stale (no generation oracle; see `fastcall::FastIpcReply`).
    if tag_gen(t) != g {
        return Reply::Stale;
    }
    for (d, s) in r.words.iter().zip(words) {
        d.store(s, Ordering::Relaxed);
    }
    let donee = if keep_donee { NO_DONEE } else { r.donee.swap(NO_DONEE, Ordering::Relaxed) };
    end_call(i, donee, tag(g, tag_ep(t) as u64, S_REPLIED));
    Reply::Woke { caller: r.caller.load(Ordering::Relaxed), rec: i, donee }
}

/// Answer the call `handle` names with `words`. `replier` is the task making
/// the call; `privileged` (a kernel task) skips the ownership check, never
/// the generation check.
pub fn reply(handle: u64, replier: u32, privileged: bool, words: [u64; WORDS]) -> Reply {
    refused_ends_kept(handle, replier, reply_in(handle, replier, privileged, words))
}

/// What a reply that did not deliver leaves behind: if its server kept a ceiling for that call, the call is over for it.
/// Canary `ipc-refused-reply-keeps-canary`: the ceiling stays.
#[inline(always)]
fn refused_ends_kept(handle: u64, replier: u32, r: Reply) -> Reply {
    if !matches!(r, Reply::Woke { .. }) && !cfg!(feature = "ipc-refused-reply-keeps-canary") {
        if let Some(slot) = slot_of(replier) {
            retained::answered(slot, replier, handle);
        }
    }
    r
}

#[inline(always)]
fn reply_in(handle: u64, replier: u32, privileged: bool, words: [u64; WORDS]) -> Reply {
    let Some(i) = handle_rec(handle) else { return Reply::Refused };
    let Some((_, t, mut q)) = lock_rec(i) else { return Reply::Refused };
    reply_locked(&mut q, i, t, handle_gen(handle), replier, privileged, words, false)
}

/// [`reply`], then, only when it delivered, [`accept`] for `server` (task
/// slot `server_idx`): the same endpoint first, in the reply's own hold of
/// its lock. With no next call on that endpoint, the donation the reply took
/// goes back into the answered record for the CLIENT to return when it
/// collects (the server is about to hand the CPU to it and block; see
/// `fastcall::reply_then_accept`), and a server with calls queued
/// on another of its endpoints takes the next one there.
pub fn reply_then_accept(
    handle: u64,
    replier: u32,
    privileged: bool,
    words: [u64; WORDS],
    server_idx: usize,
    refused: impl FnMut(Completed),
) -> (Reply, Option<Accepted>) {
    let (r, next) = reply_then_accept_in(handle, replier, privileged, words, server_idx, refused);
    (refused_ends_kept(handle, replier, r), next)
}

fn reply_then_accept_in(
    handle: u64,
    replier: u32,
    privileged: bool,
    words: [u64; WORDS],
    server_idx: usize,
    mut refused: impl FnMut(Completed),
) -> (Reply, Option<Accepted>) {
    let Some(i) = handle_rec(handle) else { return (Reply::Refused, None) };
    let Some((ep, t, mut q)) = lock_rec(i) else { return (Reply::Refused, None) };
    // A next call queued here for this server: its bit is in the server's
    // ready mask (set by the call that found the queue empty), so an empty
    // mask answers "none anywhere" with one load.
    let any = ready_any(server_idx);
    let here = any && q.gen != 0 && q.owner == replier && q.send_head != NIL;
    // This is the v1 accept: a v2 call at the head, or one a live swap marked
    // refused, cannot be answered in this hold (its caller is woken with no
    // lock held), so the answer keeps the donation as when the next call is
    // elsewhere, and `accept` below refuses it and goes on.
    let here = here && {
        let h = q.send_head as usize;
        let marked = q.refused != 0 && rec(h).donee.load(Ordering::Relaxed) == DONEE_REFUSED && !broken(BREAK_REFUSED_HEAD);
        !marked && !v1_refuses(h, rec(h).tag.load(Ordering::Relaxed))
    };
    let r = reply_locked(&mut q, i, t, handle_gen(handle), replier, privileged, words, !here);
    if !matches!(r, Reply::Woke { .. }) {
        return (r, None);
    }
    if here {
        // The head was checked in this hold: take it as the v2 accept would.
        let mut completed = None;
        let next = take_locked::<true>(&mut q, ep, server_idx, replier, &mut completed);
        drop(q);
        if let Some(c) = completed {
            refused(c);
            return (r, accept::<true>(server_idx, replier, refused));
        }
        return (r, next);
    }
    drop(q);
    (r, if any { accept::<true>(server_idx, replier, refused) } else { None })
}

// ── The IPC fast path (Kconfig IPC_FASTPATH, Chain E stage a) ──────────────
//
// `azos_syscall::fastpath` finishes a call or a reply whose peer is parked in
// the matching wait without the endpoint queue. Both halves below do the
// record work the ordinary path does, in one hold of the endpoint's lock, and
// hand the peer's claim (the scheduler's `Blocked -> Ready` CAS, through the
// [`Claim`] trait so this file still names no scheduler) the last word under
// that lock: a claim that fails leaves nothing written, and a claim that
// succeeds keeps the peer off every CPU until the caller of these functions
// switches to it or enqueues it, so what is written after the claim is
// visible to it.

/// The fast path's claim of the parked peer in task slot `slot` (the
/// server's for [`fast_call`], the caller's for [`fast_reply`]): the
/// scheduler's `Blocked -> Ready` CAS, given by the caller of these
/// functions. A trait and not a closure so its implementation can be
/// `#[inline(always)]`: a closure's body is a call of its own under the lock.
pub trait Claim {
    /// Claim the task in slot `slot`; `false` leaves it untouched.
    fn claim(&mut self, slot: usize) -> bool;
    /// Asked by [`fast_call`] once [`Claim::claim`] succeeded, still under
    /// the lock, with the call made (its record ACCEPTED, `handle`, through
    /// `endpoint`, `words`): hand it to the claimed server directly, as its
    /// accept's own take of the deposit would (Chain E commit 9, the server's
    /// resume point). `true`: handed, and no deposit is left; the record stays
    /// ACCEPTED, in that server's service, as after a take. The default hands
    /// nothing.
    #[inline(always)]
    fn hand_call(&mut self, handle: u64, endpoint: u64, words: &[u64; WORDS]) -> bool {
        let _ = (handle, endpoint, words);
        false
    }
    /// Asked by [`fast_reply`] once [`Claim::claim`] succeeded, still under
    /// the lock, for a call that carries no donation: hand `words` to the
    /// claimed caller directly, as its collect would (Chain E commit 9, the
    /// caller's resume point). `true`: handed, and the record is freed as that
    /// collect frees it, never published REPLIED. The default hands nothing.
    #[inline(always)]
    fn hand_reply(&mut self, words: &[u64; WORDS]) -> bool {
        let _ = words;
        false
    }
}

/// No deposit (a handle is a non-negative `i64`, so this is never one).
const NO_DEPOSIT: u64 = u64::MAX;

/// A call the fast path accepted for a parked server.
struct Deposit {
    handle: AtomicU64,
    /// The endpoint it came through ([`endpoint_word`]), written before `handle`.
    endpoint: AtomicU64,
}

/// Per server task slot: the call the fast path accepted on the
/// server's behalf while it was parked in its accept, for that accept to take
/// when it resumes ([`take_deposit`]). At most one at a time: the server is
/// claimed (no longer `Blocked`) from the deposit until it takes it, and only
/// a parked server is deposited to.
static DEPOSIT: [Deposit; RECS] = [const { Deposit { handle: AtomicU64::new(NO_DEPOSIT), endpoint: AtomicU64::new(0) } }; RECS];

/// The fast path's call: queue nothing, but write `caller`'s record (task
/// slot `caller_idx`) as already ACCEPTED by `owner` (task slot `owner_idx`)
/// on endpoint slot `ep` of generation `gen`, with `donee` (the wait-graph
/// edge's token, or [`NO_DONEE`]: the fast path lends no counted donation),
/// and deposit its handle for the server, or hand it to the server directly
/// ([`Claim::hand_call`]). Exactly what [`call`] then [`take_locked`] would
/// leave, with no list or ready-mask work: the call is on no list either way
/// once accepted.
///
/// Refused (`None`, nothing written) unless, under the endpoint's lock: the
/// endpoint still holds `gen` served by `owner`, nothing is queued on it, the
/// server has no call queued on any endpoint (its ready mask is empty: FIFO),
/// the caller's record is free, and `claim` of `owner_idx` succeeded.
#[inline(always)]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
pub fn fast_call(
    caller_idx: usize,
    caller: u32,
    ep: usize,
    gen: u32,
    owner: u32,
    owner_idx: usize,
    words: [u64; WORDS],
    donee: u32,
    mut claim: impl Claim,
) -> Option<u64> {
    let r = RECORDS.get(caller_idx)?;
    let l = QUEUES.get(ep)?;
    let d = DEPOSIT.get(owner_idx)?;
    let t = r.tag.load(Ordering::Relaxed);
    if tag_state(t) != S_FREE || gen == 0 {
        return None;
    }
    let g = tag_gen(t);
    // Interrupts are off (the fast path's, from before the claim to the
    // switch): the bare lock, see `SpinLock::lock_irqs_off`.
    let q = l.lock_irqs_off();
    if q.gen != gen || q.owner != owner || q.send_head != NIL || ready_any(owner_idx) || !claim.claim(owner_idx) {
        return None;
    }
    r.caller.store(caller, Ordering::Relaxed);
    r.server.store(owner, Ordering::Relaxed);
    for (d, s) in r.words.iter().zip(words) {
        d.store(s, Ordering::Relaxed);
    }
    r.moved_cap.store(0, Ordering::Relaxed);
    r.donee.store(donee, Ordering::Relaxed);
    retained::end(owner_idx);
    // Release: the drain's lock-free scan reads the tag with Acquire.
    r.tag.store(tag(g, ep as u64, S_ACCEPTED), Ordering::Release);
    let h = make_handle(caller_idx, g);
    let endpoint = word_of(ep, gen);
    if !claim.hand_call(h, endpoint, &words) {
        d.endpoint.store(endpoint, Ordering::Relaxed);
        d.handle.store(h, Ordering::Release);
    }
    drop(q);
    Some(h)
}

/// [`fast_call`] for a descriptor-form call: `msg` and `badge` are stamped on the caller's record first, as the ordinary path stamps them (`fits_regs` set: only a call a register-form accept can hold is handed over). A refused call is unstamped.
#[inline(always)]
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the IPC record")]
pub fn fast_call_v2(
    caller_idx: usize,
    caller: u32,
    ep: usize,
    gen: u32,
    owner: u32,
    owner_idx: usize,
    words: [u64; WORDS],
    donee: u32,
    badge: u32,
    msg: &Payload,
    claim: impl Claim,
) -> Option<u64> {
    stamp_msg(caller_idx, msg, true);
    stamp_badge(caller_idx, badge);
    let h = fast_call(caller_idx, caller, ep, gen, owner, owner_idx, words, donee, claim);
    if h.is_none() {
        unstamp_badge(caller_idx);
        unstamp_msg(caller_idx);
    }
    h
}

/// The fast path's reply: `replier` (task slot `replier_idx`) answers the
/// call `handle` names with `words`, exactly as [`reply_then_accept`] does
/// when no next call is waiting for it, or hands the answer to the claimed
/// caller directly and frees the record as its collect would
/// ([`Claim::hand_reply`]). The record's donee is the call edge's token,
/// which the caller does not return. Returns the caller's task slot (its
/// record's index), its TID, and the record's donee, which the caller of
/// this function retires.
///
/// Refused (`None`, nothing written) unless, under the endpoint's lock: the
/// call is the one `handle` names, ACCEPTED, and `replier` holds its reply
/// warrant (no privileged override: a kernel task answering another's call
/// takes the ordinary path); `replier` has no call queued on any endpoint
/// (else the ordinary path takes it at once); and `claim` of the caller's
/// slot (the record's index) succeeded.
#[inline(always)]
pub fn fast_reply(
    handle: u64,
    replier: u32,
    replier_idx: usize,
    words: [u64; WORDS],
    mut claim: impl Claim,
) -> Option<(usize, u32, u32)> {
    let i = handle_rec(handle)?;
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(handle) {
        return None;
    }
    let l = QUEUES.get(tag_ep(t))?;
    // Interrupts are off, as in `fast_call`.
    let q = l.lock_irqs_off();
    let caller = r.caller.load(Ordering::Relaxed);
    if r.tag.load(Ordering::Relaxed) != t
        || r.server.load(Ordering::Relaxed) != replier
        || ready_any(replier_idx)
        || !claim.claim(i)
    {
        return None;
    }
    let donee = r.donee.load(Ordering::Relaxed);
    if claim.hand_reply(&words) {
        free(i, tag_gen(t));
    } else {
        for (d, s) in r.words.iter().zip(words) {
            d.store(s, Ordering::Relaxed);
        }
        r.tag.store(tag(tag_gen(t), tag_ep(t) as u64, S_REPLIED), Ordering::Release);
    }
    drop(q);
    Some((i, caller, donee))
}

/// The call [`fast_call`] deposited for `server` (task slot `server_idx`),
/// taken once: its record index and handle, or `None`. A deposit whose call
/// ended meanwhile (its caller withdrew or died, or its endpoint was drained)
/// is dropped: the record's generation, state or server no longer match, and
/// the server goes on to its ordinary accept as if the call had never come.
#[inline(always)]
pub fn take_deposit(server_idx: usize, server: u32) -> Option<(usize, u64)> {
    let d = DEPOSIT.get(server_idx)?;
    if d.handle.load(Ordering::Relaxed) == NO_DEPOSIT {
        return None;
    }
    let h = d.handle.swap(NO_DEPOSIT, Ordering::Acquire);
    let i = handle_rec(h)?;
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(h) || r.server.load(Ordering::Relaxed) != server {
        return None;
    }
    Some((i, h))
}

/// Word `k` of record `i`'s message and its caller, for the server that
/// just took the record's call with [`take_deposit`].
#[inline(always)]
pub fn deposit_word(i: usize, k: usize) -> u64 {
    rec(i).words[k & (WORDS - 1)].load(Ordering::Relaxed)
}

/// The caller of record `i` (see [`deposit_word`]).
#[inline(always)]
pub fn deposit_caller(i: usize) -> u32 {
    rec(i).caller.load(Ordering::Relaxed)
}

/// The endpoint of the call the server in task slot `server_idx` just took with [`take_deposit`].
#[inline(always)]
pub fn deposit_endpoint(server_idx: usize) -> u64 {
    DEPOSIT.get(server_idx).map_or(0, |d| d.endpoint.load(Ordering::Relaxed))
}

/// What a caller finds when it collects (see [`collect`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Collected {
    /// The reply, and a donation the caller owes back (or [`NO_DONEE`]).
    Reply([u64; WORDS], u32),
    /// The call was completed with a code (`drain`), and a donation owed.
    Done(i32, u32),
    /// Nothing to collect (not answered yet, or not this caller's call).
    Nothing,
}

/// Collect `caller`'s answer to the call `handle` names, freeing the record.
///
/// Takes no lock. An answered record (REPLIED or DONE) is on no list and is
/// written by nobody but its caller: the reply or the drain wrote every field
/// before publishing the state with a release store, a late reply or abandon
/// finds the state and touches nothing, and only the caller frees it.
#[inline]
pub fn collect(handle: u64, caller: u32) -> Collected {
    let Some(i) = handle_rec(handle) else { return Collected::Nothing };
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    if tag_gen(t) != handle_gen(handle) || r.caller.load(Ordering::Relaxed) != caller {
        return Collected::Nothing;
    }
    let donee = r.donee.load(Ordering::Relaxed);
    let out = match tag_state(t) {
        S_REPLIED => {
            let mut w = [0u64; WORDS];
            for (d, s) in w.iter_mut().zip(r.words.iter()) {
                *d = s.load(Ordering::Relaxed);
            }
            Collected::Reply(w, donee)
        }
        S_DONE => Collected::Done(r.status.load(Ordering::Relaxed), donee),
        _ => return Collected::Nothing,
    };
    free(i, tag_gen(t));
    out
}

/// Where `caller`'s call `handle` stands (same meaning as
/// `fastcall::FastIpcWait`): 0 gone, 1 waiting, 2 ready. Lock-free: one
/// load of the tag.
pub fn wait_state(handle: u64, caller: u32) -> u8 {
    let Some(i) = handle_rec(handle) else { return 0 };
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    if tag_gen(t) != handle_gen(handle) || r.caller.load(Ordering::Relaxed) != caller {
        return 0;
    }
    match tag_state(t) {
        S_PENDING | S_ACCEPTED => 1,
        S_REPLIED | S_DONE => 2,
        _ => 0,
    }
}

/// What [`abandon`] took back.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Abandoned {
    /// The donation the caller owes back, or [`NO_DONEE`].
    pub donee: u32,
    /// The call was still queued: no server saw it, so a capability moved
    /// with it may be moved back to the caller.
    pub was_queued: bool,
}

/// `caller` leaves its call `handle` without an answer (its retries ran out,
/// or it was killed): the call is withdrawn and the record freed, so the
/// caller's next call has it. A server that accepted it gets `Stale` when it
/// replies.
pub fn abandon(handle: u64, caller: u32) -> Abandoned {
    withdraw(handle, caller, false).1
}

/// What [`abandon_unanswered`] found under the record's lock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Settled {
    /// An answer (a reply, or the call's completion) is already published: the
    /// record is left for [`collect`], so the answer and whatever it moved into
    /// the caller's table are delivered, never lost.
    Answered,
    /// Withdrawn as by [`abandon`].
    Abandoned(Abandoned),
}

/// [`abandon`] for a caller whose wait ran out its deadline: decided by the
/// record's state under its lock, not by the clock, so a reply that lands as
/// the timer fires is either collected (it published first) or answered `Stale`
/// (the withdrawal did), once either way.
pub fn abandon_unanswered(handle: u64, caller: u32) -> Settled {
    match withdraw(handle, caller, true) {
        (true, _) => Settled::Answered,
        (false, a) => Settled::Abandoned(a),
    }
}

/// A bounded call wait either collects the answer or withdraws its own record.
pub fn wait_for_reply(
    handle: u64, caller: u32, turns: u32, mut park: impl FnMut(u32),
    mut expired: impl FnMut() -> bool, canceled: impl FnOnce(usize, u64),
) -> Result<Collected, (Abandoned, bool)> {
    let mut timed_out = false;
    for turn in 0..turns {
        park(turn);
        let answer = collect(handle, caller);
        if answer != Collected::Nothing {
            return Ok(answer);
        }
        if wait_state(handle, caller) == 0 {
            break;
        }
        timed_out = expired();
        if timed_out {
            break;
        }
    }

    let served = handle_rec(handle).and_then(in_service_call).filter(|&(_, h)| h == handle);
    match abandon_unanswered(handle, caller) {
        Settled::Answered => Ok(collect(handle, caller)),
        Settled::Abandoned(a) => {
            if let Some((ep, h)) = served {
                canceled(ep, h);
            }
            Err((a, timed_out))
        }
    }
}

fn withdraw(handle: u64, caller: u32, keep_answered: bool) -> (bool, Abandoned) {
    let none = Abandoned { donee: NO_DONEE, was_queued: false };
    let Some(i) = handle_rec(handle) else { return (false, none) };
    let r = rec(i);
    let Some((_, t, mut q)) = lock_rec(i) else { return (false, none) };
    if tag_gen(t) != handle_gen(handle) || r.caller.load(Ordering::Relaxed) != caller {
        return (false, none);
    }
    let st = tag_state(t);
    match st {
        S_PENDING => unlink_send(&mut q, i),
        S_REPLIED | S_DONE if keep_answered && !cfg!(feature = "call-abandon-answered-canary") => {
            return (true, none);
        }
        S_ACCEPTED if keep_answered && cfg!(feature = "call-abandon-keeps-served-canary") => return (false, none),
        S_ACCEPTED | S_REPLIED | S_DONE => {}
        _ => return (false, none),
    }
    if st == S_ACCEPTED {
        keep_ceiling(i, t);
    }
    let donee = take_donee(r);
    free(i, tag_gen(t));
    drop(q);
    #[cfg(test)]
    LEFT.run(true);
    (false, Abandoned { donee, was_queued: st == S_PENDING })
}

/// The accepted call `i` (tag `t`) is leaving under its server's hands: its server's slot keeps the call's ceiling, under the record's lock, before the record is free.
fn keep_ceiling(i: usize, t: u64) {
    let Some(c) = CEILINGS.get(i).filter(|c| CHAIN && c.gen.load(Ordering::Relaxed) == tag_gen(t)) else { return };
    let ceiling = c.deadline.load(Ordering::Relaxed);
    let server = rec(i).server.load(Ordering::Relaxed);
    if ceiling == 0 || cfg!(feature = "ipc-withdraw-drops-ceiling-canary") {
        return;
    }
    if let Some(slot) = slot_of(server) {
        retained::keep(slot, retained::Retained { server, call: make_handle(i, tag_gen(t)), ceiling });
    }
}

#[cfg(target_os = "none")]
fn slot_of(tid: u32) -> Option<usize> {
    azos_sched::idx_for_tid(tid)
}

#[cfg(not(target_os = "none"))]
static HOST_SLOTS: std::sync::Mutex<Vec<(u32, usize)>> = std::sync::Mutex::new(Vec::new());

#[cfg(not(target_os = "none"))]
fn slot_of(tid: u32) -> Option<usize> {
    HOST_SLOTS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|s| s.0 == tid).map(|s| s.1)
}

#[cfg(test)]
static LEFT: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// The endpoint slot and handle of the call the task in slot `caller_idx`
/// has in service (accepted, not yet answered), if it has one: what a notice
/// to its server names (`fastcall`'s cancel and timeout notices). One
/// lock-free read of the record's tag, racy by design: a call answered in
/// between is told about once too often, and its server finds it over.
pub fn in_service_call(caller_idx: usize) -> Option<(usize, u64)> {
    let t = RECORDS.get(caller_idx)?.tag.load(Ordering::Acquire);
    (tag_state(t) == S_ACCEPTED).then(|| (tag_ep(t), make_handle(caller_idx, tag_gen(t))))
}

/// The serving task the call of the task in slot `caller_idx` waits on: the owner stamped on
/// the endpoint while the call is queued, the task that accepted it once it is in service.
/// `None` for a task with no call outstanding, an endpoint with no one to serve it, and when
/// the queue is busy: a diagnostic read, which never waits for the lock.
pub fn call_owner(caller_idx: usize) -> Option<u32> {
    let r = RECORDS.get(caller_idx)?;
    let t = r.tag.load(Ordering::Acquire);
    let owner = match tag_state(t) {
        S_ACCEPTED => r.server.load(Ordering::Relaxed),
        S_PENDING => QUEUES.get(tag_ep(t))?.try_lock_irqsave()?.owner,
        _ => return None,
    };
    let unchanged = r.tag.load(Ordering::Acquire) == t;
    (unchanged && owner != 0 && owner != UNCLAIMED && owner != HANDOVER).then_some(owner)
}

/// The RX owner has accepted this caller's indefinite terminal read and still holds its reply.
pub fn waiting_for_input(slot: usize, caller: u32, reader: u32) -> bool {
    if reader == 0 { return false; }
    let Some((_, handle)) = in_service_call(slot) else { return false };
    let Some(msg) = accept_msg(handle, reader) else { return false };
    msg.n_words == 2 && msg.words[0] == azos_abi::ushell::TERMINAL_READ_EVENT
        && msg.words[1] == u32::MAX as u64 && deposit_caller(slot) == caller
}

/// The task in slot `idx` (TID `tid`) is exiting: withdraw its own call if
/// it is in one. Returns what the exit sweep must do after (the stranded
/// capabilities, [`Completed::stranded`], belong to `server`; `donee` is
/// the dying caller's donation to give back).
///
/// A call no server took strands every capability it moved: a queued one
/// in the endpoint owner's table, and one the v1 accept or a live swap
/// refused ([`V1_ACCEPT`], [`DEADLOCK`], not yet collected) in the table of the
/// server that refused it. A call a server accepted, or answered, strands none (the
/// request's capabilities were delivered; the answer's are in the dying
/// caller's own table).
pub fn release_caller(idx: usize, tid: u32) -> Option<Completed> {
    let r = RECORDS.get(idx)?;
    let t = r.tag.load(Ordering::Acquire);
    if tag_state(t) == S_FREE || r.caller.load(Ordering::Relaxed) != tid {
        return None;
    }
    let (_, t, mut q) = lock_rec(idx)?;
    if tag_state(t) == S_FREE || r.caller.load(Ordering::Relaxed) != tid {
        return None;
    }
    let pending = tag_state(t) == S_PENDING;
    if pending {
        unlink_send(&mut q, idx);
    }
    let refused = tag_state(t) == S_DONE
        && matches!(r.status.load(Ordering::Relaxed), V1_ACCEPT | DEADLOCK);
    let strands = pending || refused;
    let (n_v2_caps, v2_caps) = if strands { take_v2_caps(idx, tag_gen(t)) } else { (0, [0; V2_CAPS]) };
    if tag_state(t) == S_ACCEPTED {
        keep_ceiling(idx, t);
    }
    let c = Completed {
        caller: tid,
        handle: make_handle(idx, tag_gen(t)),
        donee: take_donee(r),
        server: if pending {
            q.serving()
        } else if refused {
            r.server.load(Ordering::Relaxed)
        } else {
            0
        },
        moved_cap: if strands { r.moved_cap.load(Ordering::Relaxed) as azos_abi::cap::HandleWord } else { 0 },
        n_v2_caps,
        v2_caps,
    };
    free(idx, tag_gen(t));
    Some(c)
}

// ── The v2 call's badge and its reply warrant ─────────────────

/// Before a v2 call by the task in slot `caller_idx`: the call [`call`] is
/// about to queue goes through an endpoint capability badged `badge`.
/// Written while the record is free (only its own task makes calls on it),
/// published by `call`'s hold of the queue lock. When the call is refused,
/// [`unstamp_badge`] takes it back before the next call can reuse the
/// generation.
pub fn stamp_badge(caller_idx: usize, badge: u32) {
    let (Some(r), Some(b)) = (RECORDS.get(caller_idx), BADGES.get(caller_idx)) else { return };
    let t = r.tag.load(Ordering::Relaxed);
    b.badge.store(badge, Ordering::Relaxed);
    b.gen.store(tag_gen(t), Ordering::Relaxed);
}

/// A v2 call stamped with [`stamp_badge`] was refused: unstamp.
pub fn unstamp_badge(caller_idx: usize) {
    if let Some(b) = BADGES.get(caller_idx) {
        b.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
    }
}

/// The badge of the call `handle` names, for the task holding its reply
/// warrant (`holder`), right after it accepted it: `Some(badge)` for a v2
/// call (0 = an unbadged capability), `None` for a v1 call or a handle that
/// is not `holder`'s accepted call.
pub fn accept_badge(handle: u64, holder: u32) -> Option<u32> {
    let i = handle_rec(handle)?;
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(handle) || r.server.load(Ordering::Relaxed) != holder {
        return None;
    }
    let b = &BADGES[i];
    if b.gen.load(Ordering::Relaxed) != tag_gen(t) {
        return None;
    }
    Some(b.badge.load(Ordering::Relaxed))
}

/// Outcome of [`delegate`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Delegated {
    /// `to` now holds the reply warrant; the holder does not.
    Moved,
    /// The call is over (answered, completed or withdrawn).
    Stale,
    /// Not a call `holder` accepted and still holds.
    Refused,
    /// `to` is gone: nobody could answer, so the call was completed with
    /// `PeerDied` (and the caller woken) instead of moved.
    Gone,
}

/// Move the reply warrant of the call `handle` names from `holder` (the
/// task that accepted it, or the one it was last moved to) to `to`: from
/// now on only `to` may answer it, once. The send-once rule is the record's
/// state: the first reply moves it from ACCEPTED to REPLIED, and every later
/// reply, by anyone, is refused. A holder that dies with the warrant
/// completes the call with `PeerDied` ([`release_holder`]).
///
/// Who `to` may be (a thread of the server's own domain, or the transport
/// proxy) is the syscall's rule, not this one's.
///
/// `to_alive` is asked under the record's lock: a thread that began to exit
/// since the caller looked (its exiting mark is set before the exit hook's
/// [`release_holder`] sweep) would not be found by that sweep for this record, so the call is completed here ([`Delegated::Gone`], `done`
/// gets it) rather than left with a holder that cannot answer.
/// Canary `ipc-delegate-dead-canary`: the liveness is not asked.
pub fn delegate(
    handle: u64,
    holder: u32,
    to: u32,
    to_alive: impl Fn(u32) -> bool,
    mut done: impl FnMut(Completed),
) -> Delegated {
    let Some(i) = handle_rec(handle) else { return Delegated::Refused };
    let Some((ep, t, q)) = lock_rec(i) else { return Delegated::Refused };
    let r = rec(i);
    if tag_state(t) != S_ACCEPTED || r.server.load(Ordering::Relaxed) != holder {
        return Delegated::Refused;
    }
    if tag_gen(t) != handle_gen(handle) {
        return Delegated::Stale;
    }
    let holder_serves = q.serves(holder);
    if !to_alive(to) && !cfg!(feature = "ipc-delegate-dead-canary") {
        if !holder_serves {
            DELEGATED.fetch_sub(1, Ordering::Relaxed);
        }
        let c = complete_locked(i, ep, PEER_DIED, holder, false, NO_DONEE);
        drop(q);
        done(c);
        return Delegated::Gone;
    }
    r.server.store(to, Ordering::Relaxed);
    // Counted while some record's holder is not its endpoint's server.
    match (holder_serves, q.serves(to)) {
        (true, false) => {
            DELEGATED.fetch_add(1, Ordering::Relaxed);
        }
        (false, true) => {
            DELEGATED.fetch_sub(1, Ordering::Relaxed);
        }
        _ => {}
    }
    drop(q);
    Delegated::Moved
}

/// Answer the call `handle` names as the holder of its reply warrant
/// (`holder`): [`reply`] with the holder's identity, and the delegation
/// count kept. Canary `ipc-reply-twice`: an answered call takes a second
/// reply.
pub fn reply_warrant(handle: u64, holder: u32, words: [u64; WORDS]) -> Reply {
    refused_ends_kept(handle, holder, reply_warrant_in(handle, holder, words))
}

fn reply_warrant_in(handle: u64, holder: u32, words: [u64; WORDS]) -> Reply {
    let Some(i) = handle_rec(handle) else { return Reply::Refused };
    let Some((_, t, mut q)) = lock_rec(i) else { return Reply::Refused };
    let r = rec(i);
    if CANARY_REPLY_TWICE.load(Ordering::Relaxed) && tag_state(t) == S_REPLIED && tag_gen(t) == handle_gen(handle) {
        for (d, s) in r.words.iter().zip(words) {
            d.store(s, Ordering::Relaxed);
        }
        return Reply::Woke { caller: r.caller.load(Ordering::Relaxed), rec: i, donee: NO_DONEE };
    }
    let delegated = tag_state(t) == S_ACCEPTED && !q.serves(r.server.load(Ordering::Relaxed));
    let out = reply_locked(&mut q, i, t, handle_gen(handle), holder, false, words, false);
    if delegated && matches!(out, Reply::Woke { .. }) {
        DELEGATED.fetch_sub(1, Ordering::Relaxed);
    }
    out
}

// ── The deadline chain: ceiling and holding ────────────────

/// Per record, beside [`BADGES`]: the absolute deadline (MONO ns) the call is
/// held to, valid only while `gen` is the record tag's generation (a call
/// without a deadline never writes it, and so never reads as one that has
/// one). For a call made from outside a chain it is the deadline asked; for
/// one made by a server working on another call it is the earlier of the
/// deadline asked and the ceiling of that call (`azos_syscall::ipc_deadline`
/// `effective`). Written while the record is free and published by [`call`]'s
/// hold of the queue lock, as the badge is.
struct Ceiling {
    deadline: AtomicU64,
    gen: AtomicU64,
}

static CEILINGS: [Ceiling; RECS] = [const { Ceiling { deadline: AtomicU64::new(0), gen: AtomicU64::new(NO_BADGE_GEN) } }; RECS];

/// Before a v2 call by the task in slot `caller_idx` that carries a deadline:
/// the call is held to `deadline`. [`unstamp_ceiling`] takes it back when the
/// call is refused.
pub fn stamp_ceiling(caller_idx: usize, deadline: u64) {
    if !CHAIN {
        return;
    }
    let (Some(r), Some(c)) = (RECORDS.get(caller_idx), CEILINGS.get(caller_idx)) else { return };
    c.deadline.store(deadline, Ordering::Relaxed);
    c.gen.store(tag_gen(r.tag.load(Ordering::Relaxed)), Ordering::Relaxed);
}

/// A call stamped with [`stamp_ceiling`] was refused: unstamp.
pub fn unstamp_ceiling(caller_idx: usize) {
    if let Some(c) = CEILINGS.get(caller_idx) {
        c.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
    }
}

/// The ceiling of the call `handle` names: `None` for a call that carried no
/// deadline or whose handle is stale.
pub fn ceiling_of(handle: u64) -> Option<u64> {
    let i = handle_rec(handle)?;
    let c = &CEILINGS[i];
    let g = handle_gen(handle);
    // The ceiling's own generation first: a call with no deadline costs one load.
    (c.gen.load(Ordering::Relaxed) == g
        && (cfg!(feature = "ipc-ceiling-stale-canary") || tag_gen(rec(i).tag.load(Ordering::Acquire)) == g))
        .then(|| c.deadline.load(Ordering::Relaxed))
}

/// Kconfig `IPC_DEADLINE_CHAIN`. The host build keeps it on.
#[cfg(target_os = "none")]
const CHAIN: bool = azos_limits::IPC_DEADLINE_CHAIN;
#[cfg(not(target_os = "none"))]
const CHAIN: bool = true;

/// No warrant held.
const NO_HOLD: u64 = 0;

/// Per task slot, one word so every update is one atomic step: the record of the
/// deadline warrant with the earliest ceiling the task holds (high half, plus one),
/// [`OWED`], [`HOLD_GEN`] and how many it holds ([`HOLD_COUNT`]). A take ([`hold`]) keeps
/// the earlier of the stored ceiling and the new one; a release ([`unhold`]) that finds
/// the stored warrant answered names the next earliest from the records, so [`held`]
/// reads one word and checks one record. The count is exact through the descriptor form; a
/// call that ends another way (a withdrawn caller) leaves it high and its record answered:
/// a reader that finds the named record gone checks all of them ([`live_warrants`]). Too
/// high costs a rescan; too low loses a hold.
static HOLDING: [AtomicU64; RECS] = [const { AtomicU64::new(NO_HOLD) }; RECS];

/// Set when a rescan lowered the count: the slot's own `unhold` of a warrant the rescan
/// already left out may still come (one at most: only the slot's task unholds it), so the
/// next `unhold` is absorbed. If none was pending the count stays one high, which is safe.
const OWED: u64 = 1 << 31;

/// At the cap the count sticks (an unhold leaves it); only a rescan, which writes the
/// live count, lowers it, so the count is never below the live warrants.
const HOLD_COUNT: u64 = 0xFF;

/// Advanced by every write but an unhold, which only lowers the word: the word never
/// returns to a value a reader saw (until the generation wraps), so a reader's
/// compare-exchange fails on a record reused meanwhile. `ipc-hold-gen-canary` keeps it.
const HOLD_GEN: u64 = (OWED - 1) & !HOLD_COUNT;

#[inline(always)]
const fn next_gen(w: u64) -> u64 {
    let g = w & HOLD_GEN;
    if cfg!(feature = "ipc-hold-gen-canary") { g } else { (g + HOLD_COUNT + 1) & HOLD_GEN }
}

#[inline(always)]
const fn hold_word(rec: usize, n: u32) -> u64 {
    let n = if n as u64 > HOLD_COUNT { HOLD_COUNT } else { n as u64 };
    ((rec as u64 + 1) << 32) | n
}

#[inline(always)]
const fn hold_parts(w: u64) -> (Option<usize>, u32) {
    (((w >> 32) as usize).checked_sub(1), (w & HOLD_COUNT) as u32)
}

/// `w` naming record `rec` as the earliest warrant, or none; the count and generation stay.
#[inline(always)]
const fn name_rec(w: u64, rec: Option<usize>) -> u64 {
    let low = w & 0xFFFF_FFFF;
    match rec {
        Some(i) => low | ((i as u64 + 1) << 32),
        None => low,
    }
}

/// What [`held`] found. Canaries: `ipc-ceiling-stale-canary` ([`ceiling_of`]
/// does not look at the record's current generation) and
/// `ipc-hold-count-canary` (the hold word names the last accepted warrant, [`held`] trusts it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Held {
    /// The task works under no live deadline warrant.
    None,
    /// It works under live deadline warrants: `handle` is the one with the
    /// earliest ceiling and `ceiling` that earliest one. A server holding several
    /// is held to the soonest of them, so none of its calls can be admitted past a
    /// ceiling it holds.
    Live { handle: u64, ceiling: u64 },
}

/// The handle of record `i`'s call when it is unanswered and `holder` holds its reply warrant.
#[inline(always)]
fn held_in(i: usize, holder: u32) -> Option<u64> {
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    (tag_state(t) == S_ACCEPTED && r.server.load(Ordering::Relaxed) == holder).then(|| make_handle(i, tag_gen(t)))
}

/// The unanswered calls with a ceiling `holder` holds the warrant of: how many,
/// and the one with the earliest ceiling (`(count, handle, ceiling)`). A pass over
/// the records; asked only off the single-warrant path.
#[cold]
fn live_warrants(holder: u32) -> (u8, u64, u64) {
    #[cfg(test)]
    SCANS.with(|n| n.set(n.get() + 1));
    let (mut n, mut handle, mut ceiling) = (0u8, NO_HOLD, u64::MAX);
    for (i, r) in RECORDS.iter().enumerate() {
        let t = r.tag.load(Ordering::Acquire);
        if tag_state(t) == S_ACCEPTED
            && r.server.load(Ordering::Relaxed) == holder
            && CEILINGS[i].gen.load(Ordering::Relaxed) == tag_gen(t)
        {
            n = n.saturating_add(1);
            let c = CEILINGS[i].deadline.load(Ordering::Relaxed);
            if c < ceiling {
                ceiling = c;
                handle = make_handle(i, tag_gen(t));
            }
        }
    }
    (n, handle, ceiling)
}

/// The warrant record `i` names and its ceiling, when `holder` works under it now.
#[inline(always)]
fn live_hold(i: usize, holder: u32) -> Option<(u64, u64)> {
    let handle = held_in(i, holder)?;
    Some((handle, ceiling_of(handle)?))
}

/// Record passes [`live_warrants`] made on this thread: what the host tests count.
#[cfg(test)]
std::thread_local! {
    static SCANS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The record the word `w` names once the call `handle` (record `i`) is held: the earlier
/// ceiling of it and the one stored, which is the earliest of the others while it is live. A
/// stored record that is answered, or is `i` itself taken again (its call may be a reuse of
/// the stored one's record), says nothing about the others: the records decide.
fn earliest_on_take(w: u64, holder: u32, handle: u64, i: usize) -> usize {
    let Some(stored) = hold_parts(w).0 else { return i };
    if cfg!(feature = "ipc-hold-count-canary") {
        return i;
    }
    let Some(ceiling) = ceiling_of(handle) else { return stored };
    match live_hold(stored, holder) {
        Some((_, c)) if stored != i => {
            if c <= ceiling {
                stored
            } else {
                i
            }
        }
        _ => {
            let (n, h, c) = live_warrants(holder);
            match handle_rec(h) {
                Some(r) if n > 0 && c <= ceiling => r,
                _ => i,
            }
        }
    }
}

/// `w`, after a warrant of `holder` was released: when the record it names was the one
/// answered, the next earliest from the records, or none.
fn earliest_on_release(w: u64, holder: u32) -> u64 {
    let Some(stored) = hold_parts(w).0 else { return w };
    if cfg!(feature = "ipc-hold-count-canary") || live_hold(stored, holder).is_some() {
        return w;
    }
    let (n, h, _) = live_warrants(holder);
    #[cfg(test)]
    GAP.run(true);
    name_rec(w, handle_rec(h).filter(|_| n > 0))
}

/// The task in slot `slot` (TID `holder`) accepted the call `handle` with the
/// descriptor form, and it carries a deadline: it works under that warrant
/// from now on. `ipc-hold-recount-canary` recounts from the records instead, which a
/// pending `unhold` of an answered warrant then takes one below the truth.
pub fn hold(slot: usize, holder: u32, handle: u64) {
    if !CHAIN {
        return;
    }
    let (Some(h), Some(i)) = (HOLDING.get(slot), handle_rec(handle)) else { return };
    let _ = h.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| {
        let n = if cfg!(feature = "ipc-hold-recount-canary") { live_warrants(holder).0 as u32 } else { hold_parts(w).1.saturating_add(1) };
        Some(hold_word(earliest_on_take(w, holder, handle, i), n.max(1)) | (w & OWED) | next_gen(w))
    });
}

/// The task in slot `slot` (TID `holder`) answered a deadline call through the descriptor
/// form: one warrant fewer; none left, nothing held. The call is answered before this runs, so
/// a word that still names it names the next earliest warrant afterwards.
pub fn unhold(slot: usize, holder: u32) {
    if let Some(h) = HOLDING.get(slot) {
        let _ = h.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| match hold_parts(w) {
            _ if w & OWED != 0 => Some(earliest_on_release(w & !OWED, holder)),
            (Some(_), n) if n as u64 == HOLD_COUNT => None,
            (Some(i), n) if n > 1 => Some(earliest_on_release(hold_word(i, n - 1) | (w & HOLD_GEN), holder)),
            _ => Some(w & HOLD_GEN),
        });
    }
}

/// The task in slot `slot` is gone or exiting: it holds nothing.
pub fn clear_hold(slot: usize) {
    if let Some(h) = HOLDING.get(slot) {
        h.fetch_and(HOLD_GEN, Ordering::Release);
    }
}

/// The warrant `handle` moved from the task in slot `from` (TID `from_tid`) to the one in
/// slot `to` (TID `to_tid`): `to` works under it now.
pub fn move_hold(from: usize, from_tid: u32, to: usize, to_tid: u32, handle: u64) {
    if ceiling_of(handle).is_none() {
        return;
    }
    unhold(from, from_tid);
    hold(to, to_tid, handle);
}

/// The endpoint and the caller of the unanswered call `handle` names.
pub fn endpoint_and_caller(handle: u64) -> Option<(usize, u32)> {
    let i = handle_rec(handle)?;
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    (tag_state(t) == S_ACCEPTED && tag_gen(t) == handle_gen(handle)).then(|| (tag_ep(t), r.caller.load(Ordering::Relaxed)))
}

/// The warrant the task in slot `slot` (TID `holder`) works under: what a
/// call it makes is held to. One load when it never accepted a deadline call.
#[inline(always)]
pub fn held(slot: usize, holder: u32) -> Held {
    if !CHAIN {
        return Held::None;
    }
    match HOLDING.get(slot) {
        Some(h) if hold_parts(h.load(Ordering::Acquire)).0.is_some() => held_slow(slot, holder),
        _ => Held::None,
    }
}

#[inline(never)]
fn held_slow(slot: usize, holder: u32) -> Held {
    let w = HOLDING[slot].load(Ordering::Acquire);
    let (Some(i), n) = hold_parts(w) else { return Held::None };
    // The word names the earliest warrant: while that record is live there is nothing to
    // scan. A saturated count says calls ended unreleased, so the records are counted anew
    // (the canary trusts the named record whatever the count and does not look further).
    match live_hold(i, holder) {
        Some((handle, ceiling)) if n as u64 != HOLD_COUNT || cfg!(feature = "ipc-hold-count-canary") => {
            return Held::Live { handle, ceiling };
        }
        None if cfg!(feature = "ipc-hold-count-canary") => return Held::None,
        _ => {}
    }
    // The named warrant was answered another way than through `unhold` (a withdrawn
    // caller, the register-form reply): the records say which are live, and the earliest
    // ceiling among them binds.
    settle(slot, w, live_warrants(holder))
}

/// The reader is not the slot's only writer: a word that changed after `seen` was read wins.
/// The count drops to the live warrants, so a count left high costs one rescan, not one per
/// call; lowering it marks [`OWED`] (`ipc-hold-owed-canary` does not).
fn settle(slot: usize, seen: u64, (count, h, c): (u8, u64, u64)) -> Held {
    #[cfg(test)]
    GAP.run(true);
    let lowered = seen & OWED != 0 || hold_parts(seen).1 > count as u32;
    let owed = if lowered && !cfg!(feature = "ipc-hold-owed-canary") { OWED } else { 0 };
    let to = match handle_rec(h) {
        Some(i) if count > 0 => hold_word(i, count as u32),
        _ => NO_HOLD,
    } | owed
        | next_gen(seen);
    if cfg!(feature = "ipc-held-store-canary") {
        HOLDING[slot].store(to, Ordering::Release);
    } else {
        let _ = HOLDING[slot].compare_exchange(seen, to, Ordering::AcqRel, Ordering::Relaxed);
    }
    if count == 0 { Held::None } else { Held::Live { handle: h, ceiling: c } }
}

/// The host tests' interleaving point in [`settle`]: another CPU's step, run once.
#[cfg(test)]
static GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

// ── The v2 message beyond the record's four words ────────────

/// Kconfig `IPC_MSG_INLINE_WORDS`: inline words one v2 message carries.
/// The host build uses the descriptor's ABI ceiling (8).
#[cfg(target_os = "none")]
pub const V2_WORDS: usize = azos_limits::IPC_MSG_INLINE_WORDS as usize;
#[cfg(not(target_os = "none"))]
pub const V2_WORDS: usize = 8;
/// Kconfig `IPC_MSG_MAX_CAPS`: capability entries one v2 message carries.
/// The host build uses the descriptor's ABI ceiling (8).
#[cfg(target_os = "none")]
pub const V2_CAPS: usize = azos_limits::IPC_MSG_MAX_CAPS as usize;
#[cfg(not(target_os = "none"))]
pub const V2_CAPS: usize = 8;

/// A v2 message as it waits in its record: the inline words and the
/// receiver's handles of the capabilities moved with it (the move happened
/// in the sender's trap, before the message was published).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Payload {
    /// Inline words used, `0..=V2_WORDS`.
    pub n_words: u8,
    /// Capability handles used, `0..=V2_CAPS`.
    pub n_caps: u8,
    /// Inline data.
    pub words: [u64; V2_WORDS],
    /// The receiver's handles.
    pub caps: [azos_abi::cap::HandleWord; V2_CAPS],
    /// The caller's deadline (`MsgDesc::deadline`): absolute ns on
    /// `clock_id`, 0 = none. Carried so the server reads it (deadline
    /// inheritance); an answer carries none.
    pub deadline: u64,
    /// The clock `deadline` is on (`ClockId` raw value, 0 = MONO).
    pub clock_id: u32,
    /// The provenance label (`MsgDesc::label`): the sender's own principal
    /// already ORed in by the syscall layer. Travels with the message in
    /// both directions, so the server reads the union in the request and the
    /// caller in the answer (innovation B4).
    pub label: u32,
    /// The kernel's flags of the message (`MSG_LATE` on an answer): set by the
    /// syscall layer, never copied from what a task sent.
    pub flags: u32,
}

impl Payload {
    /// No words, no capabilities, no deadline, no label, no flag.
    pub const EMPTY: Self = Payload {
        n_words: 0, n_caps: 0, words: [0; V2_WORDS], caps: [0; V2_CAPS], deadline: 0, clock_id: 0, label: 0, flags: 0,
    };

    /// What a sent descriptor carries: the words its count names, never one past them, and `got`, the receiver's
    /// handles of the capabilities that moved. `label` has the sender's principal added.
    #[inline(always)]
    pub fn of(d: &azos_abi::ipc_msg::MsgDesc, got: &[azos_abi::cap::CapHandle], label: u32) -> Self {
        let mut p = Payload { n_words: d.n_words, n_caps: got.len() as u8, label, ..Self::EMPTY };
        for (w, s) in p.words.iter_mut().zip(d.words.iter()).take(d.n_words as usize) {
            *w = *s;
        }
        for (c, h) in p.caps.iter_mut().zip(got.iter()) {
            *c = h.to_word();
        }
        p
    }
}

/// Per record, beside it like [`BADGES`]: the v2 request (valid while `gen`
/// is the record's generation) and then the v2 answer (`gen` with
/// [`REPLY_MARK`]). One slot serves both: the request is read on accept,
/// before any answer can be staged. A v1 call never writes it.
struct V2Msg {
    gen: AtomicU64,
    counts: AtomicU32,
    words: [AtomicU64; V2_WORDS],
    caps: [core::sync::atomic::AtomicUsize; V2_CAPS],
    deadline: AtomicU64,
    clock_id: AtomicU32,
    label: AtomicU32,
}

static V2MSGS: [V2Msg; RECS] = [const {
    V2Msg {
        gen: AtomicU64::new(NO_BADGE_GEN),
        counts: AtomicU32::new(0),
        words: [const { AtomicU64::new(0) }; V2_WORDS],
        caps: [const { core::sync::atomic::AtomicUsize::new(0) }; V2_CAPS],
        deadline: AtomicU64::new(0),
        clock_id: AtomicU32::new(0),
        label: AtomicU32::new(0),
    }
}; RECS];

/// Marks a [`V2Msg`] that holds an answer, not a request.
const REPLY_MARK: u64 = 1 << 63;

/// [`V2Msg::counts`] bit: a register-form accept may take this request (it
/// fits the registers: see [`stamp_msg`]).
const FITS_REGS: u32 = 1 << 16;

/// [`V2Msg::counts`] bit: the message is an answer given after its ceiling. It is
/// `MSG_LATE` (bit 29 of the descriptor's flags, `KERNEL_FLAG_SHIFT`) in `Payload::flags`.
const LATE_BIT: u32 = 17;
const KERNEL_FLAG_SHIFT: u32 = 29;

fn put_msg(m: &V2Msg, p: &Payload, gen: u64) {
    let nw = (p.n_words as usize).min(V2_WORDS);
    let nc = (p.n_caps as usize).min(V2_CAPS);
    for (d, s) in m.words.iter().zip(p.words.iter()).take(nw) {
        d.store(*s, Ordering::Relaxed);
    }
    for (d, s) in m.caps.iter().zip(p.caps.iter()).take(nc) {
        d.store(*s, Ordering::Relaxed);
    }
    m.deadline.store(p.deadline, Ordering::Relaxed);
    m.clock_id.store(p.clock_id, Ordering::Relaxed);
    m.label.store(p.label, Ordering::Relaxed);
    // The one kernel flag a message carries (`MSG_LATE`, bit 29) rides in a spare bit
    // of `counts`, so a message costs no word more.
    let late = if cfg!(feature = "ipc-flag-drop-canary") { 0 } else { (p.flags >> KERNEL_FLAG_SHIFT) & 1 };
    m.counts.store(nw as u32 | (nc as u32) << 8 | late << LATE_BIT, Ordering::Relaxed);
    m.gen.store(gen, Ordering::Relaxed);
}

fn get_msg(m: &V2Msg) -> Payload {
    let c = m.counts.load(Ordering::Relaxed);
    let mut p = Payload::EMPTY;
    p.deadline = m.deadline.load(Ordering::Relaxed);
    p.clock_id = m.clock_id.load(Ordering::Relaxed);
    p.label = m.label.load(Ordering::Relaxed);
    p.flags = ((c >> LATE_BIT) & 1) << KERNEL_FLAG_SHIFT;
    p.n_words = ((c & 0xff) as usize).min(V2_WORDS) as u8;
    p.n_caps = (((c >> 8) & 0xff) as usize).min(V2_CAPS) as u8;
    for (d, s) in p.words.iter_mut().zip(m.words.iter()).take(p.n_words as usize) {
        *d = s.load(Ordering::Relaxed);
    }
    for (d, s) in p.caps.iter_mut().zip(m.caps.iter()).take(p.n_caps as usize) {
        *d = s.load(Ordering::Relaxed);
    }
    p
}

/// Before a v2 call by the task in slot `caller_idx`: its message, beside
/// the badge [`stamp_badge`] writes (same rule: written while the record is
/// free, published by [`call`]'s hold of the queue lock). `fits_regs`: the
/// registers of a register-form accept can hold the whole request (at most
/// four words, at most one capability, no deadline, no label of its own), so
/// such an accept takes it instead of refusing it.
pub fn stamp_msg(caller_idx: usize, p: &Payload, fits_regs: bool) {
    let (Some(r), Some(m)) = (RECORDS.get(caller_idx), V2MSGS.get(caller_idx)) else { return };
    put_msg(m, p, tag_gen(r.tag.load(Ordering::Relaxed)));
    if fits_regs {
        m.counts.fetch_or(FITS_REGS, Ordering::Relaxed);
    }
}

/// A v2 call stamped with [`stamp_msg`] was refused: unstamp.
pub fn unstamp_msg(caller_idx: usize) {
    if let Some(m) = V2MSGS.get(caller_idx) {
        m.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
    }
}

/// The most capabilities the caller of each record takes with its reply, from its descriptor. The caller's own
/// thread writes it before it queues the call.
static REPLY_TAKES: [AtomicU8; RECS] = [const { AtomicU8::new(0) }; RECS];

pub fn declare_reply_caps(caller_idx: usize, caps: u8) {
    if let Some(t) = REPLY_TAKES.get(caller_idx) {
        t.store(caps, Ordering::Release);
    }
}

/// What the caller of `handle` declared; 0 for a handle that names no record.
pub fn reply_takes(handle: u64) -> u8 {
    handle_rec(handle).and_then(|i| REPLY_TAKES.get(i)).map_or(0, |t| t.load(Ordering::Acquire))
}

/// The v2 request of the call `handle` names, for the holder of its reply
/// warrant right after it accepted it; `None` for a v1 call, an answered
/// one, or a task that does not hold the warrant.
pub fn accept_msg(handle: u64, holder: u32) -> Option<Payload> {
    let i = handle_rec(handle)?;
    let r = rec(i);
    let t = r.tag.load(Ordering::Acquire);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(handle) || r.server.load(Ordering::Relaxed) != holder {
        return None;
    }
    let m = &V2MSGS[i];
    if m.gen.load(Ordering::Relaxed) != tag_gen(t) {
        return None;
    }
    Some(get_msg(m))
}

/// The caller of the call `handle` names, and whether it is a v2 call, when
/// `holder` holds its reply warrant and it is unanswered; else `None`.
pub fn warrant_peer(handle: u64, holder: u32) -> Option<(u32, bool)> {
    let i = handle_rec(handle)?;
    let (_, t, q) = lock_rec(i)?;
    let r = rec(i);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(handle) || r.server.load(Ordering::Relaxed) != holder {
        return None;
    }
    let v2 = BADGES[i].gen.load(Ordering::Relaxed) == tag_gen(t);
    let caller = r.caller.load(Ordering::Relaxed);
    drop(q);
    Some((caller, v2))
}

/// Stage the v2 answer `p` to the call `handle` names, as the holder of its
/// warrant; the answer itself is published by the [`reply_warrant`] that
/// must follow (its hold of the lock orders these stores before the state a
/// collect reads). `false` when `holder` does not hold an unanswered call.
pub fn stage_reply(handle: u64, holder: u32, p: &Payload) -> bool {
    let Some(i) = handle_rec(handle) else { return false };
    let Some((_, t, q)) = lock_rec(i) else { return false };
    let r = rec(i);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(handle) || r.server.load(Ordering::Relaxed) != holder {
        return false;
    }
    put_msg(&V2MSGS[i], p, tag_gen(t) | REPLY_MARK);
    drop(q);
    true
}

/// After [`collect`] gave the task in slot `caller_idx` the answer to
/// `handle`: the v2 answer staged for it, once; `None` when the answer was
/// a v1 reply (its four words are the whole answer).
pub fn take_reply(caller_idx: usize, handle: u64) -> Option<Payload> {
    let m = V2MSGS.get(caller_idx)?;
    if handle_rec(handle) != Some(caller_idx) || m.gen.load(Ordering::Acquire) != handle_gen(handle) | REPLY_MARK {
        return None;
    }
    let p = get_msg(m);
    m.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
    Some(p)
}

/// The exit sweep's warrant half: complete with `PeerDied` every call
/// whose reply warrant `tid` (exiting) holds on an endpoint it does not
/// serve (the calls on its own endpoints are its endpoints' drain). One
/// load when no warrant was ever delegated; else one pass over the records.
pub fn release_holder(tid: u32, done: impl FnMut(Completed)) -> usize {
    if DELEGATED.load(Ordering::Relaxed) == 0 && JOINED_TOTAL.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    complete_held(tid, false, done)
}

/// Task `tid`, in slot `slot`, replaced its image: complete with `PeerDied`
/// every call the old one had accepted, whoever serves the endpoint. The new
/// image knows none of their handles. One [`fast_call`] deposited and nobody
/// took is among them. The queued calls
/// stay queued: its accept takes them. Returns how many.
pub fn release_image(tid: u32, slot: usize, done: impl FnMut(Completed)) -> usize {
    clear_hold(slot);
    declare_takes(slot, TAKES_ANY);
    let n = if cfg!(feature = "exec-accepted-kept-canary") { 0 } else { complete_held(tid, true, done) };
    // Last: a caller that leaves meanwhile keeps its call's ceiling here.
    retained::end(slot);
    n
}

/// Complete with `PeerDied` the calls `tid` holds the reply warrant of; with
/// `served`, those on the endpoints it serves too. One record per hold of a
/// queue lock, `done` with none held.
fn complete_held(tid: u32, served: bool, mut done: impl FnMut(Completed)) -> usize {
    let mut n = 0;
    for (i, r) in RECORDS.iter().enumerate() {
        let t = r.tag.load(Ordering::Acquire);
        if tag_state(t) != S_ACCEPTED {
            continue;
        }
        let Some((ep, t, q)) = lock_rec(i) else { continue };
        let own = q.serving() == tid;
        if tag_state(t) != S_ACCEPTED || r.server.load(Ordering::Relaxed) != tid || (own && !served) {
            continue;
        }
        if !own && !q.joined(tid) {
            DELEGATED.fetch_sub(1, Ordering::Relaxed);
        }
        let c = complete_locked(i, ep, PEER_DIED, tid, false, NO_DONEE);
        drop(q);
        n += 1;
        done(c);
    }
    n
}


/// `(queued, accepted, replied, done)` over every record (diagnostic).
pub fn census() -> (u32, u32, u32, u32) {
    let mut c = (0u32, 0u32, 0u32, 0u32);
    for r in RECORDS.iter() {
        match tag_state(r.tag.load(Ordering::Relaxed)) {
            S_PENDING => c.0 += 1,
            S_ACCEPTED => c.1 += 1,
            S_REPLIED => c.2 += 1,
            S_DONE => c.3 += 1,
            _ => {}
        }
    }
    c
}

/// Every record in a call: `(record, state 1..=4, caller, server)` into
/// `out`; how many.
pub fn ids(out: &mut [(u8, u8, u32, u32)]) -> usize {
    let mut n = 0;
    for (i, r) in RECORDS.iter().enumerate() {
        let st = tag_state(r.tag.load(Ordering::Relaxed));
        if st == S_FREE {
            continue;
        }
        let Some(o) = out.get_mut(n) else { break };
        *o = (i as u8, st as u8, r.caller.load(Ordering::Relaxed), r.server.load(Ordering::Relaxed));
        n += 1;
    }
    n
}

// ===========================================================================
// Host substitutes — off-board only, never in the kernel binary.
// ===========================================================================

/// The step [`end_call`] runs for a donated call; `None` (the default) does nothing.
#[cfg(not(target_os = "none"))]
pub fn on_retire(step: Option<fn(usize, u32)>) {
    *host::RETIRE.lock().unwrap_or_else(|e| e.into_inner()) = step;
}

#[cfg(not(target_os = "none"))]
mod host {
    pub(super) static RETIRE: std::sync::Mutex<Option<fn(usize, u32)>> = std::sync::Mutex::new(None);

    /// Stands in for `fastcall::retire_edge`.
    pub fn retire_edge(rec: usize, donee: u32) {
        let step = *RETIRE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = step {
            f(rec, donee)
        }
    }

    use core::cell::UnsafeCell;
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicBool, Ordering};

    pub struct SpinLock<T> {
        locked: AtomicBool,
        data: UnsafeCell<T>,
    }
    unsafe impl<T: Send> Sync for SpinLock<T> {}

    impl<T> SpinLock<T> {
        pub const fn new(v: T) -> Self {
            SpinLock { locked: AtomicBool::new(false), data: UnsafeCell::new(v) }
        }
        pub fn lock_irqsave(&self) -> Guard<'_, T> {
            while self.locked.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
            Guard { lock: self }
        }
        pub fn try_lock_irqsave(&self) -> Option<Guard<'_, T>> {
            self.locked.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
            Some(Guard { lock: self })
        }
        pub fn lock_irqs_off(&self) -> Guard<'_, T> {
            self.lock_irqsave()
        }
        #[cfg(test)]
        pub fn is_locked(&self) -> bool {
            self.locked.load(Ordering::Relaxed)
        }
    }

    pub struct Guard<'a, T> {
        lock: &'a SpinLock<T>,
    }
    impl<T> Deref for Guard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            unsafe { &*self.lock.data.get() }
        }
    }
    impl<T> DerefMut for Guard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            unsafe { &mut *self.lock.data.get() }
        }
    }
    impl<T> Drop for Guard<'_, T> {
        fn drop(&mut self) {
            self.lock.locked.store(false, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static SERIAL: Mutex<()> = Mutex::new(());

    const SERVER: u32 = 7;
    const SERVER_IDX: usize = 3;
    const EP: usize = 5;
    const GEN: u32 = 9;
    const REQ: [u64; WORDS] = [0x11, 0x22, 0x33, 0x44];
    const RSP: [u64; WORDS] = [0xAA, 0xBB, 0xCC, 0xDD];

    fn env() -> MutexGuard<'static, ()> {
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        for ep in 0..EPS {
            close(ep);
            let _ = drain(ep, REVOKED, 0, |_| {});
        }
        for (i, r) in RECORDS.iter().enumerate() {
            let t = r.tag.load(Ordering::Relaxed);
            if tag_state(t) != S_FREE {
                free(i, tag_gen(t));
            }
            for w in READY[i].iter() {
                w.store(0, Ordering::Relaxed);
            }
        }
        for d in DEPOSIT.iter() {
            d.handle.store(NO_DEPOSIT, Ordering::Relaxed);
            d.endpoint.store(0, Ordering::Relaxed);
        }
        for h in HOLDING.iter() {
            h.store(NO_HOLD, Ordering::Relaxed);
        }
        retained::reset();
        LEFT.set(None);
        *HOST_SLOTS.lock().unwrap_or_else(|e| e.into_inner()) = vec![(SERVER, SERVER_IDX), (WORKER, WORKER_IDX)];
        GAP.set(None);
        LOST.iter().for_each(|l| l.store(0, Ordering::Relaxed));
        TAKES.iter().for_each(|t| t.store(TAKES_ANY, Ordering::Relaxed));
        for c in CEILINGS.iter() {
            c.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
        }
        CANARY_NO_PEER_DIED.store(false, Ordering::Relaxed);
        CANARY_REPLY_TWICE.store(false, Ordering::Relaxed);
        CANARY_V1_TAKES_V2.store(false, Ordering::Relaxed);
        DELEGATED.store(0, Ordering::Relaxed);
        JOINED_TOTAL.store(0, Ordering::Relaxed);
        for b in BREAK.iter() {
            b.store(false, Ordering::Relaxed);
        }
        WOKEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
        EMPTIED.lock().unwrap_or_else(|e| e.into_inner()).clear();
        open(EP, GEN, SERVER);
        g
    }

    /// The v1 accept, with refusals dropped (a test collects them itself).
    fn accept(server_idx: usize, server: u32) -> Option<Accepted> {
        super::accept::<true>(server_idx, server, |_| {})
    }

    /// The v2 accept: takes every call.
    fn accept_v2(server_idx: usize, server: u32) -> Option<Accepted> {
        super::accept::<false>(server_idx, server, |_| panic!("the v2 accept refuses nothing"))
    }

    fn reply_then_accept(
        handle: u64, replier: u32, privileged: bool, words: [u64; WORDS], server_idx: usize,
    ) -> (Reply, Option<Accepted>) {
        super::reply_then_accept(handle, replier, privileged, words, server_idx, |_| {})
    }

    fn client(i: usize) -> (usize, u32) {
        (4 + i, 1000 + i as u32)
    }

    fn call_from(i: usize) -> Option<u64> {
        let (idx, tid) = client(i);
        call(idx, tid, EP, GEN, SERVER, SERVER_IDX, [i as u64, 0, 0, 0], 0, NO_DONEE)
    }

    const LINK: PortLink = PortLink { port: 0x41, epoch: 2, slot: 3 };

    fn call_linked_from(i: usize) -> Option<(u64, PortLink)> {
        let (idx, tid) = client(i);
        call_linked(idx, tid, EP, GEN, SERVER, SERVER_IDX, [i as u64, 0, 0, 0], 0, NO_DONEE)
    }

    /// A server that waits on a port for its calls hears of the call that
    /// finds its queue empty, and of no call queued behind it: it takes those
    /// with the accept, told by `more_queued`. **Canary** `port-calls-canary`:
    /// no link is handed back, so the first assertion fails.
    #[test]
    fn a_call_on_an_empty_queue_hands_back_its_call_link() {
        let _e = env();
        assert_eq!(set_call_link(EP, GEN, SERVER, LINK, PortLink::NONE), Ok(LinkSet::Stored { ready: false }));
        assert_eq!(call_linked_from(0).map(|(_, l)| l), Some(LINK), "the first call signals the port");
        assert_eq!(call_linked_from(1).map(|(_, l)| l), Some(PortLink::NONE), "the second is coalesced");
        assert!(accept_v2(SERVER_IDX, SERVER).is_some());
        assert!(more_queued(SERVER_IDX), "one call is still queued");
        assert!(accept_v2(SERVER_IDX, SERVER).is_some());
        assert!(!more_queued(SERVER_IDX));
        assert_eq!(call_linked_from(2).map(|(_, l)| l), Some(LINK), "an emptied queue signals again");
    }

    #[test]
    fn only_the_serving_task_links_the_calls_of_a_live_endpoint() {
        let _e = env();
        assert_eq!(set_call_link(EP, GEN, SERVER + 1, LINK, PortLink::NONE), Err(CallLinkError::NotOwner));
        assert_eq!(set_call_link(EP, GEN + 1, SERVER, LINK, PortLink::NONE), Err(CallLinkError::Stale));
        let _ = call_from(0).unwrap();
        assert_eq!(
            set_call_link(EP, GEN, SERVER, LINK, PortLink::NONE),
            Ok(LinkSet::Stored { ready: true }),
            "a call queued before the bind is reported by the binder"
        );
        let other = PortLink { port: 0x99, ..LINK };
        assert_eq!(set_call_link(EP, GEN, SERVER, other, PortLink::NONE), Ok(LinkSet::Busy(LINK)));
        assert_eq!(set_call_link(EP, GEN, SERVER, other, LINK), Ok(LinkSet::Stored { ready: true }));
        clear_call_link(EP, GEN, LINK);
        assert!(accept_v2(SERVER_IDX, SERVER).is_some());
        assert_eq!(call_linked_from(1).map(|(_, l)| l), Some(other), "a clear of another link leaves it");
        set_owner(EP, GEN, SERVER);
        assert!(accept_v2(SERVER_IDX, SERVER).is_some());
        assert_eq!(call_linked_from(2).map(|(_, l)| l), Some(other), "the same owner keeps its link");
        set_owner(EP, GEN, SERVER + 1);
        set_owner(EP, GEN, SERVER);
        assert!(accept_v2(SERVER_IDX, SERVER).is_some());
        assert_eq!(call_linked_from(3).map(|(_, l)| l), Some(PortLink::NONE), "a new server binds again");
    }

    /// A live update's successor binds its calls before the rebind (the old
    /// server's link is replaced, not Busy) and keeps the link through it.
    /// **Canary** `call-link-drop-canary`: the rebind drops the successor's
    /// link (and a same-owner grant drops the owner's: the test above).
    #[test]
    fn a_successor_binds_its_calls_before_the_rebind_and_keeps_them() {
        let _e = env();
        const NEW: u32 = 8;
        const NEW_IDX: usize = 9;
        let theirs = PortLink { port: 0x77, ..LINK };
        assert_eq!(set_call_link(EP, GEN, SERVER, LINK, PortLink::NONE), Ok(LinkSet::Stored { ready: false }));
        begin_handover(EP, GEN, SERVER, NEW).unwrap();
        assert_eq!(set_call_link(EP, GEN, NEW + 1, theirs, PortLink::NONE), Err(CallLinkError::NotOwner));
        let (idx, tid) = client(0);
        let queued = call_linked(idx, tid, EP, GEN, SERVER, SERVER_IDX, [1, 0, 0, 0], 0, NO_DONEE).map(|(_, l)| l);
        assert_eq!(queued, Some(LINK), "a call during the handover still tells the old server's port");
        assert_eq!(set_call_link(EP, GEN, NEW, theirs, PortLink::NONE), Ok(LinkSet::Stored { ready: false }));
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |_, d| Some(d)), Ok(theirs), "the queued call is the successor's to hear");
        assert!(accept_v2(NEW_IDX, NEW).is_some());
        let (idx, tid) = client(1);
        let got = call_linked(idx, tid, EP, GEN, NEW, NEW_IDX, [1, 0, 0, 0], 0, NO_DONEE).map(|(_, l)| l);
        assert_eq!(got, Some(theirs), "and its next call");
    }

    /// An aborted handover leaves the old server's link and drops the
    /// successor's.
    #[test]
    fn an_aborted_handover_keeps_the_old_servers_link() {
        let _e = env();
        const NEW: u32 = 8;
        let theirs = PortLink { port: 0x77, ..LINK };
        let _ = set_call_link(EP, GEN, SERVER, LINK, PortLink::NONE);
        begin_handover(EP, GEN, SERVER, NEW).unwrap();
        let _ = set_call_link(EP, GEN, NEW, theirs, PortLink::NONE);
        abort_handover(EP, GEN, SERVER_IDX).unwrap();
        assert_eq!(call_linked_from(0).map(|(_, l)| l), Some(LINK));
    }

    #[test]
    fn call_accept_reply_collect_round_trip() {
        let _e = env();
        let (idx, tid) = (10, 77);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(wait_state(h, tid), 1);
        let (sh, caller, w, cap, ep) = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!((sh, caller, w, cap, ep), (h, tid, REQ, 0, endpoint_word(EP as u32, GEN)));
        assert_eq!(accept(SERVER_IDX, SERVER), None, "one call, taken once");
        assert_eq!(reply(h, SERVER, false, RSP), Reply::Woke { caller: tid, rec: idx, donee: NO_DONEE });
        assert_eq!(wait_state(h, tid), 2);
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(wait_state(h, tid), 0, "the record is free again");
        assert_eq!(reply(h, SERVER, false, RSP), Reply::Refused, "answered once");
    }

    /// More calls in flight than any fixed table would hold: 150 callers queue on one endpoint and every
    /// one is served, in arrival order.
    /// What a call notice names (`in_service_call`): only a call its server
    /// holds, by its endpoint and handle; not one still queued, not one
    /// answered.
    #[test]
    fn only_an_accepted_unanswered_call_is_in_service() {
        let _e = env();
        let (idx, tid) = (11, 78);
        assert_eq!(in_service_call(idx), None, "no call");
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(in_service_call(idx), None, "queued: no server holds it");
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(in_service_call(idx), Some((EP, h)));
        assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(in_service_call(idx), None, "answered");
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
    }

    #[test]
    fn only_held_console_read_waits() {
        let _e = env();
        let (slot, caller) = (11, 78);
        for (op, timeout, external) in [
            (azos_abi::ushell::TERMINAL_READ_EVENT, u32::MAX as u64, true),
            (azos_abi::ushell::TERMINAL_READ_EVENT, 50, false),
            (0, u32::MAX as u64, false),
        ] {
            let mut msg = Payload::EMPTY;
            msg.n_words = 2;
            msg.words[..2].copy_from_slice(&[op, timeout]);
            stamp_msg(slot, &msg, false);
            let h = call(slot, caller, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
            assert!(!waiting_for_input(slot, caller, SERVER));
            accept_v2(SERVER_IDX, SERVER).unwrap();
            assert_eq!(waiting_for_input(slot, caller, SERVER), external);
            assert!(!waiting_for_input(slot, caller + 1, SERVER));
            assert!(!waiting_for_input(slot, caller, SERVER + 1));
            assert!(!waiting_for_input(slot, caller, 0));
            reply(h, SERVER, false, RSP);
            assert!(!waiting_for_input(slot, caller, SERVER));
            collect(h, caller);
        }
    }

    #[test]
    fn more_than_64_concurrent_calls_all_succeed() {
        let _e = env();
        const N: usize = 150;
        assert!(N > 64 && 4 + N <= RECS);
        let hs: Vec<u64> = (0..N).map(|i| call_from(i).expect("queued")).collect();
        assert_eq!(census().0, N as u32);
        for (i, &h) in hs.iter().enumerate() {
            let (sh, caller, w, ..) = accept(SERVER_IDX, SERVER).expect("served");
            assert_eq!((sh, caller, w[0]), (h, client(i).1, i as u64), "FIFO");
        }
        assert_eq!(accept(SERVER_IDX, SERVER), None);
        for (i, &h) in hs.iter().enumerate() {
            assert!(matches!(reply(h, SERVER, false, [i as u64 + 1, 0, 0, 0]), Reply::Woke { .. }));
        }
        for (i, &h) in hs.iter().enumerate() {
            assert_eq!(collect(h, client(i).1), Collected::Reply([i as u64 + 1, 0, 0, 0], NO_DONEE));
        }
        assert_eq!(census(), (0, 0, 0, 0));
    }

    #[test]
    fn server_death_completes_queued_and_accepted_calls_with_peer_died() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let h1 = call_from(1).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap(); // h0 in service
        set_owner(EP, GEN, UNCLAIMED);
        let mut seen = Vec::new();
        assert_eq!(drain(EP, PEER_DIED, SERVER, |c| seen.push(c)), 2);
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().any(|c| c.handle == h0) && seen.iter().any(|c| c.handle == h1));
        assert_eq!(wait_state(h0, client(0).1), 2);
        assert_eq!(collect(h0, client(0).1), Collected::Done(PEER_DIED, NO_DONEE));
        assert_eq!(collect(h1, client(1).1), Collected::Done(PEER_DIED, NO_DONEE));
        assert_eq!(reply(h0, SERVER, false, RSP), Reply::Refused, "a completed call takes no reply");
    }

    /// Canary `ipc-no-peer-died`: the in-service call is left in service, so
    /// its caller would wait forever.
    #[test]
    fn canary_leaves_the_accepted_call_uncompleted() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        canary_no_peer_died();
        set_owner(EP, GEN, UNCLAIMED);
        assert_eq!(drain(EP, PEER_DIED, SERVER, |_| {}), 0);
        assert_eq!(wait_state(h0, client(0).1), 1, "still waiting: nobody completes it");
    }

    #[test]
    fn endpoint_destroyed_completes_with_revoked_and_returns_a_stranded_cap() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0x5_0001, SERVER).unwrap();
        close(EP);
        let mut seen = Vec::new();
        drain(EP, REVOKED, SERVER, |c| seen.push(c));
        let want = Completed {
            caller: tid, handle: h, donee: SERVER, server: SERVER, moved_cap: 0x5_0001, n_v2_caps: 0, v2_caps: [0; V2_CAPS],
        };
        assert_eq!(seen, vec![want]);
        assert_eq!(collect(h, tid), Collected::Done(REVOKED, NO_DONEE));
        assert_eq!(call_from(1), None, "a closed endpoint queues nothing");
    }

    #[test]
    fn a_call_to_a_changed_endpoint_is_refused() {
        let _e = env();
        let (idx, tid) = client(0);
        assert_eq!(call(idx, tid, EP, GEN + 1, SERVER, SERVER_IDX, REQ, 0, NO_DONEE), None, "stale generation");
        assert_eq!(call(idx, tid, EP, GEN, SERVER + 1, SERVER_IDX, REQ, 0, NO_DONEE), None, "another server");
        assert_eq!(census(), (0, 0, 0, 0));
    }

    #[test]
    fn only_the_accepting_server_replies_and_a_stale_handle_is_stale() {
        let _e = env();
        let h = call_from(0).unwrap();
        assert_eq!(reply(h, SERVER, false, RSP), Reply::Refused, "not accepted yet");
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(reply(h, SERVER + 1, false, RSP), Reply::Refused, "impostor");
        let old = make_handle(handle_rec(h).unwrap(), handle_gen(h).wrapping_sub(1) & GEN_MASK);
        assert_eq!(reply(old, SERVER, false, RSP), Reply::Stale);
        assert!(matches!(reply(h, SERVER + 1, true, RSP), Reply::Woke { .. }), "privileged skips ownership");
    }

    #[test]
    fn abandon_withdraws_a_queued_call_and_frees_the_record() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        assert_eq!(abandon(h, tid), Abandoned { donee: SERVER, was_queued: true });
        assert_eq!(accept(SERVER_IDX, SERVER), None, "nothing left to serve");
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).expect("the record is free");
        assert_ne!(h2, h);
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(abandon(h2, tid), Abandoned { donee: NO_DONEE, was_queued: false });
        assert_eq!(reply(h2, SERVER, false, RSP), Reply::Refused, "the call is over");
        // The seat re-let to the same server's next call: the old handle is
        // `Stale` there, never delivered into the new call.
        let h3 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(reply(h2, SERVER, false, RSP), Reply::Stale);
        assert!(matches!(reply(h3, SERVER, false, RSP), Reply::Woke { .. }));
    }

    #[test]
    fn a_late_reply_is_dropped() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(abandon_unanswered(h, tid), Settled::Abandoned(Abandoned { donee: SERVER, was_queued: false }));
        assert_eq!(reply(h, SERVER, false, RSP), Reply::Refused, "a late reply to the withdrawn call is dropped");
        assert_eq!(reply(h, SERVER, false, RSP), Reply::Refused, "and again, the same");
        assert_eq!(collect(h, tid), Collected::Nothing, "nothing of it reaches the caller");
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).expect("the caller's next call has its record");
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(reply(h, SERVER, false, RSP), Reply::Stale, "the old handle never answers the new call");
        assert_eq!(collect(h2, tid), Collected::Nothing);
        assert!(matches!(reply(h2, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h2, tid), Collected::Reply(RSP, NO_DONEE));
    }

    #[test]
    fn a_timeout_withdraws_queued_call() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        assert_eq!(abandon_unanswered(h, tid), Settled::Abandoned(Abandoned { donee: SERVER, was_queued: true }));
        assert_eq!(accept(SERVER_IDX, SERVER), None, "nothing left to serve");
    }

    #[test]
    fn last_wake_collects_racing_reply() {
        let _e = env();
        let (idx, tid) = client(0);
        for expired in [false, true] {
            let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
            accept(SERVER_IDX, SERVER).unwrap();
            let result = wait_for_reply(h, tid, 1, |turn| assert_eq!(turn, 0), || {
                assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
                expired
            }, |_, _| panic!("answered call canceled"));
            assert_eq!(result, Ok(Collected::Reply(RSP, NO_DONEE)));
            assert_eq!(collect(h, tid), Collected::Nothing);
        }
    }

    #[test]
    fn a_first_answer_beats_timeout() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(abandon_unanswered(h, tid), Settled::Answered, "the reply won the race");
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE), "delivered once");
        assert_eq!(collect(h, tid), Collected::Nothing, "and not twice");
        // A call the endpoint completed (its server died) is an answer too.
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        set_owner(EP, GEN, UNCLAIMED);
        assert_eq!(drain(EP, PEER_DIED, SERVER, |_| {}), 1);
        assert_eq!(abandon_unanswered(h, tid), Settled::Answered);
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
    }

    #[test]
    fn abandoning_a_queued_call_in_the_middle_keeps_the_queue_whole() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let h1 = call_from(1).unwrap();
        let h2 = call_from(2).unwrap();
        let h3 = call_from(3).unwrap();
        assert!(abandon(h1, client(1).1).was_queued);
        assert!(abandon(h3, client(3).1).was_queued, "the tail");
        let h4 = call_from(4).unwrap();
        let got: Vec<u64> = core::iter::from_fn(|| accept(SERVER_IDX, SERVER).map(|a| a.0)).collect();
        assert_eq!(got, vec![h0, h2, h4]);
    }

    #[test]
    fn reply_then_accept_takes_the_next_call_in_one_hold() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let h1 = call_from(1).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        let (r, next) = reply_then_accept(h0, SERVER, false, RSP, SERVER_IDX);
        assert!(matches!(r, Reply::Woke { .. }));
        assert_eq!(next.map(|a| a.0), Some(h1));
        let (r, next) = reply_then_accept(h1, SERVER, false, RSP, SERVER_IDX);
        assert!(matches!(r, Reply::Woke { .. }));
        assert_eq!(next, None);
    }

    #[test]
    fn with_no_next_call_the_donation_goes_back_to_the_client() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        let (r, next) = reply_then_accept(h, SERVER, false, RSP, SERVER_IDX);
        assert_eq!((r, next), (Reply::Woke { caller: tid, rec: idx, donee: NO_DONEE }, None));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, SERVER), "the client returns it");
    }

    #[test]
    fn exit_of_a_queued_caller_strands_its_cap_for_revocation() {
        let _e = env();
        let (idx, tid) = client(0);
        let _h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0x7_0002, SERVER).unwrap();
        let c = release_caller(idx, tid).unwrap();
        assert_eq!((c.server, c.moved_cap, c.donee), (SERVER, 0x7_0002, SERVER));
        assert_eq!(accept(SERVER_IDX, SERVER), None);
        assert_eq!(release_caller(idx, tid), None, "once");
    }

    #[test]
    fn ready_mask_serves_two_endpoints() {
        let _e = env();
        open(EP + 1, GEN, SERVER);
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP + 1, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let h2 = call_from(1).unwrap();
        assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h2), "lowest endpoint first");
        assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h));
        assert_eq!(accept(SERVER_IDX, SERVER), None);
        assert_eq!(READY[SERVER_IDX][0].load(Ordering::Relaxed), 0, "bits cleared when empty");
    }

    /// **A call is handed to the thread the endpoint is stamped with, and to no
    /// other thread of that process.** A thread a server creates is a task of its
    /// own (a slot and a TID of its own): the topology's `READ` grant stamped the
    /// endpoint with the TID the program started as, the call queues on that
    /// task's ready mask, and an accept by the sibling finds nothing, for as long
    /// as the call waits. `INPUTD.ELF` accepted on the thread it created, and
    /// every `input status` waited for ever. A server serves on the thread it
    /// started as and gives the other work (a poller, a worker that answers by
    /// `SYS_IPC_REPLY_DELEGATE`) to the threads it creates.
    ///
    /// **Canary.** Make `accept` read the ready mask of slot `server_idx | 1`
    /// and `take_locked` stop comparing `q.owner` with `server`: the sibling
    /// (slot 2, TID 8) takes the call and the first assertion is red.
    #[test]
    fn a_thread_the_server_created_takes_no_call_of_the_stamped_endpoint() {
        let _e = env();
        const SIBLING_IDX: usize = SERVER_IDX - 1;
        const SIBLING: u32 = SERVER + 1;
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(accept_v2(SIBLING_IDX, SIBLING), None, "the thread the server created is not the one the endpoint is stamped with");
        assert_eq!(wait_state(h, tid), 1, "the caller still waits: nothing took the call");
        assert_eq!(accept_v2(SERVER_IDX, SERVER).map(|a| a.0), Some(h), "the stamped thread takes it, nothing lost");
    }

    #[test]
    fn handles_reject_bit_63_and_out_of_range_records() {
        assert_eq!(handle_rec(1u64 << 63), None);
        if RECS < (1usize << REC_BITS) {
            assert_eq!(handle_rec(RECS as u64), None);
        }
        assert_eq!(handle_rec(make_handle(3, 5)), Some(3));
        assert_eq!(handle_gen(make_handle(3, 5)), 5);
    }

    // ── Reply warrant and badge ────────────────────────────────

    const WORKER: u32 = 31;

    #[test]
    fn a_reply_warrant_moved_to_a_worker_answers_once() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(delegate(h, WORKER, WORKER, |_| true, |_| {}), Delegated::Refused, "only the holder moves it");
        assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        assert_eq!(reply_warrant(h, SERVER, RSP), Reply::Refused, "the server gave it away");
        assert_eq!(reply_warrant(h, WORKER, RSP), Reply::Woke { caller: tid, rec: idx, donee: SERVER },
            "the worker answers; the donation lent to the server is owed back");
        assert_eq!(DELEGATED.load(Ordering::Relaxed), 0);
        assert_eq!(reply_warrant(h, WORKER, [9; WORDS]), Reply::Refused, "a second reply is refused");
        assert_eq!(reply(h, WORKER, false, [9; WORDS]), Reply::Refused, "and on the v1 path too");
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE), "the first answer, intact");
    }

    /// **Once a warrant is delegated, the old holder neither answers it nor
    /// delegates it again; only the new holder does.**
    ///
    /// **Canary.** Make `delegate` skip `r.server.store(to, ..)`: the
    /// server still holds the warrant, so its reply wakes the caller and the
    /// "refused" assertions are red.
    #[test]
    fn a_delegated_warrant_is_gone_from_the_old_holder() {
        let _e = env();
        const OTHER: u32 = 32;
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        assert_eq!(delegate(h, SERVER, OTHER, |_| true, |_| {}), Delegated::Refused, "a second delegate by the old holder");
        assert_eq!(reply_warrant(h, SERVER, [7; WORDS]), Reply::Refused, "the old holder cannot answer");
        assert_eq!(wait_state(h, tid), 1, "the caller still waits: nobody answered");
        assert_eq!(delegate(h, WORKER, OTHER, |_| true, |_| {}), Delegated::Moved, "the new holder may pass it on");
        assert_eq!(reply_warrant(h, WORKER, RSP), Reply::Refused, "and then it no longer answers");
        assert!(matches!(reply_warrant(h, OTHER, RSP), Reply::Woke { .. }));
        assert_eq!(delegate(h, OTHER, WORKER, |_| true, |_| {}), Delegated::Refused, "an answered call takes no delegate");
        assert_eq!(DELEGATED.load(Ordering::Relaxed), 0);
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
    }

    // ── The deadline chain: ceiling and holding ───────────────

    const D1: u64 = 5_000_000;
    const D2: u64 = 7_000_000;
    const WORKER_IDX: usize = 12;

    /// A deadline call by client `i`: stamped with `ceiling`, queued, accepted
    /// with the descriptor form and held, as `ipc_v2` does. Its handle.
    fn deadline_call(i: usize, ceiling: u64) -> u64 {
        let (idx, tid) = client(i);
        stamp_ceiling(idx, ceiling);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        let a = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(a.0, h);
        hold(SERVER_IDX, SERVER, h);
        h
    }

    #[test]
    fn ceiling_call_needs_descriptor_accept() {
        let _e = env();
        let (idx, tid) = client(0);
        stamp_ceiling(idx, D1);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(accept(SERVER_IDX, SERVER), None);
        assert_eq!(collect(h, tid), Collected::Done(V1_ACCEPT, NO_DONEE));

        let h = deadline_call(0, D2);
        assert_eq!(warrant_peer(h, SERVER), Some((tid, false)));
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: h, ceiling: D2 });
    }

    /// **The ceiling belongs to its call**: readable by the handle while the
    /// call is open, gone when the record moves to the next call, and never
    /// there for a call that carried no deadline.
    ///
    /// **Canary.** Make `ceiling_of` skip the generation test: the second and
    /// the third assertion go red.
    #[test]
    fn a_ceiling_is_the_ceiling_of_its_call_only() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = deadline_call(0, D1);
        assert_eq!(ceiling_of(h), Some(D1));
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(ceiling_of(h), None, "the record was freed: the handle is stale");
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(ceiling_of(h2), None, "a call with no deadline has no ceiling, not the last one's");
        // A refused call is unstamped.
        stamp_ceiling(idx, D2);
        unstamp_ceiling(idx);
        assert!(matches!(reply_warrant(h2, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h2, tid), Collected::Reply(RSP, NO_DONEE));
        let h3 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        assert_eq!(ceiling_of(h3), None);
    }

    /// **A server works under the deadline warrant it accepted, while it
    /// is unanswered**; after its answer the warrant is not held, though
    /// nothing cleared the slot.
    ///
    /// **Canary.** Make `held_in` ignore the record's state: `held`
    /// still reports the answered call.
    #[test]
    fn a_server_works_under_its_unanswered_deadline_warrant() {
        let _e = env();
        assert_eq!(held(SERVER_IDX, SERVER), Held::None, "nothing accepted yet");
        let h = deadline_call(0, D1);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: h, ceiling: D1 });
        assert_eq!(held(SERVER_IDX, SERVER + 1), Held::None, "another task does not hold it");
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(held(SERVER_IDX, SERVER), Held::None, "answered: the slot is stale by itself");
    }

    /// **Two live deadline warrants bind the server to the earliest ceiling**, whichever
    /// order they are answered in: accept A (7 ms) then B (5 ms) and the soonest is B's;
    /// answer B (the last accepted, out of order) and A's remaining work is still held to
    /// A's ceiling, not freed; answer A as well and nothing is held. A server is never
    /// admitted past a ceiling it holds.
    ///
    /// **Canary** `ipc-hold-count-canary`: the word names the last accepted warrant and a
    /// release does not name the next earliest, so the answered-first assertion goes red.
    #[test]
    fn two_live_deadline_warrants_bind_the_server_to_the_earliest_ceiling() {
        let _e = env();
        let a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: b, ceiling: D1 }, "the soonest of the two");
        assert!(matches!(reply_warrant(b, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 }, "B answered first: A still binds");
        assert!(matches!(reply_warrant(a, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        assert_eq!(held(SERVER_IDX, SERVER), Held::None);
        assert_eq!(hold_parts(HOLDING[SERVER_IDX].load(Ordering::Relaxed)), (None, 0), "the slot is cleared at zero");
    }

    /// The last warrant's record, answered and reused by a call with no deadline the server
    /// also accepted, is not a hold: the earlier live warrant still binds.
    #[test]
    fn reused_record_keeps_earlier_ceiling() {
        let _e = env();
        let a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        let (idx, tid) = client(1);
        assert!(matches!(reply_warrant(b, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        assert_eq!(collect(b, tid), Collected::Reply(RSP, NO_DONEE));
        let c = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, SERVER).unwrap();
        assert_eq!(accept_v2(SERVER_IDX, SERVER).unwrap().0, c);
        assert_eq!(handle_rec(c), handle_rec(b), "the call reuses the answered warrant's record");
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 }, "the reused record hid a live ceiling");
    }

    /// **A warrant delegated away leaves the other one held**: A and B accepted, B
    /// delegated to a worker; the server still works under A, the worker under B.
    #[test]
    fn a_delegated_warrant_leaves_the_servers_other_warrant_held() {
        let _e = env();
        let a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        assert_eq!(delegate(b, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        move_hold(SERVER_IDX, SERVER, WORKER_IDX, WORKER, b);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 });
        assert_eq!(held(WORKER_IDX, WORKER), Held::Live { handle: b, ceiling: D1 });
    }

    /// Another task (the io_ring poller) rescans the server's slot while the server accepts:
    /// its scan, older than the hold, must not erase it. `ipc-held-store-canary` stores it over.
    #[test]
    fn held_survives_a_stale_rescan() {
        let _e = env();
        let a = deadline_call(0, D1);
        assert!(matches!(reply_warrant(a, SERVER, RSP), Reply::Woke { .. }));
        let seen = HOLDING[SERVER_IDX].load(Ordering::Acquire);
        let scan = live_warrants(SERVER);
        assert_eq!(scan.0, 0, "the scan saw no live warrant");
        let b = deadline_call(1, D2);
        assert_eq!(settle(SERVER_IDX, seen, scan), Held::None, "the late reader answers what it scanned");
        assert_eq!(hold_parts(HOLDING[SERVER_IDX].load(Ordering::Relaxed)).0, handle_rec(b), "the stale scan erased the hold");
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: b, ceiling: D2 });
    }

    static RACED: AtomicU64 = AtomicU64::new(0);

    fn accept_third() {
        RACED.store(deadline_call(2, D1), Ordering::Relaxed);
    }

    /// A hold between a rescan's read and its write must keep the count it raised: one too low
    /// lets a later `unhold` clear the slot while a warrant is live.
    #[test]
    fn rescan_keeps_a_raced_count() {
        let _e = env();
        let x = deadline_call(0, D1);
        let a = deadline_call(1, D2);
        assert!(matches!(reply_warrant(x, SERVER, RSP), Reply::Woke { .. }));
        GAP.set(Some(accept_third));
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 });
        let b = RACED.load(Ordering::Relaxed);
        assert!(hold_parts(HOLDING[SERVER_IDX].load(Ordering::Relaxed)).1 >= 2, "the rescan lowered the count under a live warrant");
        assert!(matches!(reply_warrant(b, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 }, "the slot was cleared while a was live");
    }

    fn reuse_first() {
        unhold(SERVER_IDX, SERVER);
        assert_eq!(collect(RACED.load(Ordering::Relaxed), client(0).1), Collected::Reply(RSP, NO_DONEE));
        RACED.store(deadline_call(0, D2), Ordering::Relaxed);
    }

    /// Between a rescan's read and its write the answered warrant is unheld and its record
    /// taken by the next call and held: the word's bits come back the same, the generation
    /// does not. `ipc-hold-gen-canary` goes red.
    #[test]
    fn reused_record_survives_a_rescan() {
        let _e = env();
        let a = deadline_call(0, D1);
        assert!(matches!(reply_warrant(a, SERVER, RSP), Reply::Woke { .. }));
        RACED.store(a, Ordering::Relaxed);
        GAP.set(Some(reuse_first));
        assert_eq!(held(SERVER_IDX, SERVER), Held::None, "the reader answers what it scanned");
        let c = RACED.load(Ordering::Relaxed);
        assert_eq!(handle_rec(c), handle_rec(a), "the call reuses the answered record");
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: c, ceiling: D2 }, "the rescan erased the reused hold");
    }

    #[test]
    fn hold_count_sticks_at_cap() {
        let _e = env();
        let a = deadline_call(0, D1);
        for _ in 0..HOLD_COUNT {
            hold(SERVER_IDX, SERVER, a);
        }
        unhold(SERVER_IDX, SERVER);
        assert_eq!(hold_parts(HOLDING[SERVER_IDX].load(Ordering::Relaxed)).1 as u64, HOLD_COUNT, "an unhold lowered a saturated count");
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D1 });
        assert_eq!(hold_parts(HOLDING[SERVER_IDX].load(Ordering::Relaxed)).1, 1, "the rescan writes the live count");
    }

    /// The server moves a warrant into the worker's slot after the worker answered its own and
    /// before that answer's `unhold`: a recount at the hold would drop the answered one twice.
    /// `ipc-hold-recount-canary` goes red.
    #[test]
    fn moved_hold_outlives_late_unhold() {
        let _e = env();
        let first = deadline_call(0, D2);
        assert_eq!(delegate(first, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        move_hold(SERVER_IDX, SERVER, WORKER_IDX, WORKER, first);
        let second = deadline_call(1, D1);
        assert!(matches!(reply_warrant(first, WORKER, RSP), Reply::Woke { .. }));
        assert_eq!(delegate(second, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        move_hold(SERVER_IDX, SERVER, WORKER_IDX, WORKER, second);
        unhold(WORKER_IDX, WORKER);
        assert_eq!(held(WORKER_IDX, WORKER), Held::Live { handle: second, ceiling: D1 }, "the moved warrant was dropped");
        assert_eq!(held(SERVER_IDX, SERVER), Held::None);
    }

    /// A rescan between a reply and its `unhold` (the tick reading `call_key_of`) must not take
    /// the count below the warrants still live: the `unhold` would then clear a live hold.
    /// `ipc-hold-owed-canary` goes red.
    #[test]
    fn rescan_before_unhold_keeps_hold() {
        let _e = env();
        let a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        assert!(matches!(reply_warrant(b, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 });
        unhold(SERVER_IDX, SERVER);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 }, "the late unhold cleared a live hold");
    }

    /// A count left high (a register-form reply, no `unhold`) costs the reader nothing: the
    /// word names the live warrant taken after it, and no record is scanned.
    #[test]
    fn leaked_count_needs_no_scan() {
        let _e = env();
        let a = deadline_call(0, D1);
        assert!(matches!(reply_warrant(a, SERVER, RSP), Reply::Woke { .. }));
        let b = deadline_call(1, D2);
        let before = scans();
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: b, ceiling: D2 });
        assert_eq!(scans(), before, "the leaked count made the read scan");
    }

    /// **The count is a hint, not the truth**: a call that ended without a
    /// descriptor reply (the register-form reply, a withdrawn caller) leaves it
    /// high, and the records decide.
    #[test]
    fn a_count_left_high_is_checked_against_the_records() {
        let _e = env();
        let a = deadline_call(0, D1);
        // Answered through the register form: no `unhold`.
        assert!(matches!(reply_warrant(a, SERVER, RSP), Reply::Woke { .. }));
        let b = deadline_call(1, D2);
        assert_eq!(hold_parts(HOLDING[SERVER_IDX].load(Ordering::Relaxed)).1, 2, "the hold counts; the records decide");
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: b, ceiling: D2 });
    }

    /// **A blocked caller is named after the endpoint's stamped owner**, queued or in service,
    /// and after nothing once its call is answered or the owner is not a task.
    #[test]
    fn blocked_call_names_its_owner() {
        let _e = env();
        let (idx, tid) = client(0);
        assert_eq!(call_owner(idx), None, "no call outstanding");
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(call_owner(idx), Some(SERVER), "queued: the stamped owner never accepted");
        assert_eq!(accept(SERVER_IDX, SERVER).unwrap().0, h);
        assert_eq!(call_owner(idx), Some(SERVER), "in service: the task that accepted");
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(call_owner(idx), None, "answered: the caller waits on no one");
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(call_owner(idx), None);
    }

    fn scans() -> usize {
        SCANS.with(|n| n.get())
    }

    /// **Several live warrants cost the reader one word and one record**: the takes keep the
    /// earliest ceiling in the word, so no read (the server's own call, or the tick's
    /// `call_key_of`) passes over the records.
    ///
    /// **Canary** `ipc-hold-count-canary`: the last accepted warrant is named, not the earliest.
    #[test]
    fn three_warrants_need_no_scan() {
        let _e = env();
        let start = scans();
        let _a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        let _c = deadline_call(2, D2 + D1);
        for _ in 0..3 {
            assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: b, ceiling: D1 });
        }
        assert_eq!(scans(), start, "a take or a read scanned the records");
    }

    /// **Answering the earliest warrant names the next earliest at once**, so the next read
    /// is again one word and one record, whichever order the others are answered in.
    #[test]
    fn release_names_the_next_earliest() {
        let _e = env();
        let a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        let c = deadline_call(2, D2 + D1);
        assert!(matches!(reply_warrant(b, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        let after = scans();
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: a, ceiling: D2 });
        assert_eq!(scans(), after, "the release left the read to find the next earliest");
        assert!(matches!(reply_warrant(a, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        let after = scans();
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: c, ceiling: D2 + D1 });
        assert_eq!(scans(), after, "the release left the read to find the next earliest");
        assert!(matches!(reply_warrant(c, SERVER, RSP), Reply::Woke { .. }));
        unhold(SERVER_IDX, SERVER);
        assert_eq!(held(SERVER_IDX, SERVER), Held::None);
    }

    fn take_earliest() {
        RACED.store(deadline_call(2, D1 / 2), Ordering::Relaxed);
    }

    fn raced_take_once() {
        let _e = env();
        let p = deadline_call(0, D2 + D1);
        let q = deadline_call(1, D2);
        assert!(matches!(reply_warrant(q, SERVER, RSP), Reply::Woke { .. }));
        GAP.set(Some(take_earliest));
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: p, ceiling: D2 + D1 }, "the reader answers what it scanned");
        let r = RACED.load(Ordering::Relaxed);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: r, ceiling: D1 / 2 }, "the late rescan lost an earlier take");
    }

    /// A take that lands between a reader's scan and its write (the tick reads the word with
    /// the interrupts off, the server takes on another CPU) keeps the earliest ceiling.
    /// `ipc-held-store-canary` goes red.
    #[test]
    fn raced_take_keeps_the_earliest() {
        for _ in 0..40 {
            raced_take_once();
        }
    }

    fn take_during_release() {
        RACED.store(deadline_call(3, D1 / 2), Ordering::Relaxed);
    }

    /// A take that lands while a release looks for the next earliest is not written over: the
    /// release runs again on the word the take wrote.
    #[test]
    fn release_keeps_a_raced_take() {
        let _e = env();
        let _a = deadline_call(0, D2);
        let b = deadline_call(1, D1);
        let _c = deadline_call(2, D2 + D1);
        assert!(matches!(reply_warrant(b, SERVER, RSP), Reply::Woke { .. }));
        GAP.set(Some(take_during_release));
        unhold(SERVER_IDX, SERVER);
        let r = RACED.load(Ordering::Relaxed);
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: r, ceiling: D1 / 2 }, "the release wrote over the take");
    }

    /// **A warrant delegated to a worker is held by the worker**, not by the
    /// server that gave it away.
    ///
    /// **Canary.** Skip the `hold` in `move_hold`: the worker works under
    /// nothing.
    #[test]
    fn a_delegated_deadline_warrant_is_held_by_the_worker() {
        let _e = env();
        let h = deadline_call(0, D1);
        assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        move_hold(SERVER_IDX, SERVER, WORKER_IDX, WORKER, h);
        assert_eq!(held(WORKER_IDX, WORKER), Held::Live { handle: h, ceiling: D1 });
        assert_eq!(held(SERVER_IDX, SERVER), Held::None, "the server no longer holds the warrant");
        assert!(matches!(reply_warrant(h, WORKER, RSP), Reply::Woke { .. }));
        assert_eq!(held(WORKER_IDX, WORKER), Held::None);
    }

    /// **A holder that dies releases the warrant**: its caller is completed
    /// `PeerDied` and no live warrant is left for a task that reuses the slot.
    #[test]
    fn a_dead_holders_warrant_is_not_live() {
        let _e = env();
        let (_, tid) = client(0);
        let h = deadline_call(0, D1);
        assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        move_hold(SERVER_IDX, SERVER, WORKER_IDX, WORKER, h);
        assert_eq!(release_holder(WORKER, |_| {}), 1);
        assert_eq!(held(WORKER_IDX, WORKER), Held::None);
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
    }

    #[test]
    fn canary_reply_twice_delivers_a_second_reply() {
        let _e = env();
        CANARY_REPLY_TWICE.store(true, Ordering::Relaxed);
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert!(matches!(reply_warrant(h, SERVER, [9; WORDS]), Reply::Woke { .. }), "the canary bites");
        assert_eq!(collect(h, tid), Collected::Reply([9; WORDS], NO_DONEE), "the answer was overwritten");
    }

    #[test]
    fn a_dead_warrant_holder_completes_the_call_peer_died() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        assert_eq!(release_holder(SERVER, |_| {}), 0, "the server holds nothing now");
        let mut got = Vec::new();
        assert_eq!(release_holder(WORKER, |c| got.push(c.handle)), 1);
        assert_eq!(got, vec![h]);
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
        assert_eq!(release_holder(WORKER, |_| {}), 0, "one load once nothing is delegated");
    }

    /// A delegate to a thread that exited since the syscall looked completes
    /// the call `PeerDied` and wakes its caller; the dead thread's exit sweep
    /// has run and would not find the record.
    ///
    /// **Canary** `ipc-delegate-dead-canary`: the liveness is not asked, the
    /// warrant moves to the dead thread and the caller waits.
    #[test]
    fn a_delegate_to_a_thread_that_is_gone_completes_the_call_peer_died() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        let mut done = Vec::new();
        assert_eq!(delegate(h, SERVER, WORKER, |_| false, |c| done.push(c.handle)), Delegated::Gone);
        assert_eq!(done, vec![h], "the caller is woken");
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
        assert_eq!(DELEGATED.load(Ordering::Relaxed), 0);
    }

    /// The exit's order: the thread is marked exiting while still indexed, its
    /// warrant sweep runs, and only then does a delegate name it. The target
    /// is indexed but not live, so the call is completed rather than parked
    /// with a holder nobody will sweep again.
    ///
    /// **Canary** `ipc-delegate-dead-canary`: the liveness is not asked.
    #[test]
    fn a_delegate_to_an_exiting_but_still_indexed_thread_completes_the_call() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        let (indexed, exiting) = (|_: u32| true, |t: u32| t == WORKER);
        assert_eq!(release_holder(WORKER, |_| {}), 0, "the sweep finds nothing yet");
        let alive = |t: u32| indexed(t) && !exiting(t);
        assert_eq!(delegate(h, SERVER, WORKER, alive, |_| {}), Delegated::Gone);
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
    }

    /// A record whose holder store lands after an unlocked scan is still swept:
    /// the sweep tests the holder under the record's lock.
    #[test]
    fn the_exit_sweep_reads_the_holder_under_the_record_lock() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(delegate(h, SERVER, WORKER, |_| true, |_| {}), Delegated::Moved);
        let mut got = 0;
        assert_eq!(release_holder(WORKER, |_| got += 1), 1);
        assert_eq!(got, 1);
    }

    #[test]
    fn a_v2_call_delivers_its_badge_and_a_v1_call_none() {
        let _e = env();
        let (idx, tid) = client(0);
        stamp_badge(idx, 0xB0B);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_badge(h, WORKER), None, "only the holder reads it");
        assert_eq!(accept_badge(h, SERVER), Some(0xB0B));
        let _ = reply(h, SERVER, false, RSP);
        let _ = collect(h, tid);
        // The same record's next call is v1: unbadged, never the old badge.
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_badge(h2, SERVER), None);
        let _ = reply(h2, SERVER, false, RSP);
        let _ = collect(h2, tid);
        // A refused v2 call unstamps: the next v1 call is not badged.
        stamp_badge(idx, 7);
        assert_eq!(call(idx, tid, EP, GEN + 1, SERVER, SERVER_IDX, REQ, 0, NO_DONEE), None);
        unstamp_badge(idx);
        let h3 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_badge(h3, SERVER), None);
    }

    // ── The v2 message ────────────────────────────────────────

    fn payload(seed: u64) -> Payload {
        let mut p = Payload::EMPTY;
        p.n_words = V2_WORDS as u8;
        p.n_caps = V2_CAPS as u8;
        for (k, w) in p.words.iter_mut().enumerate() {
            *w = seed + k as u64;
        }
        for (k, c) in p.caps.iter_mut().enumerate() {
            *c = seed as azos_abi::cap::HandleWord + 0x100 + k;
        }
        // The caller's deadline and clock travel with the message (the
        // queue carries any `clock_id`; the syscall layer refuses non-MONO).
        p.deadline = 0x1000_0000_0000 + seed;
        p.clock_id = 0x0300_0000 + seed as u32;
        p
    }

    /// **The words past `n_words` and the entries past `n_caps` of a sent descriptor do not travel**: the receiver has
    /// zeros there, whatever the sender left. Mutant `ipc-surplus-words-travel`.
    #[test]
    fn sent_descriptor_surplus_stays_behind() {
        use azos_abi::ipc_msg::{CapDesc, MsgDesc, MSG_CAPS_MAX, MSG_VERSION, MSG_WORDS_MAX};
        let entry = CapDesc { handle: u64::MAX, mode: 0xFF, _pad: 0xFF, rights: u16::MAX, _pad2: u32::MAX, expiry_ns: u64::MAX };
        for n in 0..=V2_WORDS {
            let mut d = MsgDesc { version: MSG_VERSION, n_words: n as u8, ..MsgDesc::default() };
            d.words = [u64::MAX; MSG_WORDS_MAX];
            d.caps = [entry; MSG_CAPS_MAX];
            let p = Payload::of(&d, &[], 0b10);
            assert_eq!((p.n_words as usize, p.n_caps, p.label), (n, 0, 0b10));
            assert!(p.words.iter().enumerate().all(|(k, &w)| w == if k < n { u64::MAX } else { 0 }), "{n} words");
            assert_eq!(p.caps, [0; V2_CAPS]);
        }
    }

    /// Innovation B4, the fast path: the provenance label rides in the
    /// record beside the words. The server reads the caller's in the request,
    /// the caller reads the server's in the answer, and neither leaks into
    /// the record's next call. **Canary.** Skip the `label` store in
    /// `put_msg`: the request assertion goes red; skip the load in
    /// `get_msg`: both do.
    #[test]
    fn the_label_travels_with_the_request_and_the_answer() {
        let _e = env();
        let (idx, tid) = client(0);
        let mut req = payload(0x10);
        req.label = 0b1010;
        stamp_msg(idx, &req, false);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_msg(h, SERVER).unwrap().label, 0b1010, "the server reads the label of the request");
        let mut rsp = payload(0x77);
        rsp.label = 0b0100;
        assert!(stage_reply(h, SERVER, &rsp));
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(take_reply(idx, h).unwrap().label, 0b0100, "the caller reads the label of the answer");
        // The next call of the record carries its own label, none left over.
        let mut next = payload(0x20);
        next.label = 0;
        stamp_msg(idx, &next, false);
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_msg(h2, SERVER).unwrap().label, 0, "no label stays none");
    }

    /// **The kernel's flags travel with the answer and stay out of the next
    /// request**: a flag staged on an answer is read by its caller, and the
    /// record's next call, stamped with none, carries none.
    ///
    /// **Canary** `ipc-flag-drop-canary`: `put_msg` stores no flag, so the
    /// third assertion goes red.
    #[test]
    fn a_flag_on_the_answer_reaches_the_caller_and_not_the_next_request() {
        let _e = env();
        let (idx, tid) = client(0);
        stamp_msg(idx, &payload(0x10), false);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_msg(h, SERVER).unwrap().flags, 0, "a request carries no kernel flag");
        let mut rsp = payload(0x77);
        rsp.flags = 1 << 29;
        assert!(stage_reply(h, SERVER, &rsp));
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(take_reply(idx, h).unwrap().flags, 1 << 29, "the caller reads the flag of the answer");
        stamp_msg(idx, &payload(0x20), false);
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_msg(h2, SERVER).unwrap().flags, 0, "the next request carries none");
    }

    #[test]
    fn the_server_reads_the_callers_deadline_and_clock() {
        let _e = env();
        let (idx, tid) = client(0);
        let req = payload(0x10);
        stamp_msg(idx, &req, false);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        let got = accept_msg(h, SERVER).unwrap();
        assert_eq!((got.deadline, got.clock_id), (0x1000_0000_0010, 0x0300_0010));
        // An answer staged without a deadline reads back without one: the
        // request's does not leak into the reply.
        let mut rsp = payload(0x77);
        rsp.deadline = 0;
        rsp.clock_id = 0;
        assert!(stage_reply(h, SERVER, &rsp));
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        let back = take_reply(idx, h).unwrap();
        assert_eq!((back.deadline, back.clock_id), (0, 0));
        // The record's next v2 call carries its own: nothing is left over.
        let mut next = payload(0x20);
        next.deadline = 0;
        next.clock_id = 0;
        stamp_msg(idx, &next, false);
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        let got2 = accept_msg(h2, SERVER).unwrap();
        assert_eq!((got2.deadline, got2.clock_id), (0, 0), "no deadline stays none");
    }

    #[test]
    fn a_v2_message_carries_every_word_and_cap_both_ways() {
        let _e = env();
        let (idx, tid) = client(0);
        let req = payload(0x10);
        stamp_badge(idx, 5);
        stamp_msg(idx, &req, false);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_msg(h, WORKER), None, "only the holder reads it");
        assert_eq!(accept_msg(h, SERVER), Some(req));
        assert_eq!(warrant_peer(h, SERVER), Some((tid, true)));
        assert_eq!(warrant_peer(h, WORKER), None);
        let rsp = payload(0x77);
        assert!(!stage_reply(h, WORKER, &rsp), "a non-holder stages nothing");
        assert!(stage_reply(h, SERVER, &rsp));
        assert_eq!(accept_msg(h, SERVER), None, "the request slot now holds the answer");
        assert!(matches!(reply_warrant(h, SERVER, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(take_reply(idx, h), Some(rsp));
        assert_eq!(take_reply(idx, h), None, "taken once");
        assert_eq!(warrant_peer(h, SERVER), None, "answered: the warrant names nobody (the sound host lends the call's caller only while it is served)");
        // The record's next call is v1: no message, no staged answer.
        let h2 = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(accept_msg(h2, SERVER), None);
        assert_eq!(warrant_peer(h2, SERVER), Some((tid, false)));
        let _ = reply(h2, SERVER, false, RSP);
        let _ = collect(h2, tid);
        assert_eq!(take_reply(idx, h2), None, "a v1 answer stages nothing");
    }

    // ── The v1 accept refuses a v2 call ───────────────────────

    /// A v2 call (badge and message stamped) from client `i`.
    fn call_v2_from(i: usize, cap: azos_abi::cap::HandleWord) -> u64 {
        let (idx, tid) = client(i);
        stamp_badge(idx, 0);
        stamp_msg(idx, &payload(0x40), false);
        call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, cap, NO_DONEE).unwrap()
    }

    #[test]
    fn the_v1_accept_refuses_a_v2_call_and_takes_the_v1_call_behind_it() {
        let _e = env();
        let hv2 = call_v2_from(0, 0x21);
        let hv1 = call_from(1).unwrap();
        let mut seen = Vec::new();
        let a = super::accept::<true>(SERVER_IDX, SERVER, |c| seen.push(c));
        assert_eq!(a.map(|a| (a.0, a.1)), Some((hv1, client(1).1)), "the v1 call behind it is taken");
        assert_eq!(seen.len(), 1, "one refusal, reported once");
        assert_eq!((seen[0].caller, seen[0].handle, seen[0].donee), (client(0).1, hv2, NO_DONEE));
        assert_eq!(seen[0].moved_cap, 0, "nothing is revoked: the caller takes its capabilities back");
        assert_eq!(accept_badge(hv2, SERVER), None, "the server never held it");
        assert_eq!(accept_msg(hv2, SERVER), None);
        assert_eq!(reply(hv2, SERVER, false, RSP), Reply::Refused, "no warrant to answer with");
        assert_eq!(wait_state(hv2, client(0).1), 2, "over, for its caller to collect");
        assert_eq!(collect(hv2, client(0).1), Collected::Done(V1_ACCEPT, NO_DONEE));
        assert_eq!(wait_state(hv2, client(0).1), 0, "the record is free again");
        assert_eq!(V1_ACCEPT, azos_abi::error::Status::MsgForm.to_syscall_ret() as i32);
    }

    /// Each call keeps its own caller's declaration, and a handle of no record takes nothing.
    #[test]
    fn reply_caps_follow_the_call() {
        let _e = env();
        declare_reply_caps(client(0).0, 3);
        declare_reply_caps(client(1).0, 0);
        let (h0, h1) = (call_from(0).unwrap(), call_from(1).unwrap());
        assert_eq!((reply_takes(h0), reply_takes(h1), reply_takes(u64::MAX)), (3, 0, 0));
        declare_reply_caps(client(0).0, 1);
        assert_eq!(reply_takes(h0), 1);
        declare_reply_caps(usize::MAX, 9);
    }

    #[test]
    fn the_v2_accept_takes_the_v2_call_the_v1_accept_refuses() {
        let _e = env();
        let h = call_v2_from(0, 0x21);
        let a = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!((a.0, a.3), (h, 0x21));
        assert_eq!(accept_badge(h, SERVER), Some(0));
    }

    /// A descriptor accept that declared no capability refuses the calls that carry one, and takes the next.
    #[test]
    fn undeclared_caps_are_refused() {
        let _e = env();
        declare_takes(SERVER_IDX, 0);
        let one = call_v2_from(0, 0x21);
        let (idx, tid) = client(1);
        stamp_badge(idx, 0);
        let mut p = payload(0x40);
        p.n_caps = 2;
        stamp_msg(idx, &p, false);
        let two = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0x22, NO_DONEE).unwrap();
        let (idx, tid) = client(2);
        stamp_badge(idx, 0);
        stamp_msg(idx, &Payload { n_caps: 0, ..payload(0x40) }, false);
        let bare = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        let mut seen = Vec::new();
        let a = super::accept::<false>(SERVER_IDX, SERVER, |c| seen.push(c.handle));
        assert_eq!((a.map(|a| a.0), seen), (Some(bare), vec![one, two]));
        assert_eq!(collect(one, client(0).1), Collected::Done(V1_ACCEPT, NO_DONEE), "its caller takes the capability back");
        reply(bare, SERVER, false, RSP);

        declare_takes(SERVER_IDX, V2_CAPS.max(1) as u8);
        assert_eq!(collect(two, client(1).1), Collected::Done(V1_ACCEPT, NO_DONEE));
        let one = call_v2_from(0, 0x21);
        assert_eq!(accept_v2(SERVER_IDX, SERVER).map(|a| (a.0, a.3)), Some((one, 0x21)), "what it declared, it takes");
    }

    /// A descriptor-form call that fits the registers (`stamp_msg`'s
    /// `fits_regs`: at most four words, one capability, no deadline, no label
    /// of its own) is taken by the register-form accept, with its first
    /// capability in the record's slot, not refused. Canary: drop the
    /// `FITS_REGS` term of `v1_refuses` and it is refused.
    #[test]
    fn the_register_accept_takes_a_descriptor_call_that_fits_its_registers() {
        let _e = env();
        let (idx, tid) = client(0);
        stamp_badge(idx, 0);
        stamp_msg(idx, &payload(0x40), true);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0x21, NO_DONEE).unwrap();
        let a = super::accept::<true>(SERVER_IDX, SERVER, |_| panic!("a call that fits is not refused"));
        assert_eq!(a.map(|a| (a.0, a.1, a.3)), Some((h, tid, 0x21)));
        // The record's next descriptor call that does not fit is refused again:
        // the mark does not outlive its call.
        let _ = reply(h, SERVER, false, RSP);
        let _ = collect(h, tid);
        let h2 = call_v2_from(0, 0x22);
        let mut seen = 0;
        assert_eq!(super::accept::<true>(SERVER_IDX, SERVER, |_| seen += 1), None);
        assert_eq!(seen, 1, "refused");
        let _ = collect(h2, tid);
    }

    #[test]
    fn canary_v1_takes_v2_restores_the_projection() {
        let _e = env();
        canary_v1_takes_v2();
        let h = call_v2_from(0, 0x21);
        let mut n = 0;
        let a = super::accept::<true>(SERVER_IDX, SERVER, |_| n += 1).unwrap();
        assert_eq!((a.0, a.2, a.3, n), (h, REQ, 0x21, 0), "four words and the first cap, as before 10-10");
    }

    // ── FX3: a v2 call's capabilities never stay with a server that did not
    // take it ──────────────────────────────────────────────────────────────

    #[test]
    fn a_caller_exiting_after_a_refusal_strands_every_cap_with_the_refuser() {
        let _e = env();
        let (idx, tid) = client(0);
        let req = payload(0x40);
        let h = call_v2_from(0, req.caps[0]);
        let mut seen = Vec::new();
        assert_eq!(super::accept::<true>(SERVER_IDX, SERVER, |c| seen.push(c)), None);
        assert_eq!(seen.len(), 1, "refused");
        // The caller dies before it collects: the exit sweep must revoke
        // every capability in the refusing server's table.
        let c = release_caller(idx, tid).unwrap();
        assert_eq!(c.handle, h);
        assert_eq!(c.server, SERVER, "the table the capabilities sit in");
        let got: Vec<azos_abi::cap::HandleWord> = c.stranded().collect();
        assert_eq!(got, req.caps[..V2_CAPS].to_vec(), "a capability stays with a server that never took the call");
        assert_eq!(release_caller(idx, tid), None, "once");
    }

    #[test]
    fn a_queued_v2_call_strands_every_cap_on_exit_and_on_drain() {
        let _e = env();
        let (idx, tid) = client(0);
        let req = payload(0x40);
        let _ = call_v2_from(0, req.caps[0]);
        let c = release_caller(idx, tid).unwrap();
        assert_eq!(c.server, SERVER);
        assert_eq!(c.stranded().collect::<Vec<_>>(), req.caps[..V2_CAPS].to_vec(), "exit: only the first revoked");
        // The endpoint destroyed under a queued v2 call: every one, once.
        let _ = call_v2_from(1, req.caps[0]);
        let mut seen = Vec::new();
        close(EP);
        assert_eq!(drain(EP, REVOKED, SERVER, |c| seen.push(c)), 1);
        assert_eq!(seen[0].stranded().collect::<Vec<_>>(), req.caps[..V2_CAPS].to_vec(), "drain: only the first");
        assert_eq!(collect(seen[0].handle, client(1).1), Collected::Done(REVOKED, NO_DONEE));
        assert_eq!(release_caller(client(1).0, client(1).1), None, "nothing left to strand twice");
    }

    #[test]
    fn an_accepted_or_answered_v2_call_strands_nothing_on_exit() {
        let _e = env();
        let (idx, tid) = client(0);
        let _ = call_v2_from(0, 0x21);
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        let c = release_caller(idx, tid).unwrap();
        assert_eq!((c.server, c.stranded().count()), (0, 0), "the server took it with v2: its capabilities are its");
    }

    #[test]
    fn reply_then_accept_refuses_a_v2_call_at_the_head() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        let hv2 = call_v2_from(1, 0);
        let h2 = call_from(2).unwrap();
        let mut seen = Vec::new();
        let (r, next) = super::reply_then_accept(h0, SERVER, false, RSP, SERVER_IDX, |c| seen.push(c));
        assert!(matches!(r, Reply::Woke { .. }));
        assert_eq!(next.map(|a| a.0), Some(h2), "the v1 call behind the refused one");
        assert_eq!(seen.iter().map(|c| c.handle).collect::<Vec<_>>(), vec![hv2]);
        assert_eq!(collect(hv2, client(1).1), Collected::Done(V1_ACCEPT, NO_DONEE));
        assert_eq!(collect(h0, client(0).1), Collected::Reply(RSP, NO_DONEE));
    }

    // ── The IPC fast path (Kconfig IPC_FASTPATH) ───────────────────────────

    /// A claim that answers its value, and checks the slot when given one.
    struct Yes(bool, Option<usize>);

    impl Claim for Yes {
        fn claim(&mut self, slot: usize) -> bool {
            if let Some(want) = self.1 {
                assert_eq!(slot, want, "the claim is asked for the peer's slot");
            }
            self.0
        }
    }

    /// The claim a test expects never to be asked.
    struct Never;

    impl Claim for Never {
        fn claim(&mut self, _: usize) -> bool {
            panic!("the claim was asked although a precondition failed")
        }
    }

    /// [`fast_call`] from client `i` with a claim that answers `claimed`.
    fn fast_from(i: usize, claimed: bool) -> Option<u64> {
        let (idx, tid) = client(i);
        fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Yes(claimed, Some(SERVER_IDX)))
    }

    #[test]
    fn fast_call_and_fast_reply_leave_what_the_ordinary_path_leaves() {
        let _e = env();
        let (idx, tid) = client(0);
        let g = tag_gen(RECORDS[idx].tag.load(Ordering::Relaxed));
        let h = fast_from(0, true).expect("a parked server takes the call");
        assert_eq!(h, make_handle(idx, g), "the record's own handle");
        assert_eq!(census(), (0, 1, 0, 0), "ACCEPTED at once, on no list");
        assert_eq!(wait_state(h, tid), 1);
        assert_eq!(accept(SERVER_IDX, SERVER), None, "nothing was queued");
        assert_eq!(take_deposit(SERVER_IDX, SERVER), Some((idx, h)));
        assert_eq!(take_deposit(SERVER_IDX, SERVER), None, "taken once");
        assert_eq!((deposit_caller(idx), [0, 1, 2, 3].map(|k| deposit_word(idx, k))), (tid, REQ));
        assert_eq!(deposit_endpoint(SERVER_IDX), endpoint_word(EP as u32, GEN));
        let got = fast_reply(h, SERVER, SERVER_IDX, RSP, Yes(true, Some(idx)));
        assert_eq!(got, Some((idx, tid, NO_DONEE)));
        assert_eq!(wait_state(h, tid), 2);
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(census(), (0, 0, 0, 0));
        // The ordinary path can answer a fast call too, and the reverse.
        let h = fast_from(0, true).unwrap();
        assert_eq!(take_deposit(SERVER_IDX, SERVER), Some((idx, h)));
        assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
        let h = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(fast_reply(h, SERVER, SERVER_IDX, RSP, Yes(true, Some(idx))), Some((idx, tid, NO_DONEE)));
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE));
    }

    #[test]
    fn a_refused_claim_leaves_nothing_written() {
        let _e = env();
        let (idx, tid) = client(0);
        let g = tag_gen(RECORDS[idx].tag.load(Ordering::Relaxed));
        assert_eq!(fast_from(0, false), None);
        assert_eq!(census(), (0, 0, 0, 0));
        assert_eq!(take_deposit(SERVER_IDX, SERVER), None);
        // The record's generation did not move: the next call has the same.
        let h = make_handle(idx, g);
        assert_eq!(call_from(0), Some(h));
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert_eq!(fast_reply(h, SERVER, SERVER_IDX, RSP, Yes(false, Some(idx))), None);
        assert_eq!(wait_state(h, tid), 1, "still accepted, unanswered");
        assert_eq!(collect(h, tid), Collected::Nothing);
    }

    #[test]
    fn the_fast_call_never_jumps_a_queued_call_or_a_changed_endpoint() {
        let _e = env();
        // A call queued on this endpoint.
        let h1 = call_from(1).unwrap();
        let (idx, tid) = client(0);
        assert_eq!(fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Never), None);
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert!(matches!(reply(h1, SERVER, false, RSP), Reply::Woke { .. }));
        // A call queued for the server on another of its endpoints.
        open(EP + 1, GEN, SERVER);
        let h2 = call(client(2).0, client(2).1, EP + 1, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Never), None);
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        assert!(matches!(reply(h2, SERVER, false, RSP), Reply::Woke { .. }));
        // A changed endpoint, another server, a busy record.
        assert_eq!(fast_call(idx, tid, EP, GEN + 1, SERVER, SERVER_IDX, REQ, NO_DONEE, Never), None);
        assert_eq!(fast_call(idx, tid, EP, GEN, SERVER + 1, SERVER_IDX, REQ, NO_DONEE, Never), None);
        let _ = call_from(0).unwrap();
        assert_eq!(fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Never), None, "one call per task");
    }

    /// A descriptor-form call of `n` words that fits the registers: no capability, no deadline, a label of its own.
    fn fitting(n: u8, label: u32) -> Payload {
        let mut p = Payload::EMPTY;
        p.n_words = n;
        p.label = label;
        for (k, w) in p.words.iter_mut().enumerate().take(n as usize) {
            *w = 0x70 + k as u64;
        }
        p
    }

    fn v1_words(p: &Payload) -> [u64; WORDS] {
        let mut w = [0u64; WORDS];
        for (d, s) in w.iter_mut().zip(p.words.iter()).take(p.n_words as usize) {
            *d = *s;
        }
        w
    }

    /// What the holder of the warrant finds of the call `h`: its message, badge and form.
    fn read_by_server(h: u64) -> (Option<Payload>, Option<u32>, bool) {
        (accept_msg(h, SERVER), accept_badge(h, SERVER), warrant_peer(h, SERVER).is_some_and(|(_, v2)| v2))
    }

    /// The same descriptor-form call, queued and accepted or handed to the parked server: what the server reads
    /// of it, and what a register-form accept would, is equal. Both are stamped as `fastcall` stamps them.
    #[test]
    fn fast_and_queued_calls_agree() {
        for badge in [0u32, 0x55] {
            for n in 0..=WORDS as u8 {
                for label in [0u32, 0x4] {
                    let _e = env();
                    let p = fitting(n, label);
                    let (qi, qt) = client(0);
                    stamp_msg(qi, &p, true);
                    stamp_badge(qi, badge);
                    let hq = call(qi, qt, EP, GEN, SERVER, SERVER_IDX, v1_words(&p), 0, NO_DONEE).unwrap();
                    let queued = accept_v2(SERVER_IDX, SERVER).unwrap();
                    let slow = read_by_server(hq);
                    assert!(matches!(reply(hq, SERVER, false, RSP), Reply::Woke { .. }));
                    assert_eq!(collect(hq, qt), Collected::Reply(RSP, NO_DONEE));

                    let (fi, ft) = client(1);
                    let hf = fast_call_v2(fi, ft, EP, GEN, SERVER, SERVER_IDX, v1_words(&p), NO_DONEE, badge, &p, Yes(true, Some(SERVER_IDX)))
                        .expect("a parked server takes the call");
                    assert_eq!(take_deposit(SERVER_IDX, SERVER), Some((fi, hf)));
                    let fast = read_by_server(hf);
                    assert_eq!(fast, slow, "words {n} badge {badge} label {label}");
                    assert_eq!(fast.0, Some(p), "the message as sent");
                    assert_eq!(fast.1, Some(badge));
                    assert_eq!([0, 1, 2, 3].map(|k| deposit_word(fi, k)), queued.2, "the registers of a v1 accept");
                    assert!(matches!(reply(hf, SERVER, false, RSP), Reply::Woke { .. }));
                    assert_eq!(collect(hf, ft), Collected::Reply(RSP, NO_DONEE));
                    assert_eq!(census(), (0, 0, 0, 0));
                }
            }
        }
    }

    /// A descriptor-form call whose claim is refused leaves no stamp: the register-form call that takes the record next is not read as a descriptor call.
    #[test]
    fn refused_fast_leaves_no_stamp() {
        let _e = env();
        let (idx, tid) = client(0);
        let p = fitting(2, 0);
        assert_eq!(fast_call_v2(idx, tid, EP, GEN, SERVER, SERVER_IDX, v1_words(&p), NO_DONEE, 9, &p, Yes(false, None)), None);
        let h = call_from(0).unwrap();
        let _ = accept_v2(SERVER_IDX, SERVER).unwrap();
        assert_eq!(read_by_server(h), (None, None, false), "a register-form call is not a descriptor call");
    }

    #[test]
    fn the_fast_reply_never_jumps_a_queued_call_nor_answers_for_another() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = fast_from(0, true).unwrap();
        let _ = take_deposit(SERVER_IDX, SERVER).unwrap();
        assert_eq!(fast_reply(h, SERVER + 1, SERVER_IDX, RSP, Never), None, "not its server");
        assert_eq!(fast_reply(h ^ (1 << REC_BITS), SERVER, SERVER_IDX, RSP, Never), None, "stale");
        let h1 = call_from(1).unwrap();
        assert_eq!(fast_reply(h, SERVER, SERVER_IDX, RSP, Never), None, "a call is queued");
        // The ordinary reply answers it and takes the queued one.
        let (r, next) = reply_then_accept(h, SERVER, false, RSP, SERVER_IDX);
        assert_eq!(r, Reply::Woke { caller: tid, rec: idx, donee: NO_DONEE });
        assert_eq!(next.map(|a| a.0), Some(h1));
    }

    /// A claim that hands the call or the answer over (Chain E commit 9, a
    /// peer's resume point) and keeps what it was handed.
    struct Hand {
        slot: usize,
        call: Option<(u64, u64, [u64; WORDS])>,
        reply: Option<[u64; WORDS]>,
    }

    impl Hand {
        fn new(slot: usize) -> Self {
            Self { slot, call: None, reply: None }
        }
    }

    impl Claim for &mut Hand {
        fn claim(&mut self, slot: usize) -> bool {
            assert_eq!(slot, self.slot, "the claim is asked for the peer's slot");
            true
        }
        fn hand_call(&mut self, handle: u64, endpoint: u64, words: &[u64; WORDS]) -> bool {
            self.call = Some((handle, endpoint, *words));
            true
        }
        fn hand_reply(&mut self, words: &[u64; WORDS]) -> bool {
            self.reply = Some(*words);
            true
        }
    }

    /// Canary: storing the deposit after a hand-over (the server would take
    /// the call twice), or publishing a handed answer REPLIED instead of
    /// freeing the record (the caller's next call finds it busy), turns this
    /// red.
    #[test]
    fn a_handed_call_leaves_no_deposit_and_a_handed_answer_frees_the_record() {
        let _e = env();
        let (idx, tid) = client(0);
        let g = tag_gen(RECORDS[idx].tag.load(Ordering::Relaxed));
        let mut hand = Hand::new(SERVER_IDX);
        let h = fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, &mut hand).expect("a parked server");
        assert_eq!(hand.call, Some((h, endpoint_word(EP as u32, GEN), REQ)), "the server is handed this call");
        assert_eq!(take_deposit(SERVER_IDX, SERVER), None, "handed, not deposited");
        assert_eq!(census(), (0, 1, 0, 0), "ACCEPTED, in the server's service");
        assert_eq!(wait_state(h, tid), 1);
        let mut hand = Hand::new(idx);
        assert_eq!(fast_reply(h, SERVER, SERVER_IDX, RSP, &mut hand), Some((idx, tid, NO_DONEE)));
        assert_eq!(hand.reply, Some(RSP), "the caller is handed the answer");
        assert_eq!(census(), (0, 0, 0, 0), "the record is freed, as the collect frees it");
        assert_eq!(collect(h, tid), Collected::Nothing, "nothing is left to collect");
        // The generation moved as a collect moves it: the next call is new.
        assert_eq!(call_from(0), Some(make_handle(idx, (g + 1) & GEN_MASK)));
    }

    /// A handed call is in its server's service like an accepted one: the
    /// server's death completes it, and the server's late answer reaches
    /// nobody. Canary: a hand-over that frees the call's record (as if it
    /// were the answer's) turns this red.
    #[test]
    fn a_handed_call_ends_with_its_server_like_an_accepted_one() {
        let _e = env();
        let (_, tid) = client(0);
        let mut hand = Hand::new(SERVER_IDX);
        let h = fast_call(client(0).0, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, &mut hand).unwrap();
        set_owner(EP, GEN, UNCLAIMED);
        assert_eq!(drain(EP, PEER_DIED, SERVER, |_| {}), 1, "the handed call is completed");
        assert!(!matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }), "the late answer reaches nobody");
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
    }

    /// A fast call carries its edge's token as its donee, so every path that
    /// ends the call retires the edge (the reply, the drain, the collect); the
    /// fast reply hands such a call over and reports the token. Canary:
    /// writing NO_DONEE in the fast call's record turns this red.
    #[test]
    fn a_fast_call_keeps_its_edge_token_for_whoever_ends_it() {
        let _e = env();
        let (idx, tid) = client(0);
        let mut hand = Hand::new(SERVER_IDX);
        let h = fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, SERVER, &mut hand).unwrap();
        let mut hand = Hand::new(idx);
        assert_eq!(fast_reply(h, SERVER, SERVER_IDX, RSP, &mut hand), Some((idx, tid, SERVER)));
        assert_eq!(hand.reply, Some(RSP), "a token is not a donation: handed");
        assert_eq!(census(), (0, 0, 0, 0));
        // Not handed (no resume point): published, the token in the record.
        let h = fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, SERVER, Yes(true, None)).unwrap();
        let _ = take_deposit(SERVER_IDX, SERVER).unwrap();
        assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { donee: SERVER, .. }), "the ordinary reply takes it");
        assert_eq!(collect(h, tid), Collected::Reply(RSP, NO_DONEE), "taken once");
        // The drain completes it with the token too.
        let h = fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, SERVER, Yes(true, None)).unwrap();
        let mut seen = NO_DONEE;
        set_owner(EP, GEN, UNCLAIMED);
        assert_eq!(drain(EP, PEER_DIED, SERVER, |c| seen = c.donee), 1);
        assert_eq!(seen, SERVER, "the drain did not see the token");
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE), "taken once");
    }

    #[test]
    fn a_deposit_whose_call_ended_is_dropped() {
        let _e = env();
        let (_, tid) = client(0);
        // The server died before it took the deposit.
        let h = fast_from(0, true).unwrap();
        set_owner(EP, GEN, UNCLAIMED);
        assert_eq!(drain(EP, PEER_DIED, SERVER, |_| {}), 1, "an accepted call is completed");
        assert_eq!(take_deposit(SERVER_IDX, SERVER), None);
        assert_eq!(collect(h, tid), Collected::Done(PEER_DIED, NO_DONEE));
        // The caller withdrew (it was killed) before the server took it.
        set_owner(EP, GEN, SERVER);
        let h = fast_from(0, true).unwrap();
        assert!(!abandon(h, tid).was_queued);
        assert_eq!(take_deposit(SERVER_IDX, SERVER), None);
        // Another task in the server's slot never takes the old one's.
        let _ = fast_from(0, true).unwrap();
        assert_eq!(take_deposit(SERVER_IDX, SERVER + 9), None);
    }

    // ── Live update: the handover ──────────────────────────────────────────

    const NEW: u32 = 8;
    const NEW_IDX: usize = 2;

    fn handover() {
        begin_handover(EP, GEN, SERVER, NEW).expect("begin");
    }

    /// The rebind, with the donations left where they are.
    fn rebind(ep: usize, gen: u32, new: u32, old_idx: usize, new_idx: usize) -> Result<(), HandoverError> {
        super::rebind(ep, gen, new, old_idx, new_idx, |_, d| Some(d)).map(|_| ())
    }

    /// A call carrying a donation to `donee`, from client `i`.
    fn donating_call_from(i: usize, donee: u32) -> u64 {
        let (idx, tid) = client(i);
        call(idx, tid, EP, GEN, SERVER, SERVER_IDX, [i as u64, 0, 0, 0], 0, donee).unwrap()
    }

    /// The donation of every call queued for the old server moves to the new
    /// one at the flip: a queued call, a re-presented one, and the one that
    /// arrived during the handover; a call that carried none, or one lent to
    /// another task, is left alone.
    #[test]
    fn the_rebind_moves_the_donation_of_a_re_presented_call_to_the_new_server() {
        let _e = env();
        let h0 = donating_call_from(0, SERVER);
        let _ = accept(SERVER_IDX, SERVER).unwrap(); // h0 in service, re-presented below
        handover();
        let _h1 = donating_call_from(1, SERVER); // during the handover
        let _h2 = donating_call_from(2, NO_DONEE);
        let _h3 = donating_call_from(3, 99); // lent to someone else
        assert_eq!(represent(EP, GEN, SERVER), Ok((1, 0)));
        let mut seen = Vec::new();
        let r = super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |caller_idx, d| {
            seen.push((caller_idx, d));
            Some(NEW)
        });
        assert_eq!(r, Ok(PortLink::NONE), "nothing bound to signal");
        let mut want = vec![(client(0).0, SERVER), (client(1).0, SERVER)];
        want.sort();
        seen.sort();
        assert_eq!(seen, want, "exactly the calls lent to the old server");
        // The records carry the new donee; the others keep theirs.
        for (i, d) in [(0, NEW), (1, NEW), (2, NO_DONEE), (3, 99)] {
            assert_eq!(rec(client(i).0).donee.load(Ordering::Relaxed), d, "client {i}");
        }
        // The new server's reply returns the donation it now owes.
        let (h, ..) = accept(NEW_IDX, NEW).unwrap();
        assert_eq!(h, h0);
        assert_eq!(reply(h, NEW, false, RSP), Reply::Woke { caller: client(0).1, rec: client(0).0, donee: NEW });
    }

    /// An exec answers what the old image had accepted, on its own endpoint and
    /// through a delegated warrant, and leaves the queue to the new image.
    /// Canary `exec-accepted-kept-canary`.
    #[test]
    fn exec_answers_accepted_calls() {
        let _e = env();
        const OTHER: usize = EP + 1;
        open(OTHER, GEN, SERVER + 1);
        let h0 = donating_call_from(0, SERVER);
        assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h0));
        let h1 = call_from(1).unwrap();
        // Another server's call, answered by that server.
        let (idx, tid) = client(2);
        let h2 = call(idx, tid, OTHER, GEN, SERVER + 1, SERVER_IDX + 1, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(accept(SERVER_IDX + 1, SERVER + 1).map(|a| a.0), Some(h2));

        let mut told = Vec::new();
        assert_eq!(release_image(SERVER, SERVER_IDX, |c| told.push((c.handle, c.caller, c.donee))), 1);
        assert_eq!(told, [(h0, client(0).1, SERVER)], "its caller is woken and its donation goes back");
        assert_eq!(collect(h0, client(0).1), Collected::Done(PEER_DIED, NO_DONEE), "the answer of a dead server");
        assert_eq!(reply(h0, SERVER, false, RSP), Reply::Refused);
        assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h1), "the new image serves what was queued");
        assert!(matches!(reply(h2, SERVER + 1, false, RSP), Reply::Woke { .. }), "another server's call");
        assert_eq!(release_image(SERVER + 5, SERVER_IDX, |_| panic!("nothing accepted")), 0);
    }

    /// The deadline calls the old image held or had left end with it: the new one
    /// works under none, and its own hold is not touched by a late `unhold`.
    #[test]
    fn exec_leaves_no_hold() {
        let _e = env();
        let old = deadline_call(0, D1);
        let _ = withdraw_deadline(1, D2);
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), D2);
        assert_eq!(release_image(SERVER, SERVER_IDX, |_| {}), 1);
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the new image is held to a call it never saw");
        assert_eq!(collect(old, client(0).1), Collected::Done(PEER_DIED, NO_DONEE));
        assert_eq!(held(SERVER_IDX, SERVER), Held::None);
        let (idx, tid) = client(1);
        stamp_ceiling(idx, D2);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE).unwrap();
        assert_eq!(accept_v2(SERVER_IDX, SERVER).map(|a| a.0), Some(h));
        hold(SERVER_IDX, SERVER, h);
        assert_eq!(reply_warrant(old, SERVER, RSP), Reply::Refused, "no `unhold` follows a refused reply");
        assert_eq!(held(SERVER_IDX, SERVER), Held::Live { handle: h, ceiling: D2 });
    }

    /// The new image is held to no call a caller left, before the exec or during it.
    /// Mutant `exec-retained-ceiling-kept`.
    #[test]
    fn exec_ends_kept_ceilings() {
        let _e = env();
        let (h0, h1) = (deadline_call(0, D1), deadline_call(1, D2));
        let mut left = false;
        release_image(SERVER, SERVER_IDX, |c| {
            // The other caller's deadline runs out between the two ends.
            if !left {
                left = true;
                let (h, i) = if c.handle == h0 { (h1, 1) } else { (h0, 0) };
                withdraw_kept(h, i);
                assert_ne!(retained::ceiling(SERVER_IDX, SERVER), 0);
            }
        });
        assert!(left);
        assert_eq!(retained::ceiling(SERVER_IDX, SERVER), 0, "the new image works under a deadline of the old one");
    }

    /// A queued call whose donation the successor's wait refuses (a cycle, or
    /// a chain past `PI_MAX_DEPTH`) is answered `Deadlock` once the rebind is
    /// done, as the call that closed the cycle would have been, with no accept
    /// by the successor (which may be blocked on that very caller); the calls
    /// around it are served.
    #[test]
    fn a_refused_donation_answers_deadlock() {
        let _e = env();
        handover();
        let h0 = donating_call_from(0, SERVER);
        let h1 = donating_call_from(1, SERVER);
        let refuse_first = |caller_idx: usize, _d: u32| (caller_idx != client(0).0).then_some(NEW);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, refuse_first), Ok(PortLink::NONE));
        let mut seen = Vec::new();
        assert_eq!(complete_refused(EP, NEW, |c| seen.push(c)), 1, "one call refused");
        assert_eq!((seen[0].handle, seen[0].donee, seen[0].caller), (h0, NO_DONEE, client(0).1));
        assert_eq!(collect(h0, client(0).1), Collected::Done(DEADLOCK, NO_DONEE));
        assert_eq!(complete_refused(EP, NEW, |_| panic!("answered once")), 0);
        let (h, ..) = super::accept::<true>(NEW_IDX, NEW, |_| panic!("nothing left to refuse")).expect("the other call is served");
        assert_eq!(h, h1);
        assert_eq!(rec(client(1).0).donee.load(Ordering::Relaxed), NEW, "the donation of the rest moved");
    }

    /// The caller of a swap-refused call that exits before it collects leaves
    /// no capability behind in the successor's table.
    #[test]
    fn swap_refusal_exit_strands_caps() {
        let _e = env();
        handover();
        let (idx, tid) = client(0);
        let req = payload(0x40);
        stamp_badge(idx, 0);
        stamp_msg(idx, &req, false);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, req.caps[0], SERVER).unwrap();
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |_, _| None), Ok(PortLink::NONE));
        assert_eq!(complete_refused(EP, NEW, |_| {}), 1);
        let c = release_caller(idx, tid).unwrap();
        assert_eq!((c.handle, c.server), (h, NEW), "the table the capabilities sit in");
        assert_eq!(c.stranded().collect::<Vec<_>>(), req.caps[..V2_CAPS].to_vec());
    }

    /// The successor that accepts before the answer is made answers the marked
    /// call itself, and the call is not answered twice.
    #[test]
    fn accept_answers_refused_call_first() {
        let _e = env();
        handover();
        let h0 = donating_call_from(0, SERVER);
        let h1 = donating_call_from(1, SERVER);
        let refuse_first = |caller_idx: usize, _d: u32| (caller_idx != client(0).0).then_some(NEW);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, refuse_first), Ok(PortLink::NONE));
        let mut seen = Vec::new();
        let (h, ..) = super::accept::<true>(NEW_IDX, NEW, |c| seen.push(c)).expect("the other call is served");
        assert_eq!((h, seen.len(), seen[0].handle), (h1, 1, h0));
        assert_eq!(collect(h0, client(0).1), Collected::Done(DEADLOCK, NO_DONEE));
        assert_eq!(complete_refused(EP, NEW, |_| panic!("answered twice")), 0);
    }

    /// The reply that takes the next call in its own hold leaves a call the
    /// swap marked refused to the accept that answers it, which wakes its caller.
    #[test]
    fn reply_accept_answers_refused_head() {
        let _e = env();
        handover();
        let h_ok = donating_call_from(2, SERVER);
        let h0 = donating_call_from(0, SERVER);
        let h1 = donating_call_from(1, SERVER);
        let refuse_first = |caller_idx: usize, _d: u32| (caller_idx != client(0).0).then_some(NEW);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, refuse_first), Ok(PortLink::NONE));
        let (h, ..) = accept(NEW_IDX, NEW).unwrap();
        assert_eq!(h, h_ok);
        let mut seen = Vec::new();
        let (r, next) = super::reply_then_accept(h_ok, NEW, false, RSP, NEW_IDX, |c| seen.push(c.handle));
        assert!(matches!(r, Reply::Woke { donee, .. } if donee == NO_DONEE), "the answer keeps the donation: {r:?}");
        assert_eq!(seen, vec![h0], "the refused call is answered, and its caller woken by the closure");
        assert_eq!(next.map(|a| a.0), Some(h1));
        assert_eq!(collect(h0, client(0).1), Collected::Done(DEADLOCK, NO_DONEE));
    }

    /// Without the pre-check the refused head is still woken by the locked take, but the answer hands the donation back.
    #[test]
    fn canary_refused_head_precheck_dropped() {
        let _e = env();
        handover();
        let h_ok = donating_call_from(2, SERVER);
        let h0 = donating_call_from(0, SERVER);
        let refuse_first = |caller_idx: usize, _d: u32| (caller_idx != client(0).0).then_some(NEW);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, refuse_first), Ok(PortLink::NONE));
        let _ = accept(NEW_IDX, NEW).unwrap();
        BREAK[BREAK_REFUSED_HEAD].store(true, Ordering::Relaxed);
        let mut seen = Vec::new();
        let (r, _) = super::reply_then_accept(h_ok, NEW, false, RSP, NEW_IDX, |c| seen.push(c.handle));
        assert!(matches!(r, Reply::Woke { donee, .. } if donee != NO_DONEE), "the donation left with the answer: {r:?}");
        assert_eq!(seen, [h0], "the locked take reports the refused caller");
        assert_eq!(collect(h0, client(0).1), Collected::Done(DEADLOCK, NO_DONEE));
    }

    fn reply_over_refused_head(following: bool) {
        let _e = env();
        handover();
        let answered = donating_call_from(0, SERVER);
        let rejected = donating_call_from(1, SERVER);
        let next = following.then(|| donating_call_from(2, SERVER));
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |idx, _| {
            (idx != client(1).0).then_some(NEW)
        }), Ok(PortLink::NONE));
        assert_eq!(accept(NEW_IDX, NEW).unwrap().0, answered);

        let mut seen = Vec::new();
        let (r, a) = super::reply_then_accept(answered, NEW, false, RSP, NEW_IDX, |c| {
            assert!(!QUEUES[EP].is_locked(), "wake under endpoint lock");
            seen.push(c);
        });
        assert!(matches!(r, Reply::Woke { caller, .. } if caller == client(0).1));
        assert_eq!(seen.len(), 1);
        assert_eq!((seen[0].caller, seen[0].handle, seen[0].server, seen[0].donee),
                   (client(1).1, rejected, NEW, NO_DONEE));
        assert_eq!(collect(rejected, client(1).1), Collected::Done(DEADLOCK, NO_DONEE));
        assert_eq!(a.map(|a| a.0), next);
        assert_eq!(complete_refused(EP, NEW, |_| panic!("answered twice")), 0);
    }

    #[test]
    fn reply_accept_wakes_refused() {
        reply_over_refused_head(false);
    }

    #[test]
    fn reply_accept_skips_refused() {
        reply_over_refused_head(true);
    }

    /// A refused call its caller withdraws before any accept leaves nothing behind.
    #[test]
    fn refused_call_can_be_withdrawn() {
        let _e = env();
        handover();
        let h0 = donating_call_from(0, SERVER);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |_, _| None), Ok(PortLink::NONE));
        assert_eq!(abandon(h0, client(0).1), Abandoned { donee: NO_DONEE, was_queued: true });
        assert_eq!(super::accept::<true>(NEW_IDX, NEW, |_| panic!("nothing left to refuse")), None);
        let (idx, tid) = client(0);
        let h1 = call(idx, tid, EP, GEN, NEW, NEW_IDX, [0, 0, 0, 0], 0, NEW).unwrap();
        let (h, ..) = super::accept::<true>(NEW_IDX, NEW, |_| panic!("a later call is not refused")).unwrap();
        assert_eq!(h, h1);
    }

    #[test]
    fn canary_refusal_queues_undonated() {
        let _e = env();
        handover();
        let h0 = donating_call_from(0, SERVER);
        BREAK[BREAK_REFUSAL].store(true, Ordering::Relaxed);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |_, _| None), Ok(PortLink::NONE));
        let (h, ..) = super::accept::<true>(NEW_IDX, NEW, |_| panic!("refused nothing")).unwrap();
        assert_eq!(h, h0, "taken like any call, with no donation");
    }

    #[test]
    fn canary_a_rebind_that_leaves_the_donation_pointed_at_the_old_server() {
        let _e = env();
        handover();
        let _ = donating_call_from(0, SERVER);
        BREAK[BREAK_RETARGET].store(true, Ordering::Relaxed);
        assert_eq!(super::rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX, |_, _| Some(NEW)), Ok(PortLink::NONE));
        assert_eq!(rec(client(0).0).donee.load(Ordering::Relaxed), SERVER, "still lent to the old server");
    }

    /// A call queued during the handover is served by the new owner, and
    /// the one in service when it began completes with its old server.
    #[test]
    fn a_call_queued_during_a_handover_is_served_by_the_new_owner() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap(); // h0 in service with the old server
        handover();
        // New calls queue as before, resolved to the old server.
        let h1 = call_from(1).expect("a call queues during a handover");
        let h2 = call_from(2).expect("and another");
        // Delivered to nobody until the rebind.
        assert_eq!(accept(SERVER_IDX, SERVER), None, "the old server takes no new call");
        assert_eq!(accept(NEW_IDX, NEW), None, "the new server takes none before the rebind");
        // The in-service call completes with its server.
        assert!(matches!(reply(h0, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h0, client(0).1), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        // The new owner serves them, in arrival order, the old one none.
        assert_eq!(accept(SERVER_IDX, SERVER), None);
        let (a, who, w, ..) = accept(NEW_IDX, NEW).expect("the new server finds the queue");
        assert_eq!((a, who, w[0]), (h1, client(1).1, 1));
        let (b, who, w, ..) = accept(NEW_IDX, NEW).unwrap();
        assert_eq!((b, who, w[0]), (h2, client(2).1, 2));
        assert_eq!(reply(h1, SERVER, false, RSP), Reply::Refused, "the old server answers for nothing now");
        assert!(matches!(reply(h1, NEW, false, RSP), Reply::Woke { .. }));
        assert!(matches!(reply(h2, NEW, false, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h1, client(1).1), Collected::Reply(RSP, NO_DONEE));
        assert_eq!(collect(h2, client(2).1), Collected::Reply(RSP, NO_DONEE));
        // The endpoint is the new owner's: a call resolved to it queues,
        // one still resolved to the old server is refused, not lost.
        assert!(served_by(EP, NEW) && !served_by(EP, SERVER));
        let (idx, tid) = client(3);
        assert_eq!(call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0, NO_DONEE), None);
        assert!(call(idx, tid, EP, GEN, NEW, NEW_IDX, REQ, 0, NO_DONEE).is_some());
        assert_eq!(census(), (1, 0, 0, 0));
    }

    /// Nothing is lost and nothing ends `PEER_DIED`: every call in flight
    /// across the handover reaches a reply.
    #[test]
    fn a_handover_loses_no_call_and_completes_none_with_peer_died() {
        let _e = env();
        let n_before = 6usize;
        let hs: Vec<u64> = (0..n_before).map(|i| call_from(i).unwrap()).collect();
        for _ in 0..2 {
            let _ = accept(SERVER_IDX, SERVER).unwrap(); // hs[0], hs[1] in service
        }
        handover();
        let late: Vec<u64> = (n_before..n_before + 4).map(|i| call_from(i).unwrap()).collect();
        for &h in &hs[..2] {
            assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
        }
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        let mut served = 0;
        while let Some((h, ..)) = accept(NEW_IDX, NEW) {
            assert!(matches!(reply(h, NEW, false, RSP), Reply::Woke { .. }));
            served += 1;
        }
        assert_eq!(served, 4 + 4, "four queued before and four during, in service ones excluded");
        for (i, &h) in hs.iter().chain(late.iter()).enumerate() {
            assert_eq!(collect(h, client(i).1), Collected::Reply(RSP, NO_DONEE), "call {i}");
        }
        assert_eq!(census(), (0, 0, 0, 0), "no record left in a call");
    }

    /// Across the flip of the identity word (published just before the
    /// rebind) a caller that resolved the successor queues too, and a caller
    /// that resolved a third task does not.
    #[test]
    fn a_call_resolved_to_the_successor_during_the_flip_queues() {
        let _e = env();
        handover();
        let (idx, tid) = client(0);
        assert!(call(idx, tid, EP, GEN, NEW, NEW_IDX, REQ, 0, NO_DONEE).is_some());
        let (idx, tid) = client(1);
        assert_eq!(call(idx, tid, EP, GEN, NEW + 1, NEW_IDX, REQ, 0, NO_DONEE), None, "a stranger");
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert!(accept(NEW_IDX, NEW).is_some());
    }

    /// A rebind that names the generation of an endpoint that is gone is
    /// refused, and leaves the handover as it was.
    #[test]
    fn a_rebind_with_a_stale_generation_is_refused() {
        let _e = env();
        handover();
        let h = call_from(0).unwrap();
        assert_eq!(rebind(EP, GEN + 1, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::Stale));
        assert_eq!(rebind(EP, 0, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::Stale));
        assert_eq!(begin_handover(EP, GEN + 1, SERVER, NEW), Err(HandoverError::Stale));
        assert!(served_by(EP, SERVER), "the owner did not change");
        assert_eq!(accept(NEW_IDX, NEW), None);
        // The right generation still goes through, and the queued call is the new owner's.
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert_eq!(accept(NEW_IDX, NEW).map(|a| a.0), Some(h));
        // An endpoint closed and opened again (another generation) is not rebound by the old word.
        close(EP);
        open(EP, GEN + 1, SERVER);
        assert_eq!(begin_handover(EP, GEN + 1, SERVER, NEW), Ok(()));
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::Stale));
    }

    #[test]
    fn begin_and_rebind_check_who_is_who() {
        let _e = env();
        assert_eq!(begin_handover(EP, GEN, SERVER + 1, NEW), Err(HandoverError::NotOwner), "not the owner");
        assert_eq!(begin_handover(EP, GEN, SERVER, SERVER), Err(HandoverError::NotOwner));
        assert_eq!(begin_handover(EP, GEN, SERVER, UNCLAIMED), Err(HandoverError::NotOwner));
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::NotInHandover));
        handover();
        assert_eq!(begin_handover(EP, GEN, SERVER, NEW + 1), Err(HandoverError::Busy));
        assert_eq!(rebind(EP, GEN, NEW + 1, SERVER_IDX, NEW_IDX), Err(HandoverError::NotInHandover), "another successor");
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::NotInHandover), "rebound once");
    }

    /// The rebind waits for the old server's calls in service: left behind
    /// they would never be answered.
    #[test]
    fn the_rebind_refuses_while_the_old_server_has_a_call_in_service() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        handover();
        assert_eq!(in_service(EP, SERVER), 1);
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::InService(1)));
        assert!(matches!(reply(h0, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(in_service(EP, SERVER), 0);
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
    }

    /// `rebind_check` answers what `rebind` would, and changes nothing: the
    /// endpoint layer asks it of every endpoint before flipping any.
    #[test]
    fn the_rebind_check_answers_as_the_rebind_and_flips_nothing() {
        let _e = env();
        assert_eq!(rebind_check(EP, GEN, NEW), Err(HandoverError::NotInHandover), "no handover");
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        handover();
        assert_eq!(rebind_check(EP, GEN + 1, NEW), Err(HandoverError::Stale));
        assert_eq!(rebind_check(EP, GEN, NEW + 1), Err(HandoverError::NotInHandover), "another successor");
        assert_eq!(rebind_check(EP, GEN, NEW), Err(HandoverError::InService(1)));
        assert!(matches!(reply(h0, SERVER, false, RSP), Reply::Woke { .. }));
        let h1 = call_from(1).unwrap();
        assert_eq!(rebind_check(EP, GEN, NEW), Ok(()));
        assert!(served_by(EP, SERVER), "the check flipped the owner");
        assert_eq!(accept(NEW_IDX, NEW), None, "the check handed the queue over");
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert_eq!(accept(NEW_IDX, NEW).map(|a| a.0), Some(h1));
    }

    /// A call in service is re-presented to the new server instead of
    /// waited for: it goes first, before the calls queued during the
    /// handover, and the old server's late reply is refused.
    #[test]
    fn an_in_service_call_can_be_re_presented_to_the_new_owner() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        handover();
        let h1 = call_from(1).unwrap();
        assert_eq!(represent(EP, GEN, SERVER), Ok((1, 0)));
        assert_eq!(in_service(EP, SERVER), 0);
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert_eq!(reply(h0, SERVER, false, RSP), Reply::Refused, "the old server's late answer");
        assert_eq!(accept(NEW_IDX, NEW).map(|a| a.0), Some(h0), "first");
        assert_eq!(accept(NEW_IDX, NEW).map(|a| a.0), Some(h1));
        assert!(matches!(reply(h0, NEW, false, RSP), Reply::Woke { .. }));
        assert_eq!(collect(h0, client(0).1), Collected::Reply(RSP, NO_DONEE));
    }

    /// A call that moved a capability into the old server's table is not
    /// re-presented (it stays in service for the old server to answer).
    #[test]
    fn a_call_that_moved_a_capability_stays_with_the_old_server() {
        let _e = env();
        let (idx, tid) = client(0);
        let h = call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, 0x5_0001, NO_DONEE).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        handover();
        assert_eq!(represent(EP, GEN, SERVER), Ok((0, 1)));
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::InService(1)));
        assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
    }

    /// The fast path does not deliver to either server during a handover.
    #[test]
    fn the_fast_call_misses_during_a_handover() {
        struct Yes;
        impl Claim for Yes {
            fn claim(&mut self, _idx: usize) -> bool { true }
            fn hand_call(&mut self, _h: u64, _e: u64, _w: &[u64; WORDS]) -> bool { false }
            fn hand_reply(&mut self, _w: &[u64; WORDS]) -> bool { false }
        }
        let _e = env();
        let (idx, tid) = client(0);
        assert!(fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Yes).is_some(), "precondition: it hits");
        let h = handle_of_first();
        assert!(matches!(reply(h, SERVER, false, RSP), Reply::Woke { .. }));
        let _ = collect(h, tid);
        handover();
        assert_eq!(fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Yes), None, "old owner");
        assert_eq!(fast_call(idx, tid, EP, GEN, NEW, NEW_IDX, REQ, NO_DONEE, Yes), None, "new owner, too early");
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert_eq!(fast_call(idx, tid, EP, GEN, SERVER, SERVER_IDX, REQ, NO_DONEE, Yes), None, "old owner after");
        assert!(fast_call(idx, tid, EP, GEN, NEW, NEW_IDX, REQ, NO_DONEE, Yes).is_some(), "new owner after");
    }

    fn handle_of_first() -> u64 {
        let mut out = [(0u8, 0u8, 0u32, 0u32); 4];
        assert_eq!(ids(&mut out), 1);
        let (i, ..) = out[0];
        make_handle(i as usize, tag_gen(RECORDS[i as usize].tag.load(Ordering::Relaxed)))
    }

    /// An aborted handover gives the queue back to the old server.
    #[test]
    fn an_aborted_handover_serves_the_queue_with_the_old_server() {
        let _e = env();
        handover();
        let h = call_from(0).unwrap();
        assert_eq!(abort_handover(EP, GEN, SERVER_IDX), Ok(()));
        assert_eq!(accept(SERVER_IDX, SERVER).map(|a| a.0), Some(h));
        assert_eq!(abort_handover(EP, GEN, SERVER_IDX), Err(HandoverError::NotInHandover));
    }

    /// Canary, one per check: break it, and the property it guards turns
    /// red (the assertion the tests above make is the one that fails here).
    #[test]
    fn canary_a_rebind_that_ignores_the_generation_flips_a_later_endpoint() {
        let _e = env();
        handover();
        BREAK[BREAK_GEN].store(true, Ordering::Relaxed);
        assert_eq!(rebind(EP, GEN + 1, NEW, SERVER_IDX, NEW_IDX), Ok(()), "the stale rebind went through");
        assert!(served_by(EP, NEW), "and moved an endpoint it never named");
    }

    #[test]
    fn canary_a_rebind_that_ignores_the_calls_in_service_strands_them() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        handover();
        BREAK[BREAK_IN_SERVICE].store(true, Ordering::Relaxed);
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()), "went through with a call in service");
        // The call is in service for a task that is no longer the server;
        // the exit sweep of the endpoint (owner now NEW) never finds it.
        assert_eq!(in_service(EP, SERVER), 1);
        assert_eq!(wait_state(h0, client(0).1), 1, "its caller still waits");
    }

    #[test]
    fn canary_a_rebind_that_forgets_the_ready_bit_loses_the_queued_calls() {
        let _e = env();
        handover();
        let _h = call_from(0).unwrap();
        BREAK[BREAK_QUIESCE].store(true, Ordering::Relaxed);
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Ok(()));
        assert_eq!(accept(NEW_IDX, NEW), None, "the queued call is invisible to its new server");
        assert_eq!(census().0, 1, "and still queued");
    }

    #[test]
    fn canary_a_represent_that_does_nothing_leaves_the_call_in_service() {
        let _e = env();
        let _h0 = call_from(0).unwrap();
        let _ = accept(SERVER_IDX, SERVER).unwrap();
        handover();
        BREAK[BREAK_REPRESENT].store(true, Ordering::Relaxed);
        assert_eq!(represent(EP, GEN, SERVER), Ok((0, 0)));
        assert_eq!(in_service(EP, SERVER), 1, "still the old server's: the rebind refuses");
        assert_eq!(rebind(EP, GEN, NEW, SERVER_IDX, NEW_IDX), Err(HandoverError::InService(1)));
    }

    /// Canary, the other way: the legacy path (an orphan, then a drain) is
    /// what ends calls `PEER_DIED`; the handover does not go through it. The
    /// check `no call ends PEER_DIED` is red under that path.
    #[test]
    fn canary_the_drain_path_ends_the_calls_peer_died() {
        let _e = env();
        let h0 = call_from(0).unwrap();
        handover();
        set_owner(EP, GEN, UNCLAIMED);
        assert_eq!(drain(EP, PEER_DIED, SERVER, |_| {}), 1);
        assert_eq!(collect(h0, client(0).1), Collected::Done(PEER_DIED, NO_DONEE));
    }

    include!("ep_queue/retained_tests.rs");

    include!("ep_queue/group_tests.rs");
}
