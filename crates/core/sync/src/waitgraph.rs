// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One priority-inheritance core for every object a task can block on while another owns it. Always built in. AzOS-micro keeps its own ceiling.
//! A task blocks on at most one object (`blocked_on`). Effective attribute is the most urgent of the base and the top waiter of every owned object. Heaps, because a step runs with interrupts masked and costs O(log MAX_TASKS). A lower RT number is more urgent. [`PiAttr`]'s `Ord` hides that: `a > b` means `a` is more urgent. A DL donor hands the owner [`PiAttr::Dl`].
//! A walk recomputes the owner and continues while that owner is blocked, stopping when nothing changes or after [`PI_MAX_DEPTH`]. A cycle is [`WaitError::Deadlock`] (`EDEADLK`). The block is undone before the `wait-cycle` record, and the graph lock is dropped first.
//! A second wait of a queued task is [`WaitError::Queued`], checked before any link, whatever the caller did.
//! Past the bound, a PI futex or an IPC call is refused (`wait-depth`). A kernel mutex, claim or CallTask waits on, and boosting stops. A chain that grows after admission is only counted.
//! Order is wait lock, then the owner's PI lock, then the run-queue lock. Each drops before the next wait lock. Slots stay valid across the drops because the walk is a QSBR read section. One graph lock covers the whole operation, so there is no restart. Task context only, interrupts on.
//! A walk holds at most one client SpinLock, the object's own. `block_prepare` under it, `block_commit` after.
//! An asynchronous lend is an edge with no blocked waiter: a source names a server and an urgency. It counts in the server's effective attribute, combined by maximum with what its owned objects give, and it takes part in no cycle check, because it cannot block. It ends when its source says so or when its bound passes.

use azos_decision::{record, Rule, Verdict};
use core::ptr::NonNull;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::pi_heap::{self, Node, NIL};
use crate::preempt::critical_section;
use crate::spinlock::SpinLock;

/// Longest chain a walk follows. Kconfig `PI_MAX_DEPTH` is 16.
pub const PI_MAX_DEPTH: usize = azos_limits::PI_MAX_DEPTH;

/// The longest chain of calls along which a caller with a budget pays for a server. Each server on a chain is searched for its payer with
/// interrupts off, so this is a small number of its own and not [`PI_MAX_DEPTH`].
pub const LEND_DEPTH: usize = if PI_MAX_DEPTH < 4 { PI_MAX_DEPTH } else { 4 };

/// Servers one walk asks the scheduler about ([`SchedPi::payer_changed`]): where it starts, which may be the caller that pays, and as
/// many below as its budget reaches. One hold of the lock has two walks at most.
pub const LEND_ASKS: usize = LEND_DEPTH + 1;

/// Slot index, `< MAX_TASKS`.
pub type TaskId = u32;

/// What a task is blocked on. The walk treats every kind the same.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum EdgeKind {
    Mutex = 1,
    /// A PI futex's `pi_state`.
    FutexPi = 2,
    /// A call blocked on an endpoint's server.
    IpcCall = 3,
    // 4 and 5 are not reused: the code is recorded in the `wait-cycle` decision (`kind`), so a recorded value keeps its meaning.
    /// A FAT32 claim held while its owner does the claim's device I/O.
    Claim = 6,
    /// A kernel client waiting for a CallTask worker.
    CallTask = 7,
}

impl EdgeKind {
    /// Recorded lazily. Clients never ask the graph for waiters. Any other kind takes [`block_on`].
    #[inline(always)]
    pub const fn lazy_capable(self) -> bool {
        matches!(self, EdgeKind::IpcCall | EdgeKind::CallTask)
    }

    /// Owner is a word read with no graph lock. The read can predate the owner's exit, so the edge would never end.
    #[inline(always)]
    const fn refuses_exited_owner(self) -> bool {
        matches!(self, EdgeKind::FutexPi | EdgeKind::CallTask)
    }

    /// A user's call is refused past [`PI_MAX_DEPTH`]. A kernel mutex, claim or CallTask waits on, inheritance cut at the bound.
    #[inline(always)]
    pub const fn refuses_deep_chain(self) -> bool {
        !cfg!(feature = "pi-depth-admit-canary") && matches!(self, EdgeKind::FutexPi | EdgeKind::IpcCall)
    }
}

pub use crate::pi_attr::{quiet_le, PiAttr, QUIET_DL};

#[path = "waitgraph/lends.rs"]
mod lends;
use lends::AsyncEdge;
pub use lends::{
    async_expire, async_lend_to, async_unlend, canary_async_unbounded, AsyncError, ASYNC_EDGES,
};

/// No task in a slot field.
const NONE: u32 = u32::MAX;
const _: () = assert!(NONE == NIL);

/// Per lock hold. A join is about 1,500 instructions, a slot look a few, so the two caps differ.
const MATERIALIZE_SLOTS: usize = 256;
const MATERIALIZE_JOINS: usize = 8;

/// Waiter side, embedded in the object. `const`, at most 32 bytes, no allocation. Not freed while it has waiters or any `blocked_on` names it (`call_rcu`).
/// Written under the graph lock, except the initial owner of an unlinked CallTask node. `owner` and `has_waiters` read without it.
pub struct PiWaiters {
    kind: EdgeKind,
    /// [`NONE`] = none.
    owner: AtomicU32,
    /// Most urgent waiter, [`NONE`] = none. Heap root through `waiting`.
    head: AtomicU32,
    count: AtomicU32,
}

impl PiWaiters {
    pub const fn new(kind: EdgeKind) -> Self {
        PiWaiters {
            kind,
            owner: AtomicU32::new(NONE),
            head: AtomicU32::new(NONE),
            count: AtomicU32::new(0),
        }
    }

    pub fn kind(&self) -> EdgeKind {
        self.kind
    }

    /// Relaxed hint. Decisions take the wait lock.
    #[inline]
    pub fn owner(&self) -> Option<TaskId> {
        slot(self.owner.load(Ordering::Relaxed))
    }

    /// Re-attaches waiters and walks both owners. Own object SpinLock only. One walk per changed owner.
    pub fn set_owner(&self, owner: Option<TaskId>) {
        GRAPH.set_owner(self, owner)
    }

    pub fn has_waiters(&self) -> bool {
        self.head.load(Ordering::Relaxed) != NONE
    }
}

#[inline]
fn slot(raw: u32) -> Option<TaskId> {
    (raw != NONE).then_some(raw)
}

/// Identity handle a task's `blocked_on` holds. Valid while that task is enqueued.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WaitObj(NonNull<PiWaiters>);

// SAFETY: a `WaitObj` is an address compared and dereferenced only under the graph's protocol (wait lock + QSBR read section); it owns nothing.
unsafe impl Send for WaitObj {}
unsafe impl Sync for WaitObj {}

impl WaitObj {
    pub fn of(w: &PiWaiters) -> Self {
        WaitObj(NonNull::from(w))
    }

    /// What `blocked_on` stores.
    pub fn addr(self) -> usize {
        self.0.as_ptr() as usize
    }

    /// Inverse of [`addr`](Self::addr). `0` is `None`. Only an address [`addr`](Self::addr) produced.
    pub fn from_addr(addr: usize) -> Option<WaitObj> {
        NonNull::new(addr as *mut PiWaiters).map(WaitObj)
    }

    /// Kind and owner, no graph lock. `azos_sched::hung` keeps a wait only when two scans a timeout apart both saw it.
    pub fn peek(self) -> (EdgeKind, Option<TaskId>) {
        // SAFETY: both fields are plain or relaxed atomic reads. The object stays mapped while `blocked_on` names it.
        let o = unsafe { self.get() };
        (o.kind(), o.owner())
    }

    /// SAFETY: the object outlives every `blocked_on` naming it and every owned-set link. Graph lock held.
    unsafe fn get<'a>(self) -> &'a PiWaiters {
        unsafe { &*self.0.as_ptr() }
    }
}


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitError {
    /// Closes a cycle. `EDEADLK` (Linux errno 35).
    Deadlock,
    /// Released between the check and the enqueue. Retry. Not a user-space error.
    NoOwner,
    /// `waiter` is the owner. `EDEADLK` for a PI futex. Panic in debug for a kernel mutex.
    SelfOwned,
    /// `waiter` is queued on an object already. Nothing changed.
    Queued,
}

impl WaitError {
    /// Syscall status. `NoOwner` never reaches user space.
    pub const fn status(self) -> azos_abi::error::Status {
        match self {
            WaitError::Deadlock | WaitError::SelfOwned => azos_abi::error::Status::Deadlock,
            WaitError::NoOwner => azos_abi::error::Status::Again,
            WaitError::Queued => azos_abi::error::Status::Invalid,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnblockReason {
    Acquired,
    Timeout,
    /// Signal or kill.
    Interrupted,
    /// Owner died (`FUTEX_OWNER_DIED`) or the endpoint was revoked.
    ObjectGone,
    /// Owner exited still owning it (`EOWNERDEAD`). The hook wakes the waiters. The next taker leaves with this.
    OwnerDied,
}

/// Per [`EdgeKind`]. No hook: detach, count [`WalkStats::orphaned`], leave waiters queued until the client wakes them.
pub trait OwnerDiedHook: Sync {
    /// Already detached, lock dropped, waiters still queued most urgent first. Exiting task, interrupts on. May take the client's lock (before the graph lock) and call back in.
    fn owner_died(&self, obj: &PiWaiters, dead: TaskId);
}

/// Indexed by `EdgeKind as usize`.
const KINDS: usize = EdgeKind::CallTask as usize + 1;

/// Registered once at boot. Called with the per-task PI lock held. May take that CPU's run-queue lock. Must not sleep, block, or call back into the graph.
pub trait SchedPi: Sync {
    /// Own attribute, ignoring any boost.
    fn base_attr(&self, t: TaskId) -> PiAttr;

    /// [`PiAttr::quiet_key`] of the base. A per-task copy is stored before [`attr_changed`]. That fence orders it against a lazy call.
    #[inline(always)]
    fn quiet_key(&self, t: TaskId) -> u32 {
        self.base_attr(t).quiet_key()
    }

    /// Strictly more urgent. Re-queue if queued. Ask the other CPU if it runs there. `Dl` installs the donor's absolute deadline. `t` still burns its own budget.
    fn boost(&self, t: TaskId, to: PiAttr);

    /// Base, or a smaller remaining boost. Same re-queue duty as `boost`.
    fn unboost(&self, t: TaskId, to: PiAttr);

    /// A wait on `t`, or further up its chain, came, went or changed. Before `boost` or `unboost`, and also when the attribute of `t` stays
    /// as it was: a caller that pays for band time can stand behind a more urgent one that does not.
    #[inline(always)]
    fn payer_changed(&self, _t: TaskId) {}

    /// `t` waits in a call: the caller with a budget at the head of its chain, and the first server on it that budget does not reach
    /// ([`LEND_DEPTH`]). Asked with no lock held.
    fn left_out(&self, _t: TaskId) -> Option<(TaskId, TaskId)> {
        None
    }

    /// `Some` before the waiter sleeps, `None` after it leaves.
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>);

    fn blocked_on(&self, t: TaskId) -> Option<WaitObj>;

    /// Executing now. Lock-free. May be stale by one switch.
    fn on_cpu(&self, t: TaskId) -> bool;
}

/// `canary=pi-depth-1`: every walk stops after this many steps instead of [`PI_MAX_DEPTH`]. 0 = no override.
static DEPTH_OVERRIDE: AtomicUsize = AtomicUsize::new(0);

/// Arm the depth canary (boot, once). `0` disarms it. Walks follow one owner only, so a transitive chain stops at the first link.
pub fn canary_cap_depth(depth: usize) {
    DEPTH_OVERRIDE.store(depth, Ordering::Relaxed);
}

fn depth_cap() -> usize {
    match DEPTH_OVERRIDE.load(Ordering::Relaxed) {
        0 => PI_MAX_DEPTH,
        d => d.min(PI_MAX_DEPTH),
    }
}

/// Per-task graph state, not a scheduler field.
struct State<const N: usize> {
    hooks: Option<&'static dyn SchedPi>,
    /// Last computed effective attribute. `None`: the base stands.
    eff: [Option<PiAttr>; N],
    waiting: [Node; N],
    /// In the owner's top-waiter heap, while this task is that top waiter.
    topping: [Node; N],
    /// Root of the top-waiter heap of what it owns. [`NIL`] = none.
    owned: [u32; N],
    /// Join order. FIFO among equal urgency.
    joined: [u64; N],
    clock: u64,
    died_hooks: [Option<&'static dyn OwnerDiedHook>; KINDS],
    /// Asynchronous lends, free entries have `server == NONE`.
    lends: [AsyncEdge; ASYNC_EDGES],
    /// Entries of `lends` naming each task, so a task with none costs no scan.
    lent_to: [u8; N],
}

/// One lock, interrupts saved off: waiter lists, effective attributes, owned sets, and the walk. Then the donation lock, then the run-queue lock. A linked slot is not reused (`task_exit`).
pub struct Graph<const N: usize> {
    st: SpinLock<State<N>>,
    /// One stable node per client, re-armed only after that client leaves.
    call_nodes: [PiWaiters; N],
    /// Named by `blocked_on` only. First CAS claim wins: lock-free unblock, or a locked path that materializes it.
    lazy: [AtomicBool; N],
    /// Left above its base. Lock-free read: a raised caller takes the locked path.
    raised: [AtomicBool; N],
    /// The task called past its budget's reach, and that is recorded: once in its life, for it can do so in a loop.
    cut_told: [AtomicBool; N],
    /// Published before exit scans lazy edges. A quiet CallTask checks it without the graph lock.
    exited: [AtomicBool; N],
    /// Its code has ended and it gave its PI futexes up, but it lives on to wait for its threads: it owns no PI futex any more, or a
    /// thread that waits for one would wait for the task that waits for it. Set under the graph lock.
    gone: [AtomicBool; N],
    /// Entries of `lends` in use. The tick reads it without the lock.
    lends_live: AtomicU32,
    walks: AtomicU64,
    steps: AtomicU64,
    depth_capped: AtomicU64,
    deadlocks: AtomicU64,
    orphaned: AtomicU64,
    owner_died: AtomicU64,
    lazy_edges: AtomicU64,
    materialized: AtomicU64,
}

/// `canary=pi-lazy-no-materialize`: a locked path leaves a lazy edge lazy, so a later raise does not boost the server.
static CANARY_LAZY_NO_MATERIALIZE: AtomicBool = AtomicBool::new(false);

/// Arm (`false` disarms) the lazy-materialization canary.
pub fn canary_lazy_no_materialize(on: bool) {
    CANARY_LAZY_NO_MATERIALIZE.store(on, Ordering::Relaxed);
}

/// `canary=wait-cycle-unchecked`: the cycle check reports nothing, so a block that closes a cycle is accepted and sleeps for good.
static CANARY_NO_CYCLE_CHECK: AtomicBool = AtomicBool::new(false);

/// Arm (`false` disarms) the cycle-check canary.
pub fn canary_no_cycle_check(on: bool) {
    CANARY_NO_CYCLE_CHECK.store(on, Ordering::Relaxed);
}

/// The kernel's graph: one slot per task.
const SLOTS: usize = azos_limits::MAX_TASKS;
static GRAPH: Graph<SLOTS> = Graph::new();

impl<const N: usize> Default for Graph<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Graph<N> {
    pub const fn new() -> Self {
        Graph {
            st: SpinLock::new(State {
                hooks: None,
                eff: [None; N],
                waiting: [Node::EMPTY; N],
                topping: [Node::EMPTY; N],
                owned: [NIL; N],
                joined: [0; N],
                clock: 0,
                died_hooks: [None; KINDS],
                lends: [AsyncEdge::FREE; ASYNC_EDGES],
                lent_to: [0; N],
            }),
            call_nodes: [const { PiWaiters::new(EdgeKind::CallTask) }; N],
            lazy: [const { AtomicBool::new(false) }; N],
            raised: [const { AtomicBool::new(false) }; N],
            cut_told: [const { AtomicBool::new(false) }; N],
            exited: [const { AtomicBool::new(false) }; N],
            gone: [const { AtomicBool::new(false) }; N],
            lends_live: AtomicU32::new(0),
            walks: AtomicU64::new(0),
            steps: AtomicU64::new(0),
            depth_capped: AtomicU64::new(0),
            deadlocks: AtomicU64::new(0),
            orphaned: AtomicU64::new(0),
            owner_died: AtomicU64::new(0),
            lazy_edges: AtomicU64::new(0),
            materialized: AtomicU64::new(0),
        }
    }

    /// Lock already dropped. The record wakes the log flusher.
    #[cold]
    fn refused(&self, waiter: TaskId, obj: &PiWaiters, c: Cycle) -> WaitError {
        self.deadlocks.fetch_add(1, Ordering::Relaxed);
        if cfg!(feature = "lend-edge-no-cycle-canary") && obj.kind == EdgeKind::CallTask {
            return WaitError::Deadlock;
        }
        record(
            Rule::WaitCycle,
            Verdict::Refuse,
            waiter,
            [obj.kind() as u64, c.closer as u64, c.links as u64],
        );
        WaitError::Deadlock
    }

    /// `waiter` is queued already. Recorded as a cycle of no links closed by the waiter. Graph lock already dropped.
    #[cold]
    fn queued(&self, waiter: TaskId, obj: &PiWaiters) -> WaitError {
        record(
            Rule::WaitCycle,
            Verdict::Refuse,
            waiter,
            [obj.kind() as u64, waiter as u64, 0],
        );
        WaitError::Queued
    }

    /// `past` is the first owner beyond [`PI_MAX_DEPTH`]. Refused when [`EdgeKind::refuses_deep_chain`], else admitted. Lock already dropped. Recorded either way.
    #[cold]
    fn past_bound(&self, waiter: TaskId, obj: &PiWaiters, past: TaskId) -> Result<(), WaitError> {
        let refuse = obj.kind.refuses_deep_chain();
        if refuse {
            self.depth_capped.fetch_add(1, Ordering::Relaxed);
        } else if cfg!(feature = "pi-depth-no-record-canary") {
            return Ok(());
        }
        let verdict = if refuse { Verdict::Refuse } else { Verdict::Admit };
        record(
            Rule::WaitDepth,
            verdict,
            waiter,
            [obj.kind() as u64, past as u64, PI_MAX_DEPTH as u64],
        );
        if refuse {
            Err(WaitError::Deadlock)
        } else {
            Ok(())
        }
    }

    /// The call of `waiter` stands. A `wait-depth` admit record when a budget does not reach the end of its chain. Lock already dropped.
    fn note_left_out(&self, h: &dyn SchedPi, waiter: TaskId, obj: &PiWaiters) {
        if obj.kind != EdgeKind::IpcCall {
            return;
        }
        let Some((caller, server)) = h.left_out(waiter) else { return };
        if self.cut_told.get(caller as usize).is_some_and(|told| !told.swap(true, Ordering::Relaxed)) {
            record(Rule::WaitDepth, Verdict::Admit, caller, [obj.kind() as u64, server as u64, LEND_DEPTH as u64]);
        }
    }

    /// A second call for a kind replaces the first.
    pub fn register_owner_died(&self, kind: EdgeKind, hook: &'static dyn OwnerDiedHook) {
        self.st.lock_irqsave().died_hooks[kind as usize] = Some(hook);
    }

    /// Panics on a second call.
    pub fn register_sched(&self, hooks: &'static dyn SchedPi) {
        let mut st = self.st.lock_irqsave();
        assert!(st.hooks.is_none(), "waitgraph: scheduler registered twice");
        st.hooks = Some(hooks);
    }

    #[inline]
    fn refuses(&self, obj: &PiWaiters, owner: TaskId) -> bool {
        !cfg!(feature = "pi-exited-owner-canary")
            && obj.kind.refuses_exited_owner()
            && (self.exited[owner as usize].load(Ordering::Acquire) || (obj.kind == EdgeKind::FutexPi && self.gone(owner)))
    }

    pub fn gone(&self, t: TaskId) -> bool {
        self.gone.get(t as usize).is_some_and(|g| g.load(Ordering::Acquire))
    }

    /// `t` runs a program again.
    pub fn back(&self, t: TaskId) {
        if let Some(g) = self.gone.get(t as usize) {
            let _st = self.st.lock_irqsave();
            g.store(false, Ordering::Release);
        }
    }

    /// Host builds only. The kernel pays no atomic for a quiet IPC call.
    #[inline(always)]
    fn count_lazy(&self) {
        if cfg!(not(target_os = "none")) {
            self.lazy_edges.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The current client lends to a CallTask worker until it explicitly leaves.
    /// The node is private to the client while unlinked, so setting its initial
    /// owner needs no graph lock. Its address stays valid even across slot reuse.
    /// A client queued on any object already is refused ([`WaitError::Queued`]), a lazy edge is given up.
    #[inline]
    pub fn lend_edge<H: SchedPi>(&'static self, h: &H, task: TaskId, client: TaskId) -> Result<(), WaitError> {
        let obj = self.call_nodes.get(client as usize).ok_or(WaitError::NoOwner)?;
        if task as usize >= N || self.refuses(obj, task) {
            return Err(WaitError::NoOwner);
        }
        // The node's owner is about to change, so the client may not be in its heap (`calltask-double-edge-canary`: not asked).
        if h.blocked_on(client).is_some() && !cfg!(feature = "calltask-double-edge-canary") {
            if self.lazy[client as usize].compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_err() {
                return Err(self.queued(client, obj));
            }
            h.set_blocked_on(client, None);
        }
        obj.owner.store(task, Ordering::Relaxed);
        self.block_on_lazy(h, client, obj)?;
        // Exit publishes before scanning lazy edges. It must see our edge, or
        // we must see the exit and take it back.
        if self.refuses(obj, task) || obj.owner() != Some(task) {
            self.unblock_lazy(h, client, obj, UnblockReason::ObjectGone);
            return Err(WaitError::NoOwner);
        }
        Ok(())
    }

    /// The current client leaves its CallTask edge, even if the worker has exited.
    #[inline]
    pub fn unlend_edge<H: SchedPi>(&'static self, h: &H, client: TaskId) {
        if cfg!(feature = "lend-edge-sticky-canary") {
            return;
        }
        if let Some(obj) = self.call_nodes.get(client as usize) {
            if h.blocked_on(client) == Some(WaitObj::of(obj)) {
                self.unblock_lazy(h, client, obj, UnblockReason::Acquired);
            }
        }
    }

    /// Quiet case inline. `h` is concrete so its accessors inline.
    #[inline]
    pub fn block_on_lazy<H: SchedPi>(&self, h: &H, waiter: TaskId, obj: &PiWaiters) -> Result<(), WaitError> {
        let owner = obj.owner.load(Ordering::Relaxed);
        let Some(lazy) = self.lazy.get(waiter as usize) else {
            return self.block_on(waiter, obj);
        };
        if !obj.kind.lazy_capable() {
            return self.block_on(waiter, obj);
        }
        if owner == NONE || owner as usize >= N || owner == waiter {
            return self.block_on(waiter, obj);
        }
        // An edge already there: a lazy one is given up, a queued waiter is refused (overwritten, it would leave its heap by the wrong object).
        if h.blocked_on(waiter).is_some() && lazy.compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return self.block_on(waiter, obj);
        }
        // Edge first, then the predicate. Locked paths write `raised`, a base, or `blocked_on`, fence, then read `lazy`.
        h.set_blocked_on(waiter, Some(WaitObj::of(obj)));
        lazy.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        // Owner's base, not its effective attribute: a lazy waiter is not in the list, so it must not outlive another boost. An owner already blocked takes the locked path. A DL waiter or owner is never quiet (`quiet_le`): the deadline is read on its own hart.
        let quiet = obj.owner.load(Ordering::Relaxed) == owner
            && !self.raised[waiter as usize].load(Ordering::Relaxed)
            && h.blocked_on(owner).is_none()
            && quiet_le(h.quiet_key(waiter), h.quiet_key(owner));
        if quiet {
            self.count_lazy();
            return Ok(());
        }
        self.block_on_lazy_undo(h, waiter, obj)
    }

    #[inline]
    pub fn block_on_quiet<H: SchedPi>(&self, h: &H, waiter: TaskId, obj: &PiWaiters) -> bool {
        let owner = obj.owner.load(Ordering::Relaxed);
        let Some(lazy) = self.lazy.get(waiter as usize) else { return false };
        if !obj.kind.lazy_capable() || owner == NONE || owner as usize >= N || owner == waiter {
            return false;
        }
        if h.blocked_on(waiter).is_some() {
            return false;
        }
        // Same publish-then-predicate order as `block_on_lazy`.
        h.set_blocked_on(waiter, Some(WaitObj::of(obj)));
        lazy.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        let quiet = obj.owner.load(Ordering::Relaxed) == owner
            && !self.raised[waiter as usize].load(Ordering::Relaxed)
            && h.blocked_on(owner).is_none()
            && quiet_le(h.quiet_key(waiter), h.quiet_key(owner));
        if quiet {
            self.count_lazy();
            return true;
        }
        self.block_on_quiet_undo(h, waiter, obj);
        false
    }

    /// Take the edge back. The lock only if a locked path materialized it.
    #[inline(never)]
    fn block_on_quiet_undo<H: SchedPi>(&self, h: &H, waiter: TaskId, obj: &PiWaiters) {
        if self.lazy[waiter as usize].compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            h.set_blocked_on(waiter, None);
            return;
        }
        self.unblock(waiter, obj, UnblockReason::ObjectGone);
    }

    #[inline(always)]
    pub fn edge_is_quiet<H: SchedPi>(&self, h: &H, waiter: TaskId) -> bool {
        match self.lazy.get(waiter as usize) {
            Some(lazy) => lazy.load(Ordering::Acquire) || h.blocked_on(waiter).is_none(),
            None => true,
        }
    }

    /// Not quiet: drop the edge and [`block_on`], unless a locked path claimed it.
    #[inline(never)]
    fn block_on_lazy_undo<H: SchedPi>(&self, h0: &H, waiter: TaskId, obj: &PiWaiters) -> Result<(), WaitError> {
        let lazy = &self.lazy[waiter as usize];
        if lazy.compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            h0.set_blocked_on(waiter, None);
            return self.block_on(waiter, obj);
        }
        // Materialized by a locked path: in the list, chain not checked yet.
        let mut st = self.st.lock_irqsave();
        let h = hooks(&st);
        if h.blocked_on(waiter) != Some(WaitObj::of(obj)) {
            return Ok(());
        }
        let Some(b) = st.chain_of(h, waiter, WaitObj::of(obj)) else {
            drop(st);
            self.note_left_out(h, waiter, obj);
            return Ok(());
        };
        if matches!(b, Blocked::Cycle(_)) || obj.kind.refuses_deep_chain() {
            self.leave(&mut st, h, waiter, obj);
        }
        drop(st);
        match b {
            Blocked::Cycle(c) => Err(self.refused(waiter, obj, c)),
            Blocked::Deep(past) => self.past_bound(waiter, obj, past),
        }
    }

    /// Into the waiter list at `e`. Returns the owner to walk. Lock held, after a `SeqCst` fence.
    fn materialize(&self, st: &mut State<N>, h: &dyn SchedPi, t: TaskId, e: PiAttr) -> Option<TaskId> {
        let lazy = self.lazy.get(t as usize)?;
        if !lazy.load(Ordering::Acquire) || CANARY_LAZY_NO_MATERIALIZE.load(Ordering::Relaxed) {
            return None;
        }
        if lazy.compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return None;
        }
        let o = h.blocked_on(t)?;
        // SAFETY: `t` is blocked on `o` (the lifetime contract).
        let obj = unsafe { o.get() };
        if !st.insert(h, obj, t, e) {
            return None;
        }
        let owner = obj.owner.load(Ordering::Relaxed);
        self.materialized.fetch_add(1, Ordering::Relaxed);
        slot(owner).filter(|&o| (o as usize) < N)
    }

    /// Harmless only while the owner's base is at least as urgent. A waiter not joined in this hold boosts nothing until the walk.
    fn materialize_waiters_where(&self, h: &dyn SchedPi, hit: impl Fn(WaitObj) -> bool) {
        // `owner-scan-one-hold-canary`: one hold for the whole table.
        let (slots, joins) =
            if cfg!(feature = "owner-scan-one-hold-canary") { (N, N) } else { (MATERIALIZE_SLOTS, MATERIALIZE_JOINS) };
        let mut w = 0;
        while w < N {
            let mut st = self.st.lock_irqsave();
            let (end, mut joined) = ((w + slots).min(N), 0);
            while w < end && joined < joins {
                let t = w as TaskId;
                w += 1;
                if !self.lazy[t as usize].load(Ordering::Acquire) {
                    continue;
                }
                let Some(o) = h.blocked_on(t) else { continue };
                if hit(o) {
                    let e = st.compute_eff(h, t);
                    self.materialize(&mut st, h, t, e);
                    joined += 1;
                }
            }
            drop(st);
        }
    }

    /// [`Self::materialize_waiters_where`] for the objects `owner` owns.
    fn materialize_waiters_of(&self, h: &dyn SchedPi, owner: TaskId) {
        // SAFETY: a task blocked on `o` keeps it alive (the lifetime contract).
        self.materialize_waiters_where(h, |o| unsafe { o.get() }.owner() == Some(owner));
    }

    pub fn block_on(&self, waiter: TaskId, obj: &PiWaiters) -> Result<(), WaitError> {
        let p = self.block_prepare(waiter, obj)?;
        self.block_commit(p)
    }

    pub fn block_prepare(&self, waiter: TaskId, obj: &PiWaiters) -> Result<PendingBlock, WaitError> {
        self.prepare(waiter, obj, false)
    }

    pub fn block_prepare_ownerless(&self, waiter: TaskId, obj: &PiWaiters) -> Result<PendingBlock, WaitError> {
        self.prepare(waiter, obj, true)
    }

    fn prepare(&self, waiter: TaskId, obj: &PiWaiters, ownerless: bool) -> Result<PendingBlock, WaitError> {
        if waiter as usize >= N {
            return Err(WaitError::NoOwner);
        }
        let mut st = self.st.lock_irqsave();
        let h = hooks(&st);
        let owner = obj.owner.load(Ordering::Relaxed);
        if !ownerless && (owner == NONE || owner as usize >= N || self.refuses(obj, owner)) {
            return Err(WaitError::NoOwner);
        }
        if owner == waiter {
            return Err(WaitError::SelfOwned);
        }
        let e = st.compute_eff(h, waiter);
        if !st.insert(h, obj, waiter, e) {
            drop(st);
            return Err(self.queued(waiter, obj));
        }
        // This wait replaces a lazy edge: a queued waiter never reads as lazy.
        let gave_up = self.lazy[waiter as usize].compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_ok();
        debug_assert!(gave_up || h.blocked_on(waiter).is_none(), "waitgraph: a wait neither queued nor lazy");
        h.set_blocked_on(waiter, Some(WaitObj::of(obj)));
        Ok(PendingBlock { waiter, obj: WaitObj::of(obj) })
    }

    pub fn block_commit(&self, p: PendingBlock) -> Result<(), WaitError> {
        let mut st = self.st.lock_irqsave();
        let h = hooks(&st);
        // SAFETY: `p.obj` is enqueued-on by `p.waiter` (the lifetime contract).
        let obj = unsafe { p.obj.get() };
        if h.blocked_on(p.waiter) != Some(p.obj) {
            // Unblocked (woken, timed out) between prepare and commit.
            return Ok(());
        }
        let blocked = st.chain_of(h, p.waiter, p.obj);
        // Another waiter's walk may have lent this one's urgency since the prepare: a refusal takes that back too.
        match blocked {
            Some(Blocked::Cycle(c)) => {
                self.leave(&mut st, h, p.waiter, obj);
                drop(st);
                return Err(self.refused(p.waiter, obj, c));
            }
            Some(Blocked::Deep(past)) if obj.kind.refuses_deep_chain() => {
                self.leave(&mut st, h, p.waiter, obj);
                drop(st);
                return self.past_bound(p.waiter, obj, past);
            }
            _ => {}
        }
        if let Some(owner) = obj.owner() {
            self.walk(&mut st, h, owner);
        }
        drop(st);
        self.note_left_out(h, p.waiter, obj);
        match blocked {
            Some(Blocked::Deep(past)) => self.past_bound(p.waiter, obj, past),
            _ => Ok(()),
        }
    }

    #[inline]
    pub fn unblock_lazy<H: SchedPi>(&self, h: &H, waiter: TaskId, obj: &PiWaiters, why: UnblockReason) {
        // Never in the list, so it boosted nothing.
        if let Some(lazy) = self.lazy.get(waiter as usize) {
            if lazy.load(Ordering::Acquire)
                && h.blocked_on(waiter) == Some(WaitObj::of(obj))
                && lazy.compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_ok()
            {
                h.set_blocked_on(waiter, None);
                return;
            }
        }
        self.unblock(waiter, obj, why)
    }

    #[inline(never)]
    pub fn unblock(&self, waiter: TaskId, obj: &PiWaiters, _why: UnblockReason) {
        if waiter as usize >= N {
            return;
        }
        let mut st = self.st.lock_irqsave();
        let h = hooks(&st);
        // Not in a list. The dequeue only clears `blocked_on`.
        let _ = self.lazy[waiter as usize].compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed);
        self.leave(&mut st, h, waiter, obj);
    }

    /// `waiter` is off `obj`, and what its urgency lent goes with it. Lock held.
    fn leave(&self, st: &mut State<N>, h: &dyn SchedPi, waiter: TaskId, obj: &PiWaiters) {
        st.dequeue(h, waiter, obj);
        if let Some(owner) = obj.owner() {
            self.walk(st, h, owner);
        }
    }

    pub fn release(&self, owner: TaskId, obj: &PiWaiters) -> Option<TaskId> {
        let mut st = self.st.lock_irqsave();
        let h = hooks(&st);
        if obj.owner.load(Ordering::Relaxed) != owner {
            debug_assert!(false, "waitgraph: release by a task that is not the owner");
            return slot(obj.head.load(Ordering::Relaxed));
        }
        st.top_leaves(obj);
        obj.owner.store(NONE, Ordering::Relaxed);
        if (owner as usize) < N {
            self.walk(&mut st, h, owner);
        }
        slot(obj.head.load(Ordering::Relaxed))
    }

    pub fn set_owner(&self, obj: &PiWaiters, owner: Option<TaskId>) {
        let mut st = self.st.lock_irqsave();
        let new = match owner {
            Some(t) if (t as usize) < N && !self.refuses(obj, t) => t,
            _ => NONE,
        };
        let old = obj.owner.load(Ordering::Relaxed);
        if old == new {
            return;
        }
        st.top_leaves(obj);
        obj.owner.store(new, Ordering::Relaxed);
        st.top_joins(obj);
        // Before registration nothing can be enqueued: no walk to run.
        let Some(h) = st.hooks else { return };
        // Joined before the new owner is walked. Dekker with `block_on_lazy`: owner, fence, lazy flags here. The owner is already stored, so a later lazy call sees it.
        if obj.kind.lazy_capable() {
            drop(st);
            fence(Ordering::SeqCst);
            self.materialize_waiters_where(h, |o| o == WaitObj::of(obj));
            st = self.st.lock_irqsave();
        }
        if old != NONE {
            self.walk(&mut st, h, old);
        }
        if new != NONE {
            self.walk(&mut st, h, new);
        }
    }

    pub fn top_waiter(&self, obj: &PiWaiters) -> Option<(TaskId, PiAttr)> {
        let st = self.st.lock_irqsave();
        let t = slot(obj.head.load(Ordering::Relaxed))?;
        let h = st.hooks?;
        Some((t, st.eff_of(h, t)))
    }

    pub fn owner_exited(&self, obj: &PiWaiters) -> bool {
        let _st = self.st.lock_irqsave();
        let owner = obj.owner.load(Ordering::Relaxed);
        owner != NONE && (owner as usize) < N && self.refuses(obj, owner)
    }

    pub fn attr_changed(&self, t: TaskId) {
        if t as usize >= N {
            return;
        }
        let Some(h) = self.st.lock_irqsave().hooks else { return };
        // The new base was stored before this call. After the fence a lazy call on or by `t` is seen here or saw that base.
        fence(Ordering::SeqCst);
        self.materialize_waiters_of(h, t);
        let mut st = self.st.lock_irqsave();
        // A new base may have overwritten a live boost. Put the boost back, then walk.
        let e = st.compute_eff(h, t);
        let raised = e > h.base_attr(t);
        if raised {
            h.boost(t, e);
        }
        self.raised[t as usize].store(raised, Ordering::Relaxed);
        // `t`'s own lazy call: its server re-reads `t` from the list.
        let up = self.materialize(&mut st, h, t, e);
        self.walk(&mut st, h, t);
        if let Some(o) = up {
            self.walk(&mut st, h, o);
        }
    }

    pub fn task_exit(&self, t: TaskId) {
        self.exit_inner(t, true)
    }

    pub fn task_reset(&self, t: TaskId) {
        self.exit_inner(t, false)
    }

    /// `obj` lost its owner `t`. No lock held.
    fn owner_left(&self, obj: &PiWaiters, t: TaskId, hook: Option<&'static dyn OwnerDiedHook>) {
        match hook {
            Some(hk) => {
                self.owner_died.fetch_add(1, Ordering::Relaxed);
                hk.owner_died(obj, t);
            }
            None => {
                self.orphaned.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// `t` lives on: the objects of `kind` it owns go to their waiters, as at [`task_exit`](Self::task_exit). Its other waiters stay
    /// and keep lending to it. A waiter that comes during the call waits on a live owner, unless the code of `t` `ends` here: from
    /// before the first hand-over it owns no PI futex, so one that comes is refused, and one that came is found below.
    pub fn release_owned(&self, t: TaskId, kind: EdgeKind, ends: bool) {
        if t as usize >= N {
            return;
        }
        if ends {
            let _st = self.st.lock_irqsave();
            self.gone[t as usize].store(true, Ordering::Release);
        }
        // By waiter, one lock hold each: the owned set is a heap with other kinds in it.
        for w in 0..N as TaskId {
            // From the end of `t`'s boost until the hook has woken: `t` could lose the CPU between the two and leave them asleep.
            let _whole = critical_section();
            let (obj, hook) = {
                let mut st = self.st.lock_irqsave();
                if st.owned[t as usize] == NIL {
                    return;
                }
                let Some(h) = st.hooks else { return };
                let Some(o) = h.blocked_on(w) else { continue };
                // SAFETY: `blocked_on` names it under the graph lock (the lifetime contract).
                let obj = unsafe { o.get() };
                if obj.kind != kind || obj.owner() != Some(t) {
                    continue;
                }
                let hook = st.owner_leaves(obj);
                self.walk(&mut st, h, t);
                (obj, hook)
            };
            self.owner_left(obj, t, hook);
        }
    }

    fn exit_inner(&self, t: TaskId, dispatch: bool) {
        if t as usize >= N {
            return;
        }
        // Lazy waiters join first. A lazy-only node is not linked and would keep naming the dead slot, which a reused slot then inherits.
        let hooks = {
            let st = self.st.lock_irqsave();
            // Under the lock that reads the owned set. An owner recorded after this is refused. One recorded before is in the set if it has waiters.
            self.exited[t as usize].store(dispatch, Ordering::Release);
            self.gone[t as usize].store(false, Ordering::Release);
            st.hooks
        };
        if let Some(h) = hooks {
            fence(Ordering::SeqCst);
            self.materialize_waiters_of(h, t);
        }
        // Detach one object at a time, then the hook with the lock dropped. The hook takes the client's lock, which orders before the graph lock (`EOWNERDEAD`). No hook: waiters stay queued. The object stays live. It still has waiters.
        loop {
            let (obj, hook) = {
                let mut st = self.st.lock_irqsave();
                let top = st.owned[t as usize];
                if top == NIL {
                    break;
                }
                let Some(o) = hooks.and_then(|h| h.blocked_on(top)) else { break };
                // SAFETY: a top waiter's edge names the object it tops, and an object with waiters is live.
                let obj = unsafe { o.get() };
                (obj, st.owner_leaves(obj).filter(|_| dispatch))
            };
            self.owner_left(obj, t, hook);
        }
        let mut st = self.st.lock_irqsave();
        // Not in a list. The dequeue only clears it.
        self.lazy[t as usize].store(false, Ordering::Relaxed);
        self.raised[t as usize].store(false, Ordering::Relaxed);
        self.cut_told[t as usize].store(false, Ordering::Relaxed);
        // Parked on exit: off the list, `blocked_on` cleared, old owner walked down.
        if let Some(h) = st.hooks {
            if let Some(o) = h.blocked_on(t) {
                // SAFETY: `t` is enqueued on `o` (the lifetime contract).
                let obj = unsafe { o.get() };
                st.dequeue(h, t, obj);
                if let Some(owner) = obj.owner() {
                    if (owner as usize) < N {
                        self.walk(&mut st, h, owner);
                    }
                }
            }
        }
        while st.lend_take(|e| e.server == t).is_some() {
            self.lends_live.fetch_sub(1, Ordering::Relaxed);
        }
        st.eff[t as usize] = None;
        st.waiting[t as usize] = Node::EMPTY;
    }

    /// `None`: not in the graph, so the base stands.
    pub fn effective(&self, t: TaskId) -> Option<PiAttr> {
        if t as usize >= N {
            return None;
        }
        self.st.lock_irqsave().eff[t as usize]
    }

    pub fn stats(&self) -> WalkStats {
        WalkStats {
            walks: self.walks.load(Ordering::Relaxed),
            steps: self.steps.load(Ordering::Relaxed),
            depth_capped: self.depth_capped.load(Ordering::Relaxed),
            deadlocks: self.deadlocks.load(Ordering::Relaxed),
            orphaned: self.orphaned.load(Ordering::Relaxed),
            owner_died: self.owner_died.load(Ordering::Relaxed),
            lazy_edges: self.lazy_edges.load(Ordering::Relaxed),
            materialized: self.materialized.load(Ordering::Relaxed),
        }
    }

    /// The attributes end at `t`; who pays for band time may differ for `asks` tasks from here down the chain
    /// ([`SchedPi::payer_changed`]). Graph lock held.
    fn tell_payers(&self, h: &dyn SchedPi, mut t: TaskId, asks: usize) {
        for _ in 0..asks {
            h.payer_changed(t);
            match h.blocked_on(t).and_then(|o| o.peek().1) {
                Some(next) if (next as usize) < N && next != t => t = next,
                _ => return,
            }
        }
    }

    /// Recompute, tell the scheduler, continue at the object's owner. Stops when nothing changes, or at the depth cap (counted). Each step is O(log MAX_TASKS).
    fn walk(&self, st: &mut State<N>, h: &dyn SchedPi, start: TaskId) {
        self.walks.fetch_add(1, Ordering::Relaxed);
        let cap = depth_cap();
        let mut asks = cap.min(LEND_ASKS);
        let mut t = start;
        for _ in 0..cap {
            self.steps.fetch_add(1, Ordering::Relaxed);
            let old = st.eff_of(h, t);
            let new = st.compute_eff(h, t);
            st.eff[t as usize] = Some(new);
            if new == old {
                self.tell_payers(h, t, asks);
                return;
            }
            if asks > 0 {
                h.payer_changed(t);
                asks -= 1;
            }
            // Above the base is a boost. The base itself may have moved (`attr_changed`).
            let raised = new > h.base_attr(t);
            if raised {
                h.boost(t, new);
            } else {
                h.unboost(t, new);
            }
            self.raised[t as usize].store(raised, Ordering::Relaxed);
            // Dekker with `block_on_lazy`: `raised` before `lazy`.
            fence(Ordering::SeqCst);
            if let Some(next) = self.materialize(st, h, t, new) {
                if next == start {
                    return;
                }
                t = next;
                continue;
            }
            let Some(o) = h.blocked_on(t) else { return };
            // SAFETY: `t` is enqueued on `o` (the lifetime contract).
            let obj = unsafe { o.get() };
            if st.remove(h, obj, t) {
                st.insert(h, obj, t, new);
            }
            match obj.owner() {
                Some(next) if (next as usize) < N && next != start => t = next,
                _ => return,
            }
        }
        // Counted only when the next owner still had something to inherit. A chain exactly `cap` long is not capped.
        if st.compute_eff(h, t) != st.eff_of(h, t) {
            self.depth_capped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn hooks<const N: usize>(st: &State<N>) -> &'static dyn SchedPi {
    st.hooks.expect("waitgraph: used before register_sched")
}

impl<const N: usize> State<N> {

    fn eff_of(&self, h: &dyn SchedPi, t: TaskId) -> PiAttr {
        self.eff[t as usize].unwrap_or_else(|| h.base_attr(t))
    }

    /// Base, or the top waiter of what `t` owns when that is more urgent.
    fn compute_eff(&self, h: &dyn SchedPi, t: TaskId) -> PiAttr {
        let base = h.base_attr(t);
        let e = self.lent_top(t).map_or(base, |a| base.max_urgent(a));
        match self.owned[t as usize] {
            NIL => e,
            top => e.max_urgent(self.eff_of(h, top)),
        }
    }

    /// `eff`, then `joined`: does `x` come before `y`?
    fn order<'a>(eff: &'a [Option<PiAttr>; N], joined: &'a [u64; N], h: &'a dyn SchedPi) -> impl Fn(u32, u32) -> bool + 'a {
        move |x, y| {
            let at = |t: u32| eff[t as usize].unwrap_or_else(|| h.base_attr(t));
            let (a, b) = (at(x), at(y));
            a > b || (a == b && joined[x as usize] < joined[y as usize])
        }
    }

    /// Detaches `obj` from its owner. Who tells the waiters.
    fn owner_leaves(&mut self, obj: &PiWaiters) -> Option<&'static dyn OwnerDiedHook> {
        self.top_leaves(obj);
        obj.owner.store(NONE, Ordering::Relaxed);
        if CANARY_OWNER_DIED_SILENT.load(Ordering::Relaxed) { None } else { self.died_hooks[obj.kind as usize] }
    }

    /// Before the owner or the top changes.
    fn top_leaves(&mut self, obj: &PiWaiters) {
        let (owner, top) = (obj.owner.load(Ordering::Relaxed), obj.head.load(Ordering::Relaxed));
        if (owner as usize) >= N || top == NONE {
            return;
        }
        let Some(h) = self.hooks else { return };
        let first = Self::order(&self.eff, &self.joined, h);
        self.owned[owner as usize] = pi_heap::remove(&mut self.topping, self.owned[owner as usize], top, &first);
    }


    fn top_joins(&mut self, obj: &PiWaiters) {
        let (owner, top) = (obj.owner.load(Ordering::Relaxed), obj.head.load(Ordering::Relaxed));
        if (owner as usize) >= N || top == NONE {
            return;
        }
        let Some(h) = self.hooks else { return };
        let first = Self::order(&self.eff, &self.joined, h);
        if let Some(root) = pi_heap::insert(&mut self.topping, self.owned[owner as usize], top, &first) {
            self.owned[owner as usize] = root;
        }
    }

    /// At `e`, after every waiter at least as urgent. The owner's heap follows the top. `false`, with nothing changed, when `t` is queued already.
    fn insert(&mut self, h: &dyn SchedPi, obj: &PiWaiters, t: TaskId, e: PiAttr) -> bool {
        // Before the keys: they order the heap `t` is in.
        if pi_heap::taken(&self.waiting, t) {
            return false;
        }
        self.eff[t as usize] = Some(e);
        self.clock += 1;
        self.joined[t as usize] = self.clock;
        let old = obj.head.load(Ordering::Relaxed);
        let first = Self::order(&self.eff, &self.joined, h);
        let Some(new) = pi_heap::insert(&mut self.waiting, old, t, &first) else { return false };
        drop(first);
        if new != old {
            self.top_leaves(obj);
            obj.head.store(new, Ordering::Relaxed);
            self.top_joins(obj);
        }
        obj.count.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// `false` when `t` is not there. The owner's heap follows the top.
    fn remove(&mut self, h: &dyn SchedPi, obj: &PiWaiters, t: TaskId) -> bool {
        if !self.waits_on(h, obj, t) {
            return false;
        }
        let old = obj.head.load(Ordering::Relaxed);
        if old == t {
            self.top_leaves(obj);
        }
        let first = Self::order(&self.eff, &self.joined, h);
        let new = pi_heap::remove(&mut self.waiting, old, t, &first);
        drop(first);
        if old == t {
            obj.head.store(new, Ordering::Relaxed);
            self.top_joins(obj);
        }
        obj.count.fetch_sub(1, Ordering::Relaxed);
        true
    }

    /// One heap at most. A lazy edge is in none.
    fn waits_on(&self, h: &dyn SchedPi, obj: &PiWaiters, t: TaskId) -> bool {
        self.waiting[t as usize].in_heap()
            && (obj.head.load(Ordering::Relaxed) == t || h.blocked_on(t) == Some(WaitObj::of(obj)))
    }

    /// Off the waiters, `blocked_on` cleared. No walk.
    fn dequeue(&mut self, h: &dyn SchedPi, t: TaskId, obj: &PiWaiters) {
        self.remove(h, obj, t);
        if h.blocked_on(t) == Some(WaitObj::of(obj)) {
            h.set_blocked_on(t, None);
        }
    }

    /// A cycle, or more than [`PI_MAX_DEPTH`] owners ahead ([`Blocked::Deep`], a longer cycle included). Follows owner then `blocked_on`.
    fn chain_of(&self, h: &dyn SchedPi, waiter: TaskId, obj: WaitObj) -> Option<Blocked> {
        if CANARY_NO_CYCLE_CHECK.load(Ordering::Relaxed) {
            return None;
        }
        // Dekker with `block_on_lazy`: this waiter's `blocked_on` before the owners'.
        fence(Ordering::SeqCst);
        // `pi-depth-short-canary`: a chain exactly at the bound is refused.
        let bound = if cfg!(feature = "pi-depth-short-canary") { PI_MAX_DEPTH - 1 } else { PI_MAX_DEPTH };
        let mut seen = [0usize; PI_MAX_DEPTH];
        let mut o = obj;
        for k in 0..=bound {
            // SAFETY: objects on a chain are named by a `blocked_on`.
            let owner = (unsafe { o.get() }).owner()?;
            if owner == waiter {
                return Some(Blocked::Cycle(Cycle { closer: owner, links: k as u8 + 1 }));
            }
            if owner as usize >= N {
                return None;
            }
            if k == bound {
                return Some(Blocked::Deep(owner));
            }
            seen[k] = o.addr();
            let next = h.blocked_on(owner)?;
            if seen[..=k].contains(&next.addr()) {
                return Some(Blocked::Cycle(Cycle { closer: owner, links: k as u8 + 1 }));
            }
            o = next;
        }
        None
    }
}

#[derive(Clone, Copy)]
enum Blocked {
    Cycle(Cycle),
    /// More than [`PI_MAX_DEPTH`] owners ahead; the first past the bound.
    Deep(TaskId),
}

/// Where a refused block's cycle closed.
#[derive(Clone, Copy)]
struct Cycle {
    /// The waiter itself, or the owner of an object the chain met twice.
    closer: TaskId,
    /// Owner links followed to find it.
    links: u8,
}

/// Recorded owner has exited and its slot is not reused. Recorded before the exit, with no waiter, it is not in the owned set the exit walks.
pub fn owner_exited(obj: &PiWaiters) -> bool {
    GRAPH.owner_exited(obj)
}

/// Once, before the first block. A second call panics.
pub fn register_sched(hooks: &'static dyn SchedPi) {
    GRAPH.register_sched(hooks)
}

/// Enqueue by effective attribute, set `blocked_on`, walk from the owner. The caller sleeps and calls [`unblock`] on wake.
/// Task context, preemption on, at most the object's own SpinLock. On `Err` nothing changed.
pub fn block_on(waiter: TaskId, obj: &PiWaiters) -> Result<(), WaitError> {
    let pending = block_prepare(waiter, obj)?;
    block_commit(pending)
}

/// The current client lends to a CallTask worker. Keep the edge across timer wakes.
#[inline]
pub fn lend_edge<H: SchedPi>(h: &H, task: TaskId, client: TaskId) -> Result<(), WaitError> {
    GRAPH.lend_edge(h, task, client)
}

/// Retire the client's CallTask edge before any other graph wait.
#[inline]
pub fn unlend_edge<H: SchedPi>(h: &H, client: TaskId) {
    GRAPH.unlend_edge(h, client)
}

/// No graph lock when the waiter carries no boost, the owner is not blocked, and the waiter's base is not more urgent (`quiet_le`, neither `Dl`). Otherwise [`block_on`].
/// Only [`EdgeKind::lazy_capable`]. [`top_waiter`] and [`release`] do not see a lazy waiter. The matching [`unblock_lazy`] is O(1).
#[inline]
pub fn block_on_lazy<H: SchedPi>(h: &H, waiter: TaskId, obj: &PiWaiters) -> Result<(), WaitError> {
    GRAPH.block_on_lazy(h, waiter, obj)
}

/// Quiet case for the IPC fast path (`IPC_FASTPATH`). `false` leaves no edge. The lock is taken only to undo an edge materialized between the publish and the predicate.
#[inline]
pub fn block_on_quiet<H: SchedPi>(h: &H, waiter: TaskId, obj: &PiWaiters) -> bool {
    GRAPH.block_on_quiet(h, waiter, obj)
}

/// Still lazy, so it boosts nothing. `true` with no edge. A walk may materialize it immediately after.
#[inline(always)]
pub fn edge_is_quiet<H: SchedPi>(h: &H, waiter: TaskId) -> bool {
    GRAPH.edge_is_quiet(h, waiter)
}

/// Enqueue under the client's SpinLock so a wake cannot slip between the check and the enqueue. No walk. One client SpinLock.
pub fn block_prepare(waiter: TaskId, obj: &PiWaiters) -> Result<PendingBlock, WaitError> {
    GRAPH.block_prepare(waiter, obj)
}

/// The walk, before the waiter sleeps. At most the object's own lock. On `Err(Deadlock)` the waiter is dequeued again.
pub fn block_commit(p: PendingBlock) -> Result<(), WaitError> {
    GRAPH.block_commit(p)
}

/// [`block_prepare`] when there may be no owner (kmutex steal). No owner: nothing linked, and the next [`PiWaiters::set_owner`] boosts the taker. Never `NoOwner` for a valid waiter.
pub fn block_prepare_ownerless(waiter: TaskId, obj: &PiWaiters) -> Result<PendingBlock, WaitError> {
    GRAPH.block_prepare_ownerless(waiter, obj)
}

/// Enqueued, not yet walked. Dropping it unwalked leaves the owner unboosted.
#[must_use]
pub struct PendingBlock {
    pub waiter: TaskId,
    pub obj: WaitObj,
}

/// Dequeue, clear `blocked_on`, walk the owner down. The waiter or its waker. At most the object's own SpinLock.
pub fn unblock(waiter: TaskId, obj: &PiWaiters, why: UnblockReason) {
    GRAPH.unblock(waiter, obj, why)
}

/// A lazy edge drops in O(1) with no graph lock. Anything else is [`unblock`].
#[inline]
pub fn unblock_lazy<H: SchedPi>(h: &H, waiter: TaskId, obj: &PiWaiters, why: UnblockReason) {
    GRAPH.unblock_lazy(h, waiter, obj, why)
}

/// Drop the owner's PI contribution and return the top waiter. The client names the next owner. At most the object's own SpinLock.
pub fn release(owner: TaskId, obj: &PiWaiters) -> Option<TaskId> {
    GRAPH.release(owner, obj)
}

/// Most urgent waiter and its effective attribute. Not from an interrupt handler.
pub fn top_waiter(obj: &PiWaiters) -> Option<(TaskId, PiAttr)> {
    GRAPH.top_waiter(obj)
}

/// Base attribute moved (`sched_setattr`, a DL replenishment). Re-sort and walk. No run-queue lock. A no-op before [`register_sched`].
pub fn attr_changed(t: TaskId) {
    GRAPH.attr_changed(t)
}

/// Detach every object `t` still owns. A registered [`OwnerDiedHook`] wakes the waiters. Otherwise they stay queued. Robust PI futexes are handed over first.
/// Interrupts on, no SpinLock held. Idempotent.
pub fn task_exit(t: TaskId) {
    GRAPH.task_exit(t)
}

/// `t` execs, or its code `ends` and it lives on for its threads: its objects of `kind` go to their waiters. Interrupts on, no
/// SpinLock held.
pub fn release_owned(t: TaskId, kind: EdgeKind, ends: bool) {
    GRAPH.release_owned(t, kind, ends)
}

/// Has the code of `t` ended, with its PI futexes given up ([`release_owned`])? Until it exits or is [`back`].
pub fn gone(t: TaskId) -> bool {
    GRAPH.gone(t)
}

/// `t`, whose code had ended, runs a new image: it can own PI futexes again.
pub fn back(t: TaskId) {
    GRAPH.back(t)
}

/// [`task_exit`] on slot reuse. Detach only, never [`OwnerDiedHook`]: the new task is not running yet.
pub fn task_reset(t: TaskId) {
    GRAPH.task_reset(t)
}

/// Once per kind, before a task can exit owning one.
pub fn register_owner_died(kind: EdgeKind, hook: &'static dyn OwnerDiedHook) {
    GRAPH.register_owner_died(kind, hook)
}

/// `canary=owner-died-silent`: [`task_exit`] skips every [`OwnerDiedHook`] and only detaches, so waiters on a dead owner's object are never woken.
static CANARY_OWNER_DIED_SILENT: AtomicBool = AtomicBool::new(false);

/// Arm the `owner-died-silent` canary. `false` disarms it.
pub fn canary_owner_died_silent(on: bool) {
    CANARY_OWNER_DIED_SILENT.store(on, Ordering::Relaxed);
}

/// `None`: the base stands. Where a boosted owner's inherited absolute deadline is read.
pub fn effective(t: TaskId) -> Option<PiAttr> {
    GRAPH.effective(t)
}

/// Walks, steps, depth-cap hits, deadlocks. Relaxed.
pub fn stats() -> WalkStats {
    GRAPH.stats()
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct WalkStats {
    pub walks: u64,
    pub steps: u64,
    /// Walks cut at PI_MAX_DEPTH with inheritance left, and waits refused past it.
    pub depth_capped: u64,
    pub deadlocks: u64,
    /// Detached with waiters and no [`OwnerDiedHook`]. The waiters stay queued.
    pub orphaned: u64,
    /// Handed to [`OwnerDiedHook`] (`EOWNERDEAD` wakes).
    pub owner_died: u64,
    /// Recorded without the graph lock. Host only. On `target_os = "none"` the quiet IPC call pays no atomic, and this stays 0.
    pub lazy_edges: u64,
    /// A locked path put them in the list (a raised caller, a lowered owner).
    pub materialized: u64,
}
