// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Busy bit and owner change together under `st`, and `st` is never held across a sleep. A zero bound or atomic context answers `Busy` at once.
//! The wait samples the generation before sleeping, so a release in between is not lost.
//! Runtime canary `canary=claim-no-donate`: no waiter enters the graph.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::preempt::{critical_section, PreemptGuard};
use crate::spinlock::SpinLock;
use crate::waitgraph::{self, EdgeKind, PiWaiters, TaskId, UnblockReason};
use crate::waitqueue::{caller_tid, WaitQueue};
use crate::waitstat::Site;

azos_common::ro_hook! {
    /// The wait-graph id (the scheduler slot) of a TID; registered by the
    /// kernel at boot ([`set_graph_id`]). This crate does not depend on the
    /// scheduler.
    static GRAPH_ID: fn(tid: u32) -> Option<TaskId>;
}

/// Install the TID to graph-id map (kernel boot, once, before any task takes
/// a claim).
pub fn set_graph_id(f: fn(tid: u32) -> Option<TaskId>) {
    GRAPH_ID.set(f);
}

fn graph_id(tid: u32) -> Option<TaskId> {
    GRAPH_ID.get().and_then(|f| f(tid))
}

static CANARY_NO_DONATE: AtomicBool = AtomicBool::new(false);

/// Arm `canary=claim-no-donate` (boot, once): waiters lend nothing.
pub fn canary_no_donate() {
    CANARY_NO_DONATE.store(true, Ordering::Relaxed);
}

/// What a waiter carries between its sleeps: its graph id while it sits in
/// the wait graph.
#[derive(Clone, Copy, Default)]
pub struct ClaimWait {
    graph: Option<TaskId>,
}

/// The donation state of one claim.
pub struct ClaimPi {
    st: SpinLock<()>,
    /// The claim's wait-graph node.
    node: PiWaiters,
}

impl ClaimPi {
    pub const fn new() -> Self {
        ClaimPi { st: SpinLock::new(()), node: PiWaiters::new(EdgeKind::Claim) }
    }

    /// Whether a waiter is queued behind the owner.
    pub fn has_waiters(&self) -> bool {
        self.node.has_waiters()
    }

    /// Take the claim if `take()` succeeds, recording `me` as its owner in
    /// the same section. A waiter in the graph leaves its edge here.
    pub fn try_take(&self, take: impl FnOnce() -> bool, owner: &AtomicU32, me: u32, w: &mut ClaimWait) -> bool {
        let _g = self.st.lock();
        if !take() {
            return false;
        }
        owner.store(me, Ordering::SeqCst);
        if let Some(id) = w.graph.take() {
            waitgraph::unblock(id, &self.node, UnblockReason::Acquired);
        }
        self.node.set_owner(graph_id(me));
        true
    }

    /// Before a sleep: enter the graph behind the current owner, once.
    pub fn lend(&self, owner: &AtomicU32, me: u32, w: &mut ClaimWait) {
        if CANARY_NO_DONATE.load(Ordering::Relaxed) || cfg!(feature = "pi-owner-no-lend-canary") {
            return;
        }
        if me == u32::MAX || w.graph.is_some() {
            return; // no scheduler yet, or already behind the owner
        }
        let Some(id) = graph_id(me) else { return };
        let n = &self.node;
        let pending = {
            let _g = self.st.lock();
            let o = owner.load(Ordering::SeqCst);
            if o == 0 || o == u32::MAX || o == me || n.owner().is_none() {
                None
            } else {
                waitgraph::block_prepare(id, n).ok()
            }
        };
        if let Some(p) = pending {
            if waitgraph::block_commit(p).is_ok() {
                w.graph = Some(id);
            }
        }
    }

    /// A waiter that gave up: leave the graph, so the owner drops what this
    /// waiter lent it.
    #[inline]
    pub fn leave(&self, w: &mut ClaimWait) {
        if cfg!(feature = "pi-owner-no-leave-canary") {
            return;
        }
        let _g = self.st.lock();
        if let Some(id) = w.graph.take() {
            waitgraph::unblock(id, &self.node, UnblockReason::Timeout);
        }
    }

    /// Release: clear the owner, release the graph's boost and run `free` (the busy bit) under `st`.
    /// The caller wakes the waiters under the guard: its boost is gone, and without the CPU it would leave them asleep on a free claim.
    #[must_use = "the waiters are woken before it is dropped"]
    pub fn release(&self, owner: &AtomicU32, free: impl FnOnce()) -> PreemptGuard {
        let whole = critical_section();
        let _g = self.st.lock();
        owner.store(0, Ordering::SeqCst);
        let n = &self.node;
        if let Some(id) = n.owner() {
            let _ = waitgraph::release(id, n);
            n.set_owner(None);
        }
        free();
        whole
    }
}

/// Why [`PiOwner::own`] did not give the ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnError {
    /// Owned, and the caller cannot wait: atomic context, a zero bound, or it
    /// owns it itself.
    Busy,
    /// Owned past the caller's bound.
    TimedOut,
}

/// One owner at a time, with a bounded wait that lends its priority.
pub struct PiOwner {
    /// The owner's TID; 0 free.
    owner: AtomicU32,
    /// Bumped at every release.
    gen: AtomicU32,
    pi: ClaimPi,
    wq: WaitQueue,
}

/// A TID a wake reaches.
const fn is_task(tid: u32) -> bool {
    tid != 0 && tid != u32::MAX && tid & (1 << 31) == 0
}

impl PiOwner {
    pub const fn new() -> Self {
        PiOwner { owner: AtomicU32::new(0), gen: AtomicU32::new(0), pi: ClaimPi::new(), wq: WaitQueue::new() }
    }

    /// The owner's TID, 0 when free.
    pub fn owner(&self) -> u32 {
        self.owner.load(Ordering::SeqCst)
    }

    /// Tasks queued in the wait graph behind the owner.
    pub fn has_waiters(&self) -> bool {
        self.pi.has_waiters()
    }

    /// Own it, or wait for at most `bound_ns` (`now_ns` reads the clock the
    /// bound is in) while the owner runs at the waiter's priority. Never
    /// sleeps when `may_sleep` is false or `bound_ns` is 0: `Busy`. Task
    /// context, no `SpinLock` held when it may sleep.
    // #[inline] on own, disown and leave: the crates build without LTO, and a
    // non-generic function nobody calls would still be linked into every image.
    #[inline]
    pub fn own(&self, bound_ns: u64, may_sleep: bool, now_ns: &dyn Fn() -> u64) -> Result<(), OwnError> {
        let caller = caller_tid();
        let me = if caller == 0 { u32::MAX } else { caller };
        let sleeps = (bound_ns > 0 || cfg!(feature = "pi-owner-zero-bound-waits-canary"))
            && (may_sleep || cfg!(feature = "pi-owner-atomic-sleeps-canary"))
            && is_task(me);
        let deadline = if sleeps { now_ns().saturating_add(bound_ns) } else { 0 };
        let mut w = ClaimWait::default();
        loop {
            let early = if cfg!(feature = "pi-owner-lost-wake-canary") { None } else { Some(self.gen.load(Ordering::SeqCst)) };
            let took = || self.owner.compare_exchange(0, me, Ordering::SeqCst, Ordering::SeqCst).is_ok();
            if self.pi.try_take(took, &self.owner, me, &mut w) {
                return Ok(());
            }
            if !sleeps || self.owner.load(Ordering::SeqCst) == me {
                return Err(OwnError::Busy);
            }
            let left = deadline.saturating_sub(now_ns());
            if left == 0 {
                self.pi.leave(&mut w);
                return Err(if cfg!(feature = "pi-owner-timeout-as-busy-canary") { OwnError::Busy } else { OwnError::TimedOut });
            }
            self.pi.lend(&self.owner, me, &mut w);
            let gen = early.unwrap_or_else(|| self.gen.load(Ordering::SeqCst));
            self.wq.wait_if_for_ns(Site::SpiBus, left, || self.gen.load(Ordering::SeqCst) == gen);
        }
    }

    /// Give the ownership back and wake the waiters.
    #[inline]
    pub fn disown(&self) {
        let _whole = self.pi.release(&self.owner, || {});
        self.gen.fetch_add(1, Ordering::SeqCst);
        if !cfg!(feature = "pi-owner-no-wake-canary") {
            self.wq.wake_all();
        }
    }
}
