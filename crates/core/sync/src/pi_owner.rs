// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Priority inheritance for a resource whose owner keeps it across waits for a
//! device (a claim, a bus session), and the bounded wait of a task that finds
//! it owned.
//!
//! # [`ClaimPi`]
//!
//! The claim is an `EdgeKind::Claim` object of the wait graph (`st` being its
//! lock), and a waiter blocks on it behind the owner, so the owner runs at its
//! most urgent waiter's attribute (a fair waiter lends its level, so
//! `log-flush` lends its weight), with the graph's cycle check and owner-exit
//! detach.
//!
//! * **Take:** the busy bit and the owner change together under `st`, so a
//!   waiter that sees the claim taken sees who took it, and the node's owner
//!   is set in the same section; a waiter that takes it leaves its edge.
//! * **Wait:** before its first sleep a waiter enters the graph behind the
//!   owner, once (the graph follows a change of owner itself).
//! * **Leave:** a waiter that gives up (its bound passed) leaves the graph
//!   with `UnblockReason::Timeout`, and the owner's boost drops with it.
//! * **Release:** under `st` the owner is cleared, the graph's boost released
//!   and the claim freed.
//! * **Owner exit:** a task cannot exit holding a claim: the claim is RAII,
//!   and a task that panics holding one is not contained (the panic policy's
//!   check 4: reset).
//!
//! `st` is held for a few stores and the graph calls, never across a sleep
//! or device I/O; claims are task context only, so it needs no interrupt
//! masking. Without the graph-id hook (host tests, before boot) a waiter only
//! sleeps.
//!
//! Runtime canary `canary=claim-no-donate` ([`canary_no_donate`]): no waiter
//! enters the graph (ktest `fat_claim_waiter_donates_to_owner` goes red).
//!
//! # [`PiOwner`]
//!
//! One owner at a time, no data: the SPI masters' bus. [`PiOwner::own`] takes
//! it, or sleeps for at most the caller's bound while lending the owner the
//! waiter's priority, and answers [`OwnError::TimedOut`] past it. A caller that
//! cannot sleep (atomic context) or gives a zero bound is answered
//! [`OwnError::Busy`] at once. The wait is `WaitQueue::wait_if_for_ns` on a
//! generation sampled before the attempt, so a release that lands between the
//! failed attempt and the sleep is seen by the sleep's re-check (the lost-wake
//! argument of the FAT claims).

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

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

    /// Release: clear the owner, release the graph's boost and run `free`
    /// (the busy bit) under `st`.
    pub fn release(&self, owner: &AtomicU32, free: impl FnOnce()) {
        let _g = self.st.lock();
        owner.store(0, Ordering::SeqCst);
        let n = &self.node;
        if let Some(id) = n.owner() {
            let _ = waitgraph::release(id, n);
            n.set_owner(None);
        }
        free();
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
        self.pi.release(&self.owner, || {});
        self.gen.fetch_add(1, Ordering::SeqCst);
        if !cfg!(feature = "pi-owner-no-wake-canary") {
            self.wq.wake_all();
        }
    }
}
