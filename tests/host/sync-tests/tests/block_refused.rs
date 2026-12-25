// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A block has two halves with the graph lock free between them. T1 is in the first half when T2 blocks on the same owner, and T2's walk
//! lends the owner T1's urgency. The second half refuses T1: the owner keeps only what the waiters that stay lend.

use azos_sync_tests::waitgraph::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// The two waiters, and the first owner of a chain that goes on with the tasks after it.
const T1: TaskId = 0;
const T2: TaskId = 1;
const OWNER: TaskId = 2;
const CHAIN: usize = PI_MAX_DEPTH + 1;
const N: usize = OWNER as usize + CHAIN + 1;

/// The graph lock moves the host's preempt counter: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const URGENT: PiAttr = PiAttr::Rt { prio: 3 };
const LESS: PiAttr = PiAttr::Rt { prio: 10 };
const FAIR: PiAttr = PiAttr::Fair { prio: 20 };

struct Rec {
    cur: Mutex<[PiAttr; N]>,
    on: [AtomicUsize; N],
}

impl Rec {
    const fn new() -> Self {
        Rec { cur: Mutex::new([FAIR; N]), on: [const { AtomicUsize::new(0) }; N] }
    }
    fn cur(&self, t: TaskId) -> PiAttr {
        self.cur.lock().unwrap()[t as usize]
    }
}

impl SchedPi for Rec {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        match t {
            T1 => URGENT,
            T2 => LESS,
            _ => FAIR,
        }
    }
    fn boost(&self, t: TaskId, to: PiAttr) {
        self.cur.lock().unwrap()[t as usize] = to;
    }
    fn unboost(&self, t: TaskId, to: PiAttr) {
        self.cur.lock().unwrap()[t as usize] = to;
    }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _: TaskId) -> bool {
        false
    }
}

static CYCLE: Rec = Rec::new();
static CYCLE_G: Graph<N> = Graph::new();
static CYCLE_ON: [PiWaiters; 2] = [const { PiWaiters::new(EdgeKind::Mutex) }; 2];

/// The owner waits on T1, so T1's wait closes a cycle. While T1 is queued T2's wait ends in the same cycle and is refused too, and its
/// last walk lends the owner T1's urgency: nobody waits in the end, and the owner is as it was. Mutant `waitgraph-refused-boost-stays`.
#[test]
fn refused_cycle_takes_boost_back() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (s, g, [owned, back]) = (&CYCLE, &CYCLE_G, &CYCLE_ON);
    g.register_sched(s);
    g.set_owner(owned, Some(OWNER));
    g.set_owner(back, Some(T1));
    g.block_on(OWNER, back).unwrap();
    let half = g.block_prepare(T1, owned).unwrap();
    assert_eq!(g.block_on(T2, owned), Err(WaitError::Deadlock));
    assert_eq!(s.cur(OWNER), URGENT, "T2's walk saw T1 queued: the order this test is about");
    assert_eq!(g.block_commit(half), Err(WaitError::Deadlock));
    assert_eq!(s.cur(OWNER), FAIR, "the owner keeps the urgency of a wait that was refused");
    assert_eq!(g.effective(OWNER), Some(FAIR));
}

static DEEP: Rec = Rec::new();
static DEEP_G: Graph<N> = Graph::new();
static CALL: PiWaiters = PiWaiters::new(EdgeKind::IpcCall);
static LOCK: PiWaiters = PiWaiters::new(EdgeKind::Mutex);
static LINKS: [PiWaiters; CHAIN] = [const { PiWaiters::new(EdgeKind::Mutex) }; CHAIN];

/// T1's call has too many owners ahead. T2 waits on a lock of the same owner, which has no such limit.
/// Mutant `waitgraph-refused-depth-stays`.
#[test]
fn refused_depth_takes_boost_back() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (s, g) = (&DEEP, &DEEP_G);
    g.register_sched(s);
    g.set_owner(&CALL, Some(OWNER));
    g.set_owner(&LOCK, Some(OWNER));
    for (k, link) in LINKS.iter().enumerate() {
        let t = OWNER + k as TaskId;
        g.set_owner(link, Some(t + 1));
        g.block_on(t, link).unwrap();
    }
    let half = g.block_prepare(T1, &CALL).unwrap();
    g.block_on(T2, &LOCK).unwrap();
    assert_eq!((s.cur(OWNER), s.cur(OWNER + 1)), (URGENT, URGENT), "T2's walk saw T1 queued");
    assert!(g.block_commit(half).is_err(), "a chain past the bound was taken");
    assert_eq!((s.cur(OWNER), s.cur(OWNER + 1)), (LESS, LESS), "the chain keeps the urgency of a call that was refused");
}
