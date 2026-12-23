// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An asynchronous lend on the wait graph: a source raises a server without anyone blocking on it. Its own test binary, as the
//! graph lock moves the host preempt counter. Each test runs on a graph of its own.

use azos_sync_tests::waitgraph::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const N: usize = 16;
const FAIR: PiAttr = PiAttr::Fair { prio: 20 };
const RT: fn(u8) -> PiAttr = |p| PiAttr::Rt { prio: p };
const SRC: usize = 0x1000;

struct Rec {
    base: Mutex<[PiAttr; N]>,
    cur: Mutex<[PiAttr; N]>,
    on: [AtomicUsize; N],
}

impl Rec {
    fn new() -> Self {
        Rec { base: Mutex::new([FAIR; N]), cur: Mutex::new([FAIR; N]), on: [const { AtomicUsize::new(0) }; N] }
    }
    fn cur(&self, t: TaskId) -> PiAttr {
        self.cur.lock().unwrap()[t as usize]
    }
}

impl SchedPi for Rec {
    fn base_attr(&self, t: TaskId) -> PiAttr { self.base.lock().unwrap()[t as usize] }
    fn boost(&self, t: TaskId, to: PiAttr) {
        assert!(to > self.base_attr(t), "boost below base");
        self.cur.lock().unwrap()[t as usize] = to;
    }
    fn unboost(&self, t: TaskId, to: PiAttr) { self.cur.lock().unwrap()[t as usize] = to; }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

struct Rig {
    g: &'static Graph<N>,
    s: &'static Rec,
    o: &'static [PiWaiters; 4],
}

fn rig() -> Rig {
    let g: &'static Graph<N> = Box::leak(Box::new(Graph::new()));
    let s: &'static Rec = Box::leak(Box::new(Rec::new()));
    let o: &'static [PiWaiters; 4] = Box::leak(Box::new([const { PiWaiters::new(EdgeKind::Mutex) }; 4]));
    g.register_sched(s);
    Rig { g, s, o }
}

#[test]
fn lend_raises_then_unlend_returns() {
    let r = rig();
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    assert_eq!(r.s.cur(1), RT(5), "the server was not raised");
    assert!(r.g.async_unlend(1, SRC));
    assert_eq!(r.s.cur(1), FAIR, "the server kept the lend after its source ended it");
    assert!(!r.g.async_unlend(1, SRC), "a lend ended twice");
}

#[test]
fn lend_maxes_with_sync_edge() {
    let r = rig();
    r.s.base.lock().unwrap()[3] = RT(10);
    r.g.set_owner(&r.o[0], Some(1));
    r.g.block_on(3, &r.o[0]).unwrap();
    assert_eq!(r.s.cur(1), RT(10));
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    assert_eq!(r.s.cur(1), RT(5), "the lend did not out-rank the waiter");
    r.g.async_unlend(1, SRC);
    assert_eq!(r.s.cur(1), RT(10), "the server did not return to the synchronous value");
    r.g.async_lend(1, 0x2000, RT(15), 100).unwrap();
    assert_eq!(r.s.cur(1), RT(10), "a weaker lend lowered the waiter's boost");
}

#[test]
fn lend_is_no_cycle_edge() {
    let r = rig();
    r.g.set_owner(&r.o[0], Some(2));
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    r.g.block_on(1, &r.o[0]).expect("a lend from the owner's side closed a false cycle");
    assert_eq!(r.s.cur(2), RT(5), "the lent urgency did not follow the server's wait");
}

#[test]
fn mutex_wait_keeps_the_lend() {
    let r = rig();
    r.g.set_owner(&r.o[1], Some(2));
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    r.g.block_on(1, &r.o[1]).unwrap();
    assert_eq!(r.s.cur(1), RT(5), "waiting on a mutex ended the lend");
    assert_eq!(r.s.cur(2), RT(5), "the mutex owner was not raised");
    r.g.async_unlend(1, SRC);
    assert_eq!(r.s.cur(2), FAIR, "the owner kept a lend that ended");
}

#[test]
fn bound_ends_the_lend() {
    let r = rig();
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    assert_eq!(r.g.async_expire(99), 0);
    assert_eq!(r.s.cur(1), RT(5), "the lend ended before its bound");
    canary_async_unbounded(true);
    assert_eq!(r.g.async_expire(1_000), 0);
    assert_eq!(r.s.cur(1), RT(5), "the unbounded canary did not keep the lend");
    canary_async_unbounded(false);
    assert_eq!(r.g.async_expire(100), 1);
    assert_eq!(r.s.cur(1), FAIR, "the lend outlived its bound");
}

/// The server ends between the lookup and the lend, and its slot is the next task's. Mutant `async-lend-stale-slot`.
#[test]
fn reused_slot_lend_retracted() {
    let r = rig();
    let tid = AtomicUsize::new(7);
    let to = |want: usize| r.g.async_lend_to(1, SRC, RT(5), 100, || tid.load(Ordering::Relaxed) == want);
    assert_eq!(to(7), Ok(()));
    assert_eq!(r.s.cur(1), RT(5));
    assert!(r.g.async_unlend(1, SRC));
    tid.store(8, Ordering::Relaxed);
    assert_eq!(to(7), Err(AsyncError::NoServer));
    assert_eq!(r.s.cur(1), FAIR, "the slot's next task runs at the urgency lent to the one that ended");
    assert!(!r.g.async_unlend(1, SRC), "the lend holds an entry until its bound");
}

#[test]
fn renewal_keeps_first_bound() {
    let r = rig();
    r.g.async_lend(1, SRC, RT(10), 100).unwrap();
    r.g.async_lend(1, SRC, RT(5), 1_000).unwrap();
    assert_eq!(r.s.cur(1), RT(5), "the renewal did not take the more urgent attribute");
    assert_eq!(r.g.async_expire(100), 1, "the renewal moved the bound");
    assert_eq!(r.s.cur(1), FAIR);
}

#[test]
fn source_has_one_server() {
    let r = rig();
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    r.g.async_lend(2, SRC, RT(5), 100).unwrap();
    assert_eq!(r.s.cur(1), FAIR, "the server the source left kept the lend");
    assert_eq!(r.s.cur(2), RT(5));
}

#[test]
fn exit_drops_its_lends() {
    let r = rig();
    r.g.async_lend(1, SRC, RT(5), 100).unwrap();
    r.g.task_exit(1);
    assert!(!r.g.async_unlend(1, SRC), "the exited server still held the lend");
    assert_eq!(r.g.async_lend(1, SRC, RT(5), 100), Err(AsyncError::NoServer));
    r.g.task_reset(1);
    r.g.async_lend(1, SRC, RT(5), 100).expect("a reused slot refuses a lend");
}

#[test]
fn full_table_refuses_then_reopens() {
    let r = rig();
    for k in 0..ASYNC_EDGES {
        r.g.async_lend(1, SRC + k * 8, RT(5), 100).unwrap();
    }
    assert_eq!(r.g.async_lend(1, SRC + ASYNC_EDGES * 8, RT(5), 100), Err(AsyncError::Full));
    assert!(r.g.async_unlend(1, SRC));
    r.g.async_lend(1, SRC + ASYNC_EDGES * 8, RT(5), 100).expect("a freed entry was not reused");
}
