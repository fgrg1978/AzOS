// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wait that leaves the owner's attribute as it was still has the scheduler asked who pays for band time, down the chain: a caller
//! with a budget can stand behind a more urgent one with none. The tests take one lock: the graph lock moves the host preempt counter.

use azos_decision::{lookup, query, Filter, Rule, Verdict};
use azos_sync_tests::waitgraph::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const N: usize = 16;
static SERIAL: Mutex<()> = Mutex::new(());

/// The server, the server behind it, the caller that pays and the more urgent one that does not.
const FRONT: TaskId = 1;
const BEHIND: TaskId = 2;
const PAYS: TaskId = 3;
const URGENT: TaskId = 4;

struct Rec {
    on: [AtomicUsize; N],
    asked: Mutex<Vec<TaskId>>,
    left_out: Mutex<Option<(TaskId, TaskId)>>,
}

impl Rec {
    const fn new() -> Self {
        Rec { on: [const { AtomicUsize::new(0) }; N], asked: Mutex::new(Vec::new()), left_out: Mutex::new(None) }
    }

    fn asked(&self) -> Vec<TaskId> {
        core::mem::take(&mut *self.asked.lock().unwrap())
    }
}

impl SchedPi for Rec {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        match t {
            PAYS => PiAttr::Rt { prio: 5 },
            URGENT => PiAttr::Rt { prio: 3 },
            _ => PiAttr::Fair { prio: 20 },
        }
    }
    fn boost(&self, _: TaskId, _: PiAttr) {}
    fn unboost(&self, _: TaskId, _: PiAttr) {}
    fn payer_changed(&self, t: TaskId) {
        self.asked.lock().unwrap().push(t);
    }
    fn left_out(&self, _: TaskId) -> Option<(TaskId, TaskId)> {
        *self.left_out.lock().unwrap()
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

static S: Rec = Rec::new();
static G: Graph<N> = Graph::new();
static CALLS: [PiWaiters; 2] = [const { PiWaiters::new(EdgeKind::IpcCall) }; 2];

/// T1 is the urgent caller, already waiting. T2, the caller that pays, comes and goes. Mutant `waitgraph-payers-untold`.
#[test]
fn unchanged_top_asks_who_pays() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    G.register_sched(&S);
    G.set_owner(&CALLS[0], Some(FRONT));
    G.set_owner(&CALLS[1], Some(BEHIND));
    G.block_on(FRONT, &CALLS[1]).unwrap();
    G.block_on(URGENT, &CALLS[0]).unwrap();
    S.asked();
    G.block_on(PAYS, &CALLS[0]).unwrap();
    assert_eq!(S.asked(), [FRONT, BEHIND], "the caller that pays came behind the urgent one, and nobody was told");
    G.unblock(PAYS, &CALLS[0], UnblockReason::Timeout);
    assert_eq!(S.asked(), [FRONT, BEHIND], "it left, and nobody was told");
    assert_eq!(G.effective(BEHIND), Some(PiAttr::Rt { prio: 3 }));
}

/// Servers in the chain below, more than one walk asks about. The first is task [`CHAIN_AT`].
const CHAIN: usize = LEND_DEPTH + 4;
const CHAIN_AT: usize = 5;

static S_CHAIN: Rec = Rec::new();
static G_CHAIN: Graph<N> = Graph::new();
static NODES: [PiWaiters; CHAIN] = [const { PiWaiters::new(EdgeKind::IpcCall) }; CHAIN];

/// A walk asks who pays for as many servers as a caller's budget reaches, whether their attributes change all the way, nowhere or from
/// some server on not. Mutants `waitgraph-payers-all-asked`, `waitgraph-payers-asked-short` and `waitgraph-raised-payer-untold`.
#[test]
fn one_walk_asks_few_servers() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (s, g) = (&S_CHAIN, &G_CHAIN);
    let server = |i: usize| (CHAIN_AT + i) as TaskId;
    let first = |n: usize| (0..n).map(server).collect::<Vec<_>>();
    const { assert!(CHAIN_AT + CHAIN <= N && CHAIN <= PI_MAX_DEPTH) };
    g.register_sched(s);
    for (i, node) in NODES.iter().enumerate() {
        g.set_owner(node, Some(server(i)));
    }
    for i in 1..CHAIN {
        g.block_on(server(i - 1), &NODES[i]).unwrap();
    }
    s.asked();
    g.block_on(PAYS, &NODES[0]).unwrap();
    assert_eq!(g.effective(server(CHAIN - 1)), Some(PiAttr::Rt { prio: 5 }), "the attribute goes to the end");
    assert_eq!(s.asked(), first(LEND_DEPTH + 1), "every attribute changed");
    g.attr_changed(PAYS);
    let from_payer = [vec![PAYS], first(LEND_DEPTH)].concat();
    assert_eq!(s.asked(), from_payer, "the last server its budget reaches was not asked about, or one past it was");
    g.block_on(URGENT, &NODES[2]).unwrap();
    s.asked();
    g.unblock(PAYS, &NODES[0], UnblockReason::Timeout);
    assert_eq!(s.asked(), first(LEND_DEPTH + 1), "the attributes changed for the first two only");
    g.unblock(URGENT, &NODES[2], UnblockReason::Timeout);
    g.block_on(URGENT, &NODES[0]).unwrap();
    s.asked();
    g.block_on(PAYS, &NODES[0]).unwrap();
    assert_eq!(s.asked(), first(LEND_DEPTH + 1), "no attribute changed");
}

static S_CUT: Rec = Rec::new();
static G_CUT: Graph<N> = Graph::new();
static CUT_CALL: PiWaiters = PiWaiters::new(EdgeKind::IpcCall);
static CUT_MUTEX: PiWaiters = PiWaiters::new(EdgeKind::Mutex);

/// The `wait-depth` records of `subject`, oldest or newest first.
fn cuts(subject: TaskId) -> Vec<(u8, [u64; 3])> {
    let mut ids = [0u64; 16];
    let n = query(&Filter { rule: Some(Rule::WaitDepth as u8), verdict: None, subject: Some(subject), after: 0 }, &mut ids);
    ids[..n].iter().filter_map(|&i| lookup(i)).map(|r| (r.verdict, r.n)).collect()
}

/// A call past the reach of its caller's budget is recorded once for each caller, however often it is made, and again for the next task
/// of the slot. Mutants `wait-cut-unrecorded`, `wait-cut-every-call` and `wait-cut-told-for-good`.
#[test]
fn call_past_reach_is_recorded() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (s, g) = (&S_CUT, &G_CUT);
    const MIDDLE: TaskId = 9;
    const OTHER: TaskId = 10;
    g.register_sched(s);
    g.set_owner(&CUT_CALL, Some(FRONT));
    g.set_owner(&CUT_MUTEX, Some(FRONT));
    let calls = |n: usize, obj: &'static PiWaiters| {
        for _ in 0..n {
            g.block_on(MIDDLE, obj).unwrap();
            g.unblock(MIDDLE, obj, UnblockReason::Timeout);
        }
    };
    calls(1, &CUT_CALL);
    assert!(cuts(PAYS).is_empty() && cuts(MIDDLE).is_empty(), "nobody is left out");
    *s.left_out.lock().unwrap() = Some((PAYS, BEHIND));
    calls(1, &CUT_MUTEX);
    assert!(cuts(PAYS).is_empty(), "a mutex is no call");
    calls(5, &CUT_CALL);
    let cut = (Verdict::Admit as u8, [EdgeKind::IpcCall as u64, BEHIND as u64, LEND_DEPTH as u64]);
    assert_eq!(cuts(PAYS), [cut], "one record names the caller, the server left out and the bound");
    *s.left_out.lock().unwrap() = Some((OTHER, BEHIND));
    calls(1, &CUT_CALL);
    assert_eq!(cuts(OTHER), [cut], "another caller has a record of its own");
    g.task_reset(PAYS);
    *s.left_out.lock().unwrap() = Some((PAYS, BEHIND));
    calls(5, &CUT_CALL);
    assert_eq!(cuts(PAYS), [cut, cut], "the next task of the slot is not told apart");
}
