// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A queued task that waits again, on any object and through any entry, is refused with a record and nothing moves.
//! Its own test binary: the decision ring is a process global.

use azos_decision::{lookup, query, Filter, Rule, Verdict};
use azos_sync_tests::waitgraph::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const N: usize = 8;

struct Sched {
    on: [AtomicUsize; N],
}

impl SchedPi for Sched {
    fn base_attr(&self, _t: TaskId) -> PiAttr { PiAttr::Fair { prio: 20 } }
    fn boost(&self, _t: TaskId, _to: PiAttr) {}
    fn unboost(&self, _t: TaskId, _to: PiAttr) {}
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

static S: Sched = Sched { on: [const { AtomicUsize::new(0) }; N] };
static G: Graph<N> = Graph::new();
static WORD: PiWaiters = PiWaiters::new(EdgeKind::FutexPi);
static MUTEX: PiWaiters = PiWaiters::new(EdgeKind::Mutex);
static CALL: PiWaiters = PiWaiters::new(EdgeKind::IpcCall);

const OWNER: TaskId = 1;
const HOLDER: TaskId = 2;
/// Two honest waiters: linked twice behind two, a slot makes the repair climb for ever.
const HONEST: [TaskId; 2] = [3, 4];
const TWICE: TaskId = 5;

fn records() -> Vec<[u64; 3]> {
    let f = Filter { rule: Some(Rule::WaitCycle as u8), verdict: Some(Verdict::Refuse as u8), subject: Some(TWICE), after: 0 };
    let mut ids = [0u64; 16];
    let n = query(&f, &mut ids);
    ids[..n].iter().filter_map(|&i| lookup(i)).map(|r| r.n).collect()
}

/// **Canary.** `pi-heap-twice-canary`: the first second wait is linked.
#[test]
fn queued_task_waits_only_once() {
    let _armed = azos_sync_tests::watchdog::arm();
    G.register_sched(&S);
    G.set_owner(&WORD, Some(OWNER));
    G.set_owner(&MUTEX, Some(HOLDER));
    G.set_owner(&CALL, Some(HOLDER));
    for t in HONEST {
        G.block_on(t, &WORD).expect("an honest waiter");
    }
    G.block_on(TWICE, &WORD).expect("its first wait");
    let steps = G.stats().steps;

    // MUTEX first: with nobody else on it a broken build fails here and does not hang.
    assert_eq!(G.block_on(TWICE, &MUTEX), Err(WaitError::Queued), "another object");
    assert_eq!(G.block_on(TWICE, &WORD), Err(WaitError::Queued), "the same object");
    assert!(matches!(G.block_prepare_ownerless(TWICE, &MUTEX), Err(WaitError::Queued)), "the ownerless entry");
    assert_eq!(G.block_on_lazy(&S, TWICE, &CALL), Err(WaitError::Queued), "the lazy entry");
    assert!(!G.block_on_quiet(&S, TWICE, &CALL), "the quiet entry");

    assert_eq!(G.stats().steps, steps, "a refused wait walked");
    assert_eq!(S.blocked_on(TWICE), Some(WaitObj::of(&WORD)), "its first wait stands");
    assert!(!MUTEX.has_waiters() && !CALL.has_waiters());
    let mut kinds: Vec<_> = records().into_iter().map(|[kind, closer, links]| (kind, closer, links)).collect();
    kinds.sort_unstable();
    let row = |k: EdgeKind| (k as u64, u64::from(TWICE), 0);
    let mut want = [EdgeKind::Mutex, EdgeKind::FutexPi, EdgeKind::Mutex, EdgeKind::IpcCall].map(row);
    want.sort_unstable();
    assert_eq!(kinds, want, "one record each, links 0");

    // The heap is whole: they leave in the order they came.
    for t in [HONEST[0], HONEST[1], TWICE] {
        assert_eq!(G.top_waiter(&WORD).map(|(t, _)| t), Some(t));
        G.unblock(t, &WORD, UnblockReason::Acquired);
    }
    assert!(!WORD.has_waiters() && S.blocked_on(TWICE).is_none());
    G.block_on(TWICE, &MUTEX).expect("free to wait again");
    G.unblock(TWICE, &MUTEX, UnblockReason::Acquired);
}

/// A lazy edge is not a queued wait: another wait replaces it.
#[test]
fn lazy_edge_is_given_up() {
    static S2: Sched = Sched { on: [const { AtomicUsize::new(0) }; N] };
    static G2: Graph<N> = Graph::new();
    static CALLS: [PiWaiters; 2] = [const { PiWaiters::new(EdgeKind::IpcCall) }; 2];
    G2.register_sched(&S2);
    G2.set_owner(&CALLS[0], Some(OWNER));
    G2.set_owner(&CALLS[1], Some(HOLDER));
    G2.block_on_lazy(&S2, TWICE, &CALLS[0]).expect("a quiet call");
    G2.block_on_lazy(&S2, TWICE, &CALLS[1]).expect("the next call");
    assert_eq!(S2.blocked_on(TWICE), Some(WaitObj::of(&CALLS[1])));
    assert!(G2.edge_is_quiet(&S2, TWICE) && !CALLS[0].has_waiters() && !CALLS[1].has_waiters());
    G2.unblock_lazy(&S2, TWICE, &CALLS[1], UnblockReason::Acquired);
    assert!(S2.blocked_on(TWICE).is_none());
}
