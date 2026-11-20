// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wait behind more than PI_MAX_DEPTH owners: a PI futex or an IPC call is
//! refused with `Deadlock` and a `wait-depth` refusal record, before any
//! boost; a wait at the bound is admitted and boosts the whole chain; a
//! kernel mutex past the bound waits on, counted, with a `wait-depth` admit
//! record. A private `Graph` driven by a recording scheduler. Its own test
//! binary: the decision ring is a process global, and the graph lock moves
//! the host preempt counter. The tests take one lock.

use azos_decision::{lookup, query, Filter, Rule, Verdict};
use azos_sync_tests::waitgraph::*;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

const N: usize = 512;
const LINKS: usize = PI_MAX_DEPTH + 1;
const FAIR: PiAttr = PiAttr::Fair { prio: 20 };
const URGENT: PiAttr = PiAttr::Rt { prio: 1 };

struct Rec {
    base: Mutex<Vec<PiAttr>>,
    cur: Mutex<Vec<PiAttr>>,
    on: [AtomicUsize; N],
}

impl Rec {
    fn set_base(&self, t: TaskId, a: PiAttr) {
        self.base.lock().unwrap()[t as usize] = a;
        self.cur.lock().unwrap()[t as usize] = a;
    }
    fn cur(&self, t: TaskId) -> PiAttr {
        self.cur.lock().unwrap()[t as usize]
    }
}

impl SchedPi for Rec {
    fn base_attr(&self, t: TaskId) -> PiAttr { self.base.lock().unwrap()[t as usize] }
    fn boost(&self, t: TaskId, to: PiAttr) { self.cur.lock().unwrap()[t as usize] = to; }
    fn unboost(&self, t: TaskId, to: PiAttr) { self.cur.lock().unwrap()[t as usize] = to; }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

static S: Rec = Rec { base: Mutex::new(Vec::new()), cur: Mutex::new(Vec::new()), on: [const { AtomicUsize::new(0) }; N] };
static G: Graph<N> = Graph::new();
static SERIAL: Mutex<()> = Mutex::new(());
static FUTEX: [PiWaiters; 4 * LINKS] = [const { PiWaiters::new(EdgeKind::FutexPi) }; 4 * LINKS];
static IPC: [PiWaiters; 2 * LINKS] = [const { PiWaiters::new(EdgeKind::IpcCall) }; 2 * LINKS];
static MUTEX: [PiWaiters; LINKS] = [const { PiWaiters::new(EdgeKind::Mutex) }; LINKS];
static NEXT_TASK: AtomicU32 = AtomicU32::new(1);

fn setup() -> (azos_sync_tests::watchdog::Armed, std::sync::MutexGuard<'static, ()>) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ONCE.call_once(|| {
        *S.base.lock().unwrap() = vec![FAIR; N];
        *S.cur.lock().unwrap() = vec![FAIR; N];
        G.register_sched(&S);
    });
    (azos_sync_tests::watchdog::arm(), g)
}

/// `objs.len()` owners, each blocked on the previous one's object, built from
/// the root; the head then waits on the last object with `head` as its base
/// (lazily for an IPC call, as `fastcall` does). The head's task and its
/// answer.
fn chain(objs: &'static [PiWaiters], head: PiAttr) -> (TaskId, Vec<TaskId>, Result<(), WaitError>) {
    let first = NEXT_TASK.fetch_add(objs.len() as u32 + 1, Ordering::Relaxed);
    assert!(first as usize + objs.len() < N, "raise N for this PI_MAX_DEPTH");
    let owners: Vec<TaskId> = (0..objs.len() as u32).map(|k| first + k).collect();
    let block = |t: TaskId, o: &PiWaiters| {
        if o.kind() == EdgeKind::IpcCall { G.block_on_lazy(&S, t, o) } else { G.block_on(t, o) }
    };
    for (k, &t) in owners.iter().enumerate() {
        G.set_owner(&objs[k], Some(t));
        if k > 0 {
            block(t, &objs[k - 1]).expect("a link within the bound was refused");
        }
    }
    let w = first + objs.len() as u32;
    S.set_base(w, head);
    (w, owners, block(w, &objs[objs.len() - 1]))
}

fn depth_records(subject: TaskId) -> Vec<azos_decision::ProvenanceRecord> {
    let f = Filter { rule: Some(Rule::WaitDepth as u8), verdict: None, subject: Some(subject), after: 0 };
    let mut ids = [0u64; 8];
    let n = query(&f, &mut ids);
    ids[..n].iter().filter_map(|&i| lookup(i)).collect()
}

/// A refused head: dequeued, no owner moved, one `wait-depth` refusal.
fn assert_refused(kind: EdgeKind, (w, owners, r): (TaskId, Vec<TaskId>, Result<(), WaitError>), capped: u64) {
    assert_eq!(r, Err(WaitError::Deadlock), "{kind:?}: a wait past PI_MAX_DEPTH was admitted");
    assert_eq!(WaitError::Deadlock.status(), azos_abi::error::Status::Deadlock);
    assert!(S.blocked_on(w).is_none(), "{kind:?}: the refused wait stayed enqueued");
    assert!(owners.iter().all(|&t| S.cur(t) == FAIR), "{kind:?}: a refused wait moved a priority");
    assert_eq!(G.stats().depth_capped, capped + 1, "{kind:?}: the refusal was not counted");
    let r = depth_records(w);
    assert_eq!(r.len(), 1, "{kind:?}: one refusal, one record");
    assert_eq!((r[0].rule, r[0].verdict), (Rule::WaitDepth as u8, Verdict::Refuse as u8));
    assert_eq!(r[0].n, [kind as u64, owners[0] as u64, PI_MAX_DEPTH as u64]);
}

#[test]
fn deep_user_waits_are_refused() {
    let _g = setup();
    let info = &azos_decision::RULES[Rule::WaitDepth as usize];
    assert_eq!((info.name, info.fields), ("wait-depth", ["kind", "owner", "links"]));
    let capped = G.stats().depth_capped;
    assert_refused(EdgeKind::FutexPi, chain(&FUTEX[..LINKS], URGENT), capped);
    let capped = G.stats().depth_capped;
    assert_refused(EdgeKind::IpcCall, chain(&IPC[..LINKS], URGENT), capped);
    // By length, not by what the waiter would lend.
    let capped = G.stats().depth_capped;
    assert_refused(EdgeKind::FutexPi, chain(&FUTEX[LINKS..2 * LINKS], FAIR), capped);
}

#[test]
fn waits_at_the_bound_succeed() {
    let _g = setup();
    let capped = G.stats().depth_capped;
    for objs in [&FUTEX[2 * LINKS..3 * LINKS - 1], &IPC[LINKS..2 * LINKS - 1]] {
        let (w, owners, r) = chain(objs, URGENT);
        assert_eq!(r, Ok(()), "{:?}: a wait PI_MAX_DEPTH owners deep was refused", objs[0].kind());
        assert!(owners.iter().all(|&t| S.cur(t) == URGENT), "the chain at the bound was not boosted to its root");
        assert!(depth_records(w).is_empty());
    }
    assert_eq!(G.stats().depth_capped, capped, "a chain at the bound was counted");
}

#[test]
fn ring_past_bound_is_cycle() {
    let _g = setup();
    // PI_MAX_DEPTH + 1 owners in a ring: the root's wait on the last object
    // closes it at link PI_MAX_DEPTH + 1, one past what the walk follows.
    let objs = &FUTEX[3 * LINKS..4 * LINKS];
    let first = NEXT_TASK.fetch_add(LINKS as u32, Ordering::Relaxed);
    assert!(first as usize + LINKS < N);
    for k in 0..LINKS {
        G.set_owner(&objs[k], Some(first + k as u32));
        if k > 0 {
            G.block_on(first + k as u32, &objs[k - 1]).expect("a ring link was refused");
        }
    }
    let deadlocks = G.stats().deadlocks;
    assert_eq!(G.block_on(first, &objs[LINKS - 1]), Err(WaitError::Deadlock), "a ring past the bound was admitted");
    assert_eq!(G.stats().deadlocks, deadlocks + 1);
    assert!(S.blocked_on(first).is_none());
}

#[test]
fn deep_kernel_mutex_wait_records() {
    let _g = setup();
    let capped = G.stats().depth_capped;
    let (w, owners, r) = chain(&MUTEX, URGENT);
    assert_eq!(r, Ok(()), "a kernel mutex wait failed");
    assert_eq!(S.cur(owners[0]), FAIR, "a walk boosted past PI_MAX_DEPTH");
    assert_eq!(S.cur(owners[1]), URGENT, "the walk stopped short of the bound");
    assert_eq!(G.stats().depth_capped, capped + 1, "the cut was not counted");
    let r = depth_records(w);
    assert_eq!(r.len(), 1, "a kernel mutex past the bound wrote no record");
    assert_eq!((r[0].rule, r[0].verdict), (Rule::WaitDepth as u8, Verdict::Admit as u8));
    assert_eq!(r[0].n, [EdgeKind::Mutex as u64, owners[0] as u64, PI_MAX_DEPTH as u64]);
}
