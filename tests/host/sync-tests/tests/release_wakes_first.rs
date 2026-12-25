// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A release ends the boost its waiters gave the owner. A tick that takes the CPU at that instant finds them woken already.
//! Its own binary: the graph and the callbacks are process globals.

use azos_sync_tests::kmutex::{set_probes, Mutex, Probes};
use azos_sync_tests::pi_owner::{set_graph_id, PiOwner};
use azos_sync_tests::preempt;
use azos_sync_tests::waitgraph::*;
use azos_sync_tests::waitqueue::{wq_set_callbacks, wq_set_timed_callbacks, Slept};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex as StdMutex, MutexGuard, Once};
use std::time::{Duration, Instant};

const N: usize = 8;
const OWNER: u32 = 1;
const WAITER: u32 = 2;

struct Sched([AtomicUsize; N]);

/// The tick lands as the owner loses its boost, once.
static TICK: AtomicBool = AtomicBool::new(false);
/// Wakes sent, and how many there were at the switch the tick asked for, plus 1 (0: no switch).
static WAKES: AtomicU32 = AtomicU32::new(0);
static AT_SWITCH: AtomicU32 = AtomicU32::new(0);
static ASLEEP: AtomicBool = AtomicBool::new(false);
static WOKEN: AtomicBool = AtomicBool::new(false);

impl SchedPi for Sched {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        if t == WAITER { PiAttr::Rt { prio: 5 } } else { PiAttr::Fair { prio: 20 } }
    }
    fn boost(&self, _t: TaskId, _to: PiAttr) {}
    fn unboost(&self, t: TaskId, _to: PiAttr) {
        if t == OWNER && TICK.swap(false, SeqCst) {
            preempt::set_need_resched();
        }
    }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.0[t as usize].store(on.map_or(0, WaitObj::addr), SeqCst);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.0[t as usize].load(SeqCst))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

static S: Sched = Sched([const { AtomicUsize::new(0) }; N]);

thread_local! { static TID: Cell<u32> = const { Cell::new(u32::MAX) }; }

fn tid() -> u32 { TID.with(Cell::get) }

fn sleep_for(ns: u64) -> Slept {
    let until = Instant::now() + Duration::from_nanos(ns);
    ASLEEP.store(true, SeqCst);
    while !WOKEN.swap(false, SeqCst) {
        if Instant::now() >= until {
            return Slept::Expired;
        }
        std::thread::yield_now();
    }
    Slept::Woken
}

fn sleep() {
    assert!(matches!(sleep_for(5_000_000_000), Slept::Woken), "nothing wakes the waiter");
}

fn wake(_t: u32) {
    WAKES.fetch_add(1, SeqCst);
    WOKEN.store(true, SeqCst);
}

fn switched_out() { AT_SWITCH.store(1 + WAKES.load(SeqCst), SeqCst); }

fn graph_id(t: u32) -> Option<TaskId> { ((t as usize) < N).then_some(t) }
fn attr(t: u32) -> Option<PiAttr> { Some(S.base_attr(t)) }
fn on_cpu(_t: u32) -> bool { false }
static PROBES: Probes = Probes { on_cpu, graph_id, attr };

fn setup() -> (azos_sync_tests::watchdog::Armed, MutexGuard<'static, ()>) {
    static SERIAL: StdMutex<()> = StdMutex::new(());
    static ONCE: Once = Once::new();
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ONCE.call_once(|| {
        register_sched(&S);
        set_probes(&PROBES);
        set_graph_id(graph_id);
        wq_set_callbacks(sleep, wake, tid);
        wq_set_timed_callbacks(sleep_for, wake);
        preempt::set_resched_callback(switched_out);
    });
    for f in [&TICK, &ASLEEP, &WOKEN] {
        f.store(false, SeqCst);
    }
    WAKES.store(0, SeqCst);
    AT_SWITCH.store(0, SeqCst);
    (azos_sync_tests::watchdog::arm(), g)
}

fn clock() -> u64 {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

fn task(t: u32, f: impl FnOnce() + Send + 'static) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || { TID.with(|c| c.set(t)); f() })
}

/// `take` by the owner, `wait` by the waiter until it sleeps, then `give` by the owner with the tick in it.
fn release_under_a_tick(take_and_give: impl FnOnce(&dyn Fn()) + Send + 'static, wait: impl FnOnce() + Send + 'static) {
    static HELD: AtomicBool = AtomicBool::new(false);
    HELD.store(false, SeqCst);
    let until = |f: &AtomicBool| {
        let t0 = Instant::now();
        while !f.load(SeqCst) {
            assert!(t0.elapsed() < Duration::from_secs(5), "the other task never got there");
            std::thread::yield_now();
        }
    };
    let owner = task(OWNER, move || take_and_give(&|| {
        HELD.store(true, SeqCst);
        until(&ASLEEP);
        TICK.store(true, SeqCst);
    }));
    until(&HELD);
    let waiter = task(WAITER, wait);
    owner.join().expect("the owner");
    waiter.join().expect("the waiter");
    assert_ne!(AT_SWITCH.load(SeqCst), 0, "no switch was asked for: the boost never ended");
    assert_ne!(AT_SWITCH.load(SeqCst), 1, "the owner lost the CPU with the lock free and its waiter asleep");
}

/// Mutant `kmutex-unlock-late-wake`.
#[test]
fn mutex_waiter_woken_before_switch() {
    static M: Mutex<u32> = Mutex::new(0);
    let _g = setup();
    release_under_a_tick(
        |held| {
            let g = M.lock();
            held();
            drop(g);
        },
        || *M.lock() += 1,
    );
    assert!(!M.is_locked());
}

/// Mutant `claim-release-late-wake`.
#[test]
fn claim_waiter_woken_before_switch() {
    static BUS: PiOwner = PiOwner::new();
    let _g = setup();
    release_under_a_tick(
        |held| {
            BUS.own(0, false, &clock).expect("a free claim");
            held();
            BUS.disown();
        },
        || {
            BUS.own(4_000_000_000, true, &clock).expect("the claim was given back");
            BUS.disown();
        },
    );
    assert_eq!(BUS.owner(), 0);
}
