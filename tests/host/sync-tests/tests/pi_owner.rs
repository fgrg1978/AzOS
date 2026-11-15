// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `pi_owner::PiOwner` against the kernel's real wait graph and wait queue: a
//! waiter gets the ownership when it ends, a waiter past its bound is told so,
//! the owner runs at the waiter's priority for the wait and no longer after
//! it (session end or timeout), a zero bound or an atomic caller is answered
//! Busy, and a release between the failed attempt and the sleep is not lost.
//! Threads act as tasks (the thread-local TID answers `caller_tid`), the
//! scheduler is a recorder of boosts. Its own test binary: the graph and the
//! callbacks are process globals; one lock for the tests.

use azos_sync_tests::pi_owner::{set_graph_id, OwnError, PiOwner};
use azos_sync_tests::waitgraph::*;
use azos_sync_tests::waitqueue::{wq_set_callbacks, wq_set_timed_callbacks, Slept};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

const N: usize = 8;
const OWNER: u32 = 1;
const WAITER: u32 = 2;
const OWNER_BASE: PiAttr = PiAttr::Fair { prio: 20 };
const WAITER_BASE: PiAttr = PiAttr::Rt { prio: 5 };

struct Sched {
    on: [AtomicUsize; N],
    now: Mutex<[PiAttr; N]>,
}

fn base(t: TaskId) -> PiAttr {
    if t == WAITER { WAITER_BASE } else { OWNER_BASE }
}

impl SchedPi for Sched {
    fn base_attr(&self, t: TaskId) -> PiAttr { base(t) }
    fn boost(&self, t: TaskId, to: PiAttr) { self.now.lock().unwrap()[t as usize] = to; }
    fn unboost(&self, t: TaskId, to: PiAttr) { self.now.lock().unwrap()[t as usize] = to; }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

static S: Sched = Sched {
    on: [const { AtomicUsize::new(0) }; N],
    now: Mutex::new([OWNER_BASE; N]),
};
static SERIAL: Mutex<()> = Mutex::new(());
static WOKEN: [AtomicBool; N] = [const { AtomicBool::new(false) }; N];
/// Sleeps entered, and how many of them a wake ended.
static SLEEPS: AtomicUsize = AtomicUsize::new(0);
static WAKE_ENDED: AtomicUsize = AtomicUsize::new(0);
/// The owner the next `graph_id` call releases (the race window of the test).
static RELEASE_IN_WINDOW: Mutex<Option<&'static PiOwner>> = Mutex::new(None);

thread_local! { static TID: Cell<u32> = const { Cell::new(u32::MAX) }; }

fn tid() -> u32 { TID.with(Cell::get) }

fn block_for(ns: u64) -> Slept {
    let me = tid() as usize;
    SLEEPS.fetch_add(1, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_nanos(ns);
    loop {
        if WOKEN[me].swap(false, Ordering::AcqRel) {
            WAKE_ENDED.fetch_add(1, Ordering::SeqCst);
            return Slept::Woken;
        }
        if Instant::now() >= until {
            return Slept::Expired;
        }
        std::thread::yield_now();
    }
}
fn wake_timed(t: u32) { WOKEN[t as usize].store(true, Ordering::Release); }
fn wake_plain(t: u32) { wake_timed(t) }
fn block_plain() { panic!("the bus wait sleeps on a deadline, never plain"); }

fn graph_id(t: u32) -> Option<TaskId> {
    if let Some(o) = RELEASE_IN_WINDOW.lock().unwrap().take() {
        o.disown();
    }
    ((t as usize) < N).then_some(t)
}

fn setup() -> std::sync::MutexGuard<'static, ()> {
    static ONCE: Once = Once::new();
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ONCE.call_once(|| {
        register_sched(&S);
        wq_set_callbacks(block_plain, wake_plain, tid);
        wq_set_timed_callbacks(block_for, wake_timed);
        set_graph_id(graph_id);
    });
    for t in 0..N as u32 {
        task_reset(t);
        S.now.lock().unwrap()[t as usize] = base(t);
    }
    *RELEASE_IN_WINDOW.lock().unwrap() = None;
    SLEEPS.store(0, Ordering::SeqCst);
    WAKE_ENDED.store(0, Ordering::SeqCst);
    g
}

fn clock() -> u64 {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

fn task<R: Send + 'static>(t: u32, f: impl FnOnce() -> R + Send + 'static) -> std::thread::JoinHandle<R> {
    std::thread::spawn(move || { TID.with(|c| c.set(t)); f() })
}

fn spin_until(what: &str, f: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(5), "timed out waiting for {what}");
        std::thread::yield_now();
    }
}

fn ms(n: u64) -> u64 { n * 1_000_000 }

fn now_of(t: u32) -> PiAttr { S.now.lock().unwrap()[t as usize] }

/// A bus owned by task `OWNER` (taken on its own thread, which then exits:
/// the ownership is data, not the thread).
fn owned() -> &'static PiOwner {
    let o: &'static PiOwner = Box::leak(Box::new(PiOwner::new()));
    task(OWNER, move || o.own(0, false, &|| clock()).unwrap()).join().unwrap();
    assert_eq!(o.owner(), OWNER);
    o
}

#[test]
fn a_waiter_gets_the_bus_when_the_session_ends() {
    let _g = setup();
    let o = owned();
    let h = task(WAITER, move || o.own(ms(2_000), true, &|| clock()));
    spin_until("the waiter queued behind the owner", || o.has_waiters());
    o.disown();
    assert_eq!(h.join().unwrap(), Ok(()));
    assert_eq!(o.owner(), WAITER);
    assert_eq!(WAKE_ENDED.load(Ordering::SeqCst), 1, "the release woke the sleeper, it did not wait out a slice");
}

#[test]
fn a_waiter_past_its_bound_gets_the_timeout() {
    let _g = setup();
    let o = owned();
    let t0 = Instant::now();
    let r = task(WAITER, move || o.own(ms(30), true, &|| clock())).join().unwrap();
    assert_eq!(r, Err(OwnError::TimedOut), "past its bound the waiter is told so, not dropped as Busy");
    assert!(t0.elapsed() >= Duration::from_millis(30), "it waited its bound");
    assert!(t0.elapsed() < Duration::from_secs(2), "and no longer");
    assert_eq!(o.owner(), OWNER, "the owner's session is untouched");
}

#[test]
fn the_owner_runs_at_the_waiters_priority_for_the_wait_and_not_after_it() {
    let _g = setup();
    let o = owned();
    let h = task(WAITER, move || o.own(ms(2_000), true, &|| clock()));
    spin_until("the waiter queued behind the owner", || o.has_waiters());
    spin_until("the owner boosted", || now_of(OWNER) == WAITER_BASE);
    o.disown();
    assert_eq!(h.join().unwrap(), Ok(()));
    assert_eq!(now_of(OWNER), OWNER_BASE, "and drops it when the session ends");
}

#[test]
fn a_waiter_that_gives_up_takes_its_boost_back() {
    let _g = setup();
    let o = owned();
    let h = task(WAITER, move || o.own(ms(150), true, &|| clock()));
    spin_until("the waiter queued behind the owner", || o.has_waiters());
    spin_until("the owner boosted", || now_of(OWNER) == WAITER_BASE);
    assert_eq!(h.join().unwrap(), Err(OwnError::TimedOut));
    assert!(!o.has_waiters(), "the waiter left the graph");
    assert_eq!(now_of(OWNER), OWNER_BASE, "the owner is back at its own priority after the timeout");
}

#[test]
fn a_zero_bound_is_busy_and_never_sleeps() {
    let _g = setup();
    let o = owned();
    let r = task(WAITER, move || o.own(0, true, &|| clock())).join().unwrap();
    assert_eq!(r, Err(OwnError::Busy));
    assert_eq!(SLEEPS.load(Ordering::SeqCst), 0);
    assert!(!o.has_waiters());
}

#[test]
fn a_caller_that_cannot_sleep_is_busy_at_once() {
    let _g = setup();
    let o = owned();
    let t0 = Instant::now();
    let r = task(WAITER, move || o.own(ms(2_000), false, &|| clock())).join().unwrap();
    assert_eq!(r, Err(OwnError::Busy), "an atomic caller is refused, not queued");
    assert!(t0.elapsed() < Duration::from_millis(500), "and not held for its bound");
    assert_eq!(SLEEPS.load(Ordering::SeqCst), 0);
}

#[test]
fn a_release_between_the_failed_attempt_and_the_sleep_is_not_lost() {
    let _g = setup();
    let o = owned();
    // The release lands inside the waiter's `lend`, after the attempt failed
    // and before the sleep's re-check.
    *RELEASE_IN_WINDOW.lock().unwrap() = Some(o);
    let t0 = Instant::now();
    let r = task(WAITER, move || o.own(ms(2_000), true, &|| clock())).join().unwrap();
    assert_eq!(r, Ok(()));
    assert_eq!(SLEEPS.load(Ordering::SeqCst), 0, "the waiter saw the release and did not go to sleep");
    assert!(t0.elapsed() < Duration::from_millis(500));
}

#[test]
fn a_free_bus_is_taken_without_a_sleep_and_given_back() {
    let _g = setup();
    let o: &'static PiOwner = Box::leak(Box::new(PiOwner::new()));
    assert_eq!(task(WAITER, move || o.own(ms(10), true, &|| clock())).join().unwrap(), Ok(()));
    assert_eq!(o.owner(), WAITER);
    o.disown();
    assert_eq!(o.owner(), 0);
    assert_eq!(SLEEPS.load(Ordering::SeqCst), 0);
}
