// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A first touch that finds no frame: clean cache first, then a bounded sleep for reclaim, then the failure.

use super::assist::{self, Caller, Patience};
use super::pmm;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::MutexGuard;

const WAIT_MS: u64 = azos_limits::MM_ALLOC_WAIT_MS as u64;

static NOW: AtomicU64 = AtomicU64::new(0);
static RT: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
static CLEAN: AtomicUsize = AtomicUsize::new(0);

static TICKS: AtomicU64 = AtomicU64::new(0);
static NAPS: AtomicU64 = AtomicU64::new(0);

fn caller() -> Caller {
    let now = NOW.load(SeqCst);
    NOW.fetch_add(TICKS.load(SeqCst), SeqCst);
    let budget = STALLED.load(SeqCst).then_some(&BUDGET);
    Caller { rt: RT.load(SeqCst), stop: STOP.load(SeqCst), now_ms: now, budget, now_ticks: clock, runnable: one_runnable }
}

static BUDGET: crate::budget::PageBudget = crate::budget::PageBudget::new();
static STALLED: AtomicBool = AtomicBool::new(false);
static CLOCK: AtomicU64 = AtomicU64::new(0);

/// Every read of the clock is ten ticks later than the one before.
fn clock() -> u64 {
    CLOCK.fetch_add(10, SeqCst)
}

/// The caller is the Domain's only task, and runs.
fn one_runnable() -> u32 {
    1
}

fn nap(ms: u64) {
    NAPS.fetch_add(ms, SeqCst);
}

fn drop_clean(n: usize) -> usize {
    let have = CLEAN.load(SeqCst);
    let given = have.min(n);
    CLEAN.store(have - given, SeqCst);
    given
}

fn setup() -> MutexGuard<'static, ()> {
    let g = super::PMM_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert!(WAIT_MS > 0, "MM_ALLOC_WAIT_MS is 0 in the host configuration: nothing waits");
    assist::set_assist_hooks(caller, drop_clean);
    assist::set_nap_hook(nap);
    TICKS.store(0, SeqCst);
    STALLED.store(false, SeqCst);
    CLOCK.store(1_000, SeqCst);
    BUDGET.stall.reset();
    NAPS.store(0, SeqCst);
    NOW.store(1_000, SeqCst);
    RT.store(false, SeqCst);
    STOP.store(false, SeqCst);
    CLEAN.store(0, SeqCst);
    let _ = pmm::take_low_kick();
    g
}

#[test]
fn alloc_waits_before_enomem() {
    let _g = setup();
    let before = assist::sleeps();
    let mut p = Patience::new();
    assert!(p.retry(1), "inside the deadline it sleeps and the caller tries again");
    assert_eq!(assist::sleeps(), before + 1);
    assert!(pmm::take_low_kick(), "the sleeper asked the reclaim task for a pass");
    NOW.store(1_000 + WAIT_MS - 1, SeqCst);
    assert!(p.retry(1), "the last millisecond still waits");
    NOW.store(1_000 + WAIT_MS, SeqCst);
    assert!(!p.retry(1), "at the deadline the failure stands");
    assert_eq!(assist::sleeps(), before + 2);
}

/// The host queue returns at once, as the real one does when its places are taken: the clock has not moved, so the caller naps instead of spinning to its deadline.
/// Canary `alloc-full-queue-spins-canary`: no nap.
#[test]
fn full_queue_waiter_naps() {
    let _g = setup();
    let mut p = Patience::new();
    assert!(p.retry(1));
    assert_eq!(NAPS.load(SeqCst), 1, "a wait that returned at once is made up with a nap");
}

#[test]
fn slept_waiter_does_not_nap() {
    let _g = setup();
    TICKS.store(1, SeqCst);
    let mut p = Patience::new();
    assert!(p.retry(1));
    assert_eq!(NAPS.load(SeqCst), 0, "the clock moved while it waited: it slept");
}

/// The wait of a failed allocation is the Domain's stall time: from the sleep to the wake, as the budget's clock reads it.
/// Canary `stall-not-counted-canary`: no time is added.
#[test]
fn waiting_task_counts_as_stalled() {
    let _g = setup();
    STALLED.store(true, SeqCst);
    assert!(Patience::new().retry(1));
    STALLED.store(false, SeqCst);
    let (some, full) = BUDGET.stall.totals(CLOCK.load(SeqCst));
    assert_eq!((some, full), (10, 10), "one task waiting for ten ticks, and nobody else ready");
}

#[test]
fn clean_frames_before_sleep() {
    let _g = setup();
    CLEAN.store(3, SeqCst);
    let before = assist::sleeps();
    let mut p = Patience::new();
    assert!(p.retry(1), "frames came back");
    assert_eq!(CLEAN.load(SeqCst), 0, "a batch was asked for, not one frame");
    assert_eq!(assist::sleeps(), before, "no sleep while the cache gave frames");
    assert!(p.retry(1));
    assert_eq!(assist::sleeps(), before + 1, "the cache is dry: it sleeps");
}

#[test]
fn rt_alloc_never_waits() {
    let _g = setup();
    RT.store(true, SeqCst);
    CLEAN.store(3, SeqCst);
    let before = assist::sleeps();
    assert!(!Patience::new().retry(1));
    assert_eq!(assist::sleeps(), before);
    assert_eq!(CLEAN.load(SeqCst), 3, "not even the cache is touched");
    assert!(!pmm::take_low_kick());
}

#[test]
fn stopped_task_never_waits() {
    let _g = setup();
    STOP.store(true, SeqCst);
    let before = assist::sleeps();
    assert!(!Patience::new().retry(1));
    assert_eq!(assist::sleeps(), before);
}

#[test]
fn waiter_needs_a_later_pass() {
    let _g = setup();
    assist::pass_begin();
    let mark = assist::wait_mark();
    assist::progress();
    assert!(!assist::served(mark), "the pass that was running when it began to wait is not the one it waits for");
    assist::pass_begin();
    assert!(!assist::served(mark), "a pass that has begun has not ended");
    assist::progress();
    assert!(assist::served(mark), "the next pass ended");
}

/// A Domain over its own watermark whose pass took nothing leaves the round to the upkeep; a low machine or a pass that took frames does not.
#[test]
fn idle_pass_leaves_upkeep() {
    assert!(assist::upkeep_due(false, 0));
    assert!(!assist::upkeep_due(true, 0), "the machine is low");
    assert!(!assist::upkeep_due(false, 7), "a storm is at work");
}

#[test]
fn crowded_pass_not_held_off() {
    assert!(!assist::hold_off(true, 500, 1000, 900, 0), "it freed 500 frames; others took 600");
    assert!(assist::hold_off(true, 0, 1000, 1200, 0), "a pass that freed nothing holds off, whatever the level did");
    assert!(!assist::hold_off(true, 0, 1000, 900, 1), "a sleeper is never held off");
    assert!(!assist::hold_off(false, 0, 1000, 900, 0), "a pass nobody asked for holds nothing off");
}
