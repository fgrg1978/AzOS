// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::boot_good_ask::BootGoodAsk;
use std::cell::Cell;

/// The watchdog's passes and the flusher's job, driven one second per pass. `answers[n]` is what the hook says on its n-th run. Returns the seconds at which the hook ran.
fn run(ask: &BootGoodAsk, delay_s: u64, seconds: u64, answers: &[bool]) -> Vec<u64> {
    let runs = Cell::new(0usize);
    let ran_at = std::cell::RefCell::new(Vec::new());
    for now in 0..seconds {
        ask.pass(now, delay_s, true, || {
            let n = runs.get();
            runs.set(n + 1);
            ran_at.borrow_mut().push(now);
            ask.done(answers.get(n).copied().unwrap_or(true));
            true
        });
    }
    ran_at.into_inner()
}

// REQ: SC-BOOT-001
#[test]
fn held_hook_asked_every_second() {
    let ask = BootGoodAsk::new();
    assert_eq!(run(&ask, 3, 12, &[false, false, false, true]), [3, 4, 5, 6]);
}

// REQ: SC-BOOT-001
#[test]
fn settled_is_never_asked_again() {
    let ask = BootGoodAsk::new();
    assert_eq!(run(&ask, 0, 30, &[true]), [0]);
}

// REQ: SC-BOOT-001
#[test]
fn delay_and_hook_gate_ask() {
    let ask = BootGoodAsk::new();
    assert_eq!(run(&ask, 10, 10, &[true]), Vec::<u64>::new());
    let ask = BootGoodAsk::new();
    ask.pass(50, 0, false, || panic!("no hook is installed"));
}

// REQ: SC-BOOT-001
#[test]
fn queued_ask_not_queued_twice() {
    let ask = BootGoodAsk::new();
    let queued = Cell::new(0);
    for now in 0..5 {
        ask.pass(now, 0, true, || {
            queued.set(queued.get() + 1);
            true
        });
    }
    assert_eq!(queued.get(), 1, "the flusher has not run the first ask");
    ask.done(false);
    ask.pass(5, 0, true, || {
        queued.set(queued.get() + 1);
        true
    });
    assert_eq!(queued.get(), 2);
}

// REQ: SC-BOOT-001
#[test]
fn full_table_retries_next_pass() {
    let ask = BootGoodAsk::new();
    let tries = Cell::new(0);
    for now in 0..3 {
        ask.pass(now, 0, true, || {
            tries.set(tries.get() + 1);
            false
        });
    }
    assert_eq!(tries.get(), 3);
}

// REQ: SC-BOOT-001
#[test]
fn one_ask_per_second() {
    let ask = BootGoodAsk::new();
    let queued = Cell::new(0);
    for _ in 0..4 {
        ask.pass(7, 0, true, || {
            queued.set(queued.get() + 1);
            ask.done(false);
            true
        });
    }
    assert_eq!(queued.get(), 1);
}

// REQ: SC-BOOT-001
#[test]
fn wdt_uses_the_ask() {
    let wdt = include_str!("../../../../crates/core/actuation/src/sys_wdt.rs");
    assert!(wdt.contains("BOOT_GOOD_ASK.pass("), "the watchdog never asks");
    assert!(wdt.contains("BOOT_GOOD_ASK.done(BOOT_GOOD_HOOK.get().is_some_and(|ask| ask()))"), "the hook's answer does not settle the ask");
    assert!(wdt.contains("logger_defer_io(boot_good_job)"), "the ask runs on the watchdog");
}
