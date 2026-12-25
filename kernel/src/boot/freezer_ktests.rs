// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The freezer on the real scheduler (Kconfig `SUSPEND_FREEZER`): two tasks
//! posing as two topology rows, each sleeping on its timer and passing the
//! freeze point after every wake, as a user task does at its return to user
//! mode. The first row is a timer wake source; the second is not.
//!
//! During a freeze the timer row's own wake thaws its set (a partial wake,
//! queued as an event for the suspend sequence) and it keeps running; the
//! other row stays parked until the freeze ends.
//!
//! An interrupt on a line of the suspend's caller is a full wake; one on
//! another task's line is not.
//!
//! The awake clock stands from the freeze to the thaw, and an order given before the thaw is void.
//!
//! Canaries: `freezer-no-park-canary` (the freeze point parks nothing, the
//! second row runs on) and `freezer-irq-ignored-canary` (the caller's
//! interrupt does not end the sleep) fail the test.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_sched::freeze_rule::{add, Source, SourceKind, EMPTY};
use azos_sched::scheduler::freezer::{self, Event};

/// Two rows past any topology's, so no real row's instance count moves.
const TICK_ROW: u16 = azos_limits::MAX_TASKS as u16 - 1;
const OTHER_ROW: u16 = azos_limits::MAX_TASKS as u16;
const PERIOD_MS: u64 = 20;
/// A TID no task has: the test names the caller, nothing is delivered to it.
const CALLER: u32 = u32::MAX - 1;

static TICKS: AtomicU32 = AtomicU32::new(0);
static OTHERS: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static LEFT: AtomicU32 = AtomicU32::new(0);

fn sleep_ms(ms: u64) {
    let until = azos_time::now() + ms * azos_time::TIMER_FREQ / 1000;
    while azos_time::now() < until {
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    }
}

fn row_task(count: usize) {
    let n = if count == 0 { &TICKS } else { &OTHERS };
    while !STOP.load(Ordering::Acquire) {
        sleep_ms(PERIOD_MS);
        freezer::freeze_point();
        n.fetch_add(1, Ordering::AcqRel);
    }
    LEFT.fetch_add(1, Ordering::AcqRel);
}

fn spawn(name: &str, which: usize, row: u16) -> Result<(), &'static str> {
    let idx = azos_sched::task_create(name, row_task, which, azos_sched::task::DEFAULT_PRIORITY);
    if idx >= azos_limits::MAX_TASKS {
        return Err("no task slot for a row");
    }
    azos_sched::scheduler::set_task_mem_row(idx, row);
    Ok(())
}

fn counts() -> (u32, u32) {
    (TICKS.load(Ordering::Acquire), OTHERS.load(Ordering::Acquire))
}

fn scenario() -> Result<(), &'static str> {
    let mut set = EMPTY;
    add(&mut set, TICK_ROW);
    let period = PERIOD_MS * azos_time::TIMER_FREQ / 1000;
    freezer::install_sources(&[(Source { kind: SourceKind::Timer, holder: TICK_ROW, root: TICK_ROW, set }, period)]);
    spawn("frz-tick", 0, TICK_ROW)?;
    spawn("frz-other", 1, OTHER_ROW)?;
    crate::ktest::wait("the rows never ran", || {
        let (t, o) = counts();
        t > 2 && o > 2
    })?;

    freezer::freeze();
    sleep_ms(10 * PERIOD_MS);
    let (t0, o0) = counts();
    sleep_ms(10 * PERIOD_MS);
    let (t1, o1) = counts();
    let partial = freezer::take_event();
    let parked = freezer::parked();
    freezer::set_full_waker(CALLER);
    freezer::irq_delivered(CALLER + 1);
    let stray_full = freezer::full_requested();
    freezer::irq_delivered(CALLER);
    let caller_full = freezer::full_requested();
    freezer::thaw_all();
    // The next suspend: the interrupt comes before the freeze.
    freezer::set_full_waker(CALLER);
    let kept_old = freezer::full_requested();
    freezer::irq_delivered(CALLER);
    freezer::freeze();
    let early_full = freezer::full_requested() && freezer::wake_seen();
    freezer::thaw_all();
    freezer::set_full_waker(0);
    // No wake source: nothing thaws until the end.
    freezer::install_sources(&[]);
    let before = (azos_time::now(), azos_time::awake_now());
    freezer::freeze();
    let fell = azos_time::awake_now();
    sleep_ms(PERIOD_MS);
    let stood = azos_time::awake_now() == fell && azos_time::slept_until() == u64::MAX;
    freezer::thaw_all();
    let after = (azos_time::now(), azos_time::awake_now());
    let slept_until = azos_time::slept_until();
    sleep_ms(1);
    let runs = azos_time::awake_now() > after.1;

    if !stood || !runs {
        return Err("the awake clock does not stop with the rows and start with them");
    }
    if (after.0 - before.0) - (after.1 - before.1) < PERIOD_MS * azos_time::TIMER_FREQ / 1000 {
        return Err("the awake clock counted the sleep");
    }
    if slept_until <= before.0 || slept_until > after.0 {
        return Err("the end of the sleep is not when the rows thawed");
    }
    if t1 <= t0 {
        return Err("the timer row did not run while frozen: its wake did not thaw it");
    }
    if o1 != o0 {
        return Err("the other row ran while frozen");
    }
    if partial != Some(Event::Partial { root: TICK_ROW }) {
        return Err("the timer row's wake queued no partial wake");
    }
    if parked == 0 {
        return Err("nothing was parked");
    }
    if stray_full {
        return Err("an interrupt on another task's line ended the sleep");
    }
    if !caller_full {
        return Err("an interrupt on the caller's line did not end the sleep");
    }
    if kept_old {
        return Err("the last suspend's wake ended the next one");
    }
    if !early_full {
        return Err("an interrupt on the caller's line just before the freeze was lost");
    }
    crate::ktest::wait("the other row did not run after the thaw", || counts().1 > o1)?;
    crate::kprintln!("[KTEST] freezer: timer row ran {} time(s) frozen, the other row parked at {}", t1 - t0, o1);
    Ok(())
}

azos_ktest::ktest_late! {
    fn freezer_thaws_only_the_timer_row() {
        if !azos_limits::SUSPEND_FREEZER {
            crate::kprintln!("[KTEST] freezer: not built in (SUSPEND_FREEZER)");
            return Ok(());
        }
        STOP.store(false, Ordering::Release);
        let r = scenario();
        if freezer::pending() {
            freezer::thaw_all();
        }
        STOP.store(true, Ordering::Release);
        let left = crate::ktest::wait("a row task did not end", || LEFT.load(Ordering::Acquire) >= 2);
        freezer::install_sources(&[]);
        r.and(left)
    }
}
