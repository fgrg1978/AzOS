// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

const A: u32 = 31;

fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    __port_reset_for_tests();
    azos_sched::shim_reset_port_wakes();
    g
}

fn sources(r: u32) -> usize {
    lock_slot(LAYOUT.idx(r) as usize).source_count
}

fn every(period_ns: u64) -> TimerAttr {
    TimerAttr { period_ns, ..TimerAttr::ONE_SHOT }
}

fn on_real(target: u64, cancel_on_step: bool) -> TimerAttr {
    TimerAttr { target, clock: ClockId::KIND_REAL, cancel_on_step, ..TimerAttr::ONE_SHOT }
}

fn real_ahead_by(ns: u64) -> ClockOffsets {
    ClockOffsets { real: ns, ..ClockOffsets::ZERO }
}

/// **A periodic timer keeps its grid.** The next deadline is the previous one
/// plus the period, not the time the event was taken plus the period: a late
/// take does not push the later periods back.
/// **Canary** `port-timer-drift-canary`: the next deadline is `now + period`.
#[test]
fn periodic_timer_keeps_its_grid() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x5, 1_000, every(100)), Ok(()));
    assert_eq!(port_poll_ref_at(r, 999), Err(PortCapError::Empty), "one ns early");
    let first = port_poll_ref_at(r, 1_030).expect("due, taken 30 ns late");
    assert_eq!((first.key, first.source_type, first.code), (0x5, PORT_EVENT_TIMER, 1));
    assert_eq!(sources(r), 1, "a periodic timer stays armed");
    assert_eq!(port_poll_ref_at(r, 1_099), Err(PortCapError::Empty), "the grid is first + k * period");
    assert_eq!(port_poll_ref_at(r, 1_100).map(|e| e.code), Ok(1));
}

/// **The code counts the periods that passed** since the last take, and the
/// grid goes on after them.
#[test]
fn late_take_counts_overruns() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x6, 1_000, every(100)), Ok(()));
    assert_eq!(port_poll_ref_at(r, 1_450).map(|e| e.code), Ok(5), "1000, 1100, 1200, 1300 and 1400");
    assert_eq!(port_poll_ref_at(r, 1_499), Err(PortCapError::Empty));
    assert_eq!(port_poll_ref_at(r, 1_500).map(|e| e.code), Ok(1));
}

/// **The count saturates** at the width of the event's code.
#[test]
fn overrun_count_saturates() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x7, 0, every(1)), Ok(()));
    assert_eq!(port_poll_ref_at(r, 10_000_000).map(|e| e.code), Ok(u16::MAX));
}

/// **A one-shot timer is unchanged:** one event, code 0, the entry freed.
#[test]
fn one_shot_stays_one_shot() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x8, 500, TimerAttr::ONE_SHOT), Ok(()));
    assert_eq!(port_poll_ref_at(r, 500).map(|e| (e.source_type, e.code)), Ok((PORT_EVENT_TIMER, 0)));
    assert_eq!(sources(r), 0);
}

/// **A step ends a timer bound to cancel on it:** one `TIMER_CANCELLED` event
/// at once, however far its deadline, and the entry is freed.
/// **Canary** `port-timer-cancel-skip-canary`: the timer is moved like any other.
#[test]
fn step_cancels_real_timer() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x9, 9_000_000_000, on_real(9_000_000_000, true)), Ok(()));
    assert_eq!(port_poll_ref_at(r, 0), Err(PortCapError::Empty), "not due yet");
    port_clock_stepped(&real_ahead_by(2_000_000_000), ClockId::KIND_REAL);
    let ev = port_poll_ref_at(r, 0).expect("the step ended it");
    assert_eq!((ev.key, ev.source_type, ev.code), (0x9, PORT_EVENT_TIMER_CANCELLED, 0));
    assert_eq!(sources(r), 0, "gone: a new bind arms it again");
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 0);
}

/// **A timer not bound to cancel keeps its wall-clock deadline across a step:**
/// REAL 5 s stays 5 s, which is 3 s on the monotonic clock once REAL runs 2 s ahead.
#[test]
fn step_moves_real_deadline() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0xA, 5_000_000_000, on_real(5_000_000_000, false)), Ok(()));
    port_clock_stepped(&real_ahead_by(2_000_000_000), ClockId::KIND_REAL);
    assert_eq!(port_poll_ref_at(r, 2_999_999_999), Err(PortCapError::Empty));
    assert_eq!(port_poll_ref_at(r, 3_000_000_000).map(|e| e.source_type), Ok(PORT_EVENT_TIMER));
}

/// **A step wakes the waiters of a port whose timers moved**, so they compute their sleep again.
#[test]
fn step_wakes_the_waiters() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0xB, 5_000_000_000, on_real(5_000_000_000, false)), Ok(()));
    let slot = match port_wait_begin_at(r, A, 0, u64::MAX) {
        Ok(PortWaitStart::Registered { slot, until }) => {
            assert_eq!(until, 5_000_000_000);
            slot
        }
        other => panic!("{other:?}"),
    };
    port_clock_stepped(&real_ahead_by(2_000_000_000), ClockId::KIND_REAL);
    assert_eq!(azos_sched::shim_port_timed_wakes(), vec![A], "the sleeper held the old deadline");
    assert_eq!(port_wait_end_at(slot, A, r, 1).err(), Some(PortCapError::Empty));
}

/// **A timer on the monotonic clock ignores steps**, and a step with no timer that follows one takes no lock.
#[test]
fn monotonic_timer_ignores_steps() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0xC, 5_000, every(0)), Ok(()));
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 0);
    port_clock_stepped(&real_ahead_by(2_000_000_000), ClockId::KIND_REAL);
    assert_eq!(port_poll_ref_at(r, 4_999), Err(PortCapError::Empty));
    assert_eq!(port_poll_ref_at(r, 5_000).map(|e| e.source_type), Ok(PORT_EVENT_TIMER));
}

/// **The count of timers that follow a clock is exact:** a re-arm that changes
/// the clock, a take, a destroy and a reset all leave it where the table is.
#[test]
fn step_timer_count_is_exact() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 1, 100, on_real(100, false)), Ok(()));
    assert_eq!(port_arm_timer_attr(r, 2, 100, on_real(100, true)), Ok(()));
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 2);
    assert_eq!(port_arm_timer_attr(r, 1, 100, TimerAttr::ONE_SHOT), Ok(()), "key 1 re-armed on the monotonic clock");
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 1);
    assert_eq!(port_arm_timer_attr(r, 1, 100, on_real(100, false)), Ok(()));
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 2);
    assert_eq!(port_poll_ref_at(r, 100).map(|e| e.source_type), Ok(PORT_EVENT_TIMER));
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 1, "a taken one-shot is freed");
    port_destroy_ref(r).unwrap();
    assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 0, "a destroyed port gives its timers back");
}

/// **A cancelled timer's key can be armed again** before its event is taken.
#[test]
fn rearm_after_cancel_is_new() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0xD, 8_000_000_000, on_real(8_000_000_000, true)), Ok(()));
    port_clock_stepped(&real_ahead_by(1_000_000_000), ClockId::KIND_REAL);
    assert_eq!(port_arm_timer_attr(r, 0xD, 50, TimerAttr::ONE_SHOT), Ok(()));
    assert_eq!(sources(r), 2, "the cancelled entry and the new timer");
    assert_eq!(port_poll_ref_at(r, 50).map(|e| e.source_type), Ok(PORT_EVENT_TIMER_CANCELLED));
    assert_eq!(port_poll_ref_at(r, 50).map(|e| e.source_type), Ok(PORT_EVENT_TIMER));
    assert_eq!(sources(r), 0);
}

fn on_boot(target: u64, cancel_on_step: bool) -> TimerAttr {
    TimerAttr { target, clock: ClockId::KIND_BOOT, cancel_on_step, ..TimerAttr::ONE_SHOT }
}

fn slept(ns: u64) -> ClockOffsets {
    ClockOffsets { boot: ns, ..ClockOffsets::ZERO }
}

/// **A BOOT timer follows a sleep.** The machine slept 4 s the monotonic clock did not count, so a
/// deadline of 10 s of boot time falls 4 s earlier on the monotonic clock; one the sleep passed is due at once.
#[test]
fn boot_timer_follows_a_sleep() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x1, 10_000_000_000, on_boot(10_000_000_000, false)), Ok(()));
    assert_eq!(port_arm_timer_attr(r, 0x2, 3_000_000_000, on_boot(3_000_000_000, false)), Ok(()));
    port_clock_stepped(&slept(4_000_000_000), ClockId::KIND_BOOT);
    assert_eq!(port_poll_ref_at(r, 0).map(|e| e.key), Ok(0x2), "the deadline the sleep passed");
    assert_eq!(port_poll_ref_at(r, 5_999_999_999), Err(PortCapError::Empty));
    assert_eq!(port_poll_ref_at(r, 6_000_000_000).map(|e| e.key), Ok(0x1));
}

/// **A sleep cancels nothing, and a wall step leaves BOOT timers alone.**
#[test]
fn sleep_and_step_are_apart() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    assert_eq!(port_arm_timer_attr(r, 0x3, 8_000_000_000, on_real(8_000_000_000, true)), Ok(()));
    assert_eq!(port_arm_timer_attr(r, 0x4, 8_000_000_000, on_boot(8_000_000_000, true)), Ok(()));
    port_clock_stepped(&slept(1_000_000_000), ClockId::KIND_BOOT);
    assert_eq!(port_poll_ref_at(r, 0), Err(PortCapError::Empty), "the REAL timer was not cancelled by a sleep");
    port_clock_stepped(&real_ahead_by(1_000_000_000), ClockId::KIND_REAL);
    assert_eq!(port_poll_ref_at(r, 0).map(|e| (e.key, e.source_type)), Ok((0x3, PORT_EVENT_TIMER_CANCELLED)));
    assert_eq!(port_poll_ref_at(r, 7_000_000_000).map(|e| (e.key, e.source_type)), Ok((0x4, PORT_EVENT_TIMER)));
}

/// Arm `attr` at `at` while its clock goes from [`ClockOffsets::ZERO`] to `after`: the step is published and walks the ports
/// once the deadline was converted, before the timer is there to be found.
fn arm_across(r: u32, at: u64, attr: TimerAttr, after: ClockOffsets) {
    let reads = core::cell::Cell::new(0);
    let offsets = || {
        reads.set(reads.get() + 1);
        if reads.get() == 1 {
            port_clock_stepped(&after, attr.clock);
            return ClockOffsets::ZERO;
        }
        assert_eq!(STEP_TIMERS.load(Ordering::Relaxed), 1, "a step from here on finds the timer");
        after
    };
    assert_eq!(port_arm_timer_on(r, 0x61, at, attr, offsets), Ok(()));
    assert_eq!(reads.get(), 2);
}

/// **A step between the conversion and the arming is not lost.** The walk of the step found no timer; the bind applies it.
#[test]
fn bind_sees_step_in_between() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let stepped = ClockOffsets { step_gen: 1, ..real_ahead_by(2_000_000_000) };
    arm_across(r, 5_000_000_000, on_real(0, true), stepped);
    assert_eq!(port_poll_ref_at(r, 0).map(|e| (e.key, e.source_type)), Ok((0x61, PORT_EVENT_TIMER_CANCELLED)));
    arm_across(r, 5_000_000_000, on_real(0, false), stepped);
    assert_eq!(port_poll_ref_at(r, 2_999_999_999), Err(PortCapError::Empty));
    assert_eq!(port_poll_ref_at(r, 3_000_000_000).map(|e| e.source_type), Ok(PORT_EVENT_TIMER));
    arm_across(r, 5_000_000_000, on_boot(0, true), slept(4_000_000_000));
    assert_eq!(port_poll_ref_at(r, 999_999_999), Err(PortCapError::Empty));
    assert_eq!(port_poll_ref_at(r, 1_000_000_000).map(|e| e.source_type), Ok(PORT_EVENT_TIMER), "a sleep moves it, and cancels nothing");
}

/// **A bind with no step in between keeps its deadline**, on every clock, and a later step finds it.
#[test]
fn quiet_bind_keeps_deadline() {
    let _g = setup();
    let r = port_create_ref(A as usize).expect("create");
    let ahead = ClockOffsets { step_gen: 7, boot: 100, ..real_ahead_by(1_000) };
    for (key, attr, due) in [(1, on_real(0, true), 4_000), (2, on_boot(0, true), 4_900), (3, TimerAttr::ONE_SHOT, 5_000)] {
        assert_eq!(port_arm_timer_on(r, key, 5_000, attr, || ahead), Ok(()));
        assert_eq!(port_poll_ref_at(r, due - 1), Err(PortCapError::Empty), "key {key}");
        assert_eq!(port_poll_ref_at(r, due).map(|e| (e.key, e.source_type)), Ok((key, PORT_EVENT_TIMER)));
    }
    assert_eq!(port_arm_timer_on(r, 4, 5_000, on_real(0, false), || ahead), Ok(()));
    port_clock_stepped(&real_ahead_by(3_000), ClockId::KIND_REAL);
    assert_eq!(port_poll_ref_at(r, 2_000).map(|e| e.key), Ok(4), "converted again from the deadline on its clock");
}
