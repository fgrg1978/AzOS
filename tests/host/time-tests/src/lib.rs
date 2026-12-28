// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The clock contract of `crates/core/time`, over a fake counter.
//!
//! `source.rs` and `timer_arm.rs` have no hardware in them, so the suite pulls
//! them whole and drives them with a counter it controls.

#[path = "../../../../crates/core/time/src/source.rs"]
pub mod source;
#[path = "../../../../crates/core/time/src/timer_arm.rs"]
pub mod timer_arm;
#[path = "../../../../crates/core/time/src/awake.rs"]
pub mod awake;
#[path = "../../../../crates/core/time/src/watchdog.rs"]
pub mod watchdog;
#[cfg(test)]
mod watchdog_tests;

#[cfg(test)]
#[path = "../../../../crates/core/time/src/nohz.rs"]
pub mod nohz;
#[cfg(test)]
#[path = "../../../../crates/core/wcet/src/bound.rs"]
mod wcet_bound;

#[cfg(test)]
mod tests {
    use super::source::*;
    use super::timer_arm::*;
    use std::cell::Cell;

    /// A CPU that never armed its timer, or whose event is ahead, is not late. Mutant `overdue-unarmed-late`.
    #[test]
    fn overdue_counts_from_programmed_event() {
        assert_eq!([overdue(NOT_ARMED, 900), overdue(1_000, 900), overdue(1_000, 1_000), overdue(1_000, 1_400)], [0, 0, 0, 400]);
    }

    #[test]
    fn an_idle_watchdog_respects_the_console_poll_bound() {
        let keepalive = keepalive_us(4_000);
        assert_eq!(super::nohz::idle_bound(keepalive, true, 100_000), Some(100_000));
        assert_eq!(super::nohz::idle_bound(keepalive, false, 100_000), Some(1_000_000));
    }

    #[test]
    fn floor_is_the_hard_value() {
        assert_eq!(watchdog_floor_ms(100, 100), 100);
        assert_eq!(watchdog_floor_ms(1000, 100), 100);
    }

    #[test]
    fn floor_is_four_slow_ticks() {
        assert_eq!(watchdog_floor_ms(10, 100), 400);
        assert_eq!(watchdog_floor_ms(30, 100), 136);
    }

    #[test]
    fn floor_survives_odd_rates() {
        assert_eq!(watchdog_floor_ms(0, 100), 100);
        assert_eq!(watchdog_floor_ms(1, u32::MAX), u32::MAX);
    }

    #[test]
    fn a_fraction_of_a_microsecond_over_the_wcet_bound_is_a_violation() {
        use super::wcet_bound::exceeded;
        assert!(!exceeded(500, 100, 5));
        assert!(exceeded(599, 100, 5));
        assert!(!exceeded(u64::MAX, 100, u64::MAX));
    }

    /// A counter that advances only when the test says so, and records the
    /// comparator writes.
    struct Fake {
        hz: u64,
        now: Cell<u64>,
        armed: Cell<Option<u64>>,
        writes: Cell<u32>,
    }

    impl Fake {
        fn new(hz: u64) -> Self {
            Fake { hz, now: Cell::new(0), armed: Cell::new(None), writes: Cell::new(0) }
        }
        fn advance(&self, ticks: u64) {
            self.now.set(self.now.get() + ticks);
        }
    }

    impl TimeSource for Fake {
        fn hz(&self) -> u64 {
            self.hz
        }
        fn now_ticks(&self) -> u64 {
            self.now.get()
        }
        fn arm(&self, deadline_ticks: u64) {
            self.armed.set(Some(deadline_ticks));
            self.writes.set(self.writes.get() + 1);
        }
    }

    /// **Discriminates.** A deadline taken for `ns` nanoseconds is not reached
    /// before `ns` nanoseconds have passed, at rates that do not divide a
    /// second (a 24 MHz crystal, a 19.2 MHz one, a 32.768 kHz one). Canary
    /// `deadline-floor-canary` converts rounding down: one tick early at
    /// every rate that leaves a remainder.
    #[test]
    fn a_deadline_is_never_reached_early() {
        for hz in [10_000_000u64, 24_000_000, 19_200_000, 32_768, 62_500_000] {
            for ns in [1u64, 999, 1_000, 33_333, 1_000_001, 7_777_777] {
                let s = Fake::new(hz);
                s.advance(12_345);
                let start = s.now_ticks();
                let d = deadline_after_ns(&s, ns);
                let elapsed_ns = |t: u64| (u128::from(t - start) * 1_000_000_000 / u128::from(hz)) as u64;
                if d > start {
                    assert!(
                        u128::from(d - start) * 1_000_000_000 >= u128::from(ns) * u128::from(hz),
                        "hz {hz}: {ns} ns became {} ticks, under the time asked",
                        d - start
                    );
                }
                s.advance(d - start - 1);
                assert!(elapsed_ns(s.now_ticks()) <= ns || d == start, "hz {hz} ns {ns}");
                assert!(d == start || !reached(&s, d), "hz {hz} ns {ns}: reached one tick before its time");
                s.advance(1);
                assert!(reached(&s, d));
            }
        }
    }

    /// The counter never goes backwards through the helpers: two reads in a
    /// row are ordered, and milliseconds follow ticks.
    #[test]
    fn the_clock_is_monotonic_and_milliseconds_follow_ticks() {
        let s = Fake::new(10_000_000);
        let mut last = 0;
        for step in [1u64, 0, 9_999, 1, 10_000_000] {
            s.advance(step);
            let ms = now_ms(&s);
            assert!(ms >= last);
            last = ms;
        }
        assert_eq!(now_ms(&s), s.now_ticks() / 10_000);
    }

    /// A rate below 1 kHz still counts milliseconds: 500 ticks at 100 Hz are
    /// 5 s.
    #[test]
    fn a_slow_counter_has_a_millisecond_clock() {
        let s = Fake::new(100);
        s.advance(500);
        assert_eq!(now_ms(&s), 5_000);
    }

    /// A deadline past the end of the counter saturates, it does not wrap to
    /// the past.
    #[test]
    fn a_far_deadline_saturates() {
        let s = Fake::new(10_000_000);
        s.advance(u64::MAX - 5);
        assert_eq!(deadline_after_ms(&s, 1_000), u64::MAX);
        assert!(!reached(&s, u64::MAX));
    }

    /// The comparator is written once for an instant and an equal or later
    /// deadline does not move it: arming is idempotent under the rule the
    /// block path applies.
    #[test]
    fn non_earlier_arm_writes_nothing() {
        let s = Fake::new(10_000_000);
        let arm_if_earlier = |programmed: &Cell<u64>, deadline: u64| {
            if earlier_than_programmed(programmed.get(), deadline) {
                s.arm(deadline);
                programmed.set(deadline);
            }
        };
        let programmed = Cell::new(NOT_ARMED);
        arm_if_earlier(&programmed, 500);
        assert_eq!(s.writes.get(), 0, "an unarmed hart is the boot's to arm");
        programmed.set(1_000);
        arm_if_earlier(&programmed, 1_000);
        arm_if_earlier(&programmed, 2_000);
        assert_eq!(s.writes.get(), 0);
        arm_if_earlier(&programmed, 400);
        arm_if_earlier(&programmed, 400);
        assert_eq!((s.writes.get(), s.armed.get()), (1, Some(400)));
    }

    #[test]
    fn ramp_bounds_timer_writes() {
        let ramp = RampEnd::new();
        let s = Fake::new(10_000_000);
        let bound = |next| ramp.bound(3, next, || s.now_ticks(), || 100);
        assert_eq!(ramp.bound(3, 600, || panic!("clock read"), || panic!("period read")), 600);
        ramp.publish(300, 3, |end| s.arm(end));
        assert_eq!(s.armed.get(), Some(300));
        assert_eq!(bound(600), 300);
        assert_eq!(bound(200), 200);
        s.advance(300);
        assert_eq!(bound(600), 400);
        ramp.publish(0, 3, |_| panic!("arm without ramp"));
        assert_eq!(bound(600), 600);
    }

    /// One CPU ends a ramp. The others, idle or with a stopped tick, take no interrupt for it, until that CPU stops and one of them takes it over.
    #[test]
    fn one_cpu_ends_the_ramp() {
        let ramp = RampEnd::new();
        let bound = |cpu| ramp.bound(cpu, 600, || 0, || 100);
        assert!(!ramp.leaves(0, 1), "no ramp, nobody to ring");
        ramp.publish(300, 2, |_| {});
        assert_eq!([0, 1, 2].map(bound), [600, 600, 300]);
        assert!(!ramp.leaves(1, 0), "a CPU that does not end it");
        assert!(ramp.leaves(2, 0));
        assert_eq!([0, 1, 2].map(bound), [300, 600, 600]);
        ramp.publish(400, 1, |_| {});
        assert_eq!([0, 1, 2].map(bound), [600, 400, 600]);
    }

    /// The interrupt came a tick before the end of a ramp: the bound gives the same instant again, and a one-shot timer has to be armed for it.
    #[test]
    fn early_interrupt_arms_again() {
        let ramp = RampEnd::new();
        ramp.publish(300, 0, |_| {});
        let next = ramp.bound(0, 600, || 299, || 100);
        assert_eq!(next, 300);
        assert!(must_write(300, next, true), "the timer is lost");
        assert!(!must_write(300, next, false), "block then idle write once");
        assert!(must_write(400, next, false));
    }

    /// The counter may run on through a sleep or stop: the awake clock stands, and goes on from where it stood.
    #[test]
    fn awake_clock_stands_asleep() {
        for counter_ran in [0, 600_000] {
            let a = super::awake::Awake::new();
            assert_eq!((a.read(|| 1_000), a.slept_until()), (1_000, 0));
            a.sleep(1_000);
            a.sleep(1_000 + counter_ran);
            assert_eq!((a.read(|| 1_000 + counter_ran), a.at(1_000 + counter_ran)), (1_000, 1_000));
            assert_eq!(a.slept_until(), u64::MAX);
            let woke = 1_000 + counter_ran;
            a.wake(woke);
            a.wake(woke + 50);
            assert_eq!((a.read(|| woke + 50), a.at(woke + 50)), (1_050, 1_050));
            assert_eq!(a.slept_until(), woke);
            a.sleep(woke + 100);
            a.wake(woke + 900);
            assert_eq!(a.at(woke + 901), 1_101, "two sleeps");
        }
    }

    /// A task is switched out between the two halves of its read, and the machine sleeps and wakes before it goes on.
    #[test]
    fn sleep_does_not_tear_read() {
        let a = super::awake::Awake::new();
        let slept = Cell::new(false);
        let read = a.read(|| {
            if !slept.replace(true) {
                a.sleep(1_000);
                a.wake(5_000);
            }
            5_000
        });
        assert_eq!(read, 1_000, "the sleep passed for time awake");
    }

    /// The next timer event folds the nearest sleeper into the cap: a busy
    /// hart never sleeps past its period, an idle one past its ceiling.
    #[test]
    fn next_event_is_earliest_deadline() {
        assert_eq!(next_event(100, None, Cap::Busy, 10, 0, 0), 110);
        assert_eq!(next_event(100, Some(105), Cap::Busy, 10, 0, 0), 105);
        assert_eq!(next_event(100, Some(500), Cap::Busy, 10, 0, 0), 110);
        assert_eq!(next_event(100, None, Cap::IdleCeiling, 10, 0, 1_000), 1_100);
        assert_eq!(next_event(100, Some(500), Cap::IdleCeiling, 10, 0, 1_000), 500);
        assert_eq!(next_event(u64::MAX - 1, None, Cap::Busy, 10, 0, 0), u64::MAX);
    }

    /// The tick's own instant is one period out whatever sleeper is nearer, and none runs on an idle CPU: a tick-rate check
    /// reads it and not the earliest event. Mutant `tick-due-follows-sleeper`.
    #[test]
    fn the_tick_instant_ignores_sleepers() {
        assert_eq!(next_tick_event(100, Some(105), Cap::Busy, 10, 0, 0), Event { at: 105, tick: 110 });
        assert_eq!(next_tick_event(100, None, Cap::Busy, 10, 0, 0), Event { at: 110, tick: 110 });
        assert_eq!(next_tick_event(100, Some(500), Cap::IdleCeiling, 10, 0, 1_000), Event { at: 500, tick: NOT_ARMED });
        assert_eq!(next_tick_event(100, Some(105), Cap::IdleKeepalive, 10, 50, 0).tick, NOT_ARMED);
        assert_eq!(next_tick_event(u64::MAX - 1, None, Cap::Busy, 10, 0, 0).tick, u64::MAX);
        assert_eq!(Event::alone(7), Event { at: 7, tick: NOT_ARMED });
    }
}
