// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! HVF's host rate, the Pi 3, the Pi 5, and TCG.

use azos_arch_api::clock_scale::{CounterClock, Scale, COUNTER_HZ_RANGE};

const TIMER_FREQ: u64 = 1_000_000_000;
const RATES: [u64; 4] = [24_000_000, 19_200_000, 54_000_000, 1_000_000_000];
const YEAR_S: u64 = 365 * 86_400;

fn exact_ticks(counter: u64, hz: u64) -> u128 {
    counter as u128 * TIMER_FREQ as u128 / hz as u128
}

#[test]
fn the_clock_stays_exact_to_its_bound_after_a_century() {
    for hz in RATES {
        let s = Scale::new(hz, TIMER_FREQ).unwrap();
        let counter = 100 * YEAR_S * hz;
        let got = s.apply(counter) as u128;
        let exact = exact_ticks(counter, hz);
        assert!(got <= exact, "{hz} Hz rounds up");
        assert!(exact - got <= (counter >> 32) as u128 + 1, "{hz} Hz: off by {} ticks", exact - got);
        // In seconds, the error of a hundred years is below a tenth of a second.
        assert!((exact - got) < (TIMER_FREQ / 10) as u128, "{hz} Hz: off by {} ticks", exact - got);
    }
}

#[test]
fn the_product_leaves_64_bits_at_584_years_whatever_the_counter_rate() {
    for hz in RATES {
        let s = Scale::new(hz, TIMER_FREQ).unwrap();
        let years_584 = 584 * YEAR_S * hz;
        assert!(exact_ticks(years_584, hz) <= u64::MAX as u128);
        assert_eq!(s.apply(years_584) as u128 >> 63, 1, "{hz} Hz is not near the top at 584 years");
        // A 1 GHz counter itself ends there; a slower one runs past the clock.
        let years_585 = (585 * YEAR_S) as u128 * hz as u128;
        if let Ok(counter) = u64::try_from(years_585) {
            assert!(exact_ticks(counter, hz) > u64::MAX as u128);
            assert_eq!(s.apply(counter), u64::MAX, "{hz} Hz does not saturate");
        }
    }
}

#[test]
fn a_distance_converted_back_is_never_short() {
    for hz in RATES {
        let to_ticks = Scale::new(hz, TIMER_FREQ).unwrap();
        let to_counter = Scale::new_up(TIMER_FREQ, hz).unwrap();
        for ticks in [1, 41, 42, 1_000, 1_000_000, 10_000_000, TIMER_FREQ, 3600 * TIMER_FREQ] {
            let counter = to_counter.apply_ceil(ticks);
            // From an aligned instant, so only the rounding of the two scales shows.
            let got = exact_ticks(counter, hz) as u64;
            assert!(got >= ticks, "{hz} Hz: {ticks} ticks came back as {got}");
            let one_count = TIMER_FREQ / hz + 1;
            assert!(got - ticks <= one_count + ticks / (1 << 20), "{hz} Hz: {ticks} ticks came back as {got}");
            assert!(to_ticks.apply(counter) + 1 + (counter >> 32) >= ticks);
        }
    }
}

#[test]
fn a_rate_that_matches_is_the_identity_both_ways() {
    let same = TIMER_FREQ;
    assert_eq!(Scale::new(same, TIMER_FREQ), Some(Scale::IDENTITY));
    assert_eq!(Scale::new_up(same, TIMER_FREQ), Some(Scale::IDENTITY));
    assert_eq!(Scale::IDENTITY.apply(u64::MAX), u64::MAX);
    assert_eq!(Scale::new(0, TIMER_FREQ), None);
    assert_eq!(Scale::new_up(TIMER_FREQ, 0), None);
}

/// QEMU virt, JH7110, K1, and a counter that is the clock.
const RV_RATES: [u64; 4] = [10_000_000, 4_000_000, 24_000_000, 1_000_000_000];

#[test]
fn riscv_rates_keep_seconds() {
    for hz in RV_RATES {
        let c = CounterClock::identity();
        assert!(!c.runs_at(hz, TIMER_FREQ) || hz == TIMER_FREQ, "{hz} Hz runs before it is calibrated");
        assert!(c.calibrate(hz, TIMER_FREQ) && c.runs_at(hz, TIMER_FREQ));
        for s in [1, 3600, YEAR_S] {
            let (got, want) = (c.ticks(s * hz), s * TIMER_FREQ);
            assert!(want - got <= 1 + s * hz / (1 << 32), "{hz} Hz: {s} s came out {} ticks short", want - got);
        }
    }
}

#[test]
fn armed_counter_never_early() {
    for hz in RV_RATES {
        let c = CounterClock::identity();
        assert!(c.calibrate(hz, TIMER_FREQ));
        for now in [0, 7, hz, YEAR_S * hz + 13] {
            let t = c.ticks(now);
            for after in [0, 1, 99, 1_000_000, TIMER_FREQ] {
                let at = c.counter_at(t + after, || now);
                assert!(c.ticks(at) >= t + after, "{hz} Hz: armed {at} for {after} ticks after {now}");
                assert!(at - now <= after * hz / TIMER_FREQ + 2, "{hz} Hz: armed {at} for {after} ticks after {now}");
            }
            assert!(c.counter_at(t.saturating_sub(1), || now) <= now, "a past deadline is due now");
        }
    }
}

/// A guest names a counter value; the monitor compares clock ticks.
#[test]
fn guest_deadline_rounds_up() {
    for (hz, tick) in [(10_000_000, TIMER_FREQ), (24_000_000, TIMER_FREQ), (24_000_000, 10_000_000)] {
        let c = CounterClock::identity();
        assert!(c.calibrate(hz, tick));
        for at in [1u64, 1_000_003, hz * 100 + 1] {
            assert!(c.ticks(at - 1) < c.ticks_ceil(at) && c.ticks(at + 3) >= c.ticks_ceil(at), "{hz} -> {tick} Hz at {at}");
        }
        assert_eq!(c.ticks_ceil(u64::MAX), u64::MAX);
    }
}

#[test]
fn unscale_is_one_to_one() {
    let c = CounterClock::identity();
    assert!(c.calibrate(10_000_000, TIMER_FREQ));
    c.unscale();
    assert_eq!((c.ticks(5), c.counter_at(9, || 5)), (5, 9));
    assert!(!c.runs_at(10_000_000, TIMER_FREQ));
}

#[test]
fn impossible_rates_refused() {
    assert!(!CounterClock::identity().calibrate(0, TIMER_FREQ));
    for hz in [0, 999, 10_000_000_001, u64::MAX] {
        assert!(!COUNTER_HZ_RANGE.contains(&hz));
    }
    for hz in RV_RATES.into_iter().chain([32_768]) {
        assert!(COUNTER_HZ_RANGE.contains(&hz));
    }
}

/// The x86_64 clock is one scale over all the time since boot, so an error of the scale back grows with the uptime. No deadline may come early.
///
/// Mutant `scale-inverse-truncated`.
#[test]
fn inverse_is_never_early() {
    let mut opposite_early = false;
    for hz in [1_000_000_000u64, 2_099_999_999, 2_994_373_000, 3_700_000_123, 5_800_000_001] {
        let to_ticks = Scale::new(hz, TIMER_FREQ).unwrap();
        let back = to_ticks.inverse_up().unwrap();
        for days in [0u64, 1, 30, 3_650] {
            let t = days * 86_400 * TIMER_FREQ + 12_345;
            let reached = to_ticks.apply(back.apply_ceil(t));
            assert!(reached >= t, "{hz} Hz, {days} days: {} ticks early", t - reached);
            assert!(reached - t <= 1 + t / 1_000_000_000, "{hz} Hz, {days} days: {} ticks late", reached - t);
            opposite_early |= to_ticks.apply(Scale::new_up(TIMER_FREQ, hz).unwrap().apply_ceil(t)) < t;
        }
    }
    assert!(opposite_early, "the scale of the opposite ratio would do");
    assert_eq!(Scale { mult: 1 }.inverse_up(), None);
}
