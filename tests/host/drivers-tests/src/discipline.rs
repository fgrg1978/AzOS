// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The discipline sees only `L = T + T*drift` and `theta = T - D + noise`.
//! The published rate is what the page holds: the wall clock gains `rate * counter / 1e9`,
//! republished when `sample` or a ended ramp (`tick` true) says so.

#[allow(dead_code, reason = "The discipline tests exercise only part of the shared clock module")]
#[path = "../../../../crates/core/time/src/clockdisc.rs"]
mod clockdisc;

use clockdisc::{source, Cause, Discipline, Params, State, Verdict};

const MS: i64 = 1_000_000;
const SEC: i64 = 1_000_000_000;
/// What the wall clock reads in the loop tests: a date, far from every floor.
const WALL: u64 = 1_800_000_000 * SEC as u64;
/// The timer interrupt's period in the model.
const TICK_NS: i64 = 10 * MS;

/// Four LCG draws, summed: a bell with a bounded tail.
struct Noise(u64);

impl Noise {
    fn uniform(&mut self) -> i64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) as i64 % 2001) - 1000 // -1000..=1000
    }
    /// About `+-amp`, peak, with sigma near `amp / 3.4`.
    fn bell(&mut self, amp: i64) -> i64 {
        (self.uniform() + self.uniform() + self.uniform() + self.uniform()) * amp / 4000
    }
}

struct Sim {
    d: Discipline,
    /// True nanoseconds since the start.
    t: i64,
    /// Positive: the counter runs fast.
    drift_ppb: i64,
    /// Initial wall-clock error. The monotonic clock is not the wall clock.
    err0: i64,
    /// Steps the discipline has made, ns.
    stepped_ns: i64,
    /// The rate on the page, ppb, and what it gained up to `rate_at` (ppb * ns).
    rate: i64,
    gained: i128,
    rate_at: i64,
    noise: Noise,
    /// Measurement noise, +- ns.
    jitter: i64,
    base_delay: u64,
    stepped: u32,
}

impl Sim {
    fn new(drift_ppb: i64, err0: i64) -> Sim {
        Sim {
            d: Discipline::new(Params::DEVELOPMENT),
            t: SEC, // never 0: 0 is the "no time yet" value of the monotonic reads
            drift_ppb,
            err0,
            stepped_ns: 0,
            rate: 0,
            gained: 0,
            rate_at: 0,
            noise: Noise(0x5eed),
            jitter: 50_000,
            base_delay: 200_000,
            stepped: 0,
        }
    }

    fn counter(&self) -> u64 {
        (self.t + (self.t as i128 * self.drift_ppb as i128 / SEC as i128) as i64) as u64
    }

    /// What the discipline has added to the wall clock, ns.
    fn corr(&self) -> i64 {
        let gained = self.gained + self.rate as i128 * (self.counter() as i64 - self.rate_at) as i128;
        gained.div_euclid(SEC as i128) as i64 + self.stepped_ns
    }

    /// The wall clock's error: disciplined minus true, ns.
    fn error(&self) -> i64 {
        self.err0 + (self.t as i128 * self.drift_ppb as i128 / SEC as i128) as i64 + self.corr()
    }

    /// Rebase the page at now with the discipline's rate: what the kernel does after a sample or a ramp's end.
    fn publish(&mut self) {
        self.gained += self.rate as i128 * (self.counter() as i64 - self.rate_at) as i128;
        self.rate_at = self.counter() as i64;
        self.rate = self.d.rate_ppb();
    }

    fn run(&mut self, ns: i64) {
        let end = self.t + ns;
        while self.t < end {
            let before = self.error();
            let dt = TICK_NS.min(end - self.t);
            self.t += dt;
            // Advancing `t` folds the counter's drift into `error`. The interrupt only looks at the end of a ramp.
            let now = self.counter();
            if self.d.active() && now >= self.d.ramp_end_ns() && self.d.tick(now) {
                self.publish();
            }
            // A wall clock that is steered by a rate never runs backwards.
            let moved = self.error() - before;
            assert!(moved + dt > 0, "the wall clock stepped back by {} ns inside a tick", -(moved + dt));
        }
    }

    fn measure(&mut self, delay_extra: u64) -> Verdict {
        let theta = -self.error() + self.noise.bell(self.jitter);
        let delay = self.base_delay + (self.noise.bell(50_000).unsigned_abs()) + delay_extra;
        self.offer(theta, delay)
    }

    fn offer(&mut self, theta: i64, delay: u64) -> Verdict {
        let now = self.counter();
        self.d.tick(now);
        let v = self.d.sample(now, WALL, theta, delay, source::NTP);
        if let Verdict::Stepped { delta_ns, .. } = v {
            self.stepped_ns += delta_ns;
            self.stepped += 1;
        }
        self.publish();
        v
    }

    /// `n` samples, one every `every_s` seconds of true time.
    fn poll(&mut self, n: u32, every_s: i64) {
        for _ in 0..n {
            self.run(every_s * SEC);
            self.measure(0);
        }
    }
}

#[test]
fn frequent_samples_learn_a_slow_counters_rate() {
    for interval in [SEC, 125 * MS] {
        let mut s = Sim::new(-300_000, 0);
        s.measure(0);
        for _ in 0..(400 * SEC / interval) {
            s.run(interval);
            assert_eq!(s.measure(0), Verdict::Slewed);
        }
        let rate = s.d.freq_ppb();
        assert!((rate - 300_000).abs() <= 3_000, "{interval} ns interval: {rate} ppb");
    }
}

/// 40 ms is under the 128 ms step. 150 us is three sigma of the +-50 us noise.
/// Canary: with the frequency loop's update removed the correction stays 0.
/// With the slew removed the error never leaves 40 ms.
#[test]
fn slew_converges_on_a_noisy_model() {
    let mut s = Sim::new(50_000, 40 * MS);
    assert!(matches!(s.measure(0), Verdict::Stepped { limit_ns: 0, .. }), "boot step");
    assert_eq!(s.stepped, 1);
    // Put the 40 ms back, as if the clock drifted while unpolled.
    s.stepped_ns -= 40 * MS;
    s.poll(56, 64); // about an hour
    let err = s.error();
    let snap = s.d.snapshot();
    assert!(err.abs() < 150_000, "error {err} ns after an hour");
    assert!((snap.freq_ppb + 50_000).abs() < 1_500, "frequency correction {} ppb, counter is +50000", snap.freq_ppb);
    assert_eq!(s.stepped, 1, "slewed after the boot step, never stepped again");
    assert_eq!(snap.state, State::Synced);
    assert_eq!(snap.steps, 1);
}

#[test]
fn slew_finds_a_slow_counter() {
    let mut s = Sim::new(-300_000, 0);
    s.measure(0);
    s.poll(60, 64);
    assert!(s.error().abs() < 150_000, "error {} ns", s.error());
    assert!((s.d.freq_ppb() - 300_000).abs() < 3_000, "correction {} ppb", s.d.freq_ppb());
}

/// 1.7e18 ns is Unix time against an uptime clock. `i64::MIN` must step with no absolute value that overflows.
#[test]
fn the_first_sample_steps_at_boot() {
    for off in [1_780_000_000_000_000_000i64, -5, 0, i64::MIN, i64::MAX] {
        let mut d = Discipline::new(Params::DEVELOPMENT);
        assert_eq!(d.state(), State::Unset);
        assert!(!d.tick(SEC as u64), "an unset clock has nothing to slew");
        assert_eq!(d.rate_ppb(), 0);
        assert_eq!(d.sample(SEC as u64, 1u64 << 63, off, 100_000, source::PTP), Verdict::Stepped { delta_ns: off, limit_ns: 0 }, "offset {off}");
        assert_eq!(d.state(), State::Synced);
        assert_eq!(d.snapshot().steps, 1);
        assert_eq!(d.snapshot().source, source::PTP);
    }
}

#[test]
fn a_small_offset_is_slewed_out() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    assert_eq!(d.sample(2 * SEC as u64, WALL, 100 * MS, 100_000, source::NTP), Verdict::Slewed);
    assert_eq!(d.snapshot().phase_ns, 100 * MS);
    assert_eq!(d.snapshot().steps, 1, "only the boot step");
    // Exactly at the threshold still slews. The step is for more than that.
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    assert_eq!(d.sample(2 * SEC as u64, WALL, Params::DEVELOPMENT.step_ns, 100_000, source::NTP), Verdict::Slewed);
}

/// 100 ms at 500 ppm takes 200 s. The 64 s time constant cannot start that fast, so the ramp sits on the cap.
/// Canary: with the cap removed the rate is 1.5625 ppm per ms of phase and the first assert fails.
#[test]
fn the_slew_rate_is_capped_and_the_phase_goes_to_zero() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, 100 * MS, 100_000, source::NTP);
    assert_eq!(d.rate_ppb(), 500_000, "far off: the cap is the rate");
    assert_eq!(d.ramp_end_ns(), SEC as u64 + 200 * SEC as u64);
    assert!(!d.tick(SEC as u64 + 100 * SEC as u64), "half way: nothing to publish");
    assert_eq!(d.snapshot().phase_ns, 50 * MS, "half of it slewed out");
    assert!(d.active());
    assert!(!d.tick(d.ramp_end_ns() - 1));
    assert!(d.tick(d.ramp_end_ns()), "the ramp ended: publish the new rate");
    assert_eq!((d.rate_ppb(), d.snapshot().phase_ns), (0, 0));
    assert!(!d.active() && d.ramp_end_ns() == 0, "settled");
}

#[test]
fn a_negative_phase_slows_the_clock() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, -100 * MS, 100_000, source::NTP);
    assert_eq!(d.rate_ppb(), -500_000);
    assert!(d.rate_ppb() > -SEC, "the wall clock must still advance");
    assert!(d.tick(d.ramp_end_ns()));
    assert_eq!(d.rate_ppb(), 0);
}

/// 10 ms of phase is under the cap: it takes the whole 64 s.
#[test]
fn small_phase_takes_64_seconds() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, 10 * MS, 100_000, source::NTP);
    assert_eq!(d.rate_ppb(), 156_250);
    assert_eq!(d.ramp_end_ns(), SEC as u64 + 64 * SEC as u64);
}

/// A phase of a few nanoseconds still ends: the rate is at least 1 ppb.
#[test]
fn a_tiny_phase_still_ends() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, -3, 100_000, source::NTP);
    assert_eq!(d.rate_ppb(), -1);
    assert_eq!(d.ramp_end_ns(), SEC as u64 + 3 * SEC as u64);
}

/// The rate is the standing frequency plus the slew, and the frequency stays after the ramp.
#[test]
fn rate_is_frequency_plus_slew() {
    let mut s = Sim::new(-300_000, 0);
    s.measure(0);
    s.poll(30, 64);
    let freq = s.d.freq_ppb();
    assert!(freq > 200_000, "learned {freq}");
    s.d.tick(s.counter());
    s.offer(20 * MS, 200_000);
    assert_eq!(s.d.rate_ppb(), s.d.freq_ppb() + 312_500, "20 ms over 64 s");
    let end = s.d.ramp_end_ns();
    assert!(s.d.tick(end));
    assert_eq!(s.d.rate_ppb(), s.d.freq_ppb());
}

/// A new sample replaces the ramp with a ramp of its own phase, measured from now.
#[test]
fn new_sample_restarts_ramp() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, 100 * MS, 100_000, source::NTP);
    let at = 11 * SEC as u64;
    d.tick(at);
    assert_eq!(d.snapshot().phase_ns, 95 * MS);
    d.sample(at, WALL, 2 * MS, 100_000, source::NTP);
    assert_eq!(d.snapshot().phase_ns, 2 * MS);
    assert_eq!(d.ramp_end_ns(), at + 64 * SEC as u64);
}

/// A step ends the ramp: the clock was set, nothing is left to slew.
#[test]
fn a_step_ends_the_ramp() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, 100 * MS, 100_000, source::NTP);
    assert!(d.active());
    let t = |n: i64| (SEC + n * 64 * SEC) as u64;
    d.sample(t(1), WALL, 500 * MS, 100_000, source::NTP);
    assert!(matches!(d.sample(t(2), WALL, 505 * MS, 100_000, source::NTP), Verdict::Stepped { .. }));
    assert!(!d.active());
    assert_eq!((d.rate_ppb(), d.ramp_end_ns(), d.snapshot().phase_ns), (0, 0, 0));
}

/// Whatever the samples, the rate stays inside the two caps: the page writer and its readers count on it.
/// Canary: without the slew cap the rate reaches 1.5e9 ppb.
#[test]
fn rate_stays_inside_the_caps() {
    let mut s = Sim::new(400_000, 0);
    s.measure(0);
    let cap = Params::DEVELOPMENT.max_freq_ppb + Params::DEVELOPMENT.max_slew_ppb;
    for i in 0..400i64 {
        s.run(30 * SEC);
        let theta = [120 * MS, -120 * MS, 7 * MS, -SEC / 2, 0][(i % 5) as usize];
        s.offer(theta, 200_000);
        assert!(s.d.rate_ppb().abs() <= cap, "sample {i}: {}", s.d.rate_ppb());
    }
}

/// The ISR looks only at the end of a ramp: between a sample and that time nothing is published, and the clock still follows.
#[test]
fn nothing_is_published_mid_ramp() {
    let mut s = Sim::new(0, 0);
    s.measure(0);
    s.offer(-90 * MS, 200_000);
    let before = s.error();
    let mut last = s.rate;
    let mut changes = 0;
    for _ in 0..2000 {
        s.run(100 * MS);
        changes += (s.rate != last) as u32;
        last = s.rate;
    }
    assert_eq!(changes, 1, "one change: the ramp's end");
    assert!(!s.d.active());
    assert!((s.error() - (before - 90 * MS)).abs() < 50_000, "the 90 ms came out: {}", s.error() - before);
}

/// A lone sample over the threshold moves nothing. The second agreeing one steps.
/// Canary: `confirm = 1` makes the first row a step.
#[test]
fn a_step_over_the_threshold_is_confirmed_and_reported() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    let t = |n: i64| (SEC + n * 64 * SEC) as u64;
    assert_eq!(d.sample(t(1), WALL, 500 * MS, 100_000, source::NTP), Verdict::Filtered, "the first of a step");
    assert_eq!(d.snapshot().phase_ns, 0, "nothing was taken from it");
    assert_eq!(
        d.sample(t(2), WALL, 505 * MS, 100_000, source::NTP),
        Verdict::Stepped { delta_ns: 505 * MS, limit_ns: 128 * MS },
        "the second agrees: stepped by that sample's offset, over the 128 ms threshold"
    );
    assert_eq!(d.snapshot().steps, 2);
    assert_eq!(d.snapshot().phase_ns, 0, "a step leaves no phase");
    assert_eq!(d.sample(t(3), WALL, -400 * MS, 100_000, source::NTP), Verdict::Filtered);
    assert_eq!(d.sample(t(4), WALL, -400 * MS, 100_000, source::NTP), Verdict::Stepped { delta_ns: -400 * MS, limit_ns: 128 * MS });
}

#[test]
fn samples_that_disagree_or_are_interrupted_do_not_step() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    let t = |n: i64| (SEC + n * 64 * SEC) as u64;
    assert_eq!(d.sample(t(1), WALL, 500 * MS, 100_000, source::NTP), Verdict::Filtered);
    assert_eq!(d.sample(t(2), WALL, -500 * MS, 100_000, source::NTP), Verdict::Filtered, "the other way");
    assert_eq!(d.sample(t(3), WALL, 500 * MS, 100_000, source::NTP), Verdict::Filtered, "the run restarted");
    assert_eq!(d.sample(t(4), WALL, 1 * MS, 100_000, source::NTP), Verdict::Slewed, "back in range");
    assert_eq!(d.sample(t(5), WALL, 500 * MS, 100_000, source::NTP), Verdict::Filtered, "a run broken by an in-range sample starts over");
    assert_eq!(d.snapshot().steps, 1, "only the boot step");
    assert_eq!(d.snapshot().rejected, 4);
}

/// `i64::MIN` is refused without overflowing, and the refusal carries the limit.
#[test]
fn a_huge_step_after_boot_is_refused() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    for i in 1..5i64 {
        let at = (SEC + i * 64 * SEC) as u64;
        assert_eq!(
            d.sample(at, WALL, 2_000 * SEC, 100_000, source::NTP),
            Verdict::Refused { delta_ns: 2_000 * SEC, limit_ns: 1_000 * SEC },
            "attempt {i}"
        );
    }
    let at = (SEC + 10 * 64 * SEC) as u64;
    assert_eq!(
        d.sample(at, WALL, i64::MIN, 100_000, source::NTP),
        Verdict::Refused { delta_ns: i64::MIN, limit_ns: 1_000 * SEC }
    );
    assert_eq!(d.snapshot().steps, 1, "only the boot step");
    assert_eq!(d.snapshot().phase_ns, 0);
    assert_eq!(d.snapshot().rejected, 5);
}

/// A slower link is accepted again once the quiet delays age out.
/// Canary: removing the filter makes the wild offset the phase.
#[test]
fn a_delayed_sample_is_filtered() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    assert_eq!(d.sample(SEC as u64, WALL, 0, 2 * SEC as u64, source::NTP), Verdict::Filtered, "above the delay ceiling, even the first");
    assert_eq!(d.state(), State::Unset, "and it set nothing");
    d.sample(2 * SEC as u64, WALL, 0, 200_000, source::NTP);
    let t = |n: i64| (2 * SEC + n * 64 * SEC) as u64;
    assert_eq!(d.sample(t(1), WALL, 10 * MS, 40 * MS as u64, source::NTP), Verdict::Filtered);
    assert_eq!(d.snapshot().phase_ns, 0);
    assert_eq!(d.sample(t(2), WALL, 30_000, 450_000, source::NTP), Verdict::Slewed, "within 2 * min + 1 ms");
    assert_eq!(d.snapshot().phase_ns, 30_000);
    // 40 ms for good: filtered until the 8 quiet delays age out.
    let mut accepted_at = None;
    for i in 3..30 {
        if d.sample(t(i), WALL, 1_000, 40 * MS as u64, source::NTP) == Verdict::Slewed {
            accepted_at = Some(i);
            break;
        }
    }
    let at = accepted_at.expect("a slower link is accepted in the end");
    assert!((10..=12).contains(&at), "accepted at sample {at}");
}

/// One poll in four is 80 ms late with the offset 40 ms wrong, as asymmetric queueing does.
#[test]
fn queueing_asymmetry_does_not_reach_the_clock() {
    let mut s = Sim::new(20_000, 0);
    s.measure(0);
    for i in 0..60 {
        s.run(64 * SEC);
        if i % 4 == 3 {
            let theta = -s.error() + 40 * MS;
            s.offer(theta, 80 * MS as u64 + 200_000);
        } else {
            s.measure(0);
        }
        if i > 30 {
            assert!(s.error().abs() < 150_000, "poll {i}: error {}", s.error());
        }
    }
}

/// A persistent offset still clamps at +-500 ppm.
#[test]
fn the_frequency_correction_is_clamped() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    let mut at = SEC as u64;
    for _ in 0..200 {
        at += 64 * SEC as u64;
        d.tick(at);
        d.sample(at, WALL, 120 * MS, 100_000, source::NTP);
        assert!(d.freq_ppb().abs() <= 500_000, "freq {}", d.freq_ppb());
    }
    assert_eq!(d.freq_ppb(), 500_000, "and it does reach the clamp");
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    let mut at = SEC as u64;
    for _ in 0..200 {
        at += 64 * SEC as u64;
        d.tick(at);
        d.sample(at, WALL, -120 * MS, 100_000, source::NTP);
    }
    assert_eq!(d.freq_ppb(), -500_000);
}

/// A millisecond apart, the noise would look like a huge rate.
#[test]
fn a_short_interval_does_not_move_the_frequency() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64 + 1_000_000, WALL, 100 * MS, 100_000, source::NTP);
    assert_eq!(d.freq_ppb(), 0);
}

/// So the interrupt can skip the lock when a tick has nothing to do.
#[test]
fn active_follows_what_is_standing() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    assert!(!d.active());
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    assert!(!d.active(), "a step leaves nothing to slew");
    d.sample(2 * SEC as u64, WALL, 5 * MS, 100_000, source::NTP);
    assert!(d.active());
    assert!(d.tick(d.ramp_end_ns()));
    assert!(!d.active());
}

/// Overflow checks are on, as in the kernel. A huge gap ends the ramp, not wraps it.
#[test]
fn huge_tick_gap_never_overflows() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, 100 * MS, 100_000, source::NTP);
    assert!(d.tick(u64::MAX), "the whole phase is gone in a gap that long");
    assert_eq!(d.snapshot().phase_ns, 0);
    assert_eq!(d.rate_ppb(), 0);
    // A mid-ramp gap near the longest the arithmetic takes.
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    d.sample(SEC as u64, WALL, 100 * MS, 100_000, source::NTP);
    assert!(!d.tick(190 * SEC as u64));
    assert_eq!(d.snapshot().phase_ns, 100 * MS - 189 * 500_000);
    // The frequency saturates instead of wrapping, and it is the rate once the ramp is gone.
    let mut d = Discipline::new(Params::DEVELOPMENT);
    d.sample(SEC as u64, WALL, 0, 100_000, source::NTP);
    let mut at = SEC as u64;
    for _ in 0..40 {
        at += 64 * SEC as u64;
        d.tick(at);
        d.sample(at, WALL, 120 * MS, 100_000, source::NTP);
    }
    assert_eq!(d.freq_ppb(), 500_000);
    assert!(d.tick(u64::MAX));
    assert_eq!(d.rate_ppb(), 500_000);
}

/// Wall clock far from the floor, and a policy that bounds steps to `budget`
/// per `window` seconds with the floor at `floor`.
fn bounded(budget_s: i64, window_s: i64, floor: u64) -> Discipline {
    Discipline::new(Params {
        step_budget_ns: budget_s as u64 * SEC as u64,
        step_window_ns: window_s as u64 * SEC as u64,
        floor_ns: floor,
        ..Params::DEFAULT
    })
}

/// Two agreeing samples at `t` and `t + 1 s`: the step of a seeded or synced clock.
fn confirmed(d: &mut Discipline, t: i64, wall: u64, off: i64) -> Verdict {
    d.sample(t as u64, wall, off, 100_000, source::NTP);
    d.sample((t + SEC) as u64, wall, off, 100_000, source::NTP)
}

/// An untrusted source cannot take the unset clock past the budget; a trusted one can.
/// **Canary:** `clock-first-step-unbounded-canary` lifts the bound.
#[test]
fn untrusted_first_step_is_bounded() {
    let off = 10 * 365 * 86_400 * SEC;
    let mut d = bounded(86_400, 86_400, 0);
    assert_eq!(d.sample(SEC as u64, WALL, off, 100_000, source::NTP), Verdict::Refused { delta_ns: off, limit_ns: 86_400 * SEC });
    assert_eq!((d.state(), d.cause(), d.snapshot().rejected, d.snapshot().steps), (State::Unset, Cause::Window, 1, 0));
    assert!(d.trust(source::PTP) && d.is_trusted(source::PTP) && !d.is_trusted(source::NTP));
    assert!(!d.trust(0) && !d.trust(source::MAX + 1), "no sample carries those");
    assert_eq!(d.sample(2 * SEC as u64, WALL, off, 100_000, source::NTP), Verdict::Refused { delta_ns: off, limit_ns: 86_400 * SEC }, "trust is per source");
    assert_eq!(d.sample(3 * SEC as u64, WALL, off, 100_000, source::PTP), Verdict::Stepped { delta_ns: off, limit_ns: 0 });
    assert_eq!((d.state(), d.cause()), (State::Synced, Cause::Source));
}

/// What the untrusted sources step in one window adds up, even across states
/// and in two halves; the next window starts fresh.
/// **Canary:** `clock-step-window-reset-canary` forgets the spent budget at every step.
#[test]
fn steps_add_up_per_window() {
    let mut d = bounded(600, 3_600, 0);
    assert!(d.seed());
    assert_eq!(confirmed(&mut d, SEC, WALL, 400 * SEC), Verdict::Stepped { delta_ns: 400 * SEC, limit_ns: 0 });
    assert_eq!(confirmed(&mut d, 10 * SEC, WALL, 400 * SEC), Verdict::Refused { delta_ns: 400 * SEC, limit_ns: 200 * SEC }, "the second half is over the budget");
    assert_eq!(d.cause(), Cause::Window);
    assert_eq!(confirmed(&mut d, 20 * SEC, WALL, 200 * SEC), Verdict::Stepped { delta_ns: 200 * SEC, limit_ns: 128 * MS }, "what is left is spent");
    assert_eq!(confirmed(&mut d, 30 * SEC, WALL, 200 * SEC), Verdict::Refused { delta_ns: 200 * SEC, limit_ns: 0 });
    assert_eq!(confirmed(&mut d, 3_700 * SEC, WALL, 400 * SEC), Verdict::Stepped { delta_ns: 400 * SEC, limit_ns: 128 * MS }, "a new window");
}

/// A trusted source is not counted against the window, and does not use it up for the others.
#[test]
fn trusted_steps_leave_the_window() {
    let mut d = bounded(600, 3_600, 0);
    d.trust(source::PTP);
    assert!(d.seed());
    d.sample(SEC as u64, WALL, 900 * SEC, 100_000, source::PTP);
    assert!(matches!(d.sample(2 * SEC as u64, WALL, 900 * SEC, 100_000, source::PTP), Verdict::Stepped { .. }));
    assert_eq!(confirmed(&mut d, 10 * SEC, WALL, 500 * SEC), Verdict::Stepped { delta_ns: 500 * SEC, limit_ns: 128 * MS }, "the window is whole");
}

/// No step lands before the floor, trusted or not; the operator's does.
/// **Canary:** `clock-floor-skip-canary` lets the step through.
#[test]
fn floor_refuses_all_but_operator() {
    let floor = 1_000 * SEC as u64;
    let mut d = bounded(86_400, 86_400, floor);
    d.trust(source::PTP);
    let (wall, off) = (2_000 * SEC as u64, -1_500 * SEC);
    assert_eq!(d.sample(SEC as u64, wall, off, 100_000, source::PTP), Verdict::Refused { delta_ns: off, limit_ns: -1_000 * SEC });
    assert_eq!((d.state(), d.cause()), (State::Unset, Cause::Floor));
    assert!(matches!(d.sample(2 * SEC as u64, wall, -1_000 * SEC, 100_000, source::PTP), Verdict::Stepped { .. }), "the floor itself is allowed");
    assert_eq!(d.operator_step(3 * SEC as u64, off), Verdict::Stepped { delta_ns: off, limit_ns: 0 });
    assert_eq!(d.cause(), Cause::Operator);
    d.raise_floor(5);
    assert_eq!(d.floor_ns(), floor, "the floor only rises");
}

/// The operator's step sets an unset clock with no confirmation, and does not count against the window.
#[test]
fn operator_step_skips_window() {
    let mut d = bounded(100, 3_600, 0);
    let off = 5 * 365 * 86_400 * SEC;
    assert_eq!(d.operator_step(SEC as u64, off), Verdict::Stepped { delta_ns: off, limit_ns: 0 });
    assert_eq!((d.state(), d.snapshot().steps), (State::Synced, 1));
    assert_eq!(confirmed(&mut d, 10 * SEC, WALL, 90 * SEC), Verdict::Stepped { delta_ns: 90 * SEC, limit_ns: 128 * MS }, "the whole budget is left");
}

/// A budget of zero allows no untrusted step; the biggest one is no bound.
#[test]
fn budget_zero_and_unlimited() {
    let mut d = bounded(0, 3_600, 0);
    assert!(d.seed());
    assert!(matches!(confirmed(&mut d, SEC, WALL, 300 * MS), Verdict::Refused { limit_ns: 0, .. }));
    let mut d = Discipline::new(Params { step_budget_ns: u64::MAX, ..Params::DEFAULT });
    assert!(matches!(d.sample(SEC as u64, WALL, i64::MAX, 100_000, source::NTP), Verdict::Stepped { .. }));
}

/// The first second of a year, as unix seconds.
#[test]
fn year_start_is_unix_seconds() {
    use clockdisc::year_start_secs;
    assert_eq!((year_start_secs(1970), year_start_secs(1971), year_start_secs(1973)), (0, 365 * 86_400, (365 * 3 + 1) * 86_400));
    assert_eq!((year_start_secs(2000), year_start_secs(2026), year_start_secs(2100)), (946_684_800, 1_767_225_600, 4_102_444_800));
}

/// One forged round trip near zero is dropped before the filter: it never
/// becomes the minimum that would drop the honest samples after it.
/// **Canary:** `clock-delay-floor-skip-canary` lets it in.
#[test]
fn forged_delay_cannot_set_minimum() {
    let mut d = Discipline::new(Params { delay_floor_ns: 1_000, ..Params::DEVELOPMENT });
    assert!(d.seed());
    let honest = 5 * MS as u64;
    assert_eq!(d.sample(SEC as u64, WALL, 0, honest, source::NTP), Verdict::Filtered);
    assert_eq!(d.sample(2 * SEC as u64, WALL, 0, honest, source::NTP), Verdict::Stepped { delta_ns: 0, limit_ns: 0 });
    let before = d.snapshot().rejected;
    assert_eq!(d.sample(3 * SEC as u64, WALL, 0, 10, source::NTP), Verdict::Filtered);
    assert_eq!(d.snapshot().rejected, before + 1, "counted as refused");
    assert_eq!(d.sample(4 * SEC as u64, WALL, 0, honest + MS as u64, source::NTP), Verdict::Slewed, "the honest minimum still stands");
    let mut open = Discipline::new(Params { delay_floor_ns: 0, ..Params::DEVELOPMENT });
    assert!(open.seed());
    assert_eq!(open.sample(SEC as u64, WALL, 0, 0, source::NTP), Verdict::Filtered, "first of two");
    assert_eq!(open.sample(2 * SEC as u64, WALL, 0, 0, source::NTP), Verdict::Stepped { delta_ns: 0, limit_ns: 0 }, "a zero floor keeps every delay");
}

/// Samples of another source between the agreeing ones of one source do not
/// restart its count.
/// **Canary:** `clock-pending-reset-canary` shares one count.
#[test]
fn interleaved_sources_keep_their_count() {
    let mut d = Discipline::new(Params::DEVELOPMENT);
    assert!(d.seed());
    let (good, other) = (30 * SEC, -50 * SEC);
    assert_eq!(d.sample(SEC as u64, WALL, good, 100_000, source::NTP), Verdict::Filtered);
    assert_eq!(d.sample(2 * SEC as u64, WALL, other, 100_000, source::PTP), Verdict::Filtered);
    assert_eq!(d.sample(3 * SEC as u64, WALL, good, 100_000, source::NTP), Verdict::Stepped { delta_ns: good, limit_ns: 0 });
}

/// The pinned PTP label is its own source: trusting it leaves plain PTP and NTP bounded.
#[test]
fn pinned_label_own_source() {
    let off = 10 * 365 * 86_400 * SEC;
    let mut d = bounded(86_400, 86_400, 0);
    assert!(source::PTP_PINNED != source::PTP && source::PTP_PINNED <= source::MAX);
    assert!(d.trust(source::PTP_PINNED) && d.is_trusted(source::PTP_PINNED));
    assert!(!d.is_trusted(source::PTP) && !d.is_trusted(source::NTP));
    assert!(matches!(d.sample(SEC as u64, WALL, off, 100_000, source::PTP), Verdict::Refused { .. }));
    assert_eq!(d.sample(2 * SEC as u64, WALL, off, 100_000, source::PTP_PINNED), Verdict::Stepped { delta_ns: off, limit_ns: 0 });
}

/// A receiver's time is up to a second late.
const LATE: u64 = SEC as u64;

/// Two samples of a receiver 64 s apart, both `off` from our clock.
fn heard(d: &mut Discipline, t: i64, wall: u64, off: i64) -> Verdict {
    d.sample((t * SEC) as u64, wall + (t * SEC) as u64, off, LATE, source::GNSS);
    d.sample(((t + 64) * SEC) as u64, wall + ((t + 64) * SEC) as u64, off, LATE, source::GNSS)
}

/// Anyone in range can forge the signal, so the receiver never says what day it is by itself, whatever the build's budget.
/// **Mutant** `gnss-sets-clock`: an unset clock takes its first time from a receiver.
#[test]
fn receiver_never_sets_a_clock() {
    let mut d = Discipline::new(Params { step_budget_ns: u64::MAX, ..Params::DEFAULT });
    let off = 20 * 365 * 86_400 * SEC;
    assert_eq!(heard(&mut d, 1, 0, off), Verdict::Refused { delta_ns: off, limit_ns: 0 });
    assert_eq!((d.state(), d.cause()), (State::Unset, Cause::Alone));
    assert!(!d.trust(source::GNSS), "nor can a topology trust it");
}

/// It corrects a clock the RTC or a network source set, within the window's budget like any untrusted source.
#[test]
fn receiver_corrects_a_set_clock() {
    let mut d = bounded(600, 3_600, 0);
    assert!(d.seed());
    assert_eq!(heard(&mut d, 1, WALL, 90 * SEC), Verdict::Stepped { delta_ns: 90 * SEC, limit_ns: 0 });
    let mut d = bounded(60, 3_600, 0);
    assert!(d.seed());
    assert_eq!(heard(&mut d, 1, WALL, 90 * SEC), Verdict::Refused { delta_ns: 90 * SEC, limit_ns: 60 * SEC });
    assert_eq!(d.cause(), Cause::Window);
}

/// Steps under the limit do not add up to more than it: the distance is from where another source left the clock.
/// **Mutant** `gnss-walks-away`: each step is measured from the last.
#[test]
fn receiver_cannot_walk_away() {
    let mut d = Discipline::new(Params { step_budget_ns: u64::MAX, ..Params::DEFAULT });
    assert!(d.seed());
    let step = 600 * SEC;
    assert_eq!(heard(&mut d, 1, WALL, step), Verdict::Stepped { delta_ns: step, limit_ns: 0 });
    let wall = WALL + step as u64;
    assert_eq!(heard(&mut d, 200, wall, step), Verdict::Refused { delta_ns: step, limit_ns: 1_000 * SEC });
    assert_eq!(d.cause(), Cause::Alone);
    assert!(matches!(heard(&mut d, 400, wall, -step), Verdict::Stepped { .. }), "back is not away");
    // Another source at 1100 s from the seed: from there the receiver may correct again.
    let now = 600 * SEC as u64;
    assert_eq!(d.operator_step(now, 1_100 * SEC), Verdict::Stepped { delta_ns: 1_100 * SEC, limit_ns: 0 });
    assert!(matches!(heard(&mut d, 700, WALL + 1_100 * SEC as u64, step), Verdict::Stepped { .. }));
}

/// The network's samples are better than a sentence's label while they come, and a receiver's delay never judges them.
/// **Mutant** `gnss-delay-remembered`: a precise receiver drops every network sample and is left alone with the clock.
#[test]
fn receiver_yields_to_network() {
    let mut d = Discipline::new(Params { delay_floor_ns: 0, ..Params::DEVELOPMENT });
    let ms5 = 5 * MS as u64;
    let at = |s: i64| ((s * SEC) as u64, WALL + (s * SEC) as u64);
    let (t, w) = at(1);
    assert!(matches!(d.sample(t, w, 0, ms5, source::NTP), Verdict::Stepped { .. }));
    let (t, w) = at(2);
    assert_eq!(d.sample(t, w, 2 * SEC, LATE, source::GNSS), Verdict::Filtered, "a label against an exchange");
    for s in 3..20 {
        let (t, w) = at(s);
        assert_eq!(d.sample(t, w, 10_000, 1_000, source::GNSS), Verdict::Slewed, "with an edge it is the better one");
    }
    let (t, w) = at(20);
    assert_eq!(d.sample(t, w, 0, ms5, source::NTP), Verdict::Slewed, "and the exchange still counts");
    // An hour after the last exchange the label is all there is.
    let t = 20 + 3_600;
    assert!(matches!(heard(&mut d, t, WALL, 2 * SEC), Verdict::Stepped { .. }));
    assert_eq!(heard(&mut d, t + 200, WALL + 2 * SEC as u64, 900 * MS), Verdict::Filtered, "inside its own lateness it says nothing");
}
