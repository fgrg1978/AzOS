// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLL and FLL on the wall-clock offset (`REAL`, and `TAI` with it).
//! The monotonic counter never moves, so deadlines built on it stay true.
//! Wall time is that counter plus `azos_abi::time::ClockOffsets`. No hardware
//! here: the caller passes monotonic nanoseconds and applies
//! [`Discipline::sample`] and [`Discipline::tick`].
//!
//! `offset` is the reference minus our wall clock (positive means we lag).
//! `delay` is the round trip. Phase slews that offset out exponentially,
//! capped at [`Params::max_slew_ppb`], so at 500 ppm the clock cannot run
//! backwards. Frequency is the FLL from RFC 5905 §A.5.5.6, kept separate.
//! Summing both gains rings when the sample interval nears the time constant.
//!
//! An unset clock steps on the first sample. An RTC seed, or a synced clock
//! past `step_ns`, needs [`Params::confirm`] samples that agree. Past
//! [`Params::panic_ns`] a synced clock refuses the step. A delay the
//! queueing filter rejects is [`Verdict::Filtered`]: the offset is off by
//! about half the excess. Products stay 64-bit while they fit, and 128-bit
//! otherwise. A wrapped product would step the clock.

const NS: i64 = 1_000_000_000;

/// Phase time constant, as a multiple of [`Params::tc_ns`].
pub const PLL_GAIN: u64 = 4;

/// Recent delays the queueing filter keeps.
pub const DELAYS: usize = 8;

/// Extra nanoseconds above twice the smallest recent delay that are still
/// accepted. Quiet-link jitter.
pub const DELAY_SLACK_NS: u64 = 1_000_000;

/// Samples spent acquiring, at the larger gain ([`FREQ_SHIFT_ACQUIRE`]).
pub const ACQUIRE_SAMPLES: u32 = 8;

/// Acquire gain: one part in 2^2 of the rate error the interval shows.
pub const FREQ_SHIFT_ACQUIRE: u32 = 2;

/// Locked gain: one part in 2^3. Smaller than acquire, because offset noise
/// reaches the frequency scaled by this.
pub const FREQ_SHIFT_TRACK: u32 = 3;

/// No frequency update on a shorter interval. Offset noise over a short span
/// looks like a large rate.
pub const MIN_FREQ_INTERVAL_NS: u64 = 4_000_000_000;

/// Fractional ppb in the standing frequency, so a small update is not truncated away.
const FREQ_FRAC_BITS: u32 = 16;

/// Labels a sample may carry. `status` reports them and a step records them.
/// The arithmetic ignores which one it was.
pub mod source {
    /// Kernel SNTP client.
    pub const NTP: u32 = 1;
    /// PTP daemon.
    pub const PTP: u32 = 2;
    /// Highest source id a sample may name.
    pub const MAX: u32 = PTP;
}

/// Tunables for the phase and frequency loops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Nanoseconds. Past this the offset will not slew in reasonable time,
    /// so it is stepped after confirmation.
    pub step_ns: i64,
    /// Once the clock is set, a larger offset is refused.
    pub panic_ns: i64,
    /// Largest standing frequency correction, ppb either way.
    pub max_freq_ppb: i64,
    /// Most the phase loop may add to the frequency correction, ppb.
    pub max_slew_ppb: i64,
    /// Loop time constant, nanoseconds. Phase comes out over [`PLL_GAIN`] times this.
    pub tc_ns: u64,
    /// A longer delay is dropped, nanoseconds.
    pub max_delay_ns: u64,
    /// Samples that must agree before the first step after an RTC seed, or
    /// before a synced clock steps past `step_ns`.
    pub confirm: u8,
}

impl Params {
    /// ntpd steps at 128 ms and panics at 1000 s. Linux caps frequency and
    /// slew at 500 ppm. Time constant 16 s, so a phase is gone in about a
    /// minute. Delay ceiling 1 s. Two samples confirm a step.
    pub const DEFAULT: Params = Params {
        step_ns: 128_000_000,
        panic_ns: 1_000_000_000_000,
        max_freq_ppb: 500_000,
        max_slew_ppb: 500_000,
        tc_ns: 16_000_000_000,
        max_delay_ns: 1_000_000_000,
        confirm: 2,
    };
}

/// Has a reference set the clock?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// None yet. `REAL` reads like `MONO`.
    Unset = 0,
    /// A reference set it, and the loops have held it since.
    Synced = 1,
    /// Taken from the RTC, still waiting for a reference to confirm.
    Seeded = 2,
}

/// What [`Discipline::sample`] did with one measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted. The offset will be slewed out and the frequency updated.
    Slewed,
    /// Jump by `delta_ns`. `limit_ns` is the threshold crossed, 0 on the boot
    /// step. The caller applies the jump and records it.
    Stepped { delta_ns: i64, limit_ns: i64 },
    /// Dropped. Delay out of range, or the first sample of a step still
    /// waiting to confirm.
    Filtered,
    /// Step past `limit_ns`. The clock will not take it. The caller records
    /// the refusal.
    Refused { delta_ns: i64, limit_ns: i64 },
}

/// What `status` publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub state: State,
    /// Latest accepted sample's [`source`] id, or 0.
    pub source: u32,
    /// Standing frequency correction, ppb. Positive: the clock was slow.
    pub freq_ppb: i64,
    /// Phase not yet slewed out, nanoseconds.
    pub phase_ns: i64,
    /// Steps since boot.
    pub steps: u32,
    /// Samples filtered or refused since boot.
    pub rejected: u32,
}

/// Phase and frequency for one wall clock.
#[derive(Clone, Copy, Debug)]
pub struct Discipline {
    p: Params,
    state: State,
    /// Standing frequency correction, ppb << FREQ_FRAC_BITS.
    freq_q: i64,
    /// Phase left to slew, ns. Positive: the clock still has to advance.
    phase_ns: i64,
    /// Leftover of `phase * dt / tau`, in ns^2 (`|rem| < tau`).
    phase_rem: i64,
    /// Leftover of `freq * dt / 1e9`, in ppb * ns.
    freq_rem: i64,
    /// Monotonic ns of the last `tick`. `last_sample_ns` is the last accepted sample.
    last_tick_ns: u64,
    last_sample_ns: u64,
    freq_dt_ns: u64,
    freq_extra_ns: i128,
    delays: [u64; DELAYS],
    delays_n: usize,
    delays_at: usize,
    /// Offset a pending step must match, and how many samples have matched.
    pending_ns: i64,
    pending_n: u8,
    slews: u32,
    source: u32,
    steps: u32,
    rejected: u32,
}

impl Discipline {
    pub const fn new(p: Params) -> Discipline {
        Discipline {
            p,
            state: State::Unset,
            freq_q: 0,
            phase_ns: 0,
            phase_rem: 0,
            freq_rem: 0,
            last_tick_ns: 0,
            last_sample_ns: 0,
            freq_dt_ns: 0,
            freq_extra_ns: 0,
            delays: [0; DELAYS],
            delays_n: 0,
            delays_at: 0,
            pending_ns: 0,
            pending_n: 0,
            slews: 0,
            source: 0,
            steps: 0,
            rejected: 0,
        }
    }

    pub fn params(&self) -> &Params {
        &self.p
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Set an unset clock from the RTC. `false` if a source already set it.
    pub fn seed(&mut self) -> bool {
        if self.state != State::Unset {
            return false;
        }
        self.state = State::Seeded;
        true
    }

    /// Set, with a correction still standing. An interrupt caller can skip
    /// the lock while this is false.
    pub fn active(&self) -> bool {
        self.state == State::Synced && (self.freq_ppb() != 0 || self.phase_ns != 0 || self.freq_rem != 0)
    }

    pub fn freq_ppb(&self) -> i64 {
        self.freq_q >> FREQ_FRAC_BITS
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            state: self.state,
            source: self.source,
            freq_ppb: self.freq_ppb(),
            phase_ns: self.phase_ns,
            steps: self.steps,
            rejected: self.rejected,
        }
    }

    fn min_delay(&self, delay: u64) -> u64 {
        self.delays[..self.delays_n].iter().copied().fold(delay, u64::min)
    }

    fn remember_delay(&mut self, delay: u64) {
        self.delays[self.delays_at] = delay;
        self.delays_at = (self.delays_at + 1) % DELAYS;
        if self.delays_n < DELAYS {
            self.delays_n += 1;
        }
    }

    /// Measurement at monotonic `now_ns`. `offset_ns` is reference minus our
    /// wall clock (positive: we lag). `delay_ns` is the round trip. Call
    /// [`tick`](Self::tick) first so the phase matches `now_ns`.
    pub fn sample(&mut self, now_ns: u64, offset_ns: i64, delay_ns: u64, source: u32) -> Verdict {
        let min = self.min_delay(delay_ns);
        // Kept even when this sample is dropped, so a delay that stays high ages out.
        self.remember_delay(delay_ns);
        if delay_ns > self.p.max_delay_ns || delay_ns > min.saturating_mul(2).saturating_add(DELAY_SLACK_NS) {
            self.rejected = self.rejected.saturating_add(1);
            return Verdict::Filtered;
        }
        self.source = source;

        if self.state == State::Unset {
            return self.step(now_ns, offset_ns, 0);
        }

        let seeded = self.state == State::Seeded;
        let mag = offset_ns.unsigned_abs();
        if seeded || mag > self.p.step_ns as u64 {
            if !seeded && mag > self.p.panic_ns as u64 {
                self.pending_n = 0;
                self.rejected = self.rejected.saturating_add(1);
                return Verdict::Refused { delta_ns: offset_ns, limit_ns: self.p.panic_ns };
            }
            let agrees = self.pending_n > 0 && offset_ns.abs_diff(self.pending_ns) <= self.p.step_ns as u64;
            if agrees {
                self.pending_n = self.pending_n.saturating_add(1);
            } else {
                self.pending_ns = offset_ns;
                self.pending_n = 1;
            }
            if self.pending_n >= self.p.confirm {
                return self.step(now_ns, offset_ns, if seeded { 0 } else { self.p.step_ns });
            }
            self.rejected = self.rejected.saturating_add(1);
            return Verdict::Filtered;
        }
        self.pending_n = 0;
        self.slew_in(now_ns, offset_ns);
        Verdict::Slewed
    }

    /// Jump by `delta` and drop the phase. Keep the frequency: a jump says
    /// nothing about the rate.
    fn step(&mut self, now_ns: u64, delta_ns: i64, limit_ns: i64) -> Verdict {
        self.state = State::Synced;
        self.phase_ns = 0;
        self.phase_rem = 0;
        self.freq_rem = 0;
        self.last_tick_ns = now_ns;
        self.last_sample_ns = now_ns;
        self.freq_dt_ns = 0;
        self.freq_extra_ns = 0;
        self.pending_n = 0;
        self.slews = 0;
        self.steps = self.steps.saturating_add(1);
        Verdict::Stepped { delta_ns, limit_ns }
    }

    fn slew_in(&mut self, now_ns: u64, offset_ns: i64) {
        let dt = now_ns.saturating_sub(self.last_sample_ns);
        self.freq_dt_ns = self.freq_dt_ns.saturating_add(dt);
        // Expected phase is what we still meant to slew. The rest is rate error.
        self.freq_extra_ns += offset_ns as i128 - self.phase_ns as i128;
        if self.freq_dt_ns >= MIN_FREQ_INTERVAL_NS {
            let rate_ppb = self.freq_extra_ns * NS as i128 / self.freq_dt_ns as i128;
            let shift = if self.slews < ACQUIRE_SAMPLES { FREQ_SHIFT_ACQUIRE } else { FREQ_SHIFT_TRACK };
            let max_q = (self.p.max_freq_ppb as i128) << FREQ_FRAC_BITS;
            let q = (self.freq_q as i128 + ((rate_ppb << FREQ_FRAC_BITS) >> shift)).clamp(-max_q, max_q);
            self.freq_q = q as i64;
            self.freq_dt_ns = 0;
            self.freq_extra_ns = 0;
        }
        self.phase_ns = offset_ns;
        self.phase_rem = 0;
        self.last_sample_ns = now_ns;
        self.slews = self.slews.saturating_add(1);
    }

    /// Nanoseconds the wall clock should gain since the last call (negative:
    /// lose), from the frequency correction and the phase still slewing.
    /// The caller adds this to the published offsets. 0 while unset.
    pub fn tick(&mut self, now_ns: u64) -> i64 {
        if self.state != State::Synced {
            return 0;
        }
        let dt = now_ns.saturating_sub(self.last_tick_ns).min(i64::MAX as u64) as i64;
        if dt == 0 {
            return 0;
        }
        self.last_tick_ns = now_ns;

        let (mut total, rem) = muldiv(self.freq_ppb(), dt, self.freq_rem, NS);
        self.freq_rem = rem;

        if self.phase_ns != 0 {
            let tau = PLL_GAIN.saturating_mul(self.p.tc_ns).clamp(1, i64::MAX as u64) as i64;
            let (want, rem) = muldiv(self.phase_ns, dt, self.phase_rem, tau);
            let (cap, _) = muldiv(self.p.max_slew_ppb, dt, 0, NS);
            let cap = cap.min(self.phase_ns.saturating_abs());
            let slew = want.clamp(-cap, cap);
            // Carry the remainder only when the cap did not clip the step.
            self.phase_rem = if want == slew { rem } else { 0 };
            self.phase_ns -= slew;
            total = total.saturating_add(slew);
        } else {
            self.phase_rem = 0;
        }
        total
    }
}

/// `(a * b + rem) / div` and the remainder, `div > 0`. 64-bit while the
/// product fits (twice a tick, from the timer interrupt), otherwise 128-bit.
/// The quotient saturates.
fn muldiv(a: i64, b: i64, rem: i64, div: i64) -> (i64, i64) {
    if let Some(p) = a.checked_mul(b).and_then(|p| p.checked_add(rem)) {
        return (p / div, p % div);
    }
    let p = a as i128 * b as i128 + rem as i128;
    ((p / div as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64, (p % div as i128) as i64)
}
