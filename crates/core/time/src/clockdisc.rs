// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLL and FLL on the wall-clock offset (`REAL`, and `TAI` with it).
//! The monotonic counter never moves, so deadlines built on it stay true.
//! Wall time is that counter plus `azos_abi::time::ClockOffsets`. No hardware
//! here: the caller passes monotonic nanoseconds, applies
//! [`Discipline::sample`] and [`Discipline::tick`], and publishes
//! [`Discipline::rate_ppb`] after either asks.
//!
//! `offset` is the reference minus our wall clock (positive means we lag).
//! `delay` is the round trip. The discipline steers a rate, never an offset:
//! the wall clock runs `rate_ppb` faster than the monotonic one, so it cannot
//! run backwards. Phase becomes a constant slew rate over [`PLL_GAIN`] time
//! constants, capped at [`Params::max_slew_ppb`], and ends at
//! [`Discipline::ramp_end_ns`]. Frequency is the FLL from RFC 5905 §A.5.5.6,
//! kept separate. Summing both gains rings when the sample interval nears the
//! time constant.
//!
//! An RTC seed, or a synced clock past `step_ns`, needs [`Params::confirm`]
//! samples that agree. Past [`Params::panic_ns`] a synced clock refuses the
//! step. Every step is bounded: a source the topology does not trust
//! ([`Discipline::trust`]) may step the clock by at most
//! [`Params::step_budget_ns`] in a [`Params::step_window_ns`] window, and no
//! step but an operator's ([`Discipline::operator_step`]) lands before
//! [`Params::floor_ns`]. A delay the
//! queueing filter rejects is [`Verdict::Filtered`]: the offset is off by
//! about half the excess. A delay under [`Params::delay_floor_ns`] never
//! reaches the filter, so one forged near zero cannot become its minimum.
//! The samples that must agree before a step are counted per source: another
//! source's samples between them do not restart the count. A satellite receiver
//! ([`source::GNSS`]) corrects a clock another source gave and never sets one:
//! its radio signal can be forged by anyone in range. Products stay
//! 64-bit while they fit, and 128-bit otherwise. A wrapped product would step
//! the clock.

const NS: i64 = 1_000_000_000;

/// `CLOCK_FIRST_STEP_MAX_S` that means no bound.
const UNLIMITED_S: u64 = u32::MAX as u64;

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

/// How long after another reference's last accepted sample its delays still judge a receiver's.
pub const REFERENCE_LIVE_NS: u64 = 3_600_000_000_000;

/// Fractional ppb in the standing frequency, so a small update is not truncated away.
const FREQ_FRAC_BITS: u32 = 16;

/// Why the last step was made or refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cause {
    /// A reference's step, or none yet.
    Source = 0,
    /// Past [`Params::panic_ns`] on a synced clock.
    Panic = 1,
    /// Over what the window still allows an untrusted source.
    Window = 2,
    /// Before [`Params::floor_ns`].
    Floor = 3,
    /// The operator's step.
    Operator = 4,
    /// A satellite receiver would have set the clock by itself, or carried it further than [`Params::panic_ns`] from
    /// where another source last put it.
    Alone = 5,
}

/// First second of `year` (UTC), as unix seconds, for years from 1970.
pub const fn year_start_secs(year: u32) -> u64 {
    let y = year as u64 - 1;
    (365 * (year as u64 - 1970) + y / 4 - y / 100 + y / 400 - 477) * 86_400
}

/// Labels a sample may carry. `status` reports them and a step records them.
/// The arithmetic ignores which one it was.
pub mod source {
    /// Kernel SNTP client.
    pub const NTP: u32 = 1;
    /// PTP daemon.
    pub const PTP: u32 = 2;
    /// PTP from a master the signed topology pins (`[clock] trusted`). Its
    /// steps need no budget once the kernel trusts the label.
    pub const PTP_PINNED: u32 = 3;
    /// A satellite receiver the kernel reads. 4 and 5 are roles of a `Clock` capability, not sources.
    pub const GNSS: u32 = 6;
    /// Highest source id a sample may name.
    pub const MAX: u32 = GNSS;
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
    /// Length of the window the step budget is counted in, nanoseconds.
    pub step_window_ns: u64,
    /// What the steps of sources not trusted may add up to in one window,
    /// nanoseconds; `u64::MAX` is no bound.
    pub step_budget_ns: u64,
    /// The earliest wall clock (unix nanoseconds) a step may produce.
    pub floor_ns: u64,
    /// A round trip shorter than this is dropped before the delay filter,
    /// nanoseconds; 0 keeps every delay.
    pub delay_floor_ns: u64,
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
        step_window_ns: azos_limits::CLOCK_STEP_WINDOW_S as u64 * NS as u64,
        step_budget_ns: match azos_limits::CLOCK_FIRST_STEP_MAX_S as u64 {
            UNLIMITED_S => u64::MAX,
            s => s * NS as u64,
        },
        floor_ns: year_start_secs(azos_limits::RTC_FLOOR_YEAR as u32) * NS as u64,
        delay_floor_ns: azos_limits::CLOCK_DELAY_FLOOR_NS as u64,
    };

    /// No bound on steps and no floor: a development node, and the loop tests.
    pub const DEVELOPMENT: Params = Params { step_budget_ns: u64::MAX, floor_ns: 0, delay_floor_ns: 0, ..Params::DEFAULT };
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
    /// Step past `limit_ns` (the panic threshold, what the window still
    /// allows, or how far down the floor lets the clock go). The clock will
    /// not take it. The caller records the refusal; [`Discipline::cause`] says why.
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
    /// Rate the phase is slewed at, ppb, constant until `ramp_end_ns`. 0: no ramp.
    slew_ppb: i64,
    /// Leftover of `slew * dt / 1e9`, in ppb * ns.
    slew_rem: i64,
    /// Monotonic ns the phase is gone.
    ramp_end_ns: u64,
    /// Monotonic ns of the last `tick`. `last_sample_ns` is the last accepted sample.
    last_tick_ns: u64,
    last_sample_ns: u64,
    freq_dt_ns: u64,
    freq_extra_ns: i128,
    delays: [u64; DELAYS],
    delays_n: usize,
    delays_at: usize,
    /// Per source: the offset a pending step must match, and how many samples have matched.
    pending: [(i64, u8); source::MAX as usize + 1],
    slews: u32,
    source: u32,
    steps: u32,
    rejected: u32,
    /// Bit `n`: samples of source `n` are trusted.
    trusted: u32,
    window_start_ns: u64,
    window_spent_ns: u64,
    window_open: bool,
    floor_ns: u64,
    cause: Cause,
    /// Wall minus monotonic clock where a source other than a receiver last put it, and when. `None` until a receiver asks:
    /// what the clock says then is the RTC's or the operator's.
    given_ns: Option<i128>,
    given_at_ns: Option<u64>,
}

impl Discipline {
    pub const fn new(p: Params) -> Discipline {
        Discipline {
            p,
            state: State::Unset,
            freq_q: 0,
            phase_ns: 0,
            slew_ppb: 0,
            slew_rem: 0,
            ramp_end_ns: 0,
            last_tick_ns: 0,
            last_sample_ns: 0,
            freq_dt_ns: 0,
            freq_extra_ns: 0,
            delays: [0; DELAYS],
            delays_n: 0,
            delays_at: 0,
            pending: [(0, 0); source::MAX as usize + 1],
            slews: 0,
            source: 0,
            steps: 0,
            rejected: 0,
            trusted: 0,
            window_start_ns: 0,
            window_spent_ns: 0,
            window_open: false,
            floor_ns: p.floor_ns,
            cause: Cause::Source,
            given_ns: None,
            given_at_ns: None,
        }
    }

    pub fn params(&self) -> &Params {
        &self.p
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Trust the samples of `source`: its steps need no budget. `false` for
    /// an id no sample may carry, and for a receiver's.
    pub fn trust(&mut self, source: u32) -> bool {
        if !(1..=source::MAX).contains(&source) || source == source::GNSS {
            return false;
        }
        self.trusted |= 1 << source;
        true
    }

    pub fn is_trusted(&self, source: u32) -> bool {
        source <= source::MAX && self.trusted >> source & 1 != 0
    }

    /// Never lower the floor: a step may not land before `unix_ns`.
    pub fn raise_floor(&mut self, unix_ns: u64) {
        self.floor_ns = self.floor_ns.max(unix_ns);
    }

    pub fn floor_ns(&self) -> u64 {
        self.floor_ns
    }

    /// Why the last step was made or refused.
    pub fn cause(&self) -> Cause {
        self.cause
    }

    /// Set an unset clock from the RTC. `false` if a source already set it.
    pub fn seed(&mut self) -> bool {
        if self.state != State::Unset {
            return false;
        }
        self.state = State::Seeded;
        true
    }

    /// A phase ramp is running. An interrupt caller can skip the lock until
    /// [`ramp_end_ns`](Self::ramp_end_ns) while this is true, and always while it is false.
    pub fn active(&self) -> bool {
        self.state == State::Synced && self.slew_ppb != 0
    }

    /// Monotonic ns the running ramp ends; 0 without one.
    pub fn ramp_end_ns(&self) -> u64 {
        self.ramp_end_ns
    }

    /// How much faster than the monotonic clock the wall clock runs, ppb: the
    /// standing frequency correction plus the phase slew. 0 until a reference
    /// has set the clock.
    pub fn rate_ppb(&self) -> i64 {
        if self.state == State::Synced {
            self.freq_ppb().saturating_add(self.slew_ppb)
        } else {
            0
        }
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

    fn slot(source: u32) -> usize {
        if cfg!(feature = "clock-pending-reset-canary") {
            return 0;
        }
        source.min(source::MAX) as usize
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

    /// Measurement at monotonic `now_ns`, when our wall clock reads `wall_ns`
    /// (unix nanoseconds). `offset_ns` is reference minus our wall clock
    /// (positive: we lag). `delay_ns` is the round trip. Call
    /// [`tick`](Self::tick) first so the phase matches `now_ns`.
    ///
    /// For [`source::GNSS`] `delay_ns` is how late the time may be: an offset within it says nothing.
    pub fn sample(&mut self, now_ns: u64, wall_ns: u64, offset_ns: i64, delay_ns: u64, source: u32) -> Verdict {
        let verdict = self.judge(now_ns, wall_ns, offset_ns, delay_ns, source);
        if source != source::GNSS && matches!(verdict, Verdict::Slewed | Verdict::Stepped { .. }) {
            self.given_ns = Some(wall_ns as i128 - now_ns as i128 + offset_ns as i128);
            self.given_at_ns = Some(now_ns);
        }
        verdict
    }

    /// Why a receiver's sample may not move the clock by `offset_ns`: nothing has set it, or it would end further than
    /// `panic_ns` from where another source put it, however many samples and whatever rate took it there.
    fn alone(&mut self, now_ns: u64, wall_ns: u64, offset_ns: i64) -> Option<i64> {
        if self.state == State::Unset {
            return Some(0);
        }
        let apart = wall_ns as i128 - now_ns as i128;
        let given = *self.given_ns.get_or_insert(apart);
        ((apart + offset_ns as i128 - given).unsigned_abs() > self.p.panic_ns as u128).then_some(self.p.panic_ns)
    }

    fn judge(&mut self, now_ns: u64, wall_ns: u64, offset_ns: i64, delay_ns: u64, source: u32) -> Verdict {
        let receiver = source == source::GNSS;
        if delay_ns < self.p.delay_floor_ns && !cfg!(feature = "clock-delay-floor-skip-canary") {
            self.rejected = self.rejected.saturating_add(1);
            return Verdict::Filtered;
        }
        let min = self.min_delay(delay_ns);
        // Kept even when this sample is dropped, so a delay that stays high ages out. A receiver's is not a round trip:
        // kept, a precise one would drop every sample of the network and leave the receiver alone with the clock.
        if !receiver {
            self.remember_delay(delay_ns);
        }
        let judged = !receiver || self.given_at_ns.is_some_and(|at| now_ns.saturating_sub(at) < REFERENCE_LIVE_NS);
        if delay_ns > self.p.max_delay_ns || (judged && delay_ns > min.saturating_mul(2).saturating_add(DELAY_SLACK_NS)) {
            self.rejected = self.rejected.saturating_add(1);
            return Verdict::Filtered;
        }
        if receiver {
            if offset_ns.unsigned_abs() <= delay_ns {
                return Verdict::Filtered;
            }
            if let Some(limit) = self.alone(now_ns, wall_ns, offset_ns) {
                self.source = source;
                return self.refuse(offset_ns, limit, Cause::Alone);
            }
        }
        self.source = source;
        let trusted = self.is_trusted(source);

        if self.state == State::Unset {
            return self.admit(now_ns, wall_ns, offset_ns, 0, trusted);
        }

        let seeded = self.state == State::Seeded;
        let mag = offset_ns.unsigned_abs();
        if seeded || mag > self.p.step_ns as u64 {
            if !seeded && mag > self.p.panic_ns as u64 {
                return self.refuse(offset_ns, self.p.panic_ns, Cause::Panic);
            }
            let slot = Self::slot(source);
            let (at, n) = self.pending[slot];
            let agrees = n > 0 && offset_ns.abs_diff(at) <= self.p.step_ns as u64;
            self.pending[slot] = if agrees { (at, n.saturating_add(1)) } else { (offset_ns, 1) };
            if self.pending[slot].1 >= self.p.confirm {
                return self.admit(now_ns, wall_ns, offset_ns, if seeded { 0 } else { self.p.step_ns }, trusted);
            }
            self.rejected = self.rejected.saturating_add(1);
            return Verdict::Filtered;
        }
        self.pending[Self::slot(source)].1 = 0;
        self.slew_in(now_ns, offset_ns);
        Verdict::Slewed
    }

    /// The step of a reference, if the floor and the window allow it.
    fn admit(&mut self, now_ns: u64, wall_ns: u64, delta_ns: i64, limit_ns: i64, trusted: bool) -> Verdict {
        let landing = wall_ns as i128 + delta_ns as i128;
        if landing < self.floor_ns as i128 && !cfg!(feature = "clock-floor-skip-canary") {
            let lowest = (self.floor_ns as i128 - wall_ns as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            return self.refuse(delta_ns, lowest, Cause::Floor);
        }
        if !trusted && !cfg!(feature = "clock-first-step-unbounded-canary") {
            let left = self.window_left(now_ns);
            let mag = delta_ns.unsigned_abs();
            if mag > left {
                return self.refuse(delta_ns, left.min(i64::MAX as u64) as i64, Cause::Window);
            }
            self.window_spent_ns = self.window_spent_ns.saturating_add(mag);
        }
        self.cause = Cause::Source;
        self.step(now_ns, delta_ns, limit_ns)
    }

    /// What the window still allows an untrusted source, opening a new window
    /// when the last one is over.
    fn window_left(&mut self, now_ns: u64) -> u64 {
        if cfg!(feature = "clock-step-window-reset-canary") || !self.window_open || now_ns.saturating_sub(self.window_start_ns) >= self.p.step_window_ns {
            self.window_open = true;
            self.window_start_ns = now_ns;
            self.window_spent_ns = 0;
        }
        self.p.step_budget_ns.saturating_sub(self.window_spent_ns)
    }

    fn refuse(&mut self, delta_ns: i64, limit_ns: i64, cause: Cause) -> Verdict {
        self.cause = cause;
        self.pending[Self::slot(self.source)].1 = 0;
        self.rejected = self.rejected.saturating_add(1);
        Verdict::Refused { delta_ns, limit_ns }
    }

    /// The operator's step by `delta_ns`: no confirmation, no window, no
    /// floor. It does not count against the window.
    pub fn operator_step(&mut self, now_ns: u64, delta_ns: i64) -> Verdict {
        self.cause = Cause::Operator;
        (self.given_ns, self.given_at_ns) = (None, None);
        self.step(now_ns, delta_ns, 0)
    }

    /// Jump by `delta` and drop the phase. Keep the frequency: a jump says
    /// nothing about the rate.
    fn step(&mut self, now_ns: u64, delta_ns: i64, limit_ns: i64) -> Verdict {
        self.state = State::Synced;
        self.phase_ns = 0;
        self.slew_ppb = 0;
        self.slew_rem = 0;
        self.ramp_end_ns = 0;
        self.last_tick_ns = now_ns;
        self.last_sample_ns = now_ns;
        self.freq_dt_ns = 0;
        self.freq_extra_ns = 0;
        self.pending = [(0, 0); source::MAX as usize + 1];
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
        self.last_tick_ns = now_ns;
        self.last_sample_ns = now_ns;
        self.slews = self.slews.saturating_add(1);
        self.start_ramp(now_ns);
    }

    /// Turn the phase into a constant rate: it takes `PLL_GAIN * tc` unless the
    /// cap makes it longer, and at least 1 ppb so a few nanoseconds still end.
    fn start_ramp(&mut self, now_ns: u64) {
        self.slew_rem = 0;
        let cap = self.p.max_slew_ppb.max(0) as i128;
        if self.phase_ns == 0 || cap == 0 {
            self.slew_ppb = 0;
            self.ramp_end_ns = 0;
            return;
        }
        let tau = PLL_GAIN.saturating_mul(self.p.tc_ns).clamp(1, i64::MAX as u64) as i128;
        let want = self.phase_ns as i128 * NS as i128 / tau;
        let slew = want.clamp(-cap, cap);
        let slew = if slew == 0 { self.phase_ns.signum() as i128 } else { slew };
        self.slew_ppb = slew as i64;
        let ns = (self.phase_ns.unsigned_abs() as u128 * NS as u128).div_ceil(slew.unsigned_abs());
        self.ramp_end_ns = now_ns.saturating_add(ns.min(u64::MAX as u128) as u64);
    }

    /// Bring the phase up to monotonic `now_ns`. `true` when the ramp ended at
    /// or before `now_ns`: the caller publishes [`rate_ppb`](Self::rate_ppb).
    /// A caller that finds the end late overshoots by the slew times the delay;
    /// the next sample measures it against the published clock.
    pub fn tick(&mut self, now_ns: u64) -> bool {
        if self.state != State::Synced || self.slew_ppb == 0 {
            return false;
        }
        let dt = now_ns.saturating_sub(self.last_tick_ns).min(i64::MAX as u64) as i64;
        self.last_tick_ns = self.last_tick_ns.max(now_ns);
        if now_ns >= self.ramp_end_ns {
            self.phase_ns = 0;
            self.slew_ppb = 0;
            self.slew_rem = 0;
            self.ramp_end_ns = 0;
            return true;
        }
        let (slewed, rem) = muldiv(self.slew_ppb, dt, self.slew_rem, NS);
        self.slew_rem = rem;
        self.phase_ns -= slewed;
        false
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
