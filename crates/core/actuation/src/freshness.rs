// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The issuer says what it cites. The kernel vouches only for when those samples were published. Time is monotonic nanoseconds. `0` is not running and is never fresh.

pub use azos_rings::Stamp;

use crate::kind::Class;

pub const CLOCK_UNSET: u64 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Fresh { age: u64 },
    /// The oldest cited sample is older than the bound. `u64::MAX` when the age cannot be told (a clock that was not running).
    Stale { age: u64 },
    /// A cited sample is of another generation than the device's now: the sensor was re-initialised since.
    GenChanged,
}

impl Verdict {
    pub fn worst(self, other: Verdict) -> Verdict {
        use Verdict::*;
        match (self, other) {
            (GenChanged, _) | (_, GenChanged) => GenChanged,
            (Stale { age: a }, Stale { age: b }) => Stale { age: a.max(b) },
            (Stale { age }, _) | (_, Stale { age }) => Stale { age },
            (Fresh { age: a }, Fresh { age: b }) => Fresh { age: a.max(b) },
        }
    }
}

/// `max_age` is inclusive. A stamp from after `now` (two CPUs' clocks a few nanoseconds apart) is age 0, never an underflow.
pub fn judge_one(s: &Stamp, now: u64, max_age: u64, current_gen: u32) -> Verdict {
    // Canary: a sample of an older generation is judged on its age alone.
    #[cfg(not(feature = "freshness-gen-canary"))]
    if s.gen != current_gen {
        return Verdict::GenChanged;
    }
    #[cfg(feature = "freshness-gen-canary")]
    let _ = current_gen;
    if s.ts_ns == CLOCK_UNSET || now == CLOCK_UNSET {
        return Verdict::Stale { age: u64::MAX };
    }
    let age = now.saturating_sub(s.ts_ns);
    // Canary: the age is measured and never held to the bound.
    #[cfg(not(feature = "freshness-age-canary"))]
    if age > max_age {
        return Verdict::Stale { age };
    }
    #[cfg(feature = "freshness-age-canary")]
    let _ = max_age;
    Verdict::Fresh { age }
}

/// An empty citation is vacuously fresh (age 0). Whether a row accepts it is [`Bound::cite_required`]'s.
pub fn check(cited: &[Stamp], now: u64, max_age: u64, current_gen: u32) -> Verdict {
    cited
        .iter()
        .fold(Verdict::Fresh { age: 0 }, |v, s| v.worst(judge_one(s, now, max_age, current_gen)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    /// `max_age_us` of the row in nanoseconds. 0 declares none, and an effect on a device with none is not checked at all.
    pub max_age_ns: u64,
    /// `cite = "required"`: a non-Safe effect that cites nothing is refused.
    pub cite_required: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Stale { age: u64 },
    GenChanged,
    Uncited,
}

impl Bound {
    pub const fn from_row(max_age_us: u64, cite_required: bool) -> Bound {
        Bound { max_age_ns: max_age_us.saturating_mul(1000), cite_required }
    }

    /// [`Class::Safe`] is never refused, whatever it cites or fails to. `Ok` carries the oldest cited sample's age for the receipt (0 when nothing was cited, or the row declares no bound and nothing was measured against it).
    /// `cited` holds the stamps of ONE device (`current_gen` is its generation). Several devices are the caller's fold of [`judge_one`] with [`Verdict::worst`].
    pub fn admit(&self, class: Class, cited: &[Stamp], now: u64, current_gen: u32) -> Result<u64, Refusal> {
        if self.max_age_ns == 0 {
            return Ok(0);
        }
        let v = check(cited, now, self.max_age_ns, current_gen);
        if class == Class::Safe {
            return Ok(match v {
                Verdict::Fresh { age } | Verdict::Stale { age } => age,
                Verdict::GenChanged => 0,
            });
        }
        if cited.is_empty() {
            return if self.cite_required { Err(Refusal::Uncited) } else { Ok(0) };
        }
        match v {
            Verdict::Fresh { age } => Ok(age),
            Verdict::Stale { age } => Err(Refusal::Stale { age }),
            Verdict::GenChanged => Err(Refusal::GenChanged),
        }
    }
}
