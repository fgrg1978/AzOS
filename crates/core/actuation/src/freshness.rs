// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Freshness at actuation (Kconfig `EFFECT_FRESHNESS`): the check that a
//! sample an effect cites is recent and comes from the device's current
//! generation. It checks freshness, not that the command was computed from
//! those samples: the issuer says what it cites and the kernel only vouches for
//! when those samples were published. Design: `Documentation/design/actuation-freshness.md`.
//!
//! Everything here is pure: stamps in, verdict out. The effect gate (phase 2)
//! resolves a citation to its [`Stamp`] and calls [`Bound::admit`].
//!
//! Time is the monotonic clock in nanoseconds; `0` is "not running" and ages
//! nothing, so a stamp or a `now` of 0 is never fresh.

pub use azos_rings::Stamp;

use crate::kind::Class;

/// The clock reading of a clock that was not running.
pub const CLOCK_UNSET: u64 = 0;

/// What one check found. `age` is in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every cited sample is within the bound and of the current generation;
    /// `age` is the oldest one's.
    Fresh { age: u64 },
    /// The oldest cited sample is older than the bound; `u64::MAX` when the
    /// age cannot be told (a clock that was not running).
    Stale { age: u64 },
    /// A cited sample is of another generation than the device's now: the
    /// sensor was re-initialised since.
    GenChanged,
}

impl Verdict {
    /// The worse of two: a changed generation, then a stale sample, then the
    /// older of two fresh ones.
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

/// One sample against one bound. `max_age` is inclusive: a sample exactly that
/// old is fresh. A stamp from a moment after `now` (two CPUs' clocks a few
/// nanoseconds apart) is age 0, never an underflow.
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

/// Every cited sample against one bound and one device generation. An empty
/// citation is vacuously fresh (age 0); whether a row accepts it is
/// [`Bound::cite_required`]'s.
pub fn check(cited: &[Stamp], now: u64, max_age: u64, current_gen: u32) -> Verdict {
    cited
        .iter()
        .fold(Verdict::Fresh { age: 0 }, |v, s| v.worst(judge_one(s, now, max_age, current_gen)))
}

/// What a row declares for the effects on its device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    /// `max_age_us` of the row in nanoseconds; 0 declares none, and an effect
    /// on a device with none is not checked at all.
    pub max_age_ns: u64,
    /// `cite = "required"`: a non-Safe effect that cites nothing is refused.
    pub cite_required: bool,
}

/// Why the gate refuses an effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Stale { age: u64 },
    GenChanged,
    Uncited,
}

impl Bound {
    /// The row's `max_age_us`, saturating, and its `cite` word.
    pub const fn from_row(max_age_us: u64, cite_required: bool) -> Bound {
        Bound { max_age_ns: max_age_us.saturating_mul(1000), cite_required }
    }

    /// Admit or refuse an effect of `class`. A [`Class::Safe`] effect is
    /// never refused, whatever it cites or fails to. `Ok` carries the oldest
    /// cited sample's age for the receipt (0 when nothing was cited, or the
    /// row declares no bound and nothing was measured against it).
    /// `cited` holds the stamps of ONE device (`current_gen` is its generation);
    /// a caller that cites several devices folds [`judge_one`] with
    /// [`Verdict::worst`] itself.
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
