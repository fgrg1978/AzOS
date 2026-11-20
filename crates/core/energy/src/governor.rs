// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which OPP a domain should run at: the max of three floors. Nothing here touches a clock; the thermal task applies the answer.
//!
//! **schedutil**: lowest OPP covering the busiest CPU plus headroom. Utilisation is not frequency-invariant, so demand is `util × capacity(current OPP)` and a saturated CPU climbs one step per evaluation. **deadline** (I1): lowest OPP covering the admitted density `Σ q/d` (never below utilisation `Σ q/t`) plus [`DEADLINE_MARGIN_PCT`], taking `runtime_us` as measured at the fastest OPP. **safety** (I6): lowest OPP at or above `wcet_ref_khz`, or the fastest when that frequency is absent, so an undeclared reference never drops the clock.

use crate::model::PerfDomain;
use crate::util::SCALE;

/// Headroom over the deadline floor, percent.
pub const DEADLINE_MARGIN_PCT: u64 = 20;
/// Default minimum interval between two evaluations of one domain, microseconds.
pub const RATE_LIMIT_US: u64 = 4_000;
/// Default headroom over the busiest CPU's demand, percent.
pub const HEADROOM_PCT: u32 = 25;
/// Parts per million (the SCHED-RT ledger's unit).
pub const PPM: u64 = 1_000_000;

/// Which floor set the answer. Ties go to the safety floor, then the deadline floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Utilisation.
    Schedutil,
    /// Admitted real-time reservations (I1).
    DeadlineFloor,
    /// The WCET reference frequency (I6).
    SafetyFloor,
}

/// What the governor saw and decided for one domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The OPP index to run at.
    pub opp: usize,
    /// Which floor set it.
    pub why: Why,
    /// Each floor, for the log.
    pub schedutil: usize,
    /// Deadline floor (0 when the governor ignores reservations).
    pub deadline: usize,
    /// Safety floor.
    pub safety: usize,
}

/// Lowest OPP of `d` with capacity at least `cap`, or the fastest. 0 if none.
pub fn lowest_opp_with_capacity(d: &PerfDomain, cap: u64) -> usize {
    let opps = d.opps();
    for (i, o) in opps.iter().enumerate() {
        if o.capacity as u64 >= cap {
            return i;
        }
    }
    opps.len().saturating_sub(1)
}

/// Lowest OPP covering `util` (on [`SCALE`]) of the busiest CPU at OPP `cur`, plus `headroom_pct`.
pub fn schedutil_opp(d: &PerfDomain, util: u32, cur: usize, headroom_pct: u32) -> usize {
    let opps = d.opps();
    if opps.is_empty() {
        return 0;
    }
    let cur_cap = opps[cur.min(opps.len() - 1)].capacity as u64;
    let util = (util as u64).min(SCALE as u64);
    // `util * capacity * (1 + headroom)`, rounded up.
    let need = (util * cur_cap * (100 + headroom_pct as u64)).div_ceil(SCALE as u64 * 100);
    lowest_opp_with_capacity(d, need)
}

/// The deadline floor for a hart with `admitted_ppm` of reservations.
pub fn deadline_floor_opp(d: &PerfDomain, admitted_ppm: u32) -> usize {
    if admitted_ppm == 0 || cfg!(feature = "i1-canary") {
        return 0;
    }
    let top = d.max_capacity() as u64;
    let need = (admitted_ppm as u64 * top * (100 + DEADLINE_MARGIN_PCT)).div_ceil(PPM * 100);
    lowest_opp_with_capacity(d, need)
}

/// I6: the lowest OPP at or above the domain's WCET reference frequency.
pub fn safety_floor_opp(d: &PerfDomain) -> usize {
    let opps = d.opps();
    let top = opps.len().saturating_sub(1);
    if cfg!(feature = "i6-canary") {
        return 0;
    }
    if d.wcet_ref_khz == 0 {
        return top;
    }
    for (i, o) in opps.iter().enumerate() {
        if o.freq_khz >= d.wcet_ref_khz {
            return i;
        }
    }
    top
}

/// Max of the floors, and which one won. `deadline` is `None` when reservations are not read, so a tie cannot be the deadline floor.
pub fn combine(schedutil: usize, deadline: Option<usize>, safety: usize) -> Decision {
    let dl = deadline.unwrap_or(0);
    let (opp, why) = if safety >= schedutil && safety >= dl {
        (safety, Why::SafetyFloor)
    } else if deadline.is_some() && dl >= schedutil {
        (dl, Why::DeadlineFloor)
    } else {
        (schedutil, Why::Schedutil)
    };
    Decision { opp, why, schedutil, deadline: dl, safety }
}

/// Due again at `now`? Both times are ticks of a `freq` Hz counter. `last == 0` has never been evaluated.
#[inline]
pub fn due(last: u64, now: u64, freq: u64, rate_us: u64) -> bool {
    last == 0 || now.saturating_sub(last) >= rate_us * freq / 1_000_000
}
