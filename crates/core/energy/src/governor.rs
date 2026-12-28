// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The thermal path takes the highest floor. Schedutil scales demand by the capacity of the OPP in force.
//! I1 takes max(density, utilization), adds margin, and uses fastest-OPP runtimes. With no WCET reference, I6 stays on the top OPP.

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
    /// The lowest OPP covering the busiest CPU's demand plus headroom.
    Schedutil,
    /// The floor required by admitted real-time reservations (I1).
    DeadlineFloor,
    /// The floor set by the measured WCET reference frequency (I6).
    SafetyFloor,
}

/// What the governor saw and decided for one domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The OPP index to run at.
    pub opp: usize,
    /// Which floor set it.
    pub why: Why,
    /// Schedutil floor.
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
    let need = (util * cur_cap * (100 + headroom_pct as u64)).div_ceil(SCALE as u64 * 100);
    lowest_opp_with_capacity(d, need)
}

/// `admitted_ppm` is the admitted reservation density on that hart, and never below its admitted utilization.
pub fn deadline_floor_opp(d: &PerfDomain, admitted_ppm: u32) -> usize {
    if admitted_ppm == 0 || cfg!(feature = "i1-canary") {
        return 0;
    }
    let top = d.max_capacity() as u64;
    let need = (admitted_ppm as u64 * top * (100 + DEADLINE_MARGIN_PCT)).div_ceil(PPM * 100);
    lowest_opp_with_capacity(d, need)
}

/// The floor of a domain that states no reference clock. `none`: Kconfig `ENERGY_WCET_UNSTATED_NONE`, else the fastest clock.
pub fn unstated_floor(d: &PerfDomain, none: bool) -> usize {
    if none { 0 } else { d.opps().len().saturating_sub(1) }
}

/// I6: the lowest OPP at or above the domain's WCET reference frequency. Without one, what Kconfig `ENERGY_WCET_UNSTATED` says.
pub fn safety_floor_opp(d: &PerfDomain) -> usize {
    let opps = d.opps();
    let top = opps.len().saturating_sub(1);
    if cfg!(feature = "i6-canary") {
        return 0;
    }
    if d.wcet_ref_khz == 0 {
        return unstated_floor(d, azos_limits::ENERGY_WCET_UNSTATED_NONE);
    }
    for (i, o) in opps.iter().enumerate() {
        if o.freq_khz >= d.wcet_ref_khz {
            return i;
        }
    }
    top
}

/// Highest floor, and which one won. `deadline` is `None` when reservations are not read, so the deadline floor cannot win a tie.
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

/// True when another evaluation is due at `now`. Both times are ticks of a `freq` Hz counter. `last == 0` means this domain has never been evaluated.
#[inline]
pub fn due(last: u64, now: u64, freq: u64, rate_us: u64) -> bool {
    last == 0 || now.saturating_sub(last) >= rate_us * freq / 1_000_000
}
