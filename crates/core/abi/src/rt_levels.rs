// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Binds only under [`LevelOrder::Fixed`]. `q` and `d` share one time unit.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LevelOrder {
    Edf,
    /// A level above runs first whatever its deadlines (`sched-dl-in-level` canary).
    Fixed,
}

pub const PPM: u64 = 1_000_000;

/// `density_ppm` is `ceil(q * PPM / min(d, t))`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Booked {
    pub level: u32,
    pub q: u64,
    pub d: u64,
    pub density_ppm: u32,
}

/// Under [`LevelOrder::Fixed`], for each level `l` with shortest deadline `dmin`:
/// `sum(density, levels <= l) + sum(q, levels < l) / dmin <= 1`.
/// Sufficient, and monotone, so a set admitted at boot is admitted in any arrival order.
/// `Err` is the first level (in `booked` order) whose deadlines this cannot guarantee.
pub fn levels_check(order: LevelOrder, booked: &[Booked]) -> Result<(), u32> {
    if !binds(order) {
        return Ok(());
    }
    for b in booked {
        let l = b.level;
        let mut dmin = u64::MAX;
        let (mut dens, mut carry) = (0u64, 0u128);
        for o in booked {
            if o.level == l {
                dmin = dmin.min(o.d);
            }
            if o.level <= l {
                dens += o.density_ppm as u64;
            }
            if o.level < l {
                carry += o.q as u128;
            }
        }
        if dmin == 0 {
            return Err(l);
        }
        let carry_ppm = (carry * PPM as u128).div_ceil(dmin as u128);
        if dens as u128 + carry_ppm > PPM as u128 {
            return Err(l);
        }
    }
    Ok(())
}

/// `rt-levels-always-canary` binds it under EDF too (the rule before the
/// order decided it), `rt-levels-never-canary` never binds it.
const fn binds(order: LevelOrder) -> bool {
    if cfg!(feature = "rt-levels-always-canary") {
        true
    } else if cfg!(feature = "rt-levels-never-canary") {
        false
    } else {
        matches!(order, LevelOrder::Fixed)
    }
}
