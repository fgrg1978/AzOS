// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Degrade levels, and the speed ceiling for each one.
//!
//! No dependencies, so `crates/core/ipc` (TCB) and
//! `crates/domains/robot/behavior` can share the values. Motor-actuation
//! policy stays out of the TCB. No `azos_*` crates and no proc-macros.
//!
//! `no_std` in production builds. Tests enable `std` because `libtest`
//! needs it.
//!
//! Levels are an ordered `u8`. Higher is stricter. Unknown or out-of-range
//! input is contained (level 3, 0% speed).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]


/// Normal operation. Speed stays at the per-type maximum.
pub const DEGRADE_LEVEL_FULL: u8 = 0;

/// Mild situational risk, perceived by the companion.
/// Ceiling is 70% of the per-type maximum.
pub const DEGRADE_LEVEL_CAUTIOUS: u8 = 1;

/// Significant situational risk, perceived by the companion.
/// Ceiling is 30% of the per-type maximum.
pub const DEGRADE_LEVEL_SLOW: u8 = 2;

/// Critical hazard, or the companion went blind. Ceiling is 0% (stop).
///
/// `CapTable::get` denies every user-task write and actuation capability.
pub const DEGRADE_LEVEL_CONTAINED: u8 = 3;

/// Highest valid level, equal to `DEGRADE_LEVEL_CONTAINED`.
/// An index past this on the wire clamps here (fail-closed).
pub const DEGRADE_LEVEL_MAX: u8 = DEGRADE_LEVEL_CONTAINED;

// 70 and 30 (`DEGRADE_SPEED_CAP_CAUTIOUS_PCT`, `DEGRADE_SPEED_CAP_SLOW_PCT`)
// were chosen. No stopping-distance model supports them, and no measurement
// does either. The companion repeats the pair
// (`../AzOSRobotBrain/protocol.py`). Matching the companion does not make
// the numbers safe.
//
// Safe speed under degradation depends on mass, brake authority, and
// sensor range at the hazard. This kernel knows none of that, and it
// cannot tell a wheelchair-class robot from a warehouse forklift. They
// do not share a safe 70%.
//
// The real contract is the shape: four ordered levels, each stricter
// than the last, unrecognized input clamped to the tightest. `70` and
// `30` are interim. Replace them with a per-type stopping model (mass,
// brakes, sensor range), or with a measured stopping distance per type
// checked against that model. Until then, neither number is a validated
// ceiling.

/// 100% of the per-type max when the level is full. No extra cap.
pub const DEGRADE_SPEED_CAP_FULL_PCT: i32 = 100;

/// 70% of the per-type max when the level is cautious.
/// `motor_envelope` applies this.
///
/// Placeholder: chosen, with no stopping-distance model and no measurement.
pub const DEGRADE_SPEED_CAP_CAUTIOUS_PCT: i32 = 70;

/// 30% of the per-type max when the level is slow.
///
/// Placeholder. Chosen, like the 70% cap: no measurement, no stopping model.
pub const DEGRADE_SPEED_CAP_SLOW_PCT: i32 = 30;

/// 0% when the level is contained (full stop).
/// Cap denial in `CapTable::get` is the other layer. Both have to hold.
pub const DEGRADE_SPEED_CAP_CONTAINED_PCT: i32 = 0;


/// Map `level` to a motor speed ceiling, in percent of the per-type max.
///
/// `motor_envelope` (`behavior/safety.rs`) calls this at the per-command
/// chokepoint. Unknown levels hit the wildcard and return 0%
/// (`DEGRADE_SPEED_CAP_CONTAINED_PCT`), which stops the robot.
/// A bad level must not go through at full speed.
#[inline]
pub const fn level_cap_pct(level: u8) -> i32 {
    match level {
        DEGRADE_LEVEL_FULL      => DEGRADE_SPEED_CAP_FULL_PCT,
        DEGRADE_LEVEL_CAUTIOUS  => DEGRADE_SPEED_CAP_CAUTIOUS_PCT,
        DEGRADE_LEVEL_SLOW      => DEGRADE_SPEED_CAP_SLOW_PCT,
        _                       => DEGRADE_SPEED_CAP_CONTAINED_PCT,
    }
}

// Ceilings are plain integers, not the `DEGRADE_SPEED_CAP_*` constants.
// A wrong constant would still match itself and the test would pass.
// Inputs use the `DEGRADE_LEVEL_*` names, so the integers also check
// which arm ran.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_cap_pct_full_is_100() {
        assert_eq!(level_cap_pct(DEGRADE_LEVEL_FULL), 100);
    }

    #[test]
    fn level_cap_pct_cautious_is_70() {
        assert_eq!(level_cap_pct(DEGRADE_LEVEL_CAUTIOUS), 70);
    }

    #[test]
    fn level_cap_pct_slow_is_30() {
        assert_eq!(level_cap_pct(DEGRADE_LEVEL_SLOW), 30);
    }

    #[test]
    fn level_cap_pct_contained_is_0() {
        assert_eq!(level_cap_pct(DEGRADE_LEVEL_CONTAINED), 0);
    }

    #[test]
    fn level_cap_pct_unknown_clamps_to_0() {
        // Not a real level. Stop, as with contained. Full speed would let it through.
        assert_eq!(level_cap_pct(99), 0);
        assert_eq!(level_cap_pct(4), 0);
        assert_eq!(level_cap_pct(255), 0);
    }

    #[test]
    fn level_cap_pct_order_is_monotone_decreasing() {
        // Ceilings fall as the level rises. That ordering is the taxonomy.
        // A match-arm swap that breaks it fails this test.
        assert!(level_cap_pct(DEGRADE_LEVEL_FULL) > level_cap_pct(DEGRADE_LEVEL_CAUTIOUS));
        assert!(level_cap_pct(DEGRADE_LEVEL_CAUTIOUS) > level_cap_pct(DEGRADE_LEVEL_SLOW));
        assert!(level_cap_pct(DEGRADE_LEVEL_SLOW) > level_cap_pct(DEGRADE_LEVEL_CONTAINED));
        assert_eq!(level_cap_pct(DEGRADE_LEVEL_CONTAINED), 0);
    }
}
