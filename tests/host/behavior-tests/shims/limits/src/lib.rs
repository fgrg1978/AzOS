// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_limits`. `ROBOT_TYPE_ID` is 0 (wheeled, type "None"): the real crate generates it from `.config`, and this suite's lock is path-only.

pub const ROBOT_TYPE_ID: usize = 0;

/// Kconfig `CANARY_RUNTIME`: off, as in a deployment.
pub const CANARY_RUNTIME: bool = false;

/// Kconfig `SAFETY_COMMS_TIMEOUT_S`, at its default. The safety layer scales it by `TIMER_FREQ`.
pub const SAFETY_COMMS_TIMEOUT_S: usize = 5;

pub const DRONE_TILT_LAND_DEG: usize = 35;

pub const RC_INPUT: bool = true;
pub const RC_FAILSAFE_ESTOP: bool = true;
pub const RC_LINK_TIMEOUT_MS: u64 = 500;
pub const RC_MODE_CHANNEL: usize = 5;
pub const RC_KILL_CHANNEL: usize = 6;
pub const RC_SWITCH_HIGH_US: u64 = 1700;
pub const RC_DRIVE_CHANNEL: usize = 2;
pub const RC_STEER_CHANNEL: usize = 1;
pub const RC_STICK_DEADBAND_US: u64 = 20;
pub const RC_STICK_FULL_SCALE_PCT: usize = 100;
pub const GEOFENCE: bool = true;
pub const GEOFENCE_RADIUS_M: usize = 100;
pub const GEOFENCE_MIN_SATELLITES: usize = 4;
pub const GEOFENCE_POSITION_SOURCES: usize = 0x1;
pub const GEOFENCE_FIX_MAX_AGE_MS: usize = 1000;
pub const ESTOP_HELD_DEAD_MS: usize = 5000;
pub const KILL_SWITCH_RECHECK_MS: usize = 500;
/// `NR_CPUS` 4 and `LOG_QUEUES` 2, so two CPUs contend for each writer. `LOG_QUEUE_SAFETY_RESERVE` stays at its default.
pub const NR_CPUS: usize = 4;
pub const LOG_QUEUES: usize = 2;
pub const LOG_QUEUE_ENTRIES: usize = 128;
pub const LOG_QUEUE_SAFETY_RESERVE: usize = 16;
pub const LOG_FLUSHER_JOBS: usize = 4;
pub const EFFECT_WATCH_SLOTS: usize = 8;
/// `EFFECT_SPEC_HELD` is 128, above its default of 16, so a 100-call chain fits.
pub const EFFECT_SPEC_HELD: usize = 128;
pub const EFFECT_SPEC_DOMAINS: usize = 4;
pub const EFFECT_SPEC_WINDOW_MS: usize = 1_000;
pub const B2_HOLD_MIN_MS: usize = 500;
pub const EFFECT_LEASE_MAX: usize = 16;

pub const COMPANION_TX_STALL_MS: u64 = 2_000;
/// The host suites stand for the QEMU development build. The release-without-a-recorder tests state the other build type through `verify_operator_release_for`.
pub const BUILD_TYPE_DEV: bool = true;
pub const ESTOP_DEV_RELEASE: bool = true;
pub const CONTROL_DOMAIN: bool = true;
pub const BOARD_QEMU: bool = true;
pub const CONTROL_UNFINISHED_ACCEPTED: bool = false;
