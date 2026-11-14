// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_limits`.
//!
//! `safety.rs` (pulled by `#[path]`) reads one generated constant,
//! `ROBOT_TYPE_ID`: the robot type the safety envelope starts with. The real
//! crate generates it from `.config` with a build script that needs registry
//! crates; this suite has a path-only `Cargo.lock`. The value is the one every
//! non-robot domain and the robot type "None" build with (0, wheeled), which
//! is the starting type the tests here assume before they set their own.

pub const ROBOT_TYPE_ID: usize = 0;

/// Kconfig `SAFETY_COMMS_TIMEOUT_S` / `SAFETY_DRONE_COMMS_TIMEOUT_S`,
/// at their defaults: the safety layer scales them by `TIMER_FREQ`.
pub const SAFETY_COMMS_TIMEOUT_S: usize = 5;
pub const SAFETY_DRONE_COMMS_TIMEOUT_S: usize = 3;

/// The `config/subsys/Kconfig.robot` "RC input and geofence" options, at their defaults.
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
/// Kconfig `NR_CPUS`, `LOG_QUEUES`, `LOG_QUEUE_ENTRIES` and
/// `LOG_QUEUE_SAFETY_RESERVE`: four "CPUs" (`logger::cpu_for_test`) sharing
/// two queues of the default depth, so two CPUs contend for each writer
/// handle, as on a machine with more CPUs than queues.
pub const NR_CPUS: usize = 4;
pub const LOG_QUEUES: usize = 2;
pub const LOG_QUEUE_ENTRIES: usize = 128;
pub const LOG_QUEUE_SAFETY_RESERVE: usize = 16;
pub const LOG_FLUSHER_JOBS: usize = 4;
/// Kconfig `EFFECT_WATCH_SLOTS` (B2), at its default.
pub const EFFECT_WATCH_SLOTS: usize = 8;
/// Kconfig `EFFECT_SPEC_HELD`, `EFFECT_SPEC_DOMAINS`, `EFFECT_SPEC_WINDOW_MS` (R6). The chain's
/// length is above its default (16) so that a 100-call chain fits the suite's test.
pub const EFFECT_SPEC_HELD: usize = 128;
pub const EFFECT_SPEC_DOMAINS: usize = 4;
pub const EFFECT_SPEC_WINDOW_MS: usize = 1_000;
/// Kconfig `B2_HOLD_MIN_MS` (B2), at its default.
pub const B2_HOLD_MIN_MS: usize = 500;
/// Kconfig `EFFECT_LEASE_MAX` (effect leases), at its default.
pub const EFFECT_LEASE_MAX: usize = 16;

/// Kconfig `COMPANION_TX_STALL_MS`, at its default.
pub const COMPANION_TX_STALL_MS: u64 = 2_000;
/// Kconfig `BUILD_TYPE_DEV`: the host suites stand for the QEMU development
/// build. `estop.rs`'s release-without-a-recorder tests state the other build
/// type through `verify_operator_release_for`.
pub const BUILD_TYPE_DEV: bool = true;
