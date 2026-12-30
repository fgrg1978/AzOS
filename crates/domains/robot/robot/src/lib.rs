// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

pub mod pid;
pub mod motor;
pub mod encoder;
pub mod odom;
pub mod trajectory;
pub mod motor_cmd;

pub use pid::{Pid, Fixed, FIXED_ONE, fixed_mul, fixed_to_i32};
pub use motor::{
    motor_init, motor_set, motor_stop, motor_stop_wheels, motor_rest_wheels, motor_safe_state, motor_safe_brake, motor_release, motor_brake,
    motor_set_reporting, motor_set_reporting_at, motor_stop_reporting, motor_state, motor_halted, motor_arming,
    Motor, MotorDir, MAX_MOTORS, MOTOR_REFUSED_HALTED,
};
pub use encoder::{
    encoder_tick, encoder_read, encoder_read_stamped, encoder_reset, TICKS_PER_M, WHEEL_BASE_MM,
    ticks_per_m, set_ticks_per_m, wheel_base_mm, set_wheel_base_mm,
};
pub use odom::{odom_update, odom_update_at, odom_get, odom_get_stamped, odom_reset};
pub use trajectory::{traj_record, traj_len, traj_get, traj_reset, ModelRecord, TrajPoint, TRAJ_CAP};

use core::sync::atomic::{AtomicU64, Ordering};

/// CLINT ticks for 500 ms. `TIMER_FREQ / 2` tracks QEMU (10 MHz), VF2 (4 MHz), and K1 (24 MHz).
pub fn watchdog_timeout_ticks() -> u64 {
    azos_time::TIMER_FREQ / 2
}

/// Left and right speed, -100 to 100. Negative is reverse.
#[derive(Clone, Copy)]
pub struct MotorCmd {
    pub speed_l:   i32,
    pub speed_r:   i32,
}

impl MotorCmd {
    pub const fn new() -> Self {
        MotorCmd { speed_l: 0, speed_r: 0 }
    }
}

/// A command and the arming number it was granted at, one value of the channel, so a reader never pairs a command with another command's number.
#[derive(Clone, Copy)]
struct Granted {
    cmd: MotorCmd,
    arming: u64,
}

/// One publisher handle. A store masks preemption, not interrupts, so two writers can bump the stamp odd -> even and a reader can take a torn command.
static CH_MOTOR_CMD: azos_channel::Channel<Granted> =
    azos_channel::Channel::new(Granted { cmd: MotorCmd::new(), arming: 0 });

/// Serialises task-context publishers and holds the one publisher handle. Trap and interrupt paths use the stop latch.
static MOTOR_CMD_WRITER: azos_sync::SpinLock<Option<azos_channel::Publisher<'static, Granted>>> =
    azos_sync::SpinLock::new(None);

/// Timebase tick of the latest stop request, 0 = none. A stop overrides every command published at or before it. A tie goes to the stop.
static MOTOR_ZERO_AT: AtomicU64 = AtomicU64::new(0);

/// Timebase tick of the latest stop of wheel 0 or 1 alone, 0 = none. It overrides the wheel's half of any command published at or before it.
static WHEEL_ZERO_AT: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Task context only. A trap, fault, interrupt, or shutdown path calls [`motor_cmd_zero`].
/// The arming number is read here, after the caller's own checks: a caller that stalled before this call and across a stop uses [`motor_cmd_publish_at`] with the number it read first.
pub fn motor_cmd_publish(speed_l: i32, speed_r: i32) {
    motor_cmd_publish_at(speed_l, speed_r, motor::motor_arming());
}

/// [`motor_cmd_publish`] for a command granted at `arming`, the number read before the caller's halt check.
/// Stamped with the time it is published, not the time it was granted, so only the number tells a command that waited across a stop and its release.
pub fn motor_cmd_publish_at(speed_l: i32, speed_r: i32, arming: u64) {
    motor_cmd_publish_half_at(Some(speed_l), Some(speed_r), arming);
}

/// [`motor_cmd_publish_at`] for a half: `None` keeps that wheel's current command. The current one is read under the writer lock, so a per-wheel stop or a whole stop that lands between a caller's own read and its publish is not undone by the old half.
pub fn motor_cmd_publish_half_at(speed_l: Option<i32>, speed_r: Option<i32>, arming: u64) {
    let mut w = MOTOR_CMD_WRITER.lock();
    let tx = w.get_or_insert_with(|| CH_MOTOR_CMD.publisher().expect("CH_MOTOR_CMD: second publisher"));
    let kept = if speed_l.is_none() || speed_r.is_none() { motor_cmd_read() } else { MotorCmd::new() };
    let cmd = Granted {
        cmd: MotorCmd {
            speed_l: speed_l.unwrap_or(kept.speed_l).clamp(-100, 100),
            speed_r: speed_r.unwrap_or(kept.speed_r).clamp(-100, 100),
        },
        arming,
    };
    // Read under the writer lock, so timestamps are monotonic across publishers and compare correctly against a stop request.
    let ts = azos_time::now();
    tx.publish(cmd, ts);
}

/// `(0, 0)` from any context. One atomic store, so it cannot tear and takes no lock. A later command overrides it.
pub fn motor_cmd_zero() {
    // `max(1)`: 0 means "no stop requested".
    let now = azos_time::now().max(1);
    MOTOR_ZERO_AT.fetch_max(now, Ordering::AcqRel);
}

/// Stop wheel `wheel` of the published command and leave the other half. A per-wheel stop that left the command standing would be rewritten by the control loop on its next tick.
pub fn motor_cmd_zero_wheel(wheel: u32) {
    if let Some(z) = WHEEL_ZERO_AT.get(wheel as usize) {
        z.fetch_max(azos_time::now().max(1), Ordering::AcqRel);
    }
}

azos_common::ro_hook! {
    /// E-stop release time in timer ticks, 0 if never. This crate cannot see the latch. A command published before the release reads as a stop.
    static CLEARED_AT: fn() -> u64;
}

/// Install the release-time query (boot, once).
pub fn set_cleared_at(f: fn() -> u64) {
    CLEARED_AT.set(f);
}

/// The last stop request, or the end of the last suspend: nobody renews a command while the machine sleeps, so none outlives the sleep or
/// is taken during it. 0: neither yet.
fn stopped_at() -> u64 {
    MOTOR_ZERO_AT.load(Ordering::Acquire).max(azos_time::slept_until())
}

/// A command published before the last e-stop release or the last suspend reads as a stop, and so does one granted at another arming than the current one.
pub fn motor_cmd_read() -> MotorCmd {
    let snap = CH_MOTOR_CMD.read();
    let cleared_at = match CLEARED_AT.get() { Some(f) => f(), None => 0 };
    let zero_at = motor_cmd::zero_floor(stopped_at(), cleared_at);
    let wheel_zero_at = [WHEEL_ZERO_AT[0].load(Ordering::Acquire), WHEEL_ZERO_AT[1].load(Ordering::Acquire)];
    let (speed_l, speed_r) = motor_cmd::read_command(
        (snap.val.cmd.speed_l, snap.val.cmd.speed_r), snap.timestamp, zero_at, snap.val.arming, motor::motor_arming(), wheel_zero_at);
    MotorCmd { speed_l, speed_r }
}

/// True once any command or stop request has been issued.
pub fn motor_cmd_is_valid() -> bool {
    CH_MOTOR_CMD.is_valid() || MOTOR_ZERO_AT.load(Ordering::Acquire) != 0
}

/// Age in timer ticks since the last published command or stop request, counted from the last wake: a suspend is no silence. `u64::MAX` if neither has happened yet.
pub fn motor_cmd_age_ticks() -> u64 {
    if !motor_cmd_is_valid() {
        return u64::MAX;
    }
    let now = azos_time::now();
    motor_cmd::age(CH_MOTOR_CMD.age(now), now, stopped_at())
}

pub fn motor_watchdog_fired() -> bool {
    motor_cmd_age_ticks() >= watchdog_timeout_ticks()
}

pub fn robot_init() {
    let wired = [motor::motor_init(0, 0, 0, 1), motor::motor_init(1, 1, 2, 3)];
    if wired != [0, 0] {
        azos_records::kerr!("[ROBOT] wheel setup refused (motor 0: {}, motor 1: {}): those wheels stay unwired", wired[0], wired[1]);
        return;
    }
    azos_records::kprintln!("[ROBOT] Framework initialized (2 motors, simulated)");
}
