// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

pub mod pid;
pub mod motor;
pub mod encoder;
pub mod odom;
pub mod trajectory;
pub mod motor_cmd;

pub use pid::{Pid, Fixed, FIXED_ONE, fixed_mul, fixed_to_i32};
pub use motor::{
    motor_init, motor_set, motor_stop, motor_stop_panic, motor_safe_state, motor_release, motor_brake,
    motor_set_reporting, motor_stop_reporting, motor_state, motor_halted,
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

/// One publisher handle. A store masks preemption, not interrupts, so two writers can bump the stamp odd -> even and a reader can take a torn command.
static CH_MOTOR_CMD: azos_channel::Channel<MotorCmd> =
    azos_channel::Channel::new(MotorCmd::new());

/// Serialises task-context publishers and holds the one publisher handle. Trap and interrupt paths use the stop latch.
static MOTOR_CMD_WRITER: azos_sync::SpinLock<Option<azos_channel::Publisher<'static, MotorCmd>>> =
    azos_sync::SpinLock::new(None);

/// Timebase tick of the latest stop request, 0 = none. A stop overrides every command published at or before it. A tie goes to the stop.
static MOTOR_ZERO_AT: AtomicU64 = AtomicU64::new(0);

/// Task context only. A trap, fault, interrupt, or shutdown path calls [`motor_cmd_zero`].
pub fn motor_cmd_publish(speed_l: i32, speed_r: i32) {
    let cmd = MotorCmd {
        speed_l: speed_l.clamp(-100, 100),
        speed_r: speed_r.clamp(-100, 100),
    };
    let mut w = MOTOR_CMD_WRITER.lock();
    let tx = w.get_or_insert_with(|| CH_MOTOR_CMD.publisher().expect("CH_MOTOR_CMD: second publisher"));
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

azos_common::ro_hook! {
    /// E-stop release time in timer ticks, 0 if never. This crate cannot see the latch. A command published before the release reads as a stop.
    static CLEARED_AT: fn() -> u64;
}

/// Install the release-time query (boot, once).
pub fn set_cleared_at(f: fn() -> u64) {
    CLEARED_AT.set(f);
}

/// A command published before the last e-stop release reads as a stop.
pub fn motor_cmd_read() -> MotorCmd {
    let snap = CH_MOTOR_CMD.read();
    let cleared_at = match CLEARED_AT.get() { Some(f) => f(), None => 0 };
    let zero_at = motor_cmd::zero_floor(MOTOR_ZERO_AT.load(Ordering::Acquire), cleared_at);
    motor_cmd::resolve(snap.val, snap.timestamp, zero_at, MotorCmd::new())
}

/// True once any command or stop request has been issued.
pub fn motor_cmd_is_valid() -> bool {
    CH_MOTOR_CMD.is_valid() || MOTOR_ZERO_AT.load(Ordering::Acquire) != 0
}

/// Age in CLINT ticks since the last published command or stop request. `u64::MAX` if neither has happened yet.
pub fn motor_cmd_age_ticks() -> u64 {
    let now = azos_time::now();
    motor_cmd::age(CH_MOTOR_CMD.age(now), now, MOTOR_ZERO_AT.load(Ordering::Acquire))
}

pub fn motor_watchdog_fired() -> bool {
    motor_cmd_age_ticks() >= watchdog_timeout_ticks()
}

pub fn robot_init() {
    motor::motor_init(0, 0, 0, 1);
    motor::motor_init(1, 1, 2, 3);
    azos_records::kprintln!("[ROBOT] Framework initialized (2 motors, simulated)");
}
