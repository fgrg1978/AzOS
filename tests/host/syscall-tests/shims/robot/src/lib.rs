// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `motor.rs` and `pid.rs` are the real files. The GPIO and PWM bindings, the encoders and odometry are stand-ins. Odometry is `todo!()`.

// One host stand-in serves the driver crates the sources name.
extern crate syscall_test_drivers as azos_drv_actuator;
extern crate syscall_test_drivers as azos_drv_gpio;
extern crate syscall_test_drivers as azos_records;

#[path = "../../../../../../crates/domains/robot/robot/src/pid.rs"]
pub mod pid;

#[path = "../../../../../../crates/domains/robot/robot/src/motor.rs"]
pub mod motor_real;

/// How often the motor table was taken with interrupts left on.
pub use azos_sync::shim_open_holds;

#[cfg(any(test, feature = "test-util"))]
pub use motor_real::{with_motor_table_held_for_test, with_wheel_unwired_for_test};

pub use motor_real::{
    motor_arming, motor_halted, motor_init, motor_set, motor_set_reporting, motor_set_reporting_at, motor_state, motor_stop, motor_stop_wheels, motor_rest_wheels, motor_stop_panic, motor_safe_state, motor_safe_brake, motor_release, motor_stop_reporting,
    MotorDir, MAX_MOTORS, MOTOR_REFUSED_HALTED,
};

static ENCODER_LEFT: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
static ENCODER_RIGHT: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
/// A refused call must be able to show the encoders were never read.
static ENCODER_READS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn encoder_read() -> (i64, i64) {
    use core::sync::atomic::Ordering;
    ENCODER_READS.fetch_add(1, Ordering::SeqCst);
    (ENCODER_LEFT.load(Ordering::SeqCst), ENCODER_RIGHT.load(Ordering::SeqCst))
}

pub fn shim_set_encoder(left: i64, right: i64) {
    use core::sync::atomic::Ordering;
    ENCODER_LEFT.store(left, Ordering::SeqCst);
    ENCODER_RIGHT.store(right, Ordering::SeqCst);
}

static ENCODER_ACQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn encoder_read_stamped() -> ((i64, i64), u64) {
    (encoder_read(), ENCODER_ACQ.load(core::sync::atomic::Ordering::SeqCst))
}

pub fn shim_set_encoder_acq(ticks: u64) {
    ENCODER_ACQ.store(ticks, core::sync::atomic::Ordering::SeqCst);
}

pub fn shim_encoder_reads() -> u64 {
    ENCODER_READS.load(core::sync::atomic::Ordering::SeqCst)
}
/// A stop (`motor_cmd_zero`) is `None`.
static MOTOR_CMDS: std::sync::Mutex<Vec<Option<(i32, i32)>>> = std::sync::Mutex::new(Vec::new());

static LAST_CMD: std::sync::Mutex<Option<(i32, i32)>> = std::sync::Mutex::new(None);

#[derive(Clone, Copy)]
pub struct MotorCmd {
    pub speed_l: i32,
    pub speed_r: i32,
}

pub fn motor_cmd_read() -> MotorCmd {
    // As the real read: a command from before the e-stop's release is a stop.
    if RELEASED.load(core::sync::atomic::Ordering::SeqCst) {
        return MotorCmd { speed_l: 0, speed_r: 0 };
    }
    let (speed_l, speed_r) = LAST_CMD.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or((0, 0));
    MotorCmd { speed_l, speed_r }
}

/// Set by a release, cleared by the next publish.
static RELEASED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn shim_note_release() {
    RELEASED.store(true, core::sync::atomic::Ordering::SeqCst);
}

pub fn motor_cmd_publish_at(speed_l: i32, speed_r: i32, _arming: u64) {
    motor_cmd_publish(speed_l, speed_r);
}

pub fn motor_cmd_publish_half_at(speed_l: Option<i32>, speed_r: Option<i32>, _arming: u64) {
    let kept = motor_cmd_read();
    motor_cmd_publish(speed_l.unwrap_or(kept.speed_l), speed_r.unwrap_or(kept.speed_r));
}

pub fn motor_cmd_zero_wheel(wheel: u32) {
    let mut last = LAST_CMD.lock().unwrap_or_else(|e| e.into_inner());
    let (l, r) = last.unwrap_or((0, 0));
    *last = Some(if wheel == 0 { (0, r) } else { (l, 0) });
}

pub fn motor_cmd_publish(speed_l: i32, speed_r: i32) {
    RELEASED.store(false, core::sync::atomic::Ordering::SeqCst);
    LAST_CMD.lock().unwrap_or_else(|e| e.into_inner()).replace((speed_l, speed_r));
    MOTOR_CMDS.lock().unwrap_or_else(|e| e.into_inner()).push(Some((speed_l, speed_r)));
}

pub fn motor_cmd_zero() {
    LAST_CMD.lock().unwrap_or_else(|e| e.into_inner()).replace((0, 0));
    MOTOR_CMDS.lock().unwrap_or_else(|e| e.into_inner()).push(None);
}

pub fn shim_take_motor_cmds() -> Vec<Option<(i32, i32)>> {
    *LAST_CMD.lock().unwrap_or_else(|e| e.into_inner()) = None;
    RELEASED.store(false, core::sync::atomic::Ordering::SeqCst);
    core::mem::take(&mut *MOTOR_CMDS.lock().unwrap_or_else(|e| e.into_inner()))
}

pub fn odom_get() -> (i64, i64) {
    todo!("robot stand-in: not reached by any test in this crate")
}
pub fn odom_get_stamped() -> ((i64, i64), u64) {
    todo!("robot stand-in: not reached by any test in this crate")
}

/// Two bitmasks, so a bound channel does not also bind the pin of the same number.
pub mod motor {
    use core::sync::atomic::{AtomicU32, Ordering};

    pub use super::motor_real::{motor_arming, motor_recap, set_motor_arming, set_motor_hold_owned, set_motor_cap, set_motor_gate, set_motor_halt};

    static MOTOR_CHANNELS: AtomicU32 = AtomicU32::new(0);

    pub fn shim_bind_motor_channel(ch: u32) {
        MOTOR_CHANNELS.fetch_or(1u32 << (ch & 31), Ordering::SeqCst);
    }

    pub fn shim_clear_motor_channels() {
        MOTOR_CHANNELS.store(0, Ordering::SeqCst);
    }

    /// Every guard only asks `is_some()`.
    pub fn pwm_channel_motor_id(ch: u32) -> Option<u32> {
        if MOTOR_CHANNELS.load(Ordering::SeqCst) & (1u32 << (ch & 31)) != 0 {
            Some(0)
        } else {
            None
        }
    }

    static MOTOR_PINS: AtomicU32 = AtomicU32::new(0);

    pub fn shim_bind_motor_pin(pin: u32) {
        MOTOR_PINS.fetch_or(1u32 << (pin & 31), Ordering::SeqCst);
    }

    pub fn shim_clear_motor_pins() {
        MOTOR_PINS.store(0, Ordering::SeqCst);
    }

    pub fn gpio_pin_motor_id(pin: u32) -> Option<u32> {
        if MOTOR_PINS.load(Ordering::SeqCst) & (1u32 << (pin & 31)) != 0 {
            Some(0)
        } else {
            None
        }
    }
}
