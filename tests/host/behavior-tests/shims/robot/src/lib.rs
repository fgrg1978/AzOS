// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Real `motor.rs` and `pid.rs` via `#[path]`. `beh_test_drivers` supplies the crates they import; `get_mut_unchecked` needs `robot_sync` because `cap_test_sync` omits it.

extern crate beh_test_drivers as azos_drv_actuator;
extern crate beh_test_drivers as azos_drv_gpio;
extern crate beh_test_drivers as azos_records;

#[path = "../../../../../../crates/domains/robot/robot/src/pid.rs"]
pub mod pid;

#[path = "../../../../../../crates/domains/robot/robot/src/encoder.rs"]
pub mod encoder;

#[path = "../../../../../../crates/domains/robot/robot/src/motor.rs"]
pub mod motor_real;

pub use motor_real::{
    motor_init, motor_set, motor_set_reporting, motor_set_reporting_at, motor_state, motor_stop, motor_stop_reporting,
    motor_arming, motor_gate_installed, motor_halted, set_motor_arming, set_motor_gate, set_motor_halt, set_motor_recorder,
    MotorDir, MAX_MOTORS, MOTOR_REFUSED_HALTED,
};

#[cfg(any(test, feature = "test-util"))]
pub use motor_real::{clear_motor_gate_for_test, clear_motor_recorder_for_test};
