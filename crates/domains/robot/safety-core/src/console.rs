// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The syscall already checked the caller's table.
//! Same answers as the syscall: a value, 0, or a negative errno.

use azos_abi::error::Status;
use azos_abi::families::*;
use core::sync::atomic::Ordering;

fn errno(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// Arm or disarm the controller and the ESCs.
/// A held e-stop latch returns `Again` and leaves the ESC outputs alone.
/// A latch that closes mid-arm drops both back off and refuses.
pub fn flight(op: u64) -> i64 {
    match op {
        FLIGHT_OP_ARM => {
            let armed = crate::esc_rule::arm_escs_then_flight(&crate::esc_rule::ArmSteps {
                arm_escs: azos_robot_drivers::esc::esc_arm,
                disarm_escs: azos_robot_drivers::esc::esc_disarm,
                arm_flight: azos_flight::flight_arm,
                disarm_flight: azos_flight::flight_disarm,
                latched: azos_behavior::safety::estop_is_active,
            });
            if armed { 0 } else { errno(Status::Again) }
        }
        FLIGHT_OP_DISARM => {
            azos_flight::flight_disarm();
            azos_robot_drivers::esc::esc_disarm();
            0
        }
        _ => errno(Status::Invalid),
    }
}

pub fn behavior(op: u64, layer: u64) -> i64 {
    match op {
        BEHAVIOR_OP_STATUS => azos_behavior::layer_mask() as i64,
        BEHAVIOR_OP_ENABLE | BEHAVIOR_OP_DISABLE => {
            let l = layer as usize;
            if l == 0 || l >= azos_behavior::NUM_LAYERS {
                return errno(Status::Invalid);
            }
            azos_behavior::layer_set_enabled(l, op == BEHAVIOR_OP_ENABLE);
            0
        }
        _ => errno(Status::Invalid),
    }
}

pub fn security_report() {
    if azos_robot::motor_watchdog_fired() {
        azos_records::kconsoleln!("[SEC]  RT watchdog:     FIRED   (motors stopped)");
    } else {
        let t = azos_robot::watchdog_timeout_ticks() / (azos_time::TIMER_FREQ / 1000);
        azos_records::kconsoleln!("[SEC]  RT watchdog:     OK      (timeout={} ms)", t);
    }
}

pub fn config_changed() {
    azos_behavior::layer_set_enabled(1,
        azos_config::BEHAVIOR_L1_ENABLED.load(Ordering::Relaxed));
    azos_behavior::layer_set_enabled(2,
        azos_config::BEHAVIOR_L2_ENABLED.load(Ordering::Relaxed));
    azos_behavior::layer_set_enabled(3,
        azos_config::BEHAVIOR_L3_ENABLED.load(Ordering::Relaxed));
    azos_robot::set_ticks_per_m(
        azos_config::CFG_TICKS_PER_M.load(Ordering::Relaxed));
    azos_robot::set_wheel_base_mm(
        azos_config::CFG_WHEEL_BASE_MM.load(Ordering::Relaxed));
}
