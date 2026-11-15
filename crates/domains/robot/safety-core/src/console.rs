// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the robot adds to the consoles: the bodies of the ring-3 Flight and
//! Behavior interfaces (`azos_devif::{Flight, Behavior}`, reached through the
//! kernel's `FamilyOps` seam), and its part of the recovery console through
//! the extension contract (`BootHook::{SecurityReport, ConfigChanged}`).
//!
//! **No authority is checked here**, as in the recovery console's own
//! bodies: the syscalls check the calling image's table first. Each function
//! answers as the syscall does: a value or 0, or a negative errno.

use azos_abi::error::Status;
use azos_abi::families::*;
use core::sync::atomic::Ordering;

fn errno(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// `flight arm` / `flight disarm`: the flight controller's state and the
/// ESCs. Arming while the e-stop latch holds is refused by the controller
/// (`Again`), and then the ESC outputs stay as they were; a latch that lands
/// while the ESCs arm turns them off again and refuses the arm.
pub fn flight(op: u64) -> i64 {
    match op {
        FLIGHT_OP_ARM => {
            let accepted = azos_flight::flight_arm();
            let armed = crate::esc_rule::arm_escs_if_accepted(
                accepted,
                azos_robot_drivers::esc::esc_arm,
                azos_behavior::safety::estop_is_active,
                azos_robot_drivers::esc::esc_disarm,
            );
            if accepted && !armed {
                azos_flight::flight_disarm();
            }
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

/// `behavior enable|disable <layer>` (1..`NUM_LAYERS`; layer 0 cannot be
/// switched) and the enabled-layer mask (`layer` ignored).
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

/// The RT motor watchdog's line in the recovery console's `security`.
pub fn security_report() {
    if azos_robot::motor_watchdog_fired() {
        azos_drv_sys::kconsoleln!("[SEC]  RT watchdog:     FIRED   (motors stopped)");
    } else {
        let t = azos_robot::watchdog_timeout_ticks() / (azos_drv_sys::timebase::TIMER_FREQ / 1000);
        azos_drv_sys::kconsoleln!("[SEC]  RT watchdog:     OK      (timeout={} ms)", t);
    }
}

/// The behaviour layers and the encoder's physical parameters, taken again
/// after a configuration change.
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
