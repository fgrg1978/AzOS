// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The syscall already checked the caller's table.
//! Same answers as the syscall: a value, 0, or a negative errno.

use azos_abi::error::Status;
use azos_abi::families::*;
use azos_behavior::landing::{self, arm_refusal, ArmRefusal, Disarm, LandCause};
use azos_syscall::authority_host::StopTaken;
use core::sync::atomic::{AtomicBool, Ordering};

fn errno(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// Arm or disarm the controller and the ESCs. A disarm answers a [`StopTaken`]: a drone that flies lands first, and an ESC that keeps its throttle is `Io`.
/// A robot type that does not fly returns `Unsupported`, a board with no stop pin read `NotFound`. A held e-stop latch, or a cause that would land the drone at once (it is outside its fence, degraded, low on battery), returns `Again`. None of them touches the ESC outputs.
/// A latch that closes mid-arm, or an ESC channel that is held or refuses its zero, drops both back off and refuses. An arm of an armed drone changes nothing.
/// One op at a time, whoever asks (`esc_rule::alone`). The record waits for the disk, so it is written with the next op let in.
pub fn flight(op: u64) -> i64 {
    let did = crate::esc_rule::alone(|| flight_op(op));
    if LANDING_ASKED.swap(false, Ordering::AcqRel) {
        azos_records::kwarn!("[FLIGHT] disarm asked for in the air: landing");
        let _ = azos_behavior::logger::log_safety_violation_durable(
            azos_behavior::logger::SAFETY_LANDING, LandCause::DisarmAsked as u8, 0);
    }
    did
}

/// An op asked a flying drone to land, for the first time in its flight, and nobody has recorded it.
static LANDING_ASKED: AtomicBool = AtomicBool::new(false);

/// A disarm, or an arm that is backed out: a vehicle in the air lands.
fn end_flight() -> Disarm {
    let did = landing::end_flight(azos_flight::flight_disarm_grounded, azos_flight::flight_disarm);
    if did == (Disarm::Lands { first: true }) {
        LANDING_ASKED.store(true, Ordering::Release);
    }
    did
}

fn flight_op(op: u64) -> i64 {
    match op {
        FLIGHT_OP_ARM => {
            let armed = crate::esc_rule::arm_escs_then_flight(&crate::esc_rule::ArmSteps {
                arm_escs: crate::actuation::arm_escs,
                disarm_escs: azos_robot_drivers::esc::esc_disarm,
                arm_flight: azos_flight::flight_arm,
                end_flight: || end_flight() == Disarm::Now,
                refused: crate::actuation::arm_refused,
                arming: azos_behavior::safety::estop_arming,
                armed: || azos_flight::is_armed() && azos_robot_drivers::esc::esc_is_armed(),
            });
            if armed {
                return 0;
            }
            errno(match arm_refusal(azos_flight::is_armed()) {
                Some(ArmRefusal::NotADrone) => Status::Unsupported,
                Some(ArmRefusal::NoStopPin) => Status::NotFound,
                _ => Status::Again,
            })
        }
        FLIGHT_OP_DISARM => match end_flight() {
            Disarm::Lands { .. } => StopTaken::Landing as i64,
            Disarm::Now => {
                if !azos_robot_drivers::esc::esc_disarm_confirmed() {
                    azos_records::kerr!("[FLIGHT] an ESC refused its disarm");
                    return errno(Status::Io);
                }
                StopTaken::Stopped as i64
            }
        },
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
