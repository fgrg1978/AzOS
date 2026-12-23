// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tilt limits against real angles.
use super::safety::*;
use super::types::SensorState;

/// One g seen by a body leaning `deg` towards `heading`, in mg.
fn leaning(deg: f64, heading: f64) -> SensorState {
    let (lean, to) = (deg.to_radians(), heading.to_radians());
    let mut s = SensorState::new();
    s.imu_valid = true;
    s.accel_mg = [lean.sin() * to.cos(), lean.sin() * to.sin(), lean.cos()].map(|g| (g * 1000.0).round() as i32);
    s
}

/// The tilt limits are the degrees they name, in every direction: 45 stops a wheeled robot, 35 lands a drone.
#[test]
fn tilt_limits_are_their_degrees() {
    let _g = super::envelope::serial();
    for (ty, limit, action) in [
        (ROBOT_TYPE_WHEELED, 45.0, SafetyAction::EmergencyStop),
        (ROBOT_TYPE_ACKERMANN, 45.0, SafetyAction::EmergencyStop),
        (ROBOT_TYPE_DRONE, 35.0, SafetyAction::LandNow),
    ] {
        estop_release(ReleaseAuthority::for_test());
        safety_set_robot_type(ty);
        for heading in [0.0, 45.0, 90.0, 200.0, 315.0] {
            for deg in [0.0, 5.0, limit - 10.0, limit - 0.5] {
                let r = safety_check(&leaning(deg, heading));
                assert_eq!(r.violation, SafetyViolation::None, "type {ty} at {deg} degrees towards {heading}");
            }
            for deg in [limit + 0.5, limit + 5.0, 59.0] {
                let r = safety_check(&leaning(deg, heading));
                assert_eq!((r.violation, r.action), (SafetyViolation::ExcessiveTilt, action), "type {ty} at {deg} degrees towards {heading}");
            }
            if ty == ROBOT_TYPE_DRONE {
                for deg in [70.0, 90.0, 150.0] {
                    let r = safety_check(&leaning(deg, heading));
                    assert_eq!(r.violation, SafetyViolation::ExcessiveTilt, "a lean of {deg} degrees read as something else");
                }
            }
        }
    }
    safety_set_robot_type(ROBOT_TYPE_WHEELED);
}
