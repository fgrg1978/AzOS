// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_actuation::kind::KIND_MOTOR;
use azos_syscall::motor_host::{wheel_speed, Unissued};

azos_ktest::ktest! {
    fn effect_a_motor_op_without_wheels_is_refused_as_no_device() {
        if azos_actuation::providers::serves(KIND_MOTOR) {
            return Err("a provider owns the motor kind in an image without the robot extension");
        }
        match wheel_speed(0, 0, 0) {
            Err(Unissued::NoDevice) => Ok(()),
            _ => Err("a motor op on an image without wheels was not refused as no device"),
        }
    }
}

azos_ktest::ktest! {
    fn effect_the_robot_sensor_numbers_are_reserved_and_vacant() {
        use azos_devif::sensor::instance as n;
        use azos_drv_base::sensors;
        for i in [n::IMU, n::ODOM, n::ENCODER, n::RANGE, n::BATTERY, n::GPS, n::LIDAR, n::FLAGS, n::CAMERA, n::IMU_TEMP] {
            if sensors::get(i).is_some() {
                return Err("a robot sensor is attached in an image without the robot extension");
            }
        }
        if sensors::get(n::POWER).is_some() != cfg!(feature = "board-io") {
            return Err("the power monitor is attached only where the board's I/O is built");
        }
        if sensors::reserve_board_block().is_ok() {
            return Err("the topology's sensor numbers were not reserved at boot");
        }
        Ok(())
    }
}

#[cfg(feature = "effect-gate")]
mod ended {
    use azos_actuation::effect_gate::level_of;
    use azos_actuation::kind::{KIND_CONFIG_WRITE, KIND_MOTOR, KIND_NET_EGRESS, KIND_OTA_APPLY, KIND_RT_TIME, KIND_STORAGE_DELETE};
    use core::sync::atomic::{AtomicU32, Ordering};

    const CONTAINED: u8 = azos_common::envelope::LEVELS - 1;
    static TID: AtomicU32 = AtomicU32::new(0);

    fn brief(_: usize) {
        TID.store(azos_sched::current_task_tid(), Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn effect_an_ended_task_has_no_envelope() {
            if azos_topology::peek().is_none() {
                return Err("no topology: the gate holds nobody");
            }
            TID.store(0, Ordering::Release);
            azos_sched::task_create("effect-brief", brief, 0, 16);
            crate::ktest::wait("the task never ran", || TID.load(Ordering::Acquire) != 0)?;
            let tid = TID.load(Ordering::Acquire);
            crate::ktest::wait("the task's slot was never freed", || azos_sched::idx_for_tid(tid).is_none())?;
            let me = azos_sched::current_task_tid();
            for kind in [KIND_CONFIG_WRITE, KIND_OTA_APPLY, KIND_NET_EGRESS, KIND_STORAGE_DELETE, KIND_RT_TIME, KIND_MOTOR] {
                if level_of(tid, kind) != CONTAINED {
                    return Err("a task that ended is not held to the tightest level");
                }
                if level_of(me, kind) != 0 || level_of(0, kind) != 0 {
                    return Err("the kernel's own work is held");
                }
            }
            Ok(())
        }
    }
}
