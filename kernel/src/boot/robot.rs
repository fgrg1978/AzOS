// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Robot payload and sensor install; `kernel_main`'s Phases 17 and G1.

use crate::*;

/// Payload, drivers, and sensors. Call only after `install_board_hw` and network bring-up.
#[inline(always)]
pub(crate) fn install_robot_payload_and_sensors(dtb_ptr: usize) {
    #[cfg(feature = "use-robot")]
    {
        azos_safety_core::frames::set_buzzer(
            crate::buzzer::buzzer_beep, crate::buzzer::buzzer_alert, crate::buzzer::buzzer_off);
    }
    kprintln!("========================================");
    kprintln!(" Phase 10: Drivers + Robot Framework");
    kprintln!("========================================");
    kprintln!();

    #[cfg(feature = "use-robot")]
    if azos_behavior::payload::payload_init() {
        kprintln!("[PAYLOAD] E04: spray GPIO{}, gripper PWM ch{}, cam-trig GPIO{}",
            azos_behavior::payload::PAYLOAD_GPIO_SPRAY,
            azos_behavior::payload::PAYLOAD_PWM_GRIPPER,
            azos_behavior::payload::PAYLOAD_GPIO_CAM_TRIGGER);
    }

    #[cfg(feature = "use-robot")]
    azos_robot::robot_init();
    #[cfg(feature = "use-robot")]
    azos_drv_actuator::motor_pid::motor_pid_init();

    #[cfg(feature = "can-mcp2515")]
    super::can::probe_mcp2515(dtb_ptr);
    #[cfg(not(feature = "can-mcp2515"))]
    let _ = dtb_ptr;
    let _ = azos_drv_bus::can::can_init();

    kprintln!();

    // RISC-V V is QEMU-only. VisionFive 2 (SiFive U74) has no V extension.
    #[cfg(feature = "rvv")]
    {
        kprintln!("========================================");
        kprintln!(" Phase 11: RVV 1.0 (VLEN=128, f32)");
        kprintln!("========================================");
        kprintln!();
    }
    #[cfg(feature = "rvv")]
    {
        kprintln!("========================================");
        kprintln!(" Phase 14: Virtual Camera Driver");
        kprintln!("========================================");
        kprintln!();
    }

    #[cfg(feature = "use-robot")]
    kprintln!("========================================");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase E1: Scheduler {} Hz", azos_time::sched_hz_get());
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase E2: IMU driver (MPU-6050)");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase G1: Barometer (BMP280)");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase G2: Persistent State Recovery");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase H1: Channel<T> middleware");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase I1: AHRS complementary filter");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase I2: GPS driver (NMEA)");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase J:  Flight controller (mixer+PID)");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase K:  RC input + failsafe");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase L:  Telemetry protocol");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase M:  Perception (rangefinder + CSI camera)");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase N:  Navigation + waypoints");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase O:  ESP32-C3 companion (WiFi)");
    #[cfg(feature = "use-robot")]
    kprintln!("========================================");

    #[cfg(feature = "use-robot")]
    azos_imu::imu_init(0, azos_imu::MPU6050_ADDR);
    #[cfg(feature = "use-robot")]
    azos_baro::baro_init(0, azos_baro::BMP280_ADDR);
    #[cfg(feature = "use-robot")]
    azos_gps::gps_init(1, 9600);

    #[cfg(feature = "use-robot")]
    let _ = azos_drv_sensor::rangefinder::us_init(4);
    #[cfg(feature = "use-robot")]
    let _ = azos_drv_sensor::rangefinder::tof_init(2);

    #[cfg(feature = "use-robot")]
    azos_drv_sensor::csi::csi_init(
        azos_drv_sensor::csi::DEFAULT_WIDTH,
        azos_drv_sensor::csi::DEFAULT_HEIGHT,
        azos_drv_sensor::csi::PixFmt::Gray8,
    );

    #[cfg(feature = "use-robot")]
    azos_robot_drivers::esc::esc_init(4);
    // `RcMode::Sbus` stays in failsafe (`rc_read` returns `None`) until `rc_feed_byte` decodes a frame. Simulated would look ready and link-loss would never fire: only a QEMU image has no receiver to wait for.
    #[cfg(all(feature = "rc-input", feature = "qemu", not(any(feature = "starfive", feature = "spacemit", feature = "rpi5"))))]
    azos_robot_drivers::rc::rc_init(azos_robot_drivers::rc::RcMode::Simulated);
    #[cfg(all(feature = "rc-input", not(all(feature = "qemu", not(any(feature = "starfive", feature = "spacemit", feature = "rpi5"))))))]
    azos_robot_drivers::rc::rc_init(azos_robot_drivers::rc::RcMode::Sbus);
    kprintln!();
}

/// Robot bring-up. `install_board_hw` and the payload install run on every image.
#[inline(always)]
pub(crate) fn bring_up_robot(dtb_ptr: usize) {
    #[cfg(feature = "use-robot")]
    kprintln!("========================================");
    #[cfg(feature = "use-robot")]
    kprintln!(" Phase 17: Robot Physical Integration");
    #[cfg(feature = "use-robot")]
    kprintln!("========================================");
    #[cfg(feature = "use-robot")]
    kprintln!("[ROBOT] Encoder sim: ticks in rt_motor_task → speed × iteration");
    #[cfg(feature = "use-robot")]
    kprintln!("[ROBOT] Odometry:    dead reckoning (dist_mm, heading_cdeg)");
    #[cfg(feature = "use-robot")]
    kprintln!("[ROBOT] Trajectory:  ring buffer ({} pts) + FAT32 CSV flush",
        azos_robot::TRAJ_CAP);
    #[cfg(feature = "use-robot")]
    kprintln!("[ROBOT] OTA:         A/B firmware slots (recovery console: ota recv/status/verify)");
    #[cfg(feature = "use-robot")]
    kprintln!();

    install_board_hw();
    // A board's PCF8563 needs the I2C controllers `install_board_hw` brought up.
    #[cfg(feature = "rtc-pcf8563")]
    boot::rtc::install_i2c();
    install_robot_payload_and_sensors(dtb_ptr);
    #[cfg(feature = "camera")]
    camera_pool_init();
    #[cfg(feature = "use-robot")]
    camera_capture_init();

    // The behaviour engine is ring 3 (COMPCLI.ELF). It chooses. The kernel enforces.
    #[cfg(feature = "use-robot")]
    kprintln!("[BEHAVIOR] engine in ring 3; L0 (safety) enforced in the kernel");
}
