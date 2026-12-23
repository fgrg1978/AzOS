// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::sensor_sample::instance;
use azos_drv_base::sensors::{self, value, Sensor};
use azos_robot_sensors as robot;
use std::panic::catch_unwind;
use std::sync::Mutex;

static ENCODER: Mutex<()> = Mutex::new(());

/// **Canary:** swap two entries of `register`'s table (the IMU's and the
/// odometry's): the sensor at `sensor.0` is the odometry and the first assertion fails. Drop one entry: its number reads nothing.
#[test]
fn the_robot_attaches_each_sensor_at_its_topology_number() {
    sensors::reserve_board_block().unwrap();
    robot::register();
    for (n, expect) in [
        (instance::IMU, &robot::IMU_SENSOR),
        (instance::ODOM, &robot::ODOM_SENSOR),
        (instance::ENCODER, &robot::ENCODER_SENSOR),
        (instance::RANGE, &robot::RANGE_SENSOR),
        (instance::BATTERY, &robot::BATTERY_SENSOR),
        (instance::GPS, &robot::GPS_SENSOR),
        (instance::LIDAR, &robot::LIDAR_SENSOR),
        (instance::FLAGS, &robot::FLAGS_SENSOR),
        (instance::CAMERA, &robot::CAMERA_SENSOR),
        (instance::IMU_TEMP, &robot::IMU_TEMP_SENSOR),
    ] {
        let got = sensors::get(n).unwrap_or_else(|| panic!("sensor {n} is attached"));
        assert!(core::ptr::eq(&*got as *const Sensor, expect as *const Sensor), "sensor {n}");
    }
    assert!(sensors::get(instance::POWER).is_none(), "the power monitor is the board's, not the robot's");
    assert!(sensors::get(instance::COUNT as u32).is_none(), "nothing past the reserved block");
    assert!(catch_unwind(robot::register).is_err(), "a second registration must not replace a producer");
}

/// **Canary:** answer `front.unwrap_or(0)` for a missing front reading: the
/// first assertion sees a sample.
#[test]
fn a_missing_range_is_no_sample_and_a_simulated_one_is_flagged() {
    use azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC as SYN;
    assert_eq!(robot::range_sample(None, Some(800), 5), None);
    let s = robot::range_sample(Some(1500), None, 5).unwrap();
    assert_eq!(s.flags, SYN as u32);
    assert_eq!(value(robot::RANGE_SENSOR.channels(), &s, 0), Some(1500));
    assert_eq!(value(robot::RANGE_SENSOR.channels(), &s, 1), Some(0), "no right reading is 0");
    assert_eq!(s.acq_ns, 5);
}

/// **Canary:** make `battery_sample` answer a fixed 3700 mV for `None`: the
/// first assertion sees a sample.
#[test]
fn an_unread_battery_is_no_sample_and_the_lines_pack_to_their_bits() {
    assert_eq!(robot::battery_sample(None, 1), None);
    let s = robot::battery_sample(Some(7400), 1).unwrap();
    assert_eq!(value(robot::BATTERY_SENSOR.channels(), &s, 0), Some(7400));
    for (p, so, ir, bits) in [(true, false, false, 1), (false, true, false, 2), (false, false, true, 4), (true, true, true, 7)] {
        let f = robot::flags_sample(p, so, ir, 1);
        assert_eq!(value(robot::FLAGS_SENSOR.channels(), &f, 0), Some(bits));
    }
}

/// **Canary:** stamp `encoder_read_stamped` with the time of the read (not the last tick): the second assertion sees the stamp move.
#[test]
fn encoder_stamp_stops_with_ticks() {
    use azos_abi::sensor_sample::sample_is_fresh_ns;
    use azos_robot::encoder::{encoder_read_stamped, encoder_reset, encoder_tick};
    let _g = ENCODER.lock().unwrap_or_else(|e| e.into_inner());
    encoder_reset();
    assert_eq!(encoder_read_stamped(), ((0, 0), 0), "never ticked: the stamp is unknown");
    encoder_tick(10, -4, 1_000);
    encoder_tick(10, -4, 2_000);
    let (counts, stamp) = encoder_read_stamped();
    assert_eq!((counts, stamp), ((20, -8), 2_000));
    assert_eq!(encoder_read_stamped().1, 2_000, "a read does not renew the stamp");
    assert!(sample_is_fresh_ns(stamp, 2_500, 1_000));
    assert!(!sample_is_fresh_ns(stamp, 3_000, 1_000), "the integrator stopped: the counts age out");
    encoder_reset();
    assert_eq!(encoder_read_stamped().1, 0, "a reset forgets the stamp");
}

/// **Canary:** pack the odometry or the encoder with flags 0: the dead-reckoned stream reads as a measured one.
#[test]
fn dead_reckoning_is_flagged_synthetic() {
    use azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC as SYN;
    let o = robot::odom_sample(1200, -450, 7);
    let e = robot::encoder_sample(30, -30, 7);
    assert_eq!(o.flags, SYN as u32);
    assert_eq!(e.flags, SYN as u32);
    assert_eq!(value(robot::ODOM_SENSOR.channels(), &o, 1), Some(-450));
    assert_eq!(value(robot::ENCODER_SENSOR.channels(), &e, 0), Some(30));
    assert_eq!((o.acq_ns, e.acq_ns), (7, 7));
}
