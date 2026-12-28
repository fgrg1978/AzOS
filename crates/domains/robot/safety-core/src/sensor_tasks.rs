// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IMU, odometry, the slow sensors, and AHRS fusion. Created at `BootHook::Tasks`, with the priorities and placement below.
//! They publish into the streams and channels the effect loops and the safety layer read. They choose nothing.

use azos_records::kprintln;
use azos_percpu::place::Place;
use azos_sched::WaitReason;

/// Hard real-time band, with the control loops. L0 needs fresh samples.
pub const IMU_PRIORITY: u32 = azos_sched::HARD_RT_PRIORITY;
/// Shared by odometry and the AHRS fusion.
pub const SENSING_PRIORITY: u32 = 14;

/// CPU for the IMU reader and the AHRS fusion (Kconfig `TASK_SENSING_PLACE`).
const SENSING: Place = Place::of_kconfig(azos_limits::TASK_SENSING_PLACE);

pub fn create(_: azos_ext_api::EnableLine) {
    let hart = azos_percpu::place::pin_avoiding(SENSING, azos_sync::qsbr::rt_cpus());
    let imu = azos_sched::task_create_affinity("imu", imu_task, 0, IMU_PRIORITY, hart);
    azos_sched::rt::exempt_from_band_cap(imu);
    azos_sched::task_create("odom", odom_task, 0, SENSING_PRIORITY);
    azos_sched::task_create("sensor-slow", sensor_slow_task, 0, azos_sched::DEFAULT_PRIORITY);
    kprintln!("[SCHED] Sensor tasks: imu(RT,{}Hz) odom({}Hz) sensor-slow({}Hz) [hart {}]",
        azos_limits::SENSOR_IMU_HZ, azos_limits::SENSOR_ODOM_HZ, azos_limits::SENSOR_SLOW_HZ, hart);
    azos_sched::task_create_affinity("sensor-ahrs", sensor_ahrs_task, 0, SENSING_PRIORITY, hart);
    kprintln!("[SCHED] Created sensor-ahrs task (IMU+baro+GPS→AHRS→channels) [hart {}]", hart);
}

/// `IMU_SAMPLE_QUEUED`: each tick collects a finished burst and queues the next. The bus puts it on the wire. A failed or unfinished read publishes nothing, so the sample ages and L0 sees the gap.
/// `IMU_SAMPLE_POLLED`: this task reads on the spot.
fn imu_task(_: usize) {
    kprintln!("[IMU-TASK] Started ({} Hz, RT priority, {})", azos_limits::SENSOR_IMU_HZ,
              if azos_limits::IMU_SAMPLE_QUEUED { "queued reads" } else { "polled reads" });
    let imu_interval: u64 = azos_time::freq() / azos_limits::SENSOR_IMU_HZ as u64;
    let mut pending: Option<u32> = None;
    let mut tx = ImuStreams::take();
    loop {
        azos_sched::rt::stop_turn();
        if azos_limits::IMU_SAMPLE_QUEUED {
            imu_queued_tick(&mut pending, &mut tx);
        } else if let Some((d, acq)) = azos_imu::imu_read_scaled_stamped() {
            // Driver stamp at the read. The sample ages from acquisition, not from this publish.
            tx.publish(&d, acq);
        }
        let dl = azos_time::now() + imu_interval;
        azos_sched::task_block(WaitReason::Timer(dl));
    }
}

struct ImuStreams {
    imu: azos_drv_base::sensors::Producer<'static>,
    temp: azos_drv_base::sensors::Producer<'static>,
}

impl ImuStreams {
    fn take() -> Self {
        use azos_robot_sensors as board;
        Self {
            imu: board::IMU_SENSOR.producer().expect("IMU stream: second producer"),
            temp: board::IMU_TEMP_SENSOR.producer().expect("IMU temperature stream: second producer"),
        }
    }

    fn publish(&mut self, d: &azos_imu::ImuData, acq: u64) {
        use azos_robot_sensors as board;
        let ns = azos_time::vdso_ns(acq);
        let [ax, ay, az] = d.accel_mg.map(i64::from);
        let [gx, gy, gz] = d.gyro_mdps.map(i64::from);
        self.imu.publish(board::IMU_SENSOR.pack(&[ax, ay, az, gx, gy, gz], 0, ns));
        self.temp.publish(board::IMU_TEMP_SENSOR.pack(&[d.temp_cdeg as i64], 0, ns));
    }
}

/// Collect the read in flight if it has finished, then queue the next. If submit already finished it (QEMU), collect immediately. Never waits.
fn imu_queued_tick(pending: &mut Option<u32>, tx: &mut ImuStreams) {
    let mut collect = |t: u32, pending: &mut Option<u32>| {
        if let Some(r) = azos_imu::imu_take(t) {
            *pending = None;
            if let Some((d, acq)) = r {
                tx.publish(&d, acq);
            }
        }
    };
    if let Some(t) = *pending {
        collect(t, pending);
    }
    if pending.is_none() {
        *pending = azos_imu::imu_submit(azos_time::now());
        if let Some(t) = *pending {
            collect(t, pending);
        }
    }
}

fn odom_task(_: usize) {
    use azos_robot_sensors as board;
    kprintln!("[ODOM-TASK] Started ({} Hz)", azos_limits::SENSOR_ODOM_HZ);
    let odom_interval: u64 = azos_time::freq() / azos_limits::SENSOR_ODOM_HZ as u64;
    let mut odom_tx = board::ODOM_SENSOR.producer().expect("odometry stream: second producer");
    let mut enc_tx = board::ENCODER_SENSOR.producer().expect("encoder stream: second producer");
    loop {
        if let Some(((el, er), acq)) = azos_abi::sensor_sample::wheel_reading(azos_robot::encoder_read_stamped()) {
            azos_robot::odom_update_at(el, er, acq);
            let (d, h) = azos_robot::odom_get();
            let ns = azos_time::vdso_ns(acq);
            odom_tx.publish(board::odom_sample(d, h, ns));
            enc_tx.publish(board::encoder_sample(el, er, ns));
        }
        let dl = azos_time::now() + odom_interval;
        azos_sched::task_block(WaitReason::Timer(dl));
    }
}

fn sensor_slow_task(_: usize) {
    use azos_robot_sensors as board;
    use azos_time::{now, vdso_ns};
    kprintln!("[SENSOR-SLOW] Started ({} Hz)", azos_limits::SENSOR_SLOW_HZ);
    let slow_interval: u64 = azos_time::freq() / azos_limits::SENSOR_SLOW_HZ as u64;
    let mut range_tx = board::RANGE_SENSOR.producer().expect("rangefinder stream: second producer");
    let mut battery_tx = board::BATTERY_SENSOR.producer().expect("battery stream: second producer");
    let mut flags_tx = board::FLAGS_SENSOR.producer().expect("digital-line stream: second producer");
    let line = |pin: u8| azos_drv_gpio::gpio::gpio_read(pin as u32) == 1;
    loop {
        let front = azos_drv_sensor::rangefinder::us_read_mm(0);
        let right = azos_drv_sensor::rangefinder::us_read_mm(1);
        if let Some(s) = board::range_sample(front, right, vdso_ns(now())) {
            range_tx.publish(s);
        }
        // No converter, or one that did not answer: nothing is published, and the bus reads 0, "no reading" (immediately if there never was one, or once the last sample goes stale).
        // A made-up voltage under the safety thresholds looked like a flat pack and held the e-stop on every tick from boot. QEMU has no ADS1115.
        let mv = if azos_drv_sensor::ads1115::ads1115_is_initialized() {
            azos_drv_sensor::ads1115::ads1115_read_battery_mv(0, 2)
        } else {
            None
        };
        if let Some(s) = board::battery_sample(mv, vdso_ns(now())) {
            battery_tx.publish(s);
        }
        let (pir, sound, ir) = (
            line(azos_limits::SENSOR_PIR_GPIO as u8),
            line(azos_limits::SENSOR_SOUND_GPIO as u8),
            line(azos_limits::SENSOR_IR_GPIO as u8),
        );
        flags_tx.publish(board::flags_sample(pir, sound, ir, vdso_ns(now())));
        let dl = azos_time::now() + slow_interval;
        azos_sched::task_block(WaitReason::Timer(dl));
    }
}

fn sensor_ahrs_task(_: usize) {
    use azos_ahrs::{AhrsState, CH_IMU, CH_BARO, CH_ATTITUDE};
    use azos_gps::CH_GPS;
    use azos_nav::{CH_PROXIMITY, ProximityData};

    kprintln!("[AHRS] sensor fusion task (AHRS + GPS yaw + proximity)");

    // Each channel's one publisher. Created once, and this task is not restarted at its entry, so the handles live in locals.
    let mut imu_tx = CH_IMU.publisher().expect("CH_IMU: second publisher");
    let mut baro_tx = CH_BARO.publisher().expect("CH_BARO: second publisher");
    let mut att_tx = CH_ATTITUDE.publisher().expect("CH_ATTITUDE: second publisher");
    let mut gps_tx = CH_GPS.publisher().expect("CH_GPS: second publisher");
    let mut prox_tx = CH_PROXIMITY.publisher().expect("CH_PROXIMITY: second publisher");

    let mut gps_stream = azos_robot_sensors::GPS_SENSOR.producer().expect("GPS stream: second producer");

    let ahrs_interval: u64 = azos_time::freq() / azos_limits::SENSOR_IMU_HZ as u64;
    let gps_every = (azos_limits::SENSOR_IMU_HZ / azos_limits::SENSOR_SLOW_HZ).max(1) as u32;

    let mut ahrs = AhrsState::new();

    if let Some(baro) = azos_baro::baro_read() {
        ahrs.set_ref_pressure(baro.pressure_pa);
        kprintln!("[AHRS] Reference pressure: {} Pa", baro.pressure_pa);
    }

    // When the fusion last took a sample. It stays there while the IMU is silent, so the first sample back covers the gap.
    let mut last_time = azos_time::now();
    let mut gps_counter: u32 = 0;
    let mut prox_counter: u32 = 0;

    loop {
        let now = azos_time::now();

        let dt_ticks = now.wrapping_sub(last_time);
        let dt_us = (dt_ticks * 1_000_000 / azos_time::freq()) as u32;

        // First iteration, a gap too long to bridge with one sample's rate, or the timer wrapped.
        if dt_us == 0 || dt_us > 1_000_000 {
            last_time = now;
            let dl = azos_time::now() + ahrs_interval;
            azos_sched::task_block(WaitReason::Timer(dl));
            continue;
        }

        // Acquisition stamp from the driver, so `Channel::age` is the sample's age. Attitude is as old as the IMU sample it integrates.
        if let Some((imu, imu_acq)) = azos_imu::imu_read_scaled_stamped() {
            imu_tx.publish(imu, imu_acq);

            // A failed read feeds the fusion no pressure. Altitude holds and `CH_BARO` ages. No invented 101 325 Pa.
            let baro_pa = azos_baro::baro_read_stamped().map(|(baro, baro_acq)| {
                baro_tx.publish(baro, baro_acq);
                baro.pressure_pa
            });

            let att = ahrs.update(&imu, baro_pa, dt_us);
            last_time = now;
            att_tx.publish(att, imu_acq);
        }

        // Course-over-ground takes yaw drift out of AHRS while the vehicle is moving.
        gps_counter += 1;
        if gps_counter >= gps_every {
            gps_counter = 0;
            if let Some(fix) = azos_gps::gps_read_stamped() {
                let pos = fix.pos;
                ahrs.update_gps(&pos);
                gps_tx.publish(pos, fix.acq);
                // Aged from the receiver's sentence (the fix's acquisition stamp). A silent receiver's last fix goes stale in the geofence, instead of being stamped again on every poll.
                use azos_robot_sensors::GPS_SENSOR;
                let flags = if fix.synthetic { azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC } else { 0 };
                gps_stream.publish(GPS_SENSOR.pack(
                    &[pos.lat_deg7 as i64, pos.lon_deg7 as i64, pos.alt_mm as i64, pos.fix as i64, pos.sats as i64],
                    flags,
                    azos_time::vdso_ns(fix.acq),
                ));
            }
        }

        // About 20 Hz: every fifth tick.
        prox_counter += 1;
        if prox_counter >= 5 {
            prox_counter = 0;
            use azos_drv_sensor::rangefinder;
            let us_n = rangefinder::us_count();
            let tof_n = rangefinder::tof_count();
            let mut prox = ProximityData::new();
            // Ultrasonic: front 0, right 1, rear 2, left 3.
            for i in 0..us_n.min(4) {
                if let Some(d) = rangefinder::us_read_mm(i) {
                    prox.distances_mm[i as usize] = d as u16;
                }
            }
            // Time-of-flight: down is slot 4 (index 0), forward is slot 5 (index 1).
            for i in 0..tof_n.min(2) {
                if let Some(d) = rangefinder::tof_read_mm(i) {
                    prox.distances_mm[4 + i as usize] = d;
                }
            }
            prox.count = us_n.min(4) + tof_n.min(2);
            prox_tx.publish(prox, now);
        }

        let dl = azos_time::now() + ahrs_interval;
        azos_sched::task_block(WaitReason::Timer(dl));
    }
}

