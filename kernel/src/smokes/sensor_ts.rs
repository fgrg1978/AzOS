// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `[SENSORTS] STALE` is readings still arriving while the bus calls the newest sample too old.
//! `sensor-ts-freeze` (every reading keeps the first stamp) must produce that. A bus stamped at delivery could not produce it while the IMU task runs: the canary row's marker.
//! L0's verdict is printed only. Once the behaviour loop has latched an e-stop, `safety_check` answers `RemoteEstop` first, so the rows do not judge it.

use crate::*;

const READS: u32 = 20;

/// `ANSWERED` stays `u32::MAX` until the reads ran.
static ANSWERED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
static STAMPS_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static FRESH: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn sleep_ms(ms: u64) {
    let dl = azos_time::now() + azos_time::TIMER_FREQ * ms / 1000;
    azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
}

pub(crate) fn sensor_ts_smoke_task(_: usize) {
    use azos_behavior::sensor_bus::SENSOR_BUS;
    use azos_behavior::types::SensorState;
    use azos_robot_sensors::IMU_SENSOR;
    use core::sync::atomic::Ordering as O;

    let give_up = azos_time::now() + azos_time::TIMER_FREQ * 10;
    while IMU_SENSOR.published() == 0 {
        if azos_time::now() >= give_up {
            kprintln!("[SENSORTS] FAILED: no IMU sample reached the sensor bus in 10 s");
            return;
        }
        sleep_ms(10);
    }
    // Longer than the bus bound (200 ms) and L0's grace on an invalid IMU (1 s), so a frozen stamp is old and L0 has had time to act.
    sleep_ms(2000);

    let (mut answered, mut inside, mut monotonic) = (0u32, true, true);
    let mut last = 0u64;
    for _ in 0..READS {
        let before = azos_time::now();
        let got = azos_imu::imu_read_scaled_stamped();
        let after = azos_time::now();
        if let Some((_, acq)) = got {
            answered += 1;
            inside &= acq >= before && acq <= after;
            monotonic &= acq >= last;
            last = acq;
        }
        sleep_ms(10);
    }

    let now = azos_time::vdso_ns(azos_time::now());
    let mut s = SensorState::new();
    SENSOR_BUS.snapshot_at(&mut s, now);
    let age = now.saturating_sub(IMU_SENSOR.latest().map_or(0, |i| i.acq_ns));
    let bound = SENSOR_BUS.imu_max_age_ns();
    let mut verdict = azos_behavior::safety::safety_check(&s);
    // A stale sample gets L0's grace (1 s) and up to half a second more, on fresh snapshots, as the behaviour loop does.
    if !s.imu_valid {
        let until = azos_time::now() + azos_time::TIMER_FREQ * 3 / 2;
        while verdict.violation == azos_behavior::safety::SafetyViolation::None
            && azos_time::now() < until
        {
            sleep_ms(100);
            let mut s2 = SensorState::new();
            SENSOR_BUS.snapshot(&mut s2);
            verdict = azos_behavior::safety::safety_check(&s2);
        }
    }

    ANSWERED.store(answered, O::SeqCst);
    STAMPS_OK.store(inside && monotonic, O::SeqCst);
    FRESH.store(s.imu_valid, O::SeqCst);
    if answered != READS {
        kprintln!("[SENSORTS] FAILED: the IMU answered {}/{} reads", answered, READS);
        return;
    }
    if !s.imu_valid {
        kprintln!("[SENSORTS] STALE: IMU readings still arriving ({}/{} answered) but the bus sample was acquired {} us ago >= {} us: imu_valid=false; L0 verdict {:?}",
                  answered, READS, age / 1000, bound / 1000, verdict.violation);
    }
    if !(inside && monotonic) {
        // After STALE, a line the canary row does not read as a failure: a frozen stamp sits outside every later read.
        if !s.imu_valid {
            kprintln!("[SENSORTS] reads: IMU stamps inside their read={} monotonic={} (last stamp {} ticks)",
                      inside, monotonic, last);
        } else {
            kprintln!("[SENSORTS] FAILED: IMU stamps inside their read={} monotonic={} (last stamp {} ticks)",
                      inside, monotonic, last);
        }
        return;
    }
    if s.imu_valid {
        kprintln!("[SENSORTS] PASS: {} IMU reads stamped inside their read, monotonic; bus IMU sample acquired {} us ago < {} us: fresh (L0 verdict {:?})",
                  READS, age / 1000, bound / 1000, verdict.violation);
    }
}

// Canary `sensor-ts-freeze` (the driver keeps its first stamp): the bus sample reads stale while readings still arrive, `not ok`.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn sensors_imu_stamped_at_acquisition() {
        use core::sync::atomic::Ordering as O;
        crate::ktest::probe("sensor-ts-smoke", sensor_ts_smoke_task, 0, azos_sched::DEFAULT_PRIORITY, -1)?;
        let answered = ANSWERED.load(O::SeqCst);
        if answered == u32::MAX {
            Err("no IMU sample reached the sensor bus in 10 s")
        } else if answered != READS {
            Err("the IMU did not answer every read")
        } else if !FRESH.load(O::SeqCst) {
            Err("STALE: readings still arrive but the bus sample is older than IMU_MAX_AGE")
        } else if !STAMPS_OK.load(O::SeqCst) {
            Err("an IMU stamp is outside its read, or not monotonic")
        } else {
            Ok(())
        }
    }
}
