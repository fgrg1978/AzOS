// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(test)]
#[path = "../../../../crates/domains/robot/nav/src/bearing.rs"]
mod bearing;

#[cfg(test)]
mod trig_tests {
    use azos_flight_math::trig::{atan2_cdeg, cos1000, isqrt, lean_capped, sin1000};
    use super::bearing::bearing_cdeg;

    #[test]
    fn cardinal_sines() {
        assert_eq!(sin1000(0), 0);
        assert_eq!(sin1000(9_000), 1000); // sin 90°
        assert_eq!(sin1000(18_000), 0); // sin 180°
        assert_eq!(sin1000(27_000), -1000); // sin 270°
    }

    #[test]
    fn cardinal_cosines() {
        assert_eq!(cos1000(0), 1000); // cos 0°
        assert_eq!(cos1000(9_000), 0); // cos 90°
        assert_eq!(cos1000(18_000), -1000); // cos 180°
    }

    #[test]
    fn negative_and_wrapped_angles_match() {
        assert_eq!(sin1000(-9_000), sin1000(27_000));
        assert_eq!(sin1000(45_000), sin1000(9_000));
    }

    #[test]
    fn sin_45_is_about_707() {
        let s = sin1000(4_500);
        assert!((700..=715).contains(&s), "sin45 ≈ 0.707, got {}", s);
    }

    /// Against real angles, all the way round, at the size an accelerometer gives.
    #[test]
    fn arctangent_reads_real_angles() {
        for tenths in -1_799..=1_800 {
            let deg = tenths as f64 / 10.0;
            let (y, x) = ((deg.to_radians().sin() * 16_384.0).round() as i32, (deg.to_radians().cos() * 16_384.0).round() as i32);
            let off = atan2_cdeg(y, x) as f64 - deg * 100.0;
            assert!(off.abs() <= 35.0, "{deg} degrees reads {}", atan2_cdeg(y, x));
        }
        assert_eq!([atan2_cdeg(0, 0), atan2_cdeg(0, -1), atan2_cdeg(1, 0), atan2_cdeg(-1, 0)], [0, 18_000, 9_000, -9_000]);
        assert!((atan2_cdeg(i32::MIN, i32::MAX) + 4_500).abs() <= 35, "the largest vector");
    }

    #[test]
    fn bearings_match_real_angles() {
        // Every tenth of a degree includes all eight octants and their boundaries.
        for tenths in 0..3_600 {
            let rad = (tenths as f64 / 10.0).to_radians();
            let east = (rad.sin() * 16_384.0).round() as i32;
            let north = (rad.cos() * 16_384.0).round() as i32;
            let got = bearing_cdeg(east, north);
            assert!((0..36_000).contains(&got), "bearing {got} outside compass range");
            let error = (got - tenths * 10 + 18_000).rem_euclid(36_000) - 18_000;
            assert!(error.abs() <= 35, "bearing {} cdeg reads {got}", tenths * 10);
        }
        assert_eq!(bearing_cdeg(0, 0), 0);
        assert_eq!(bearing_cdeg(0, 1), 0);
        assert_eq!(bearing_cdeg(1, 0), 9_000);
        assert_eq!(bearing_cdeg(0, -1), 18_000);
        assert_eq!(bearing_cdeg(-1, 0), 27_000);
    }

    #[test]
    fn square_root_rounds_down() {
        for n in (0..2_000u64).chain([u64::MAX, u64::MAX - 1, 1 << 62]) {
            let r = isqrt(n) as u128;
            assert!(r * r <= n as u128 && (r + 1) * (r + 1) > n as u128, "isqrt({n}) = {r}");
        }
    }

    /// The true lean of a capped pair stays within the cap, in the direction asked, for any pair, the companion's nonsense included.
    #[test]
    fn capped_lean_is_whole() {
        const FULL: i32 = 3_000;
        assert_eq!(lean_capped(1_000, -500, FULL), [1_000, -500], "a small lean is left alone");
        for (roll, pitch) in [(3_000, 3_000), (-3_000, 3_000), (3_000, 100), (9_000, -18_000), (i32::MAX, i32::MIN), (i32::MIN, i32::MIN), (0, 4_000)] {
            let [r, p] = lean_capped(roll, pitch, FULL);
            let rad = |c: i32| (c as f64 / 100.0).to_radians();
            let lean = (rad(r).cos() * rad(p).cos()).acos().to_degrees();
            assert!((29.0..=30.01).contains(&lean), "({roll}, {pitch}) leans {lean:.2} degrees");
            assert!(r.signum() == roll.signum() && p.signum() == pitch.signum());
        }
    }
}

#[cfg(test)]
mod wind_tests {
    use azos_flight_math::trig::{sin1000, TRIG_SCALE};
    use azos_flight_math::wind::{
        body_horizontal_to_ned, commanded_accel_ned, ned_horizontal_to_body, WindEstimator,
        GRAVITY_MMSS, TILT_BIAS_MAX_CDEG, WIND_ACC_MAX_MMSS,
    };

    fn settle(est: &mut WindEstimator, meas_n: i32, meas_e: i32) {
        // ~10 τ at 100 Hz ensures convergence.
        for _ in 0..2_000 {
            est.update(meas_n, meas_e, 0, 0, 10);
        }
    }

    #[test]
    fn zero_residual_gives_zero_wind() {
        let mut est = WindEstimator::new();
        for _ in 0..100 {
            est.update(0, 0, 0, 0, 10);
        }
        assert_eq!(est.wind_accel_ne(), (0, 0));
    }

    #[test]
    fn converges_to_constant_residual() {
        let mut est = WindEstimator::new();
        settle(&mut est, 1_000, 0);
        let (n, e) = est.wind_accel_ne();
        assert!((980..=1_000).contains(&n), "north wind ≈ 1000, got {}", n);
        assert!(e.abs() <= 2, "east wind ≈ 0, got {}", e);
    }

    #[test]
    fn estimate_is_clamped() {
        let mut est = WindEstimator::new();
        // Absurd residual (10 g) must clamp, not be attributed wholesale to wind.
        settle(&mut est, 10 * GRAVITY_MMSS, 0);
        let (n, _) = est.wind_accel_ne();
        assert_eq!(n, WIND_ACC_MAX_MMSS);
    }

    #[test]
    fn commanded_accel_forward_at_zero_yaw_is_north() {
        let (n, e) = commanded_accel_ned(0, 1_000, 0); // pitch 10°
        let expected = GRAVITY_MMSS * sin1000(1_000) / TRIG_SCALE;
        assert_eq!(n, expected);
        assert_eq!(e, 0);
    }

    #[test]
    fn commanded_accel_right_at_90_yaw_is_south() {
        let (n, e) = commanded_accel_ned(1_000, 0, 9_000);
        let mag = GRAVITY_MMSS * sin1000(1_000) / TRIG_SCALE;
        assert!(e.abs() <= 1, "east ≈ 0, got {}", e);
        assert_eq!(n, -mag); // body-right at heading east points world-south
    }

    #[test]
    fn body_ned_roundtrip() {
        for &yaw in &[0, 4_500, 9_000, 13_500, 18_000, 27_000] {
            let (n, e) = body_horizontal_to_ned(800, -300, yaw);
            let (fwd, right) = ned_horizontal_to_body(n, e, yaw);
            assert!((fwd - 800).abs() <= 4, "fwd roundtrip yaw={} got {}", yaw, fwd);
            assert!((right + 300).abs() <= 4, "right roundtrip yaw={} got {}", yaw, right);
        }
    }

    #[test]
    fn tilt_bias_opposes_wind() {
        let mut est = WindEstimator::new();
        // North wind at zero heading: pitch backward (negative) to accelerate south against it.
        settle(&mut est, 1_000, 0);
        let (roll, pitch) = est.tilt_bias_cdeg(0);
        assert!(pitch < 0, "expected negative (south) pitch bias, got {}", pitch);
        assert!(roll.abs() <= 2, "expected ~0 roll bias, got {}", roll);
    }

    #[test]
    fn tilt_bias_is_clamped() {
        let mut est = WindEstimator::new();
        settle(&mut est, WIND_ACC_MAX_MMSS, 0);
        let (_, pitch) = est.tilt_bias_cdeg(0);
        assert!(pitch.abs() <= TILT_BIAS_MAX_CDEG);
    }
}

#[cfg(test)]
mod position_tests {
    use azos_flight_math::position::{PositionController, POS_TILT_MAX_CDEG};
    use azos_flight_math::wind::commanded_accel_ned;

    /// Point mass on the same `a = g·sin(tilt)` the controller inverts. `wind_acc_ne` is a constant disturbance (mm/s²).
    /// Returns the final `(north, east)` position (mm).
    fn simulate(
        ctrl: &mut PositionController,
        target: (i32, i32),
        wind_acc_ne: (i32, i32),
        wind_ff_cdeg: (i32, i32),
        yaw_cdeg: i32,
        steps: usize,
        dt_ms: u32,
    ) -> (i32, i32) {
        let mut pos = (0i32, 0i32);
        let mut vel = (0i32, 0i32);
        for _ in 0..steps {
            let (roll, pitch) = ctrl.update(target, pos, vel, yaw_cdeg, wind_ff_cdeg, dt_ms);
            let (an, ae) = commanded_accel_ned(roll, pitch, yaw_cdeg);
            let an = an + wind_acc_ne.0;
            let ae = ae + wind_acc_ne.1;
            vel.0 += an * dt_ms as i32 / 1_000;
            vel.1 += ae * dt_ms as i32 / 1_000;
            pos.0 += vel.0 * dt_ms as i32 / 1_000;
            pos.1 += vel.1 * dt_ms as i32 / 1_000;
        }
        pos
    }

    const DT_MS: u32 = 20; // 50 Hz
    const STEPS_10S: usize = 500;

    #[test]
    fn converges_to_north_setpoint_no_wind() {
        let mut ctrl = PositionController::new();
        let (n, e) = simulate(&mut ctrl, (5_000, 0), (0, 0), (0, 0), 0, STEPS_10S, DT_MS);
        assert!((n - 5_000).abs() <= 150, "north should reach 5000±150mm, got {}", n);
        assert!(e.abs() <= 150, "east should stay ~0, got {}", e);
    }

    #[test]
    fn converges_to_diagonal_setpoint() {
        let mut ctrl = PositionController::new();
        let (n, e) = simulate(&mut ctrl, (3_000, -2_000), (0, 0), (0, 0), 0, STEPS_10S, DT_MS);
        assert!((n - 3_000).abs() <= 150, "north 3000±150, got {}", n);
        assert!((e + 2_000).abs() <= 150, "east -2000±150, got {}", e);
    }

    #[test]
    fn integral_rejects_constant_wind() {
        let mut ctrl = PositionController::new();
        // East wind and no feed-forward. The velocity I term is slower than a step, so this runs longer.
        const STEPS_30S: usize = 1_500;
        let (n, e) = simulate(&mut ctrl, (0, 0), (0, 1_500), (0, 0), 0, STEPS_30S, DT_MS);
        assert!(n.abs() <= 200, "north ~0 under wind, got {}", n);
        assert!(e.abs() <= 200, "east should converge to ~0 despite wind, got {}", e);
    }

    #[test]
    fn wind_feedforward_speeds_disturbance_rejection() {
        // East wind at heading north. The cancelling tilt is a negative roll (right is +east, lean left). accel_to_tilt(-1500) ≈ -876 cdeg.
        let wind = (0, 1_500);
        const CORRECT_FF_ROLL: i32 = -876;

        let mut no_ff = PositionController::new();
        let (_, e_no_ff) = simulate(&mut no_ff, (0, 0), wind, (0, 0), 0, STEPS_10S, DT_MS);

        let mut good = PositionController::new();
        let (_, e_good) = simulate(&mut good, (0, 0), wind, (CORRECT_FF_ROLL, 0), 0, STEPS_10S, DT_MS);

        // A wrong-signed feed-forward must worsen the drift. A sign error pushes the wrong way.
        let mut bad = PositionController::new();
        let (_, e_bad) = simulate(&mut bad, (0, 0), wind, (-CORRECT_FF_ROLL, 0), 0, STEPS_10S, DT_MS);

        assert!(
            e_good.abs() * 2 < e_no_ff.abs(),
            "correct FF should at least halve drift: good={} no_ff={}",
            e_good,
            e_no_ff
        );
        assert!(
            e_bad.abs() > e_no_ff.abs(),
            "wrong-signed FF must worsen drift: bad={} no_ff={}",
            e_bad,
            e_no_ff
        );
    }

    #[test]
    fn holds_origin_when_already_there() {
        let mut ctrl = PositionController::new();
        let (n, e) = simulate(&mut ctrl, (0, 0), (0, 0), (0, 0), 0, 100, DT_MS);
        assert!(n.abs() <= 10 && e.abs() <= 10, "should stay put, got ({},{})", n, e);
    }

    #[test]
    fn converges_under_nonzero_heading() {
        let mut ctrl = PositionController::new();
        let (n, e) = simulate(&mut ctrl, (5_000, 0), (0, 0), (0, 0), 9_000, STEPS_10S, DT_MS);
        assert!((n - 5_000).abs() <= 200, "north 5000±200 at yaw90, got {}", n);
        assert!(e.abs() <= 200, "east ~0 at yaw90, got {}", e);
    }

    #[test]
    fn tilt_output_is_clamped() {
        let mut ctrl = PositionController::new();
        let (roll, pitch) = ctrl.update((1_000_000, 0), (0, 0), (0, 0), 0, (0, 0), DT_MS);
        assert!(roll.abs() <= POS_TILT_MAX_CDEG, "roll clamp, got {}", roll);
        assert!(pitch.abs() <= POS_TILT_MAX_CDEG, "pitch clamp, got {}", pitch);
    }
}

#[cfg(test)]
mod scan_tests {
    use azos_flight_math::scan::{cap_scan, SLAM_MAX_BEAMS};

    /// `SLAM_MAX_BEAMS` is nav's SCAN_MAX_POINTS resolution, so a change to that constant has to be updated here on purpose.
    #[test]
    fn cap_matches_nav_scan_resolution() {
        assert_eq!(SLAM_MAX_BEAMS, 360);
    }

    #[test]
    fn excess_beams_are_capped() {
        let ranges = vec![100u16; SLAM_MAX_BEAMS + 500];
        let angles = vec![0i32; SLAM_MAX_BEAMS + 500];
        let (r, a) = cap_scan(&ranges, &angles);
        assert_eq!(r.len(), SLAM_MAX_BEAMS);
        assert_eq!(a.len(), SLAM_MAX_BEAMS);
    }

    #[test]
    fn under_cap_scan_is_unchanged() {
        let ranges = vec![100u16; 10];
        let angles = vec![0i32; 10];
        let (r, a) = cap_scan(&ranges, &angles);
        assert_eq!(r.len(), 10);
        assert_eq!(a.len(), 10);
    }

    #[test]
    fn exact_cap_is_not_reduced() {
        let ranges = vec![100u16; SLAM_MAX_BEAMS];
        let angles = vec![0i32; SLAM_MAX_BEAMS];
        let (r, a) = cap_scan(&ranges, &angles);
        assert_eq!(r.len(), SLAM_MAX_BEAMS);
        assert_eq!(a.len(), SLAM_MAX_BEAMS);
    }

    /// The shorter slice governs, as in `slam_update_scan`'s `ranges.len().min(angles_cdeg.len())`.
    #[test]
    fn shorter_slice_wins_under_the_cap() {
        let ranges = vec![100u16; 20];
        let angles = vec![0i32; 10];
        let (r, a) = cap_scan(&ranges, &angles);
        assert_eq!(r.len(), 10);
        assert_eq!(a.len(), 10);

        let ranges = vec![100u16; 10];
        let angles = vec![0i32; 20];
        let (r, a) = cap_scan(&ranges, &angles);
        assert_eq!(r.len(), 10);
        assert_eq!(a.len(), 10);
    }

    #[test]
    fn cap_wins_even_when_shorter_slice_also_exceeds_it() {
        let ranges = vec![100u16; SLAM_MAX_BEAMS + 200];
        let angles = vec![0i32; SLAM_MAX_BEAMS + 500];
        let (r, a) = cap_scan(&ranges, &angles);
        assert_eq!(r.len(), SLAM_MAX_BEAMS);
        assert_eq!(a.len(), SLAM_MAX_BEAMS);
    }
}

/// Included by path. The flight crate needs the kernel's drivers.
#[path = "../../../../crates/domains/robot/flight/src/mixer.rs"]
pub mod mixer;
#[path = "../../../../crates/domains/robot/flight/src/pid.rs"]
pub mod pid;
#[path = "../../../../crates/domains/robot/flight/src/steer.rs"]
pub mod steer;
#[cfg(test)]
mod airframe_tests;

/// Included by path. The AHRS crate needs the kernel's drivers.
#[cfg(test)]
#[path = "../../../../crates/lib/control/ahrs/src/baro_alt.rs"]
mod baro_alt;

#[cfg(test)]
#[path = "../../../../crates/lib/control/ahrs/src/tilt.rs"]
mod tilt;

#[cfg(test)]
#[path = "../../../../crates/lib/control/ahrs/src/heading.rs"]
mod heading;

#[cfg(test)]
mod heading_tests {
    use super::heading::step;

    /// A turn to the right at 90 degrees per second for `seconds`, sampled at 100 Hz: the IMU reads it negative.
    fn turn_right(mut heading: i32, seconds: i32, gps: bool) -> i32 {
        for n in 1..=seconds * 100 {
            let course = gps.then_some((n * 90) % 36_000);
            heading = step(heading, -90_000, 10_000, course, 950);
        }
        heading
    }

    /// The heading grows clockwise with the gyro alone, and through north.
    ///
    /// Mutant `heading-turns-back`.
    #[test]
    fn right_turn_grows_the_heading() {
        assert_eq!(turn_right(0, 1, false), 9_000);
        assert_eq!(turn_right(31_500, 1, false), 4_500);
        assert_eq!(step(100, 90_000, 100_000, None, 950), 35_200, "a turn to the left");
    }

    /// The gyro and the course agree in a turn: the filter does not trail the one by fighting the other.
    #[test]
    fn course_and_gyro_agree() {
        for seconds in [1, 5] {
            let off = (turn_right(0, seconds, true) - seconds * 9_000 + 18_000).rem_euclid(36_000) - 18_000;
            assert!(off.abs() <= 20, "{off} centi-degrees off after {seconds} s");
        }
    }

    /// A wrong heading goes to the course by the shorter side.
    #[test]
    fn course_corrects_the_short_way() {
        assert_eq!(step(35_000, 0, 10_000, Some(1_000), 950), 35_100);
        assert_eq!(step(1_000, 0, 10_000, Some(35_000), 950), 900);
    }
}

#[cfg(test)]
mod tilt_tests {
    use super::tilt::{reads_gravity, step};

    const DT_US: u32 = 1_000;
    const GYRO_WEIGHT: u32 = 980;

    fn run(mut tilt: [i32; 2], samples: &[[i32; 3]], gyro: [i32; 3], steps: usize) -> [i32; 2] {
        for i in 0..steps {
            tilt = step(tilt, samples[i % samples.len()], gyro, DT_US, GYRO_WEIGHT);
        }
        tilt
    }

    /// Near idle in the air the vertical axis reads about 0.1 g, under zero with vibration: its angle says upside down.
    #[test]
    fn low_throttle_keeps_the_estimate() {
        let idle = [[30, 40, -20], [-20, 60, 80], [10, -50, 120], [0, 30, -60]];
        assert_eq!(run([500, -300], &idle, [0; 3], 2_000), [500, -300]);
    }

    /// In free fall the accelerometer reads zero; the gyro alone turns the estimate.
    #[test]
    fn free_fall_follows_the_gyro() {
        assert_eq!(run([0, 0], &[[0, 0, 0]], [20_000, -10_000, 0], 1_000), [2_000, -1_000]);
    }

    /// At 1 g a real 10 degree roll still pulls a wrong estimate to it.
    #[test]
    fn gravity_still_corrects_the_estimate() {
        let [roll, pitch] = run([0, 0], &[[0, 174, 985]], [0; 3], 3_000);
        assert!((900..=1_050).contains(&roll), "roll {roll}");
        assert!(pitch.abs() <= 50, "pitch {pitch}");
    }

    #[test]
    fn gravity_band_is_ten_percent() {
        for (accel, want) in [
            ([0, 0, 1_000], true), ([0, 0, 900], true), ([0, 0, -1_100], true), ([600, 0, 800], true),
            ([0, 0, 899], false), ([0, 0, 1_101], false), ([0, 0, 0], false), ([0, 577, 1_000], false),
            ([i32::MIN; 3], false), ([i32::MAX; 3], false),
        ] {
            assert_eq!(reads_gravity(accel), want, "{accel:?}");
        }
    }
}

#[cfg(test)]
mod baro_alt_tests {
    use super::baro_alt::BaroAltitude;

    /// Canary: a standard-atmosphere stand-in (101 325 Pa)
    /// for the failed read moves it.
    #[test]
    fn a_failed_read_holds_the_altitude() {
        let mut b = BaroAltitude::new();
        b.set_reference(95_000);
        let up = b.update(Some(94_000));
        assert_eq!(up, 8_300);
        assert_eq!(b.update(None), up);
        assert_eq!(b.update(None), up);
    }

    #[test]
    fn the_reference_is_a_real_reading() {
        let mut b = BaroAltitude::new();
        assert_eq!(b.update(None), 0);
        assert_eq!(b.update(Some(90_000)), 0);
        assert_eq!(b.update(Some(89_900)), 830);
    }
}
