// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The obstacle reflex (`userspace/services/reflex/src/decide.rs`): which sensor replies it takes and what each pass tells the wheels.

use super::reflex_decide::*;

fn range(front: u16, right: u16) -> [u8; 4] {
    let (f, r) = (front.to_le_bytes(), right.to_le_bytes());
    [f[0], f[1], r[0], r[1]]
}

fn imu(a: [i32; 3]) -> [u8; 24] {
    let mut b = [0u8; 24];
    for (i, v) in a.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    b
}

fn at(front: u16) -> Sensors {
    let mut s = Sensors::new();
    assert!(s.take_range(&range(front, 1000), 4, true));
    s
}

/// One g seen by a body leaning `deg` towards `heading`, in mg.
fn leaning(deg: f64, heading: f64) -> Sensors {
    let (lean, to) = (deg.to_radians(), heading.to_radians());
    let mut s = Sensors::new();
    let a = [lean.sin() * to.cos(), lean.sin() * to.sin(), lean.cos()].map(|g| (g * 1000.0).round() as i32);
    assert!(s.take_imu(&imu(a), 12, true));
    s
}

#[test]
fn whole_fresh_range_taken() {
    let mut s = Sensors::new();
    assert!(s.take_range(&range(321, 654), 4, true));
    assert_eq!((s.range_front, s.range_right), (321, 654));
    assert!(s.take_range(&range(100, 5), 8, true), "a longer record carries the same two distances");
    assert_eq!((s.range_front, s.range_right), (100, 5));
}

#[test]
fn bad_range_keeps_last_reading() {
    let mut s = at(1000);
    assert!(!s.take_range(&range(100, 100), 3, true), "short record");
    assert!(!s.take_range(&range(100, 100), 0, true), "empty record");
    assert!(!s.take_range(&range(100, 100), 4, false), "stale record");
    assert!(!s.take_range(&[100, 0], 4, true), "a buffer shorter than the record it claims");
    assert_eq!(s.range_front, 1000);
}

#[test]
fn bad_imu_reply_refused() {
    let mut s = Sensors::new();
    let tipped = imu([1000, 0, 0]);
    assert!(!s.take_imu(&tipped, 11, true));
    assert!(!s.take_imu(&tipped, 12, false));
    assert!(!s.take_imu(&tipped[..8], 12, true));
    assert!(!s.is_tilted());
    assert!(s.take_imu(&tipped, 12, true));
    assert_eq!(s.accel_mg, [1000, 0, 0]);
    assert!(s.is_tilted());
}

/// The rangefinder says nothing this pass.
fn lost(s: &mut Sensors) {
    assert!(!s.take_range(&[0; 4], 0, false));
}

/// **Mutant** `reflex-blind-reverses`: the rangefinder dies at 100 mm and its last value backs the robot up for ever.
#[test]
fn dead_rangefinder_ends_manoeuvre() {
    let mut r = Reflex::new();
    let mut s = at(100);
    assert_eq!(r.step(&s), (Act::Backup, true));
    lost(&mut s);
    assert_eq!(r.step(&s), (Act::Blind, true), "the first refused reply under a manoeuvre");
    for _ in 0..1000 {
        lost(&mut s);
        assert_eq!(r.step(&s), (Act::Blind, false));
    }
    assert!(s.take_range(&range(100, 1000), 4, true));
    assert_eq!(r.step(&s), (Act::Backup, false), "it answers again: the same override goes on");
    assert!(s.take_range(&range(1500, 1000), 4, true));
    assert_eq!(r.step(&s), (Act::Release, false));
}

/// **Mutants** `reflex-blind-watches`, `reflex-imu-silence-unseen`.
#[test]
fn silent_stream_stops_watching_reflex() {
    type Lose = fn(&mut Sensors) -> bool;
    let lose: [Lose; 2] = [|s| s.take_range(&[0; 4], 0, false), |s| s.take_imu(&[0; 24], 24, false)];
    for lose in lose {
        let mut r = Reflex::new();
        let mut s = at(1500);
        for _ in 0..REFUSED_MAX {
            assert!(!lose(&mut s));
            assert_eq!(r.step(&s), (Act::Watch, false), "late, not gone");
        }
        assert!(!lose(&mut s));
        assert_eq!(r.step(&s), (Act::Blind, true));
        assert!(!lose(&mut s));
        assert_eq!(r.step(&s), (Act::Blind, false));
        assert!(s.take_range(&range(1500, 1000), 4, true) && s.take_imu(&imu([0, 0, 1000]), 12, true));
        assert_eq!(r.step(&s), (Act::Watch, false), "nothing was overridden, so nothing is released");
    }
}

#[test]
fn fresh_reply_restarts_allowance() {
    let mut r = Reflex::new();
    let mut s = at(1500);
    for _ in 0..10 {
        for _ in 0..REFUSED_MAX {
            lost(&mut s);
            assert_eq!(r.step(&s).0, Act::Watch);
        }
        assert!(s.take_range(&range(1500, 1000), 4, true));
    }
}

#[test]
fn starts_clear_and_upright() {
    let s = Sensors::new();
    assert!(!s.is_tilted() && !s.obstacle_front() && !s.obstacle_critical() && s.front_clear());
    assert_eq!(Reflex::new().step(&s), (Act::Watch, false));
}

/// **Mutants** `reflex-tilt-per-axis`, `reflex-flip-unseen`: a per-axis check misses a diagonal lean up to about 82 degrees and a flip past 135.
#[test]
fn lean_past_45_degrees_stops() {
    for heading in [0.0, 45.0, 90.0, 135.0, 200.0, 315.0] {
        for deg in [0.0, 10.0, 30.0, 43.0] {
            assert!(!leaning(deg, heading).is_tilted(), "{deg} degrees towards {heading}");
        }
        for deg in [45.5, 50.0, 60.0, 89.0, 120.0, 150.0, 180.0] {
            let s = leaning(deg, heading);
            assert!(s.is_tilted(), "{deg} degrees towards {heading}");
            assert_eq!(Reflex::new().step(&s), (Act::Stop, true));
        }
    }
}

/// **Mutant** `reflex-tilt-lateral-limit`: 25 degrees and 0.3 g of braking is 723 mg along the body, past a limit of 700, and no fall.
#[test]
fn braking_on_ramp_no_tilt() {
    for heading in [0.0f64, 45.0, 90.0, 180.0, 270.0] {
        let lean = 25f64.to_radians();
        let along = lean.sin() + 0.3;
        let (x, y) = (along * heading.to_radians().cos(), along * heading.to_radians().sin());
        let a = [x, y, lean.cos()].map(|g| (g * 1000.0).round() as i32);
        let mut s = Sensors::new();
        assert!(s.take_imu(&imu(a), 12, true));
        assert!(!s.is_tilted(), "{a:?}");
    }
}

#[test]
fn extreme_acceleration_no_overflow() {
    for (a, tilted) in [([i32::MIN; 3], true), ([i32::MIN, i32::MIN, i32::MAX], true), ([0, 0, i32::MAX], false), ([0, 0, 0], true)] {
        let mut s = Sensors::new();
        assert!(s.take_imu(&imu(a), 12, true));
        assert_eq!(s.is_tilted(), tilted, "{a:?}");
    }
}

#[test]
fn each_distance_band_acts() {
    for (mm, act) in [
        (1, Act::Backup),
        (OBSTACLE_CRITICAL_MM - 1, Act::Backup),
        (OBSTACLE_CRITICAL_MM, Act::Turn),
        (OBSTACLE_WARNING_MM - 1, Act::Turn),
        (OBSTACLE_WARNING_MM, Act::Watch),
        (OBSTACLE_CLEAR_MM, Act::Watch),
        (0, Act::Watch),
        (u16::MAX, Act::Watch),
    ] {
        assert_eq!(Reflex::new().step(&at(mm)).0, act, "{mm} mm");
    }
}

#[test]
fn tilt_outranks_an_obstacle() {
    let mut s = leaning(60.0, 0.0);
    assert!(s.take_range(&range(50, 50), 4, true));
    assert_eq!(Reflex::new().step(&s).0, Act::Stop);
}

#[test]
fn override_announced_once_released_clear() {
    let mut r = Reflex::new();
    assert_eq!(r.step(&at(100)), (Act::Backup, true));
    assert_eq!(r.step(&at(100)), (Act::Backup, false));
    assert_eq!(r.step(&at(300)), (Act::Turn, false));
    assert_eq!(r.step(&at(500)), (Act::Watch, false), "between warning and clear the override holds");
    assert_eq!(r.step(&at(OBSTACLE_CLEAR_MM)), (Act::Release, false));
    assert_eq!(r.step(&at(1500)), (Act::Watch, false), "released once");
    assert_eq!(r.step(&at(300)), (Act::Turn, true), "a new override is announced again");
    assert_eq!(r.step(&at(0)), (Act::Release, false), "no echo is a clear road");
}

#[test]
fn tilt_override_released_once_upright() {
    let mut r = Reflex::new();
    let mut s = leaning(70.0, 90.0);
    assert!(s.take_range(&range(1500, 1500), 4, true));
    assert_eq!(r.step(&s), (Act::Stop, true));
    assert_eq!(r.step(&s), (Act::Stop, false));
    assert!(s.take_imu(&imu([0, 0, 1000]), 12, true));
    assert_eq!(r.step(&s), (Act::Release, false));
}
