// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![cfg(test)]
//! What a geofence breach does: a drone lands, every other type latches.
use super::safety::*;
use super::types::*;
use super::azos_drv_irqchip::clint;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

static HOLDS: AtomicU32 = AtomicU32::new(0);
static LIFTS: AtomicU32 = AtomicU32::new(0);

fn hold() {
    HOLDS.fetch_add(1, SeqCst);
    note_stop_holds();
}

fn lift() {
    LIFTS.fetch_add(1, SeqCst);
}

fn begin(robot_type: u8) -> std::sync::MutexGuard<'static, ()> {
    let g = super::envelope::serial();
    test_reset_held();
    estop_release(ReleaseAuthority::for_test());
    safety_set_robot_type(robot_type);
    geofence_test_reset();
    geofence_set(0, 0, 10);
    clint::clear_test_time();
    set_ground_hold(hold);
    set_stop_release(lift);
    let _ = take_land_request();
    land_clear();
    lift_ground_hold(KEEP_FENCE | KEEP_LANDING);
    HOLDS.store(0, SeqCst);
    LIFTS.store(0, SeqCst);
    g
}

fn fix_at(lon_udeg: i32) -> SensorState {
    let mut s = SensorState::new();
    s.gps_fix = 3;
    s.gps_satellites = 8;
    s.gps_lon_udeg = lon_udeg;
    s
}

fn outside() -> SensorState {
    fix_at(10_000_000)
}

fn inside() -> SensorState {
    fix_at(0)
}

#[test]
fn drone_breach_lands() {
    let _g = begin(ROBOT_TYPE_DRONE);
    let (reaction, metres) = geofence_breach_with(&outside(), breach_reaction(ROBOT_TYPE_DRONE)).expect("the breach begins");
    assert_eq!(reaction, BreachReaction::Land);
    assert!(metres > 1_000_000);
    assert!(!estop_is_active(), "a landing is not a latch");
    assert!(take_land_request(), "the flight loop is asked to land");
    assert!(landing());
    assert!(HOLDS.load(SeqCst) >= 1, "the wheels and the pump are held");
}

#[test]
fn other_types_always_latch() {
    for t in [ROBOT_TYPE_WHEELED, ROBOT_TYPE_HUMANOID, ROBOT_TYPE_ACKERMANN] {
        assert_eq!(breach_reaction(t), BreachReaction::Latch, "type {t}");
    }
}

#[test]
fn production_path_follows_type() {
    let _g = begin(ROBOT_TYPE_DRONE);
    assert_eq!(geofence_breach(&outside()).map(|b| b.0), Some(BreachReaction::Land), "the build lands a drone");
    assert!(!estop_is_active());
    drop(_g);
    let _g = begin(ROBOT_TYPE_WHEELED);
    assert_eq!(geofence_breach(&outside()).map(|b| b.0), Some(BreachReaction::Latch), "a wheeled robot latches");
    assert!(estop_is_active());
}

#[test]
fn landing_breach_recorded_once() {
    let _g = begin(ROBOT_TYPE_DRONE);
    let land = BreachReaction::Land;
    assert!(geofence_breach_with(&outside(), land).is_some());
    for _ in 0..100 {
        assert_eq!(geofence_breach_with(&outside(), land), None, "a long breach is one record");
    }
    assert_eq!(geofence_breach_with(&inside(), land), None);
    assert!(geofence_breach_with(&outside(), land).is_some(), "out again is a new breach");
}

#[test]
fn breach_repeats_its_request() {
    let _g = begin(ROBOT_TYPE_DRONE);
    clint::set_test_time(1_000);
    let _ = geofence_breach_with(&outside(), BreachReaction::Land);
    assert!(landing(), "the landing began");
    for i in 0..50 {
        clint::set_test_time(2_000 + i);
        let _ = take_land_request();
        let _ = geofence_breach_with(&outside(), BreachReaction::Land);
        assert!(take_land_request(), "the request repeats while outside");
        assert!(landing(), "the landing ended in the air");
    }
    clint::clear_test_time();
}

#[test]
fn holds_lift_after_landing() {
    let _g = begin(ROBOT_TYPE_DRONE);
    let _ = geofence_breach_with(&outside(), BreachReaction::Land);
    let _ = geofence_breach_with(&inside(), BreachReaction::Land);
    assert_eq!(LIFTS.load(SeqCst), 0, "the descent goes on: the holds stay");
    land_clear();
    let mut stale = outside();
    stale.gps_fix = 0;
    stale.gps_satellites = 0;
    let _ = geofence_breach_with(&stale, BreachReaction::Land);
    assert_eq!(LIFTS.load(SeqCst), 0, "a stale fix is not proof of return");
    let _ = geofence_breach_with(&inside(), BreachReaction::Land);
    assert_eq!(LIFTS.load(SeqCst), 1, "back inside with no landing: the holds lift");
}

#[test]
fn outside_after_landing_lands_again() {
    let _g = begin(ROBOT_TYPE_DRONE);
    let _ = geofence_breach_with(&outside(), BreachReaction::Land);
    land_clear();
    let _ = take_land_request();
    let _ = geofence_breach_with(&outside(), BreachReaction::Land);
    assert!(take_land_request(), "a drone armed again outside the fence is asked to land again");
    assert_eq!(LIFTS.load(SeqCst), 0, "the holds stay while it is outside");
}

/// The holds of a breach outlast a stall that ends while the drone is still outside.
#[test]
fn stall_end_keeps_breach_holds() {
    let _g = begin(ROBOT_TYPE_DRONE);
    let _ = geofence_breach_with(&outside(), BreachReaction::Land);
    stall_found(0, STALL_GROUND);
    stall_found(0, 0);
    assert_eq!(LIFTS.load(SeqCst), 0, "the wheels and the pump were let go outside the fence");
}

#[test]
fn landing_record_kind_differs() {
    assert_eq!(breach_record(BreachReaction::Land), crate::logger::SAFETY_LANDING);
    assert_eq!(breach_record(BreachReaction::Latch), crate::logger::SAFETY_ESTOP);
    let enforce = include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs");
    assert!(enforce.contains("azos_behavior::safety::breach_record(reaction)"));
    assert!(enforce.contains("azos_behavior::safety::geofence_breach(state)"));
}

/// Metres east of a fence centred at `lat` whose edge a position first crosses, by bisection over the longitude.
fn reach_east_m(lat_udeg: i32, lon_udeg: i32, radius_m: u32) -> f64 {
    geofence_set(lat_udeg, lon_udeg, radius_m);
    let (mut inside, mut out) = (0i32, 30_000_000i32);
    while out - inside > 1 {
        let mid = inside + (out - inside) / 2;
        let east = (lon_udeg as i64 + mid as i64 + 180_000_000).rem_euclid(360_000_000) - 180_000_000;
        let mut s = fix_at(east as i32);
        s.gps_lat_udeg = lat_udeg;
        if geofence_status(&s) == GeofenceStatus::Outside { out = mid } else { inside = mid }
    }
    inside as f64 / 1e6 * 111_000.0 * (lat_udeg as f64 / 1e6).to_radians().cos()
}

/// The fence is as wide as its radius at every latitude, on both sides of the equator and across the antimeridian.
#[test]
fn fence_round_at_every_latitude() {
    let _g = begin(ROBOT_TYPE_WHEELED);
    for lat in [0i32, 10, 25, 40, 52, 60, 70, 80] {
        for lat in [lat, -lat] {
            for lon in [0, 11_582_000, -179_999_900, 179_999_900] {
                let reach = reach_east_m(lat * 1_000_000 + 135_000 * lat.signum(), lon, 1_000);
                assert!((reach - 1_000.0).abs() < 15.0, "at latitude {lat}, longitude {lon}, the fence ends {reach:.0} m east of its centre");
            }
        }
    }
}
