// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A drone in the air is landed where a ground robot is stopped or capped, and does not arm while the cause stands.
//! The throttles go through the real ESC driver, gate rules and latch; `tick` is the flight loop's order of steps.
use super::azos_drv_irqchip::clint;
use super::esc::*;
use super::esc_rule::{arm_escs_then_flight, esc_allowed_tenths, esc_write_looked, ArmSteps};
use super::failsafe::{leaves_ground, refusal_is_failure, stick_lean, stopped_under};
use super::landing::*;
use super::safety::*;
use super::types::SensorState;
use azos_common::order::Permit;
use azos_flight_math::trig::lean_capped;
use azos_drv_actuator::pwm::pwm_duty_pct;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering::SeqCst};

const CH: u8 = 2;
const NONE: Vec<(LandCause, u32)> = Vec::new();

/// Armed.
static FLYING: AtomicBool = AtomicBool::new(false);
static AIRBORNE: AtomicBool = AtomicBool::new(false);
static SERVER: AtomicBool = AtomicBool::new(false);
/// Roll the flight loop holds, centidegrees.
static ROLL: AtomicI32 = AtomicI32::new(0);
static PITCH: AtomicI32 = AtomicI32::new(0);
static HOLDS: AtomicU32 = AtomicU32::new(0);
static LIFTS: AtomicU32 = AtomicU32::new(0);

fn hold() {
    HOLDS.fetch_add(1, SeqCst);
    note_stop_holds();
}

fn lift() {
    LIFTS.fetch_add(1, SeqCst);
}

static ESCS: azos_ext_api::Manifest = azos_ext_api::Manifest {
    name: "escs",
    api_level: azos_ext_api::API_LEVEL,
    providers: &[azos_ext_api::Provider {
        name: "escs",
        kinds: &[],
        stop: esc_disarm,
        panic_stop: || {},
        on_latch: None,
        ready: None,
    }],
    hooks: &[],
};

fn airborne() -> bool {
    FLYING.load(SeqCst) && AIRBORNE.load(SeqCst)
}

fn halted() -> bool {
    estop_is_active() || azos_caps::cap::degrade_level() == azos_caps::cap::DEGRADE_LEVEL_CONTAINED
}

fn gate(_ch: u8, asked: u16, permit: Permit, write: &mut dyn FnMut(u16) -> bool) -> bool {
    let bounds = || esc_bounds(airborne(), halted(), (asked / 10) as i32);
    let (stop, cap) = bounds();
    esc_write_looked(esc_allowed_tenths(asked, stop, cap), permit, estop_arming, || !bounds().0, write)
}

struct Scene {
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Scene {
    fn drop(&mut self) {
        clean();
        safety_set_robot_type(ROBOT_TYPE_WHEELED);
    }
}

fn clean() {
    FLYING.store(false, SeqCst);
    AIRBORNE.store(false, SeqCst);
    SERVER.store(false, SeqCst);
    ROLL.store(0, SeqCst);
    PITCH.store(0, SeqCst);
    clear_hooks_for_test();
    super::providers::clear_for_tests();
    estop_release(ReleaseAuthority::for_test());
    test_reset_held();
    set_stop_reader(StopReader::None);
    super::estop::set_boot_done(false);
    test_reset_landing();
    test_reset_imu_incoherence();
    geofence_test_reset();
    cmd_set_low_confidence(false);
    azos_caps::shim_set_level(0);
    set_thermal_level(0, false);
    esc_init(4);
    esc_disarm();
    clint::clear_test_time();
}

fn begin(robot_type: u8) -> Scene {
    let s = Scene { _serial: super::envelope::serial() };
    clean();
    safety_set_robot_type(robot_type);
    set_ground_hold(hold);
    set_stop_release(lift);
    set_stop_pin_read(true);
    assert_eq!(super::providers::install(&ESCS), Ok(()));
    set_throttle_gate(gate);
    HOLDS.store(0, SeqCst);
    LIFTS.store(0, SeqCst);
    s
}

fn console_arm() -> bool {
    arm_escs_then_flight(&ArmSteps {
        arm_escs: esc_arm,
        disarm_escs: esc_disarm,
        arm_flight: || { AIRBORNE.store(false, SeqCst); FLYING.store(true, SeqCst); true },
        end_flight: || end_flight(|| !airborne() && { FLYING.store(false, SeqCst); true }, || FLYING.store(false, SeqCst)) == Disarm::Now,
        refused: || arm_refusal(FLYING.load(SeqCst)).is_some(),
        arming: estop_arming,
        armed: || FLYING.load(SeqCst) && esc_is_armed(),
    })
}

/// One turn of the flight loop asking for `throttle`. `mid` runs after the loop has looked at the latch and before it writes.
fn tick(throttle: u16, mid: fn()) {
    let permit = Permit::at(estop_arming());
    let armed = FLYING.load(SeqCst);
    if !armed {
        land_clear();
        Held::FlightFailsafe.stop(false, 0);
        return;
    }
    if stopped_under(estop_is_active(), esc_is_armed()) {
        FLYING.store(false, SeqCst);
        return;
    }
    if leaves_ground(throttle) {
        AIRBORNE.store(true, SeqCst);
    }
    mid();
    let refused = !esc_set_throttle_at(CH, throttle, permit);
    let failed = refusal_is_failure(refused, estop_is_active(), permit.holds(estop_arming()));
    let lands = failed && refused_throttle(airborne()) == Answer::Land;
    if lands {
        request_land();
    } else if failed {
        FLYING.store(false, SeqCst);
        esc_disarm();
    }
    Held::FlightFailsafe.stop(failed && !lands, 0);
}

fn nothing() {}

fn level_flight() -> SensorState {
    let mut s = SensorState::new();
    s.imu_valid = true;
    s.accel_mg = [0, 0, 1_000];
    s
}

/// One pass of the enforcement task.
fn pass(s: &SensorState) -> Option<(LandCause, u32)> {
    landing_pass(flight(), s, safety_check(s))
}

fn flight() -> Flight {
    Flight {
        armed: FLYING.load(SeqCst),
        airborne: airborne(),
        server_driven: SERVER.load(SeqCst),
        attitude: Some([ROLL.load(SeqCst), PITCH.load(SeqCst)]),
    }
}

fn passes(s: &SensorState, n: u32) -> Vec<(LandCause, u32)> {
    (0..n).filter_map(|_| pass(s)).collect()
}

/// Armed and up, under the sticks or under the companion.
fn flying(server_driven: bool) -> Scene {
    let s = begin(ROBOT_TYPE_DRONE);
    assert!(console_arm());
    tick(500, nothing);
    SERVER.store(server_driven, SeqCst);
    s
}

fn lands_with_motors_on(cause: LandCause, detail: u32) {
    tick(800, nothing);
    assert_eq!(pwm_duty_pct(CH as u32), Some(80), "{cause:?} capped the motors in the air");
    assert_eq!(pass(&level_flight()), Some((cause, detail)));
    assert!(take_land_request(), "{cause:?} asked for no landing");
    assert!(landing());
    assert_ne!(HOLDS.load(SeqCst), 0, "the wheels and the pump run on");
    assert!(!estop_is_active(), "a landing is not a latch");
    tick(800, nothing);
    assert_eq!(pwm_duty_pct(CH as u32), Some(80));
    assert_eq!(pass(&level_flight()), None, "one record per cause and flight");
    assert!(take_land_request(), "the request stands while the cause does");
}

#[test]
fn degrade_order_lands_a_drone() {
    for (server_driven, levels) in [(true, 1..=3u8), (false, 2..=3)] {
        for level in levels {
            let _s = flying(server_driven);
            azos_caps::shim_set_level(level);
            lands_with_motors_on(LandCause::Degrade, level as u32);
        }
    }
}

/// Heat lands a drone in the air once it lasts, whoever flies it. One read of a hot trip, or the passive heat of a busy board, does not: it bars the next arm.
///
/// Mutants `thermal-drone-ignore`, `thermal-one-read-lands`.
#[test]
fn lasting_heat_lands_a_drone() {
    for server_driven in [false, true] {
        for level in 1..=2 {
            let _s = flying(server_driven);
            set_thermal_level(level, false);
            assert_eq!(passes(&level_flight(), 100), NONE, "level {level} landed it with no heat that lasts");
            assert!(!take_land_request() && arm_refusal(false).is_some());
        }
        for level in 2..=3 {
            let _s = flying(server_driven);
            set_thermal_level(level, true);
            lands_with_motors_on(LandCause::Degrade, level as u32);
        }
    }
}

/// The first level neither lands nor caps a drone its pilot flies by stick. It bars the arm after.
#[test]
fn first_level_leaves_the_pilot() {
    let _s = flying(false);
    azos_caps::shim_set_level(1);
    assert_eq!(passes(&level_flight(), 100), NONE);
    assert!(!take_land_request());
    tick(900, nothing);
    assert_eq!(pwm_duty_pct(CH as u32), Some(90));
    assert!(arm_refusal(false).is_some());
}

/// The companion's doubt about a command that flies nothing takes no drone from its pilot, and bars no arm.
#[test]
fn doubt_counts_when_server_driven() {
    let _s = flying(true);
    cmd_set_low_confidence(true);
    lands_with_motors_on(LandCause::LowConfidence, 0);
    drop(_s);
    let _s = flying(false);
    cmd_set_low_confidence(true);
    assert_eq!(passes(&level_flight(), 100), NONE);
    assert!(!take_land_request(), "one doubtful frame took the drone from its pilot");
    tick(900, nothing);
    assert_eq!(pwm_duty_pct(CH as u32), Some(90));
    assert_eq!(arm_refusal(false), None);
}

/// A drone that never raised its throttle is disarmed, not spun up to the landing's throttle. A wheeled image keeps its landing.
#[test]
fn grounded_drone_disarms() {
    let _s = begin(ROBOT_TYPE_DRONE);
    assert!(console_arm());
    tick(60, nothing);
    assert!(!descends(airborne()), "an idling drone would be spun up");
    azos_caps::shim_set_level(3);
    tick(60, nothing);
    assert_eq!(pwm_duty_pct(CH as u32), Some(0), "on the ground the motors are cut as before");
    azos_caps::shim_set_level(0);
    tick(500, nothing);
    assert!(descends(airborne()));
    tick(0, nothing);
    assert!(descends(airborne()), "a throttle cut in the air is not the ground");
    safety_set_robot_type(ROBOT_TYPE_WHEELED);
    assert!(descends(false));
}

/// Every cause is recorded, though they stand together; and a cause that ends does not end the landing.
#[test]
fn each_cause_is_recorded_once() {
    let _s = flying(true);
    azos_caps::shim_set_level(2);
    cmd_set_low_confidence(true);
    let s = level_flight();
    assert_eq!(pass(&s), Some((LandCause::Degrade, 2)));
    assert_eq!(pass(&s), Some((LandCause::LowConfidence, 0)));
    assert_eq!(pass(&s), None);
    azos_caps::shim_set_level(0);
    cmd_set_low_confidence(false);
    assert_eq!(pass(&s), None);
    assert!(landing(), "the landing ended in the air");
    assert_eq!(LIFTS.load(SeqCst), 0, "the holds were lifted in the air");
    FLYING.store(false, SeqCst);
    tick(0, nothing);
    assert_eq!(pass(&s), None);
    assert_eq!(LIFTS.load(SeqCst), 1, "on the ground the holds lift");
}

/// On the ground, and for every other robot, the halt and the caps are what they were.
#[test]
fn ground_and_wheels_still_cut() {
    let _s = begin(ROBOT_TYPE_DRONE);
    azos_caps::shim_set_level(3);
    assert_eq!(esc_bounds(false, halted(), 80), (true, 0), "a drone on the ground");
    assert_eq!(pass(&level_flight()), None);
    assert!(!take_land_request(), "nothing to land on the ground");
    for t in [ROBOT_TYPE_WHEELED, ROBOT_TYPE_HUMANOID, ROBOT_TYPE_ACKERMANN] {
        safety_set_robot_type(t);
        azos_caps::shim_set_level(3);
        assert_eq!(esc_bounds(true, halted(), 80), (true, 0), "type {t}");
        azos_caps::shim_set_level(2);
        assert_eq!(esc_bounds(true, halted(), 80), (false, 30), "type {t}");
        assert_eq!(landing_pass(Flight { armed: true, airborne: true, server_driven: true, attitude: Some([0, 0]) }, &level_flight(), safety_check(&level_flight())), None, "type {t}");
        assert!(!take_land_request(), "type {t}");
    }
}

/// A person's stop cuts a drone's motors, in the tick it comes in and after.
#[test]
fn estop_cuts_a_flying_drone() {
    let _s = begin(ROBOT_TYPE_DRONE);
    assert!(console_arm());
    tick(800, nothing);
    assert!(estop_stop(ESTOP_ACTION_KILL_SWITCH, 0));
    assert_eq!(pwm_duty_pct(CH as u32), Some(0));
    assert_eq!(esc_bounds(true, halted(), 80).0, true);
    azos_caps::shim_set_level(3);
    assert_eq!(pass(&level_flight()), None, "nothing to land after a stop");
}

/// Each sensor verdict of a drone lands it once it has stood for its own time, and a level pass starts the count again.
#[test]
fn sensor_verdicts_land_a_drone() {
    let with = |f: fn(&mut SensorState)| { let mut s = level_flight(); f(&mut s); s };
    let cases = [
        (with(|s| s.battery_mv = 6_900), LandCause::LowBattery, 6_900),
        (with(|s| s.battery_mv = 6_400), LandCause::CriticalBattery, 6_400),
        (with(|s| s.gyro_mdps = [0, 0, 100_000]), LandCause::Spinning, 0),
        (with(|s| s.temp_cdeg = 9_000), LandCause::Overheated, 9_000),
    ];
    for (s, cause, detail) in cases {
        let _s = flying(false);
        let short = cause.stand_passes() - 1;
        assert_eq!(passes(&s, short), NONE, "{cause:?} landed too early");
        assert_eq!(pass(&level_flight()), None);
        assert_eq!(passes(&s, short), NONE, "{cause:?}: a level pass does not start the count again");
        assert!(!take_land_request());
        assert_eq!(pass(&s), Some((cause, detail)));
        assert!(take_land_request(), "{cause:?} is computed and thrown away");
        assert!(!estop_is_active());
        tick(800, nothing);
        assert_eq!(pwm_duty_pct(CH as u32), Some(80));
    }
}

/// A lean the flight loop no longer holds lands the drone, whatever the accelerometer reads. A stale attitude is that loop's own landing.
#[test]
fn lost_attitude_hold_lands() {
    let _s = flying(false);
    ROLL.store(4_000, SeqCst);
    let short = LandCause::Tilt.stand_passes() - 1;
    assert_eq!(passes(&level_flight(), short), NONE);
    assert_eq!(pass(&level_flight()), Some((LandCause::Tilt, 0)));
    drop(_s);
    let _s = flying(false);
    for [roll, pitch] in [[2_600, 2_600], [-2_600, 2_600], [0, -3_600]] {
        let held = Flight { attitude: Some([roll, pitch]), ..flight() };
        let seen: Vec<_> = (0..short + 1).filter_map(|_| landing_pass(held, &level_flight(), safety_check(&level_flight()))).collect();
        assert_eq!(seen, vec![(LandCause::Tilt, 0)], "roll {roll} pitch {pitch}");
        test_reset_landing();
    }
    let stale = Flight { attitude: None, ..flight() };
    assert!((0..100).all(|_| landing_pass(stale, &level_flight(), safety_check(&level_flight())).is_none()));
}

/// Causes count apart: a spin does not put off a low battery, and a low battery does not hide a tilt.
#[test]
fn causes_count_apart() {
    let _s = flying(false);
    let mut low = level_flight();
    low.battery_mv = 6_900;
    let mut low_and_spinning = low;
    low_and_spinning.gyro_mdps = [120_000, 0, 0];
    let needs = LandCause::LowBattery.stand_passes();
    let seen: Vec<_> = (0..needs).filter_map(|n| pass(if n % 7 == 0 { &low_and_spinning } else { &low })).collect();
    assert_eq!(seen, vec![(LandCause::LowBattery, 6_900)]);
    ROLL.store(6_000, SeqCst);
    assert_eq!(passes(&low, LandCause::Tilt.stand_passes()), vec![(LandCause::Tilt, 0)]);
}

/// What a pilot does in an ordinary flight lands nothing: full stick, a throttle chop, a fast reversal, a pack that sags in a climb.
#[test]
fn ordinary_flight_lands_nothing() {
    let _s = flying(false);
    let full = 3_000;
    assert_eq!([stick_lean(500, full), stick_lean(-500, full), stick_lean(250, full)], [3_000, -3_000, 1_500]);
    for (roll_us, pitch_us) in [(500, 500), (-500, 500), (500, -500), (-500, -500), (500, 250)] {
        let [roll, pitch] = lean_capped(stick_lean(roll_us, full), stick_lean(pitch_us, full), full);
        ROLL.store(roll, SeqCst);
        PITCH.store(pitch, SeqCst);
        assert_eq!(passes(&level_flight(), 20), NONE, "both sticks at {roll_us} and {pitch_us}: roll {roll} pitch {pitch}");
    }
    PITCH.store(0, SeqCst);
    ROLL.store(full, SeqCst);
    let mut leaning = level_flight();
    // Full stick in steady flight, then with less and less throttle: the drag stays while the thrust goes.
    for accel in [[500, 0, 866], [500, 0, 690], [500, 0, 400], [500, 0, -20]] {
        leaning.accel_mg = accel;
        assert_eq!(passes(&leaning, 20), NONE, "easing the throttle at full stick, {accel:?}");
    }
    ROLL.store(0, SeqCst);
    let mut chop = level_flight();
    chop.accel_mg = [0, 0, 100];
    assert_eq!(passes(&chop, 100), NONE, "a brisk descent");
    let mut reversal = level_flight();
    reversal.gyro_mdps = [150_000, 0, 0];
    assert_eq!(passes(&reversal, 5), NONE);
    assert_eq!(pass(&level_flight()), None);
    let mut sag = level_flight();
    for mv in [6_900, 6_400] {
        sag.battery_mv = mv;
        assert_eq!(passes(&sag, 20), NONE, "a sag of four seconds in all");
    }
    assert_eq!(pass(&level_flight()), None);
    assert!(!take_land_request());
}

/// Lying on its back or its side at rest, the motors are cut. Rotating, or merely steep, they are not.
#[test]
fn overturned_drone_is_cut() {
    let lying = |accel_mg: [i32; 3], rate: i32| { let mut s = level_flight(); s.accel_mg = accel_mg; s.gyro_mdps = [rate, 0, 0]; s };
    for accel in [[0, 0, -1_000], [1_000, 0, 0], [0, -980, 170]] {
        let _s = flying(false);
        let seen = passes(&lying(accel, 0), LandCause::Overturned.stand_passes());
        assert_eq!(seen, vec![(LandCause::Overturned, 0)], "{accel:?}");
    }
    assert_eq!(answer(LandCause::Overturned), Answer::Disarm);
    for s in [lying([0, 0, -1_000], 20_000), lying([900, 0, 436], 0), lying([0, 0, -300], 0)] {
        let _s = flying(false);
        assert!(passes(&s, 100).iter().all(|&(c, _)| answer(c) == Answer::Land), "{:?} {:?} was cut", s.accel_mg, s.gyro_mdps);
    }
}

#[test]
fn lost_inertial_sensor_lands_it() {
    let _s = flying(false);
    let mut dead = level_flight();
    dead.imu_valid = false;
    clint::set_test_time(1_000);
    assert_eq!(pass(&dead), None);
    clint::set_test_time(1_000 + 2 * IMU_INCOHERENT_AFTER_TICKS);
    assert_eq!(passes(&dead, LandCause::SensorLost.stand_passes()), vec![(LandCause::SensorLost, 0)]);
}

fn at(lon_udeg: i32) -> SensorState {
    let mut s = level_flight();
    s.gps_fix = 3;
    s.gps_satellites = 8;
    s.gps_lon_udeg = lon_udeg;
    s
}

/// The enforcement pass with the fence.
fn fence_pass(s: &SensorState) {
    let _ = pass(s);
    let _ = geofence_breach(s);
}

#[test]
fn drone_outside_fence_stays_disarmed() {
    let _s = begin(ROBOT_TYPE_DRONE);
    geofence_set(0, 0, 10);
    fence_pass(&at(0));
    assert_eq!(arm_refusal(false), None);
    fence_pass(&at(10_000_000));
    assert_eq!(arm_refusal(false), Some(ArmRefusal::Cause(LandCause::Geofence)));
    assert!(!console_arm());
    assert!(!esc_is_armed() && !FLYING.load(SeqCst), "a refused arm left something on");
    let mut stale = at(0);
    stale.gps_fix = 0;
    fence_pass(&stale);
    assert_eq!(arm_refusal(false), Some(ArmRefusal::Cause(LandCause::Geofence)), "a lost fix is no proof of return");
    tick(0, nothing);
    fence_pass(&at(0));
    assert_eq!(arm_refusal(false), None);
    assert!(console_arm(), "back inside it arms");
}

/// On the ground the accelerometer says how the vehicle stands, whatever the attitude estimate holds.
#[test]
fn leaning_drone_does_not_arm() {
    let _s = begin(ROBOT_TYPE_DRONE);
    let mut leaning = level_flight();
    leaning.accel_mg = [800, 0, 800];
    assert_eq!(passes(&leaning, LandCause::Tilt.stand_passes()), NONE);
    assert_eq!(arm_refusal(false), Some(ArmRefusal::Cause(LandCause::Tilt)));
    assert_eq!(pass(&level_flight()), None);
    assert_eq!(arm_refusal(false), None);
}

/// A cause that lands a drone keeps it on the ground. In the air the same question is not a refusal: a refused arm disarms.
#[test]
fn standing_cause_bars_the_arm() {
    let _s = begin(ROBOT_TYPE_DRONE);
    let level = level_flight();
    let mut flat = level;
    flat.battery_mv = 6_900;
    let causes: [(fn(), &SensorState); 2] = [
        (|| azos_caps::shim_set_level(1), &level),
        (nothing, &flat),
    ];
    for (n, (order, s)) in causes.into_iter().enumerate() {
        azos_caps::shim_set_level(0);
        order();
        assert_eq!(passes(s, LandCause::LowBattery.stand_passes()), NONE);
        assert!(arm_refusal(false).is_some(), "cause {n} arms into a landing");
        assert!(!console_arm(), "cause {n}");
        assert_eq!(arm_refusal(true), None, "cause {n} would disarm a flying drone");
        assert_eq!(pass(&level_flight()), None);
    }
    azos_caps::shim_set_level(0);
    assert_eq!(arm_refusal(false), None);
    estop_activate();
    assert_eq!(arm_refusal(true), Some(ArmRefusal::Latched));
    estop_release(ReleaseAuthority::for_test());
}

/// Only a drone arms: on any other image a fault in the air would cut the motors.
///
/// Mutants `any-robot-arms`, `not-a-drone-unsaid`.
#[test]
fn only_a_drone_arms() {
    for t in [ROBOT_TYPE_WHEELED, ROBOT_TYPE_HUMANOID, ROBOT_TYPE_ACKERMANN] {
        let _s = begin(t);
        for flying in [false, true] {
            assert_eq!(arm_refusal(flying), Some(ArmRefusal::NotADrone), "type {t}");
        }
        assert!(!console_arm(), "type {t} armed for flight");
        assert!(!esc_is_armed() && !FLYING.load(SeqCst), "type {t}: a refused arm left something on");
    }
    assert!(ArmRefusal::NotADrone.why().contains("ROBOT_DRONE"), "the refusal does not say what to configure");
    let console = code(include_str!("../../../../crates/domains/robot/safety-core/src/console.rs"));
    assert!(console.contains("Some(ArmRefusal::NotADrone)=>Status::Unsupported,Some(ArmRefusal::NoStopPin)=>Status::NotFound,"));
}

/// A disarm from a program or the console lands a drone that flies. A person's stop still cuts it, and on the ground it disarms.
///
/// Mutants `disarm-cuts-flight`, `disarm-asks-no-landing`, `disarm-lands-wheels`, `disarm-refused-under-latch`,
/// `disarm-told-as-stopped`.
// REQ: SC-ESTOP-009
#[test]
fn disarm_in_the_air_lands() {
    let _s = flying(false);
    let _ = take_land_request();
    HOLDS.store(0, SeqCst);
    assert_eq!(disarm(airborne()), Disarm::Lands { first: true });
    assert_eq!(disarm(airborne()), Disarm::Lands { first: false }, "one record per flight");
    tick(300, nothing);
    assert!(FLYING.load(SeqCst) && esc_is_armed() && !estop_is_active(), "a disarm cut the motors in the air");
    assert_eq!(pwm_duty_pct(CH as u32), Some(30));
    assert!(take_land_request() && landing(), "nobody was asked to land");
    assert_ne!(HOLDS.load(SeqCst), 0, "the wheels and the pump run on");
    assert!(estop_stop(ESTOP_ACTION_KILL_SWITCH, 0));
    assert_eq!(pwm_duty_pct(CH as u32), Some(0), "a person's stop no longer cuts");
    assert_eq!(disarm(true), Disarm::Now, "the latch took the ESCs already");
    drop(_s);

    let _s = begin(ROBOT_TYPE_DRONE);
    assert!(console_arm());
    tick(60, nothing);
    assert_eq!(disarm(airborne()), Disarm::Now, "an idling drone was asked to land");
    safety_set_robot_type(ROBOT_TYPE_WHEELED);
    assert_eq!(disarm(true), Disarm::Now);
    assert!(!take_land_request());

    let console = code(include_str!("../../../../crates/domains/robot/safety-core/src/console.rs"));
    assert!(console.contains("FLIGHT_OP_DISARM=>matchend_flight(){Disarm::Lands{..}=>StopTaken::Landingasi64,Disarm::Now=>{if!azos_robot_drivers::esc::esc_disarm_confirmed(){"));
    assert!(console.contains("returnerrno(Status::Io);}StopTaken::Stoppedasi64}"), "a disarm an ESC refused was answered as done");
}

/// Six seconds with the throttle down prove nothing to a program (`FLIGHT.ELF`) or the console: the drone may be gliding.
///
/// Mutant `disarm-from-console-cuts`.
#[test]
fn low_throttle_disarm_still_lands() {
    let _s = flying(false);
    for _ in 0..6_000 {
        tick(0, nothing);
    }
    for who in ["program", "console"] {
        assert!(matches!(disarm(airborne()), Disarm::Lands { .. }), "the {who} cut a gliding drone");
        assert!(take_land_request(), "{who}");
        assert!(FLYING.load(SeqCst) && esc_is_armed(), "{who}");
    }
    // Both ends come in through one function, and it asks nothing about the throttle.
    let seams = code(include_str!("../../../../kernel/src/boot/seams.rs"));
    assert_eq!(seams.matches("azos_safety_core::console::flight(op)").count(), 1);
    let console = code(include_str!("../../../../crates/domains/robot/safety-core/src/console.rs"));
    assert!(console.contains("matchend_flight(){") && console.contains("end_flight:||end_flight()==Disarm::Now,"));
    assert!(console.contains("landing::end_flight(azos_flight::flight_disarm_grounded,azos_flight::flight_disarm);"), "a program cuts a gliding drone");
    assert!(!console.contains("StickDisarm") && !console.contains("throttle"), "the pilot's rule serves someone else");
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    assert!(flight.contains("letasked=sticks_fly&&rc_link_usable(Some(rc_age),ARM_LINK_US)&&sticks_ask_disarm("), "a stale or an unflown stick disarms");
    assert!(flight.contains("ifpilot_disarm.step(asked,now,TIMER_FREQ){azos_records::kwarn!("));
}

fn released_by_warrant() -> Release {
    estop_release_if(ReleaseAuthority::for_test_arming(estop_arming()))
}

/// An e-stop in flight, then the operator's plain release: the latch stays clear and the vehicle disarmed.
#[test]
fn release_after_flight_stop_holds() {
    let _s = begin(ROBOT_TYPE_DRONE);
    assert!(console_arm());
    tick(500, nothing);
    assert!(estop_stop(ESTOP_ACTION_RC_KILL, 0));
    tick(500, nothing);
    assert_eq!(released_by_warrant(), Release::Cleared);
    for _ in 0..5 {
        tick(500, nothing);
    }
    assert!(!estop_is_active(), "the release latched again under {:?}", held_asserted());
    assert!(!FLYING.load(SeqCst) && !esc_is_armed());
    assert!(console_arm(), "a new arm is the pilot's");
}

/// The same when the stop, or the stop and its release, land inside one tick of the loop.
#[test]
fn stop_mid_tick_no_failure() {
    let stop_only: fn() = || { estop_stop(ESTOP_ACTION_RC_KILL, 0); };
    let stop_and_release: fn() = || { estop_stop(ESTOP_ACTION_RC_KILL, 0); assert!(released_by_warrant().cleared()); };
    for mid in [stop_only, stop_and_release] {
        let _s = begin(ROBOT_TYPE_DRONE);
        assert!(console_arm());
        tick(500, mid);
        assert_ne!(held_asserted(), Some(Held::FlightFailsafe), "a stop was read as a flight failure");
        tick(500, nothing);
        if estop_is_active() {
            assert_eq!(released_by_warrant(), Release::Cleared);
        }
        for _ in 0..5 {
            tick(500, nothing);
        }
        assert!(!estop_is_active(), "latched again");
        assert!(!FLYING.load(SeqCst));
    }
}

fn refuse(_ch: u8, _asked: u16, _permit: Permit, _write: &mut dyn FnMut(u16) -> bool) -> bool { false }

/// One ESC that refuses its throttle in the air does not take the lift of the others.
///
/// Mutants `refused-throttle-cuts-flight`, `flight-loop-refusal-cuts`, `flight-loop-stops-at-refusal`.
#[test]
fn refused_throttle_lands_a_drone() {
    let _s = flying(false);
    let _ = take_land_request();
    set_throttle_gate(refuse);
    tick(500, nothing);
    assert!(FLYING.load(SeqCst) && esc_is_armed() && !estop_is_active(), "one refusal cut every motor in the air");
    assert!(take_land_request(), "it flies on with a motor it cannot command");
    safety_set_robot_type(ROBOT_TYPE_WHEELED);
    assert_eq!(refused_throttle(true), Answer::Disarm);
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    assert!(flight.contains("letlands=failed&&azos_behavior::landing::refused_throttle(azos_flight::is_airborne())==azos_behavior::landing::Answer::Land;"));
    assert!(flight.contains("fault_stop::stop(fault_stop::Fault{source:estop::Held::FlightFailsafe.action(),"));
    assert!(flight.contains("failsafe_disarm(failed&&!lands);"));
    assert!(flight.contains("letrefused=throttle_all(mix.count,|i|azos_robot_drivers::esc::esc_set_throttle_at(i,mix.motors[iasusize],permit));"),
            "the motors after the refused one keep their last throttle");
}

/// On the ground a throttle refused with no stop behind it is still a flight failure, and its latch is released once: the source ends with the flight.
#[test]
fn refused_throttle_still_latches() {
    let _s = begin(ROBOT_TYPE_DRONE);
    assert!(console_arm());
    set_throttle_gate(refuse);
    tick(0, nothing);
    assert!(estop_is_active() && !FLYING.load(SeqCst));
    tick(500, nothing);
    assert_eq!(released_by_warrant(), Release::Cleared, "the ended flight held the release back");
}

fn code(src: &str) -> String {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
}

/// The production callers ask the functions tested here.
#[test]
fn robot_asks_the_landing_rules() {
    let wire = code(include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs"));
    assert!(wire.contains("letairborne=azos_flight::is_airborne();"));
    assert!(wire.contains("azos_behavior::landing::esc_bounds(airborne,azos_robot::motor::motor_halted(),"));
    assert!(wire.contains("azos_flight::set_arm_gate(arm_refused);"));
    assert!(wire.contains("azos_behavior::landing::arm_refusal(azos_flight::is_armed())"));
    let enforce = code(include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"));
    assert!(enforce.contains("letflight=Flight{armed:azos_flight::is_armed(),airborne:azos_flight::is_airborne(),server_driven:azos_flight::server_driven(),attitude:held_attitude(now),};"));
    assert!(enforce.contains("landing_pass(flight,&state,verdict)"));
    assert!(enforce.contains("ifanswer(cause)==Answer::Disarm{azos_flight::flight_disarm();azos_robot_drivers::esc::esc_disarm();}"));
    assert!(enforce.contains("log_safety_violation_durable(azos_behavior::logger::SAFETY_LANDING,causeasu8,detail)"));
    let console = code(include_str!("../../../../crates/domains/robot/safety-core/src/console.rs"));
    assert!(console.contains("refused:crate::actuation::arm_refused,"));
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    assert!(flight.contains("ifstopped_under(azos_behavior::safety::estop_is_active(),azos_robot_drivers::esc::esc_is_armed()){flight_disarm();"));
    assert!(flight.contains("refusal_is_failure(refused.is_some()&&is_armed(),estop::estop_is_active(),permit.holds(estop::estop_arming()))"));
    assert!(flight.contains("if!armed{failsafe_disarm(false);"));
    // Mutant `esc-refusal-not-escalated`.
    let zero = flight.split("fnzero_escs(){").nth(1).and_then(|f| f.split("fn").next()).unwrap();
    assert!(zero.contains("ifazos_robot_drivers::esc::esc_refusal_is_new(refused){") && zero.contains("latch_failsafe(true);"),
            "an ESC that refuses its zero and its disarm is not escalated");
    assert!(flight.contains("if!azos_behavior::landing::descends(azos_flight::is_airborne()){"));
    assert_eq!(flight.matches("if!come_down(").count(), 3, "a landing or a return that does not ask whether the drone left the ground");
    assert_eq!(flight.matches("set_flight_mode(mode)").count(), 1);
    let at = |what: &str| flight.find(what).unwrap_or_else(|| panic!("the flight loop lost `{what}`"));
    assert!(at("trig::lean_capped(target.roll_cdeg,target.pitch_cdeg,STICK_LEAN_CDEG);") < at("letask=Ask{lean_cdeg:[roll_cdeg,pitch_cdeg],"));
    assert!(at("note_throttle(target.throttle);") < at("letmix=steer("), "a throttle is written before the ground is left");
    assert!(flight.contains("estop::request_land();let_=azos_behavior::logger::log_safety_violation_durable(azos_behavior::logger::SAFETY_LANDING,azos_behavior::landing::LandCause::ContainedPanicasu8,count);"),
            "a contained panic does not land the drone");
    assert_eq!(flight.matches("flight_disarm();").count(), 4, "a new place that cuts the motors: say here which cause it is");
}

fn kill_switch(pulse_us: u16) -> super::rc_link::RcVerdict {
    use super::rc_link::{rc_evaluate, RcPolicy};
    let mut channels = [1_500u16; 16];
    channels[4] = 1_000;
    channels[5] = pulse_us;
    rc_evaluate(&RcPolicy::from_limits(1_000_000), true, Some((channels, false)), 0, 0)
}

/// The enforcement task is dead: no pass runs. The flight loop reads the receiver's kill switch by itself, and the motors stop.
///
/// Mutants `kill-switch-unread`, `flight-loop-kill-unread`.
#[test]
fn kill_switch_needs_no_enforcer() {
    use super::rc_link::kill_step;
    let _s = flying(false);
    assert_eq!(kill_step(kill_switch(1_000)), None);
    assert!(!estop_is_active(), "the switch at rest is a stop");
    assert_eq!(kill_step(kill_switch(1_900)), Some(1_900), "the pilot's stop died with the enforcement task");
    assert_eq!(pwm_duty_pct(CH as u32), Some(0));
    assert!(estop_is_active() && !esc_is_armed());
    let arming = estop_arming();
    assert_eq!(kill_step(kill_switch(1_900)), None, "the other loop records the same press again");
    assert_eq!(estop_arming(), arming);
    assert_eq!(kill_step(kill_switch(1_000)), None);
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    let body = flight.split("loop{").nth(1).unwrap();
    let kill = body.find("crate::enforce::rc_kill(azos_time::now());").expect("the flight loop does not read the kill switch");
    assert!(kill < body.find("continue;").unwrap(), "a tick can end before the switch is read");
    let enforce = code(include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"));
    assert!(enforce.contains("azos_behavior::rc_link::kill_step(rc_verdict(now))") && enforce.contains("rc_kill(now);}"));
}

/// A drone board that wires no button does not arm, though its image has the driver. A pin that goes away in the air disarms nobody.
///
/// Mutants `drone-arms-without-pin`, `stop-pin-unsaid`.
#[test]
fn unwired_stop_pin_bars_arm() {
    let _s = begin(ROBOT_TYPE_DRONE);
    set_stop_pin_read(false);
    assert_eq!(arm_refusal(false), Some(ArmRefusal::NoStopPin));
    assert!(ArmRefusal::NoStopPin.why().contains("estop_gpio_pin"), "the refusal does not say what to wire");
    assert!(!console_arm());
    assert!(!esc_is_armed() && !FLYING.load(SeqCst), "a refused arm left something on");
    set_stop_pin_read(true);
    assert!(console_arm());
    tick(500, nothing);
    set_stop_pin_read(false);
    assert_eq!(arm_refusal(true), None, "a refused arm would disarm a flying drone");
    let switch = code(include_str!("../../../../crates/drivers/kill-switch/src/lib.rs"));
    assert!(switch.contains("armed=arm(pin);azos_actuation::estop::set_stop_pin_read(armed.is_some());"), "nobody says that the pin is read");
}

/// A drone does not arm before the reader of the signed stop has begun, nor when it was not made. In the air it disarms nobody.
///
/// Mutant `drone-arms-without-reader`.
#[test]
fn unread_signed_stop_bars_arm() {
    let _s = begin(ROBOT_TYPE_DRONE);
    for missing in [StopReader::Awaited, StopReader::Unmade] {
        set_stop_reader(missing);
        assert_eq!(arm_refusal(false), Some(ArmRefusal::NoStopReader));
        assert!(!console_arm() && !esc_is_armed(), "{missing:?}");
        assert_eq!(arm_refusal(true), None, "a refused arm would disarm a flying drone");
    }
    set_stop_reader(StopReader::Begun);
    assert_eq!(arm_refusal(false), Some(ArmRefusal::NoStopReader), "the boot has not ended, and the reader may be stuck");
    super::estop::set_boot_done(true);
    assert!(console_arm());
}
