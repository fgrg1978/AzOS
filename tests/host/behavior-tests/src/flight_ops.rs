// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A program's arm or disarm looks at the flight and then touches the ESCs. A take-off, another program's op, a stop or its release lands in between, and none of them ends with the motors of a flying drone cut by a program.
#[path = "../../../../crates/domains/robot/flight/src/arm_state.rs"]
mod arm_state;

use arm_state::ArmState;
use super::esc::*;
use super::esc_rule::{alone, arm_escs_then_flight, arm_past_own_holds, ArmSteps};
use super::landing::{arm_refusal, end_flight, test_reset_landing, Disarm};
use super::safety::*;
use azos_drv_actuator::pwm;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{mpsc, Barrier};
use std::time::{Duration, Instant};

const CH: u8 = 3;

static FLIGHT: ArmState = ArmState::new();
/// The first op looked at the flight, and goes on once the other program had its turn.
static LOOKED: AtomicBool = AtomicBool::new(false);
static FLEW: AtomicBool = AtomicBool::new(false);
static STOPPED: AtomicBool = AtomicBool::new(false);
static LIFTED: AtomicBool = AtomicBool::new(false);

struct Scene {
    _serial: std::sync::MutexGuard<'static, ()>,
}

fn clean() {
    clear_hooks_for_test();
    super::providers::clear_for_tests();
    estop_release(ReleaseAuthority::for_test());
    test_reset_held();
    set_stop_reader(StopReader::None);
    lift_ground_hold(KEEP_LANDING);
    land_clear();
    let _ = take_land_request();
    test_reset_landing();
    geofence_test_reset();
    azos_caps::shim_set_level(0);
    FLIGHT.disarm();
    esc_init(4);
    esc_disarm();
    for flag in [&LOOKED, &FLEW, &STOPPED, &LIFTED] {
        flag.store(false, SeqCst);
    }
}

impl Scene {
    fn new() -> Self {
        let s = Scene { _serial: super::envelope::serial() };
        clean();
        safety_set_robot_type(ROBOT_TYPE_DRONE);
        set_stop_pin_read(true);
        s
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        clean();
        safety_set_robot_type(ROBOT_TYPE_WHEELED);
    }
}

fn wait_for(flag: &AtomicBool, most: Duration) {
    let end = Instant::now() + most;
    while !flag.load(SeqCst) && Instant::now() < end {
        std::thread::yield_now();
    }
}

fn duty() -> Option<u32> {
    pwm::pwm_duty_pct(CH as u32)
}

fn off_the_ground() {
    assert!(FLIGHT.take_off());
    assert!(esc_set_throttle(CH, 600));
}

fn program_ends_flight() -> Disarm {
    end_flight(|| FLIGHT.disarm_grounded(), || FLIGHT.disarm())
}

fn program_disarm() -> Disarm {
    let did = program_ends_flight();
    if did == Disarm::Now {
        assert!(esc_disarm_confirmed());
    }
    did
}

fn steps() -> ArmSteps {
    ArmSteps {
        arm_escs: esc_arm,
        disarm_escs: esc_disarm,
        arm_flight: || { FLIGHT.arm(); true },
        end_flight: || program_ends_flight() == Disarm::Now,
        refused: || arm_refusal(FLIGHT.is_armed()).is_some(),
        arming: estop_arming,
        armed: || FLIGHT.is_armed() && esc_is_armed(),
    }
}

/// A disarm sees the take-off, or the take-off finds the drone disarmed: never a look that is out of date.
///
/// Mutants `grounded-disarm-cuts-flight`, `take-off-revives-disarmed`, `program-disarm-cuts-flight`.
// REQ: SC-ESTOP-009
#[test]
fn disarm_or_take_off_wins() {
    let _s = Scene::new();
    assert!(arm_escs_then_flight(&steps()));
    off_the_ground();
    assert_eq!(program_disarm(), Disarm::Lands { first: true });
    assert!(FLIGHT.is_airborne() && esc_is_armed() && duty() == Some(60), "a program cut a drone that had taken off");
    assert!(take_land_request() && landing());

    estop_activate();
    assert_eq!(program_disarm(), Disarm::Now, "a person's stop took the flight already");
    assert!(!FLIGHT.is_armed() && duty() == Some(0));
    estop_release(ReleaseAuthority::for_test());

    assert!(arm_escs_then_flight(&steps()));
    assert_eq!(program_disarm(), Disarm::Now);
    assert!(!FLIGHT.take_off(), "a late throttle put a disarmed drone in the air");
    assert!(!FLIGHT.is_armed() && !FLIGHT.is_airborne());

    for _ in 0..2_000 {
        let state = ArmState::new();
        assert!(state.arm() && !state.arm());
        let gate = Barrier::new(2);
        std::thread::scope(|t| {
            let pilot = t.spawn(|| { gate.wait(); state.take_off() });
            gate.wait();
            let down = state.disarm_grounded();
            let flew = pilot.join().unwrap();
            assert_ne!(flew, down, "disarmed and in the air");
            assert_eq!((state.is_airborne(), state.is_armed()), (flew, flew));
        });
    }
}

/// The other program: it arms, and the pilot takes off.
fn another_arms_and_flies() {
    wait_for(&LOOKED, Duration::from_secs(10));
    assert!(alone(|| arm_escs_then_flight(&steps())));
    off_the_ground();
    FLEW.store(true, SeqCst);
}

/// Switched out after its look, for as long as the other program needs.
fn switched_out() {
    LOOKED.store(true, SeqCst);
    wait_for(&FLEW, Duration::from_millis(200));
}

/// Two programs: the first is switched out between its look at the flight and its write to the ESCs, and the second arms.
///
/// Mutant `flight-ops-interleave`.
// REQ: SC-ESTOP-009
#[test]
fn stale_look_never_cuts() {
    let arm: fn() = || {
        let mut s = steps();
        s.armed = || {
            let seen = FLIGHT.is_armed() && esc_is_armed();
            switched_out();
            seen
        };
        let _ = arm_escs_then_flight(&s);
    };
    let disarm: fn() = || {
        assert_eq!(program_ends_flight(), Disarm::Now);
        switched_out();
        assert!(esc_disarm_confirmed());
    };
    for (what, first) in [("arm", arm), ("disarm", disarm)] {
        let _s = Scene::new();
        let other = std::thread::spawn(another_arms_and_flies);
        alone(first);
        other.join().unwrap();
        assert!(FLIGHT.is_airborne() && esc_is_armed(), "the first program's {what} took the flight");
        assert_eq!(duty(), Some(60), "the first program's {what} cut a flying drone");
    }
    let console = include_str!("../../../../crates/domains/robot/safety-core/src/console.rs");
    assert!(console.contains("crate::esc_rule::alone(|| flight_op(op));\n"));
    assert_eq!(console.matches("flight_op(").count(), 2, "an op that runs beside another one");
}

/// A record waits for the disk, and one that does not answer would keep every later arm and disarm out: it is written once the lock is let go.
///
/// Mutants `landing-recorded-under-lock`, `asked-landing-unrecorded`.
#[test]
fn record_waits_outside_the_lock() {
    let console = include_str!("../../../../crates/domains/robot/safety-core/src/console.rs");
    let part = |from: &str| console.split(from).nth(1).and_then(|f| f.split("\n}\n").next()).expect("the function");
    for locked in ["\nfn flight_op(", "\nfn end_flight("] {
        assert!(!part(locked).contains("log_safety"), "a disk write under the ops' lock");
    }
    assert!(part("\nfn end_flight(").contains("LANDING_ASKED.store(true,"));
    let flight = part("\npub fn flight(");
    let at = |what: &str| flight.find(what).unwrap_or_else(|| panic!("the op lost `{what}`"));
    assert!(at("alone(|| flight_op(op));") < at("LANDING_ASKED.swap(false,") && at("LANDING_ASKED.swap(false,") < at("log_safety_violation_durable("));
    let rule = include_str!("../../../../crates/domains/robot/safety-core/src/esc_rule.rs");
    assert!(!rule.contains("log_safety"));
}

/// A person's stop in the middle of a program's arm, which holds the ops' lock: the stop does not wait, and nothing stays armed.
///
/// Mutant `stop-waits-for-an-op`.
// REQ: SC-ESTOP-009
#[test]
fn person_stops_mid_op() {
    let _s = Scene::new();
    let mut s = steps();
    s.arm_flight = || {
        FLIGHT.arm();
        off_the_ground();
        let (done, stopped) = mpsc::channel();
        std::thread::spawn(move || {
            estop_activate();
            esc_disarm_panic();
            done.send(()).unwrap();
        });
        stopped.recv_timeout(Duration::from_secs(10)).expect("a person's stop waited for a program's op");
        assert_eq!(duty(), Some(0));
        true
    };
    assert!(!alone(|| arm_escs_then_flight(&s)));
    assert!(!FLIGHT.is_armed() && !esc_is_armed() && duty() == Some(0));
    for src in [
        include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs"),
        include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"),
        include_str!("../../../../crates/domains/robot/safety-core/src/estop_in.rs"),
        include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"),
    ] {
        assert!(!src.contains("alone("), "a stop or a control loop waits for a program's op");
    }
}

/// A stop and its release pass while the arm runs, and the pilot takes off before the arm looks again: it is backed out as a landing.
///
/// Mutant `backed-out-arm-cuts-flight`.
// REQ: SC-ESTOP-009
#[test]
fn backed_out_arm_lands() {
    let _s = Scene::new();
    let mut s = steps();
    s.arm_escs = || {
        estop_activate();
        estop_release(ReleaseAuthority::for_test());
        esc_arm()
    };
    s.arm_flight = || { FLIGHT.arm(); off_the_ground(); true };
    assert!(!alone(|| arm_escs_then_flight(&s)));
    assert!(FLIGHT.is_airborne() && esc_is_armed() && duty() == Some(60), "a program's arm cut a flying drone");
    assert!(take_land_request() && landing());
}

fn arm_escs() -> bool {
    arm_past_own_holds(|| STOPPED.load(SeqCst), || esc_release_holds(|_| false), esc_disarm_panic, esc_arm)
}

/// A disarm that the channel took only from the holding write leaves a hold that no stop stands behind: the next arm lifts it. A stop's own hold it leaves alone.
///
/// Mutants `own-hold-bars-arm`, `arm-lifts-stop-hold`, `own-hold-lift-races-stop`, `arm-keeps-own-holds`.
#[test]
fn own_hold_never_bars_arm() {
    let _s = Scene::new();
    let _holds = pwm::keep_holds_for_test();
    assert!(arm_escs());
    assert!(esc_set_throttle(CH, 600));
    let refusal = pwm::refuse_channel_for_test(CH as u32);
    assert!(esc_disarm_confirmed());
    drop(refusal);
    assert_eq!((duty(), pwm::pwm_held(CH as u32)), (Some(0), Some(0)));
    assert!(!esc_arm(), "a hold bars the bare arm");
    assert!(arm_escs(), "a drone whose disarm was refused once never arms again");

    esc_disarm_panic();
    STOPPED.store(true, SeqCst);
    assert!(!arm_past_own_holds(|| STOPPED.load(SeqCst), || LIFTED.store(true, SeqCst), esc_disarm_panic, esc_arm));
    assert!(!LIFTED.load(SeqCst), "an arm lifted the hold of a stop, if only for a moment");
    STOPPED.store(false, SeqCst);
    let stop_lands: fn() = || {
        STOPPED.store(true, SeqCst);
        esc_disarm_panic();
        esc_release_holds(|_| false);
    };
    assert!(!arm_past_own_holds(|| STOPPED.load(SeqCst), stop_lands, esc_disarm_panic, esc_arm));
    assert_eq!(pwm::pwm_held(CH as u32), Some(0), "the lift took the hold of a stop that landed with it");
    assert!(!esc_is_armed());

    let wire = include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs");
    assert!(wire.contains("        || estop::stop_holds_noted() || estop::estop_is_active(),\n        || esc::esc_release_holds(|ch| held(kind::KIND_ESC, ch)),\n        esc::esc_disarm_panic,\n        esc::esc_arm,\n"));
    let console = include_str!("../../../../crates/domains/robot/safety-core/src/console.rs");
    assert!(console.contains("arm_escs: crate::actuation::arm_escs,"));
}
