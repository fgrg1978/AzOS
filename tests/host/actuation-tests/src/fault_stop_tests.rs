// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A fault of the machine, a program and the companion never cut a vehicle in the air: it lands, and the stop is taken once it is disarmed. A person's stop cuts.

use crate::estop::{self, ReleaseAuthority};
use crate::fault_stop::{self, Fault, Outcome};
use crate::power_down;
use crate::watchdog::{self, FLIGHT_ARMED, FLIGHT_HEARTBEAT};
use crate::watchdog_tests::{code, cut, Robot, HELD, IN_ONE_STEP, MS, STOPS};
use beh_test_drivers::clint;
use std::sync::atomic::Ordering::SeqCst;

const HANG: Fault = Fault { source: estop::ESTOP_ACTION_HANG, detail: 7, durable: true };
const MANAGER: Fault = Fault { source: estop::ESTOP_ACTION_MANAGER_LOST, detail: 0, durable: false };

/// One turn of the flight loop, in its order. Nothing in it reads a clock to end a landing.
fn flight_tick() {
    if !FLIGHT_ARMED.load(SeqCst) {
        estop::land_clear();
        fault_stop::landed();
    }
}

fn release() {
    estop::estop_release(ReleaseAuthority::for_test());
}

/// The latch is on its way to the medium, and a reset replays it.
fn latch_recorded() -> bool {
    crate::logger::logger_latch_stats().2
}

/// Mutants `fault-stop-cuts-flight`, `fault-stop-no-landing`, `fault-stop-no-hold`, `fault-stop-forgotten`, `fault-stop-hold-kept`.
#[test]
fn flying_fault_lands_then_stops() {
    let _r = Robot::new(true, true);
    clint::set_test_time(1_000);
    let asked = fault_stop::stop(HANG);
    assert_eq!((asked, asked.is_new()), (Outcome::Landing { first: true }, true));
    // As the robot's own ground hold does.
    estop::note_stop_holds();
    assert_eq!((cut(), STOPS.load(SeqCst)), ((false, false), 0), "the motors were cut in the air");
    assert!(estop::take_land_request() && fault_stop::waiting(), "nobody asked the flight loop to land");
    assert_ne!(HELD.load(SeqCst), 0, "the wheels and the pump run on");
    let again = fault_stop::stop(HANG);
    assert_eq!((again, again.is_new()), (Outcome::Landing { first: false }, false), "one record per source and flight");
    for hour in 0..24 {
        clint::set_test_time(1_000 + hour * 3_600_000 * MS);
        flight_tick();
        assert!(!estop::estop_is_active() && STOPS.load(SeqCst) == 0, "cut in the air after {hour} h");
    }
    assert_eq!(STOPS.load(SeqCst), 0);

    FLIGHT_ARMED.store(false, SeqCst);
    flight_tick();
    assert!(estop::estop_is_active() && !fault_stop::waiting(), "the fault was forgotten with the landing");
    assert_eq!(STOPS.load(SeqCst), 1);
    flight_tick();
    assert_eq!(STOPS.load(SeqCst), 1, "the stop is taken once");
    release();
    assert!(!estop::stop_holds_noted(), "a hold outlives the operator's release");
}

/// Mutant `fault-stop-ground-lands`.
#[test]
fn ground_fault_stops_at_once() {
    let _r = Robot::new(false, true);
    assert_eq!(fault_stop::stop(HANG), Outcome::Stopped);
    assert_eq!(STOPS.load(SeqCst), 1);
    assert!(estop::estop_is_active() && !fault_stop::waiting() && !estop::landing());
    assert_eq!(fault_stop::stop(HANG), Outcome::Held);
    release();
}

/// A program switched out between the look and the stop would cut a drone that took off meanwhile.
///
/// Mutant `fault-stop-look-apart`.
// REQ: SC-ESTOP-009
#[test]
fn look_and_stop_one_step() {
    let stops: [(&str, fn()); 4] = [
        ("fault", || { fault_stop::stop(HANG); }),
        ("lock-free fault", || { fault_stop::stop_lock_free(HANG); }),
        ("program", || { fault_stop::by_program(42); }),
        ("power-off", || assert!(power_down::begin())),
    ];
    for (who, stop) in stops {
        let _r = Robot::new(false, true);
        IN_ONE_STEP.store(false, SeqCst);
        stop();
        assert!(estop::estop_is_active() && IN_ONE_STEP.load(SeqCst), "{who}: its stop can land after a take-off");
        release();
    }
}

/// An output that refuses its safe state goes on with what the missed op left on it. The ground machine stops, without waiting for a lock the stalled op may hold; a drone in the air lands. The op that returns late asks again.
///
/// Mutants `refused-safe-state-recorded-only`, `refused-safe-state-waits-for-locks`, `late-refusal-dropped`, `lock-free-stop-cuts-flight`.
// REQ: SC-SAFE-001
#[test]
fn refused_safe_state_stops() {
    use crate::effect_gate::{Class, KIND_MOTOR};
    use crate::safe_state;
    for flying in [false, true] {
        let _r = Robot::new(flying, true);
        safe_state::register(KIND_MOTOR, |_, _| false, |_, _| true, |_| true);
        safe_state::clear_holds_for_test();
        clint::set_test_time(1_000);
        let op = safe_state::arm(&crate::tests::effect(Class::Reversible, 1), 0, 1).expect("a free slot");
        clint::set_test_time(2_000);
        assert_eq!(safe_state::sweep(2_000), 1);
        assert_eq!((cut(), STOPS.load(SeqCst)), ((!flying, !flying), 0), "flying {flying}");
        let arming = estop::estop_arming();
        assert!(!safe_state::complete(op));
        assert_eq!(estop::estop_arming() != arming, !flying, "the refusal after the late op was dropped");
        if flying {
            assert_eq!(cut(), (false, false), "a program's late op cut a drone in the air");
            assert!(estop::take_land_request() && fault_stop::waiting() && HELD.load(SeqCst) != 0);
            FLIGHT_ARMED.store(false, SeqCst);
            flight_tick();
            assert!(estop::estop_is_active(), "the refusal was forgotten with the landing");
        }
        safe_state::register(KIND_MOTOR, |_, _| true, |_, _| true, |_| true);
        safe_state::clear_holds_for_test();
        release();
    }
}

/// A device that takes the safe state its row names is held there, whichever it is, and the machine goes on. An op the driver does not know is a refusal.
///
/// Mutant `held-op-forgotten`.
// REQ: SC-SAFE-001
#[test]
fn taken_safe_state_only_holds() {
    use crate::effect_gate::{Class, KIND_MOTOR};
    use crate::safe_state;
    const BRAKE: u8 = 3;
    let _r = Robot::new(false, true);
    safe_state::register(KIND_MOTOR, |_, op| op == BRAKE, |_, _| true, |_| true);
    for (safe_op, taken) in [(BRAKE, true), (255, false)] {
        safe_state::clear_holds_for_test();
        assert_eq!(safe_state::held_op(KIND_MOTOR, 1), None);
        clint::set_test_time(1_000);
        let op = safe_state::arm(&crate::tests::effect(Class::Reversible, 1), 0, safe_op).expect("a free slot");
        clint::set_test_time(2_000);
        assert!(!safe_state::complete(op), "the op was late");
        assert_eq!(estop::estop_is_active(), !taken, "safe op {safe_op}");
        assert_eq!(safe_state::held_op(KIND_MOTOR, 1), Some(safe_op));
    }
    safe_state::register(KIND_MOTOR, |_, _| true, |_, _| true, |_| true);
    safe_state::clear_holds_for_test();
    release();
}

/// A commander that ends and a silent command channel leave no wheel turning: the first stops the machine, the second asks the wheel on every tick.
///
/// Mutants `lost-commander-refusal-printed`, `safe-stop-asked-once`, `braked-wheel-left-to-roll`, `braked-wheel-one-mode`, `braked-wheel-after-beat`, `safe-stop-coasts-the-brake`.
#[test]
fn refused_wheel_stop_is_answered() {
    let exit = code(include_str!("../../../../kernel/src/boot/sched/exit.rs"));
    let lost = exit.split("fncommander_lost(").nth(1).expect("the loss is answered");
    let stop = lost.find("letturning=taken&!stopped;ifturning!=0&&!cfg!(feature=\"commander-exit-nostop-canary\"){let_=fault_stop::stop(fault_stop::Fault{source:estop::ESTOP_ACTION_SAFE_STATE_REFUSED,").expect("a refused coast is only printed");
    assert!(stop < lost.find("log_safety_violation_durable(").expect("the record"), "the wheel turns while the record is written");
    let wheels = code(include_str!("../../../../crates/domains/robot/safety-core/src/rt_motor.rs"));
    assert!(wheels.contains("iffired&&!safe_mode{turning=azos_robot::motor_rest_wheels(crate::actuation::WHEELS,rest);"));
    assert!(wheels.contains("elseiffired{turning=azos_robot::motor_rest_wheels(turning,rest);"), "a wheel that refused the safe stop is not asked again");
    let (before, after) = wheels.split_once("let_=azos_robot::motor_rest_wheels(braked(),rest);").expect("a stop leaves a braked wheel to roll");
    let tick = &before[before.rfind("loop{").expect("the control loop") + "loop{".len()..];
    assert!(tick.contains("iffired&&!safe_mode{") && tick.contains("elseiffired{"), "the modes moved");
    assert_eq!(tick.matches('{').count(), tick.matches('}').count(), "the brake is put back in some modes only");
    assert!(!["continue;", "return;", "break;"].iter().any(|out| tick.contains(out)), "a mode leaves the tick before the brake is put back");
    assert!(!tick.contains(".fetch_add(1,") && after.contains(".fetch_add(1,"), "the loop beats before the brake is put back");
    assert!(wheels.contains("matchheld_op(KIND_MOTOR,id){Some(op)ifazos_syscall::motor_host::rests_at_brake(op)=>(azos_robot::MotorDir::Brake,0),Some(_)=>(azos_robot::MotorDir::Coast,0),None=>(dir,speed_pct),}"));
    let wire = code(include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs"));
    assert!(wire.contains("BootHook::Tasks(|_|{azos_syscall::motor_host::say_unknown_safe_states();}),"), "an unknown safe state is found at the first miss");
}

/// No robot but a drone is let arm. One that did has nothing to land: it stops as fast as one that never armed.
///
/// Mutants `fault-stop-wheels-land`, `flight-loop-type-unsaid`.
#[test]
fn armed_wheels_stop_at_once() {
    let _r = Robot::new(true, true);
    fault_stop::set_drone(false);
    assert_eq!(fault_stop::stop(MANAGER), Outcome::Stopped, "a ground robot was asked to land");
    assert_eq!(STOPS.load(SeqCst), 1);
    assert!(!fault_stop::waiting() && !estop::landing());
    release();
    assert!(power_down::begin(), "a ground robot with its ESCs armed cannot be switched off");
    release();
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    assert!(flight.contains("fault_stop::set_drone(azos_behavior::landing::is_drone());watchdog::FLIGHT_ARMED.store(armed,"));
}

/// The timer froze and took the flight loop with it: no interrupt judges that loop, so the system watchdog does, by the image's choice.
///
/// Mutants `dead-flight-never-cut`, `dead-flight-choice-ignored`, `frozen-landing-unflown`.
#[test]
fn frozen_timer_ends_unflown_landing() {
    for cuts in [true, false] {
        let _r = Robot::new(true, cuts);
        let beat = || FLIGHT_HEARTBEAT.fetch_add(1_000, SeqCst);
        fault_stop::stop(HANG);
        beat();
        assert!(!watchdog::dead_flight_is_cut(1_000 * MS));
        beat();
        assert!(!watchdog::dead_flight_is_cut(2_000 * MS), "cut under a live flight loop");
        assert!(!watchdog::dead_flight_is_cut(2_020 * MS), "cut inside the bound");
        assert_eq!(watchdog::dead_flight_is_cut(2_021 * MS), cuts, "ESTOP_STALL_FLIGHT_CUT={cuts}");
        fault_stop::landed();
        assert!(estop::estop_is_active());
        FLIGHT_ARMED.store(false, SeqCst);
        assert!(!watchdog::dead_flight_is_cut(9_000 * MS), "nothing is armed");
        release();
    }
    let wdt = code(include_str!("../../../../crates/core/actuation/src/sys_wdt.rs"));
    assert!(wdt.contains("iffrozen_count>=WDT_FROZEN_THRESHOLD&&crate::watchdog::dead_flight_is_cut(azos_time::awake_now())&&crate::fault_stop::waiting(){crate::fault_stop::landed();"));
}

/// The flight loop comes back while the system watchdog takes its stop: the one that finds nothing latches nothing.
///
/// Mutant `fault-stop-taken-twice`.
#[test]
fn stop_is_taken_by_one() {
    let _r = Robot::new(true, true);
    fault_stop::take(0);
    assert!(!estop::estop_is_active() && STOPS.load(SeqCst) == 0, "a stop nobody asked for");
}

/// A machine that has to go down waits for the ground too: no clock cuts the motors, whichever fault came second.
#[test]
fn landing_outlasts_every_clock() {
    let _r = Robot::new(true, true);
    clint::set_test_time(1_000);
    for fault in [HANG, MANAGER, MANAGER] {
        assert!(matches!(fault_stop::stop(fault), Outcome::Landing { .. }));
        for hour in 0..24 {
            clint::set_test_time(1_000 + hour * 3_600_000 * MS);
            flight_tick();
            assert!(!estop::estop_is_active() && STOPS.load(SeqCst) == 0, "cut in the air after {hour} h");
        }
    }
    FLIGHT_ARMED.store(false, SeqCst);
    flight_tick();
    assert_eq!(fault_stop::stop(MANAGER), Outcome::Held, "the caller goes on");
    assert_eq!(STOPS.load(SeqCst), 2);
    release();
}

/// A machine that resets comes back released; a fault that must outlive the reset is recorded, whichever asked first.
///
/// Mutants `fault-stop-unrecorded`, `fault-stop-durable-dropped`.
#[test]
fn landed_latch_is_recorded() {
    for (faults, recorded) in [(&[MANAGER][..], false), (&[HANG], true), (&[MANAGER, HANG], true), (&[HANG, MANAGER], true)] {
        let _r = Robot::new(true, true);
        crate::logger::logger_flusher_pass();
        for f in faults {
            fault_stop::stop(*f);
        }
        assert!(!latch_recorded(), "a landing was recorded as a latch");
        crate::logger::logger_set_rt_probe(|| true);
        FLIGHT_ARMED.store(false, SeqCst);
        flight_tick();
        crate::logger::logger_set_rt_probe(|| false);
        assert_eq!(latch_recorded(), recorded, "{faults:?}");
        crate::logger::logger_flusher_pass();
        release();
    }
}

/// A person's stop during the landing cuts, and the fault behind it no longer waits for the ground.
///
/// Mutant `fault-stop-under-latch`.
#[test]
fn kill_switch_cuts_a_landing() {
    let _r = Robot::new(true, true);
    fault_stop::stop(MANAGER);
    assert!(estop::estop_stop(estop::ESTOP_ACTION_KILL_SWITCH, 0));
    assert_eq!(STOPS.load(SeqCst), 1, "the motors run on");
    assert_eq!(fault_stop::stop(MANAGER), Outcome::Held);
    FLIGHT_ARMED.store(false, SeqCst);
    flight_tick();
    assert!(!fault_stop::waiting());
    release();
}

/// Mutant `power-down-no-landing`: a critical trip in the air is refused for ever and nobody brings the vehicle down.
#[test]
fn critical_trip_brings_it_down() {
    let _r = Robot::new(true, true);
    clint::set_test_time(1_000);
    assert!(!power_down::begin());
    power_down::bring_down();
    assert!(fault_stop::waiting() && !estop::estop_is_active());
    assert!(!power_down::begin(), "granted before it is down");
    flight_tick();
    assert!(!power_down::begin(), "the power-off cuts the motors in the air");
    FLIGHT_ARMED.store(false, SeqCst);
    flight_tick();
    assert!(power_down::begin());
    assert!(!latch_recorded(), "the next boot would come up latched");
    release();
    let thermal = code(include_str!("../../../../kernel/src/boot/thermal.rs"));
    assert!(thermal.contains("=azos_syscall::handlers::power_off_orderly();azos_actuation::power_down::bring_down();"), "the trip only asks for the power-off");
}

/// Every fault that latches goes through the rule, and the flight loop carries it out.
///
/// Mutants `stack-overflow-cuts-flight`, `flight-loop-fault-unheard`, `flight-loop-fault-unstopped`,
/// `rc-loss-cuts-flight`.
#[test]
fn faults_ask_the_rule() {
    let wdt = code(include_str!("../../../../crates/core/actuation/src/sys_wdt.rs"));
    for source in ["HANG", "STACK_OVERFLOW", "TIMER_FROZEN"] {
        assert_eq!(wdt.matches(&format!("=fault_stop(crate::estop::ESTOP_ACTION_{source},")).count(), 1, "{source}");
    }
    assert!(!wdt.contains("latch_and_stop(") && !wdt.contains("estop_stop("), "the system watchdog cuts by itself");
    let flight = code(include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs"));
    assert!(flight.contains("if!armed{estop::land_clear();fault_stop::landed();}"));
    assert!(flight.contains("if(estop::take_land_request()||fault_stop::waiting())&&armed&&"));
    let enforce = code(include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"));
    assert!(enforce.contains("letflies=azos_behavior::landing::is_drone()&&azos_actuation::fault_stop::in_flight();"));
    assert!(enforce.contains("lost.filter(|_|azos_limits::RC_FAILSAFE_ESTOP&&!flies);"), "a lost link cuts a drone in the air");
}

/// Who may ask for a stop and is no person.
const SOFTWARE: [(&str, fn() -> Outcome); 2] = [("companion", fault_stop::by_companion), ("program", || fault_stop::by_program(42))];

/// A person's stops, as their pollers and the ingress take them.
const PERSON: [(&str, fn()); 3] = [
    ("stop pin", || { assert_eq!(estop::Held::KillSwitch.stop(true, 0), Some(true)); }),
    ("receiver", || { assert_eq!(estop::Held::RcKill.stop(true, 2_000), Some(true)); }),
    ("verified STOP", || { assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0)); }),
];

fn person_lets_go() {
    let _ = estop::Held::KillSwitch.stop(false, 0);
    let _ = estop::Held::RcKill.stop(false, 0);
}

/// Mutants `companion-stop-cuts-flight`, `program-stop-cuts-flight`, `landing-told-as-stopped`, `companion-stop-forgotten-at-reset`,
/// `program-stop-forgotten-at-reset`.
// REQ: SC-ESTOP-009
#[test]
fn software_stop_lands_a_drone() {
    for (who, ask) in SOFTWARE {
        let _r = Robot::new(true, true);
        clint::set_test_time(1_000);
        crate::logger::logger_flusher_pass();
        let did = ask();
        assert_eq!((did, did.is_landing()), (Outcome::Landing { first: true }, true), "{who}");
        assert_eq!((cut(), STOPS.load(SeqCst)), ((false, false), 0), "{who} cut the motors in the air");
        assert!(estop::take_land_request() && fault_stop::waiting(), "{who}: nobody asked the flight loop to land");
        assert_ne!(HELD.load(SeqCst), 0, "{who}: the wheels and the pump run on");
        assert_eq!(ask(), Outcome::Landing { first: false }, "{who}: a loop of stops writes one record");
        for hour in 0..24 {
            clint::set_test_time(1_000 + hour * 3_600_000 * MS);
            flight_tick();
            assert!(!estop::estop_is_active() && STOPS.load(SeqCst) == 0, "{who}: cut in the air after {hour} h");
        }
        assert!(!latch_recorded(), "{who}: the landing was recorded as a latch");
        crate::logger::logger_set_rt_probe(|| true);
        FLIGHT_ARMED.store(false, SeqCst);
        flight_tick();
        crate::logger::logger_set_rt_probe(|| false);
        assert!(estop::estop_is_active() && STOPS.load(SeqCst) == 1, "{who}: the stop was forgotten with the landing");
        assert!(latch_recorded(), "{who}: a reset comes back released");
        let did = ask();
        assert_eq!((did, did.is_landing()), (Outcome::Held, false), "{who}: told of a landing that is over");
        crate::logger::logger_flusher_pass();
        release();
    }
}

/// On the ground, and on wheels with armed ESCs, software stops as fast as a person.
///
/// Mutant `fault-stop-wheels-land`.
// REQ: SC-ESTOP-009
#[test]
fn software_stops_ground_at_once() {
    for (who, ask) in SOFTWARE {
        for (flying, drone) in [(false, true), (false, false), (true, false)] {
            let _r = Robot::new(flying, true);
            fault_stop::set_drone(drone);
            let did = ask();
            assert_eq!((did, did.is_landing()), (Outcome::Stopped, false), "{who}, armed {flying}, drone {drone}");
            assert_eq!(STOPS.load(SeqCst), 1);
            assert!(estop::estop_is_active() && !fault_stop::waiting() && !estop::landing());
            release();
        }
    }
}

/// In the air a person cuts at once, also over the landing the software asked for.
///
/// Mutant `kill-switch-lands`.
// REQ: SC-ESTOP-009
#[test]
fn person_cuts_a_flying_drone() {
    for (who, stop) in PERSON {
        for (first, ask) in [("nobody", None), ("companion", Some(SOFTWARE[0].1)), ("program", Some(SOFTWARE[1].1))] {
            for flying in [true, false] {
                let _r = Robot::new(flying, true);
                if let (Some(ask), true) = (ask, flying) {
                    assert!(ask().is_landing());
                }
                stop();
                assert!(estop::estop_is_active() && STOPS.load(SeqCst) == 1, "{who} did not cut, {first} asked before, armed {flying}");
                FLIGHT_ARMED.store(false, SeqCst);
                flight_tick();
                assert!(!fault_stop::waiting());
                person_lets_go();
                release();
            }
        }
    }
}

/// Whoever asks is told what was done: the program, the companion's engine, the companion, and the station on the line.
///
/// Mutants `program-told-stopped`, `companion-told-stopped`, `status-landing-unsaid`, `companion-answer-unsent`.
#[test]
fn caller_learns_of_the_landing() {
    let seams = code(include_str!("../../../../kernel/src/boot/seams.rs"));
    assert!(seams.contains("set_estop_handler(||StopTaken::of(azos_actuation::gate::ring3_estop().is_landing()));"));
    assert!(seams.contains(",arm_ring3_estop,"), "the program's stop has no handler");
    assert!(code(include_str!("../../../../crates/core/actuation/src/gate.rs")).contains("(seams.arm_ring3_estop)();"));
    let frames = code(include_str!("../../../../crates/domains/robot/safety-core/src/frames.rs"));
    assert!(frames.contains("returnStopTaken::of(did.is_landing());"));
    let ingress = code(include_str!("../../../../crates/domains/robot/safety-core/src/estop_in.rs"));
    assert!(ingress.contains("ifazos_actuation::estop::landing(){flags|=az::status::LANDING;}"));
    let engine = code(include_str!("../../../../userspace/services/companion_client/src/main.rs"));
    assert_eq!(engine.matches("*stopped=Mode::of_stop(").count(), 2, "the emergency flag and PKT_ESTOP");
    assert!(engine.contains("status_frame(&mutframe,mode,now_ms);ifsend_out(sock,&frame[..n],now_ms)?{*stopped=None;}"));
}

/// The task that reads the signed stop dies. A drone lands and a ground robot stops, and it is said once; the enforcement task that sees it is not the one that died.
///
/// Mutants `signed-stop-unwatched`, `signed-stop-beat-lost`.
#[test]
fn dead_stop_reader_is_seen() {
    let grace = 400 * MS;
    let passes = |from: u64, n: u64| (0..n).filter_map(|i| fault_stop::watch_signed_stop(from + i * 100 * MS, grace)).collect::<Vec<_>>();
    for flying in [true, false] {
        let _r = Robot::new(flying, true);
        assert!(passes(1, 100).is_empty(), "an image without the ingress has no reader to lose");
        assert_eq!(fault_stop::start_signed_stop(|| true), None);
        estop::set_boot_done(true);
        for i in 0..100 {
            fault_stop::signed_stop_beat();
            assert!(passes(1 + i * 100 * MS, 1).is_empty(), "a live reader was called dead");
        }
        assert!(passes(1 + 10_000 * MS, 4).is_empty(), "called dead inside its bound");
        let seen = passes(1 + 10_400 * MS, 10);
        let first = if flying { Outcome::Landing { first: true } } else { Outcome::Stopped };
        assert_eq!(seen.first(), Some(&first));
        assert_eq!(seen.iter().filter(|did| did.is_new()).count(), 1);
        assert_eq!(estop::estop_is_active(), !flying, "the motors were cut in the air");
        FLIGHT_ARMED.store(false, SeqCst);
        flight_tick();
        release();
    }
    let ingress = code(include_str!("../../../../crates/domains/robot/safety-core/src/estop_in.rs"));
    assert!(ingress.contains("loop{azos_actuation::fault_stop::signed_stop_beat();letnow=azos_time::now();tick(now);"));
    assert!(ingress.contains("fault_stop::start_signed_stop(||{azos_sched::try_task_create_affinity("), "a reader that is not made is not told");
    let wire = include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs");
    assert_eq!(wire.matches("BootHook::Tasks(crate::estop_in::create_ingress_task)").count(), 2);
    assert!(!wire.contains("Enforcer(&crate::estop_in"), "the signed stop dies with the enforcement task");
    let enforce = code(include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"));
    assert!(enforce.contains("azos_actuation::fault_stop::watch_signed_stop(now,"));
}

/// The reader of the signed stop never gets going: its task is not made, it never begins, or its first pass hangs. Each is a stop, with its record, and one that was not made is a stop again after a release.
///
/// Mutants `signed-stop-unmade-unsaid`, `signed-stop-unmade-released`, `signed-stop-boot-beat-lost`, `signed-stop-start-unbounded`, `signed-stop-start-short`.
#[test]
fn stop_reader_never_starts() {
    let grace = 400 * MS;
    let stopped_at = |beats: u32| {
        let _r = Robot::new(false, true);
        crate::logger::logger_flusher_pass();
        assert_eq!(fault_stop::start_signed_stop(|| true), None);
        estop::set_boot_done(true);
        for _ in 0..beats {
            fault_stop::signed_stop_beat();
        }
        let at = (0..200u64).find(|i| fault_stop::watch_signed_stop(1 + i * 100 * MS, grace).is_some());
        assert_eq!(estop::estop_is_active(), at.is_some());
        release();
        at.map(|i| i * 100)
    };
    assert_eq!(stopped_at(1), Some(500), "the first pass hangs");
    assert_eq!(stopped_at(0), Some(10_100), "it never begins");

    let _r = Robot::new(false, true);
    crate::logger::logger_flusher_pass();
    crate::logger::logger_set_rt_probe(|| true);
    assert_eq!(fault_stop::start_signed_stop(|| false), Some(Outcome::Stopped), "no task, and nobody is told");
    crate::logger::logger_set_rt_probe(|| false);
    assert!(estop::estop_is_active() && latch_recorded());
    crate::logger::logger_flusher_pass();
    release();
    assert_eq!(fault_stop::watch_signed_stop(1, grace), Some(Outcome::Stopped), "a release lets it move with no reader");
    assert!(estop::stop_reader_missing());
    release();
}

/// Two CPUs: the enforcement task runs on one while the other, with the reader in its queue, still waits for a CPU that says nothing. However long that takes, a healthy machine does not latch, and nothing moves until the reader has begun. The same when the reader has begun, and a wake then puts it on a CPU that runs nothing before the boot ends.
///
/// Mutants `signed-stop-clock-in-boot`, `signed-stop-begun-in-boot`, `begun-reader-moves-in-boot`, `signed-stop-start-short`, `signed-stop-reader-unseen`, `signed-stop-begun-before-beat`, `boot-end-unsaid`, `wheels-before-reader`.
#[test]
fn slow_boot_never_latches() {
    let grace = 400 * MS;
    let _r = Robot::new(false, true);
    assert!(!estop::stop_reader_missing(), "an image without the ingress waits for a reader");
    assert_eq!(fault_stop::start_signed_stop(|| { assert!(estop::stop_reader_missing()); true }), None);
    let mut now = 1;
    let mut watch = |ms: u64| {
        for _ in 0..ms / 100 {
            now += 100 * MS;
            assert_eq!(fault_stop::watch_signed_stop(now, grace), None, "a healthy machine latched");
        }
    };
    watch(60_000);
    estop::set_boot_done(true);
    watch(9_000);
    assert!(estop::stop_reader_missing(), "it moves with nobody to read the signed stop");
    fault_stop::signed_stop_beat();
    assert!(!estop::stop_reader_missing());
    for _ in 0..20 {
        watch(300);
        fault_stop::signed_stop_beat();
    }
    assert!(!estop::estop_is_active());

    // The task may run on another CPU before its create returns.
    crate::fault_stop::test_reset();
    assert_eq!(fault_stop::start_signed_stop(|| { fault_stop::signed_stop_beat(); true }), None);
    assert_eq!(estop::stop_reader(), estop::StopReader::Begun);
    // Its next wake puts it on a CPU that has not spoken, or on the boot CPU.
    let mut now = 1;
    let mut watch = |ms: u64| (0..ms / 100).any(|_| {
        now += 100 * MS;
        fault_stop::watch_signed_stop(now, grace).is_some()
    });
    assert!(!watch(6_000), "a healthy machine latched while it booted");
    assert!(estop::stop_reader_missing(), "it moves while the reader may be stuck");
    estop::set_boot_done(true);
    assert!(!estop::stop_reader_missing());
    assert!(!watch(400), "the clock ran during the boot");
    fault_stop::signed_stop_beat();
    assert!(!watch(400) && !estop::estop_is_active());
    assert!(watch(500), "a reader that never comes back from the boot is not missed");
    release();

    let stop = code(include_str!("../../../../crates/core/actuation/src/fault_stop.rs"));
    let beat = stop.split("pubfnsigned_stop_beat(").nth(1).unwrap();
    assert!(beat.find("SIGNED_STOP_BEAT.fetch_add(").unwrap() < beat.find("set_stop_reader(StopReader::Begun)").unwrap(),
            "the watcher can judge the wait by the short bound");
    let watchdog = code(include_str!("../../../../crates/core/actuation/src/watchdog.rs"));
    assert!(watchdog.contains("pubfnhw_init(){crate::estop::set_boot_done(true);"));
    let main = code(include_str!("../../../../kernel/src/main.rs"));
    let end = main.find("azos_actuation::watchdog::hw_init();").unwrap();
    assert!(main.find("ARCH_ENTRY.wake_secondaries(").unwrap() < end && end < main.find("ARCH_ENTRY.enter_scheduler(").unwrap());
    let enforce = code(include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"));
    assert!(enforce.contains("pubfnl0_cap(now:u64)->i32{ifazos_actuation::estop::stop_reader_missing(){return0;}L0.fresh("));
}

/// A kernel task made once the machine runs, in the air too, finds the task pool full: it is said, and nothing panics. A network poller there was no room for is made at a later turn.
///
/// Mutants `usb-disk-task-panics`, `poller-task-panics`, `kernel-host-task-panics`, `irq-thread-task-panics`, `no-room-never-retried`.
#[test]
fn late_tasks_never_panic() {
    let usb = code(include_str!("../../../../kernel/src/boot/usb.rs"));
    let turns = usb.split("fnnic_turn<").nth(1).expect("the USB task's turn moved");
    assert!(!turns.contains("task_create(") && !turns.contains("task_create_affinity("), "a full task pool resets the machine");
    assert!(turns.contains("ifnic.is_ready()&&!crate::start_net_poll()"), "a poller refused once is never made");
    let once = code(include_str!("../../../../kernel/src/boot/mod.rs"));
    let once = once.split("fnstart_once(").nth(1).unwrap();
    assert!(once.contains("task_create_if_room(name,entry,0,priority,cpu).is_some();if!made{started.store(false,Ordering::Release);}made}"));
    for (src, makes) in [
        (include_str!("../../../../kernel/src/tasks/net_poll.rs"), "crate::boot::start_once(&STARTED,\"net-poll\","),
        (include_str!("../../../../kernel/src/boot/net.rs"), "super::start_once(&STARTED,\"net-clients\","),
        (include_str!("../../../../kernel/src/drv_supervisor.rs"), "azos_sched::task_create_if_room(name,entry,0,priority,-1)else{"),
        (include_str!("../../../../kernel/src/boot/irq_host.rs"), "azos_sched::task_create_if_room(name,entry,arg,priority,cpuasi8).is_some()"),
    ] {
        assert!(code(src).contains(makes), "{makes}");
    }
}

/// A ground robot is live from its first move to the next stop, a pause between two moves included. While it is, no program changes what a person's stop depends on, and the button's pin is read on.
///
/// Mutants `ground-stop-settings-free`, `ground-live-outlives-stop`, `old-permit-takes-mark`.
#[test]
fn ground_stop_settings_hold() {
    use azos_common::envelope::{key_word, StopSetting};
    use azos_common::order::{note_moving, Permit};
    let button = StopSetting::Config { key: key_word(b"estop_gpio_pin") };
    let _r = Robot::new(false, true);
    fault_stop::set_drone(false);
    assert!(!fault_stop::live() && !fault_stop::holds_setting(42, button), "nothing has moved since the boot");
    let before = Permit::at(estop::estop_arming());
    note_moving(before);
    let base = azos_decision::total();
    assert!(fault_stop::live() && fault_stop::holds_setting(42, button), "a program takes the button from a running robot");
    let mut refused = 0;
    azos_decision::for_each(|r| if r.seq > base && r.subject == 42 && r.verdict == azos_decision::Verdict::Refuse as u8 { refused += 1 });
    assert_eq!(refused, 1, "the refusal is not recorded");
    assert_eq!(crate::estop_pin::wanted(crate::estop_pin::NO_PIN, Some(4), fault_stop::live()), 4);
    assert!(!fault_stop::in_flight(), "it has nothing to land");

    assert!(estop::estop_stop(estop::ESTOP_ACTION_KILL_SWITCH, 4));
    assert!(!fault_stop::live() && !fault_stop::holds_setting(42, button), "a stopped robot cannot be set up");
    release();
    assert!(!fault_stop::live(), "released, and nothing has moved yet");
    note_moving(Permit::at(estop::estop_arming()));
    note_moving(before);
    assert!(fault_stop::live(), "a write from before the stop took the mark of a later one away");
}

/// A program changes nothing a person's stop depends on while a drone flies, and the refusal is recorded. Before anything moves, and after the stop, it does.
///
/// Mutants `stop-setting-free-in-flight`, `stop-setting-unrecorded`, `stop-setting-held-at-rest`.
#[test]
fn stop_settings_hold_in_flight() {
    use azos_common::envelope::{is_stop_key, key_word, StopSetting};
    let key = key_word(b"estop_gpio_pin");
    let all = [StopSetting::Config { key }, StopSetting::ConfigDefaults, StopSetting::TickRate { hz: 10 },
               StopSetting::Nic { ifindex: 1 }, StopSetting::Address];
    let refusals = |base: u64| {
        let mut n = Vec::new();
        azos_decision::for_each(|r| if r.seq > base && r.rule == azos_decision::Rule::SafetyLine as u8 {
            assert_eq!((r.subject, r.verdict), (42, azos_decision::Verdict::Refuse as u8));
            n.push(r.n);
        });
        n
    };
    {
        let _r = Robot::new(true, true);
        let base = azos_decision::total();
        assert!(all.iter().all(|s| fault_stop::holds_setting(42, *s)), "a program can take the stop away in the air");
        assert_eq!(refusals(base), [[0xFF, key, 0x100], [0xFF, 0, 0x101], [0xFF, 10, 0x102], [0xFF, 1, 0x103], [0xFF, 0, 0x104]]);
        assert!(estop::estop_stop(estop::ESTOP_ACTION_KILL_SWITCH, 0));
        assert!(!fault_stop::holds_setting(42, all[0]), "the motors are off: nothing flies");
        FLIGHT_ARMED.store(false, SeqCst);
        release();
    }
    for (armed, drone) in [(false, true), (true, false)] {
        let _r = Robot::new(armed, true);
        fault_stop::set_drone(drone);
        let base = azos_decision::total();
        assert!(!all.iter().any(|s| fault_stop::holds_setting(42, *s)), "armed {armed}, drone {drone}");
        assert!(refusals(base).is_empty());
    }
    for held in ["estop_gpio_pin", "net_ip", "net_mask", "net_gateway", "dhcp", "sched_hz"] {
        assert!(is_stop_key(held.as_bytes()), "{held}");
    }
    assert!(!is_stop_key(b"pid_kp") && !is_stop_key(b"estop_gpio_pi"));
}

/// The reader keeps the pin the live machine armed with, whatever the setting says by now. At rest it follows the setting.
///
/// Mutant `stop-pin-follows-in-flight`.
#[test]
fn reader_keeps_pin_in_flight() {
    use crate::estop_pin::{wanted, NO_PIN};
    assert_eq!(wanted(NO_PIN, Some(4), true), 4, "the button stops being read");
    assert_eq!(wanted(9, Some(4), true), 4);
    assert_eq!(wanted(NO_PIN, Some(4), false), NO_PIN);
    assert_eq!(wanted(9, Some(4), false), 9);
    assert_eq!(wanted(9, None, true), 9);
    let switch = code(include_str!("../../../../crates/drivers/kill-switch/src/lib.rs"));
    assert!(switch.contains("estop_pin::wanted(azos_config::CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed),kept,azos_actuation::fault_stop::live());"));
    assert!(switch.contains("kept=armed.as_ref().map(|a|a.pin).or(kept);"));
}

/// Each way to such a setting asks first.
///
/// Mutants `config-set-asks-late`, `defaults-unasked`, `other-key-moves-address`, `nic-handover-unasked`, `flight-hold-unwired`, `dhcp-command-unasked`.
#[test]
fn every_stop_setting_asks() {
    let families = code(include_str!("../../../../crates/core/recovery/src/families.rs"));
    let set = families.split("pubfnconfig_set(").nth(1).unwrap();
    let ask = set.find("ifenvelope::is_stop_key(key)&&envelope::setting_held(").expect("config set does not ask");
    assert!(ask < set.find("cfg_set(key,val)").unwrap(), "asked after the store");
    let console = code(include_str!("../../../../crates/core/recovery/src/lib.rs"));
    assert!(console.contains("ifsetting_held(StopSetting::ConfigDefaults){"));
    assert!(console.contains("fncmd_dhcp(){ifazos_net::net_address_held(){"));
    assert!(console.contains("if!azos_actuation::fault_stop::live(){apply_network_and_tick();}"));
    assert_eq!((console.matches("net_set_ip(").count(), console.matches("configured_address(").count(), console.matches("sched_hz_set(").count()), (0, 1, 1), "another way past the hold");
    let nicq = code(include_str!("../../../../crates/core/syscall/src/nicq.rs"));
    assert!(nicq.find("setting_held(").expect("a program takes the interface of a live machine") < nicq.find("taken::take(").unwrap());
    let gate = code(include_str!("../../../../crates/core/actuation/src/gate.rs"));
    assert!(gate.contains("set_setting_hold(|s|fault_stop::holds_setting(azos_sched::current_task_tid(),s));"));
    let usb = code(include_str!("../../../../kernel/src/boot/usb.rs"));
    assert!(!usb.contains("dhcp_start(") && !usb.contains("net_set_ip("), "the USB NIC has a way of its own past the hold");
}
