// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The arm step arms the ESCs, then the controller, and only the controller's acceptance and a clear latch keep it.
use super::esc::*;
use super::esc_rule::{arm_escs_then_flight, ArmSteps};
use super::safety::*;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};

static FLIGHT_ON: AtomicBool = AtomicBool::new(false);
static ESC_ARMS: AtomicU32 = AtomicU32::new(0);
static FLIGHT_ACCEPTS: AtomicBool = AtomicBool::new(true);

fn outputs_on() -> usize {
    (0..4).filter(|&c| azos_drv_actuator::pwm::pwm_enabled(c)).count()
}

/// One 1 kHz flight tick: an armed controller writes a throttle, and a refusal latches the failsafe.
fn flight_tick() {
    if FLIGHT_ON.load(SeqCst) && !esc_set_throttle(0, 0) {
        Held::FlightFailsafe.stop(true, 0);
    }
}

fn arm_escs() -> bool {
    ESC_ARMS.fetch_add(1, SeqCst);
    let armed = esc_arm();
    flight_tick();
    armed
}

fn arm_flight() -> bool {
    if !FLIGHT_ACCEPTS.load(SeqCst) {
        return false;
    }
    FLIGHT_ON.store(true, SeqCst);
    flight_tick();
    true
}

fn disarm_flight() {
    FLIGHT_ON.store(false, SeqCst);
}

fn end_flight() -> bool {
    disarm_flight();
    true
}

fn steps() -> ArmSteps {
    ArmSteps {
        arm_escs, disarm_escs: esc_disarm, arm_flight, end_flight, refused: estop_is_active, arming: estop_arming,
        armed: || FLIGHT_ON.load(SeqCst) && esc_is_armed(),
    }
}

fn arm_as_the_latch_lands() -> bool {
    let armed = esc_arm();
    estop_activate();
    armed
}

fn start() {
    estop_release(ReleaseAuthority::for_test());
    Held::FlightFailsafe.stop(false, 0);
    esc_init(4);
    esc_disarm();
    FLIGHT_ON.store(false, SeqCst);
    FLIGHT_ACCEPTS.store(true, SeqCst);
    ESC_ARMS.store(0, SeqCst);
}

fn console_arm() -> bool {
    arm_escs_then_flight(&steps())
}

fn nothing_armed() {
    assert_eq!(outputs_on(), 0, "no PWM output may be enabled");
    assert!(!esc_is_armed());
    assert!(!FLIGHT_ON.load(SeqCst));
}

/// **Canary** (`esc-arm-unconditional-canary`): the arm runs under a held latch, and keeps the ESCs when the controller refuses.
#[test]
fn arm_under_latch_is_refused() {
    let _g = super::envelope::serial();
    start();
    estop_activate();
    assert!(!console_arm(), "the arm must be refused under the latch");
    assert_eq!(ESC_ARMS.load(SeqCst), 0, "a held latch leaves the ESC outputs alone");
    nothing_armed();
    estop_release(ReleaseAuthority::for_test());
    start();
    FLIGHT_ACCEPTS.store(false, SeqCst);
    assert!(!console_arm(), "a controller that refuses refuses the arm");
    nothing_armed();
    let shell = include_str!("../../../../crates/domains/robot/safety-core/src/console.rs");
    assert!(!shell.contains("esc::esc_arm();"), "the console arms the ESCs on its own");
    assert!(shell.contains("arm_escs_then_flight"), "the console does not go through the shared arm step");
}

/// **Canary** (`esc-arm-recheck-canary`): the latch is not read again after the arm.
#[test]
fn latch_during_arm_disarms() {
    let _g = super::envelope::serial();
    start();
    assert!(!estop_is_active());
    let mut s = steps();
    s.arm_escs = arm_as_the_latch_lands;
    assert!(!arm_escs_then_flight(&s), "an arm that raced the latch is refused");
    nothing_armed();
    estop_release(ReleaseAuthority::for_test());
}

fn arm_across_a_stop_and_release() -> bool {
    let armed = esc_arm();
    estop_activate();
    estop_release(ReleaseAuthority::for_test());
    armed
}

/// **Canary** (`esc-arm-recheck-canary`): a stop and its release during the arm leave the latch clear, and only the arming number shows it.
#[test]
fn arm_across_stop_release() {
    let _g = super::envelope::serial();
    start();
    let mut s = steps();
    s.arm_escs = arm_across_a_stop_and_release;
    assert!(!arm_escs_then_flight(&s), "an arm granted before a stop and its release stood");
    nothing_armed();
}

/// **Canary** (`esc-arm-order-canary`): the controller arms first, so the tick between the two steps is refused its throttle.
#[test]
fn mid_arm_tick_skips_failsafe() {
    let _g = super::envelope::serial();
    start();
    assert!(console_arm());
    assert!(!estop_is_active(), "a genuine arm latched the flight failsafe");
    assert_ne!(held_asserted(), Some(Held::FlightFailsafe));
    assert!(esc_is_armed() && FLIGHT_ON.load(SeqCst));
    esc_disarm();
    disarm_flight();
    estop_release(ReleaseAuthority::for_test());
}

/// Mutant `arm-step-ignores-escs`: the controller is armed over ESCs that refused.
#[test]
fn refused_escs_refuse_arm() {
    let _g = super::envelope::serial();
    start();
    let held = azos_drv_actuator::pwm::hold_channel_for_test(1);
    assert!(!console_arm(), "a drone with a held motor armed");
    nothing_armed();
    drop(held);
    assert!(console_arm());
    esc_disarm();
    disarm_flight();
}

/// Mutant `arm-step-rearms-in-flight`: a second arm writes 0 to the ESCs of a drone that flies.
#[test]
fn second_arm_leaves_throttles() {
    let _g = super::envelope::serial();
    start();
    clear_hooks_for_test();
    assert!(console_arm());
    assert!(esc_set_throttle(3, 600));
    let held = azos_drv_actuator::pwm::hold_channel_for_test(1);
    assert!(console_arm(), "a repeated arm was refused, and a refused arm disarms");
    drop(held);
    assert_eq!(azos_drv_actuator::pwm::pwm_duty_pct(3), Some(60), "a repeated arm cut a flying drone");
    assert_eq!(ESC_ARMS.load(SeqCst), 1);
    esc_disarm();
    disarm_flight();
}

#[test]
fn arm_enables_outputs_at_zero() {
    let _g = super::envelope::serial();
    start();
    assert!(console_arm());
    assert_eq!(outputs_on(), 4);
    assert!((0..4).all(|c| azos_drv_actuator::pwm::pwm_duty_pct(c) == Some(0)));
    assert!(esc_is_armed());
    esc_disarm();
}

#[test]
fn disarm_disables_outputs() {
    let _g = super::envelope::serial();
    start();
    assert!(console_arm());
    esc_disarm();
    assert_eq!(outputs_on(), 0);
    assert!(!esc_is_armed());
    esc_disarm();
    assert_eq!(outputs_on(), 0, "and a second disarm changes nothing");
}
