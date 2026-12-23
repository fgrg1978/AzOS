// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An ESC or a wheel that refuses a write keeps what it had, and nobody reads it as stopped or arms over it.

use super::esc::*;
use azos_drv_actuator::pwm::pwm_duty_pct as pwm_pct;

fn armed() {
    esc_init(4);
    assert!(esc_arm());
}

fn done() {
    esc_disarm();
    clear_hooks_for_test();
}

/// A channel that refused its disarm keeps turning with the ESCs disarmed: every later tick asks it again, and only the first says it.
/// Mutants `esc-disarmed-reads-done`, `esc-refusal-said-every-tick`.
#[test]
fn refused_disarm_asked_next_tick() {
    let _g = super::envelope::serial();
    clear_hooks_for_test();
    armed();
    assert!(esc_set_throttle(3, 600));
    let dead = azos_drv_actuator::pwm::refuse_every_write_for_test(3);
    assert!(!esc_zero_or_disarm(4));
    assert!(!esc_is_armed());
    assert!(!esc_zero_or_disarm(4), "a channel that turns was reported at 0");
    assert_eq!((pwm_pct(3), esc_get_throttle(3)), (Some(60), 600));
    drop(dead);
    assert!(esc_zero_or_disarm(4));
    assert_eq!((pwm_pct(3), esc_get_throttle(3)), (Some(0), 0), "nobody asked the channel again");
    let news = [true, true, false, false, true].map(esc_refusal_is_new);
    assert_eq!(news, [true, false, false, false, true], "a refusal is news once");
    assert!(!esc_refusal_is_new(false));
    done();
}

/// Mutant `esc-panic-disarm-forgets`: the throttle reads 0 while the channel turns, and no later stop asks it.
#[test]
fn refused_panic_disarm_keeps_throttle() {
    let _g = super::envelope::serial();
    clear_hooks_for_test();
    armed();
    assert!(esc_set_throttle(3, 700));
    let dead = azos_drv_actuator::pwm::refuse_every_write_for_test(3);
    esc_disarm_panic();
    assert_eq!((pwm_pct(3), esc_get_throttle(3)), (Some(70), 700));
    assert!(!esc_is_armed());
    drop(dead);
    assert!(esc_zero_or_disarm(4));
    assert_eq!((pwm_pct(3), esc_get_throttle(3)), (Some(0), 0));
    done();
}

/// A held channel is a dead motor from the first throttle, and one that refuses its zero is no motor to fly on.
/// Mutants `esc-arm-over-hold`, `esc-arm-ignores-refusal`.
#[test]
fn an_arm_needs_every_channel() {
    let _g = super::envelope::serial();
    clear_hooks_for_test();
    esc_init(4);
    esc_disarm();
    let on = || (0..4).any(azos_drv_actuator::pwm::pwm_enabled);
    let held = azos_drv_actuator::pwm::hold_channel_for_test(2);
    assert!(!esc_arm(), "armed with a motor a stop holds");
    assert!(!esc_is_armed() && !on());
    drop(held);
    let refusal = azos_drv_actuator::pwm::refuse_channel_for_test(3);
    assert!(!esc_arm(), "armed with a channel that refused its zero");
    assert!(!esc_is_armed() && !on(), "a refused arm left an output on");
    drop(refusal);
    assert!(esc_arm() && esc_is_armed());
    done();
}

/// A board without a PWM controller has nothing on that channel to stop. A channel that is there and refuses is still said.
/// Mutant `esc-absent-reads-refused`.
#[test]
fn absent_channel_refuses_nothing() {
    let _g = super::envelope::serial();
    clear_hooks_for_test();
    esc_init(4);
    let gone = azos_drv_actuator::pwm::absent_channel_for_test(2);
    assert!(esc_disarm_confirmed(), "a channel the board does not have was said to keep its throttle");
    assert!(!esc_arm() && !esc_is_armed(), "armed with a motor that is not there");
    drop(gone);
    let dead = azos_drv_actuator::pwm::refuse_every_write_for_test(2);
    assert!(!esc_disarm_confirmed());
    drop(dead);
    done();
}

/// No table entry names the pins and the channel of a refused wheel, so the claim is what keeps the generic ports off its bridge.
/// Mutants `refused-wheel-unclaimed`, `refused-wheel-keeps-duty`.
#[test]
fn refused_wheel_claimed_at_rest() {
    use azos_drv_actuator::{pwm, pwm_claim};
    use azos_drv_gpio::claim;
    let _g = super::envelope::serial();
    const CH: u32 = 6;
    assert_eq!(pwm::pwm_set_duty_pct(CH, 50), 0);
    let refusal = pwm::refuse_channel_for_test(CH);
    assert_eq!(azos_robot::motor_init(2, CH, 44, 45), -1);
    drop(refusal);
    assert!(claim::claimed(44) && claim::claimed(45) && pwm_claim::claimed(CH), "a generic port drives the bridge of a refused wheel");
    assert_eq!(pwm::pwm_duty_pct(CH), Some(0), "the refused wheel kept its duty");
}
