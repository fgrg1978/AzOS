// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![cfg(test)]
//! A stop that lands between a writer's check and its write. Each test steps the two sides by hand through a seam the writer already has: the payload gate, the motor gate, the look closure.
use super::companion_protocol::{PayloadCmd, PAYLOAD_OFF, PAYLOAD_TYPE_SPRAY};
use super::payload::*;
use super::safety::*;
use azos_common::order::{write_fenced, Drive, Permit, MB_CALLS};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};

static GATE_MODE: AtomicU32 = AtomicU32::new(0);

/// A stop lands after the latch was read clear and before the write; mode 1 adds the signed release.
fn stop_in_gate(_e: &PayloadEffect, op: &mut dyn FnMut() -> bool) -> bool {
    estop_activate();
    payload_emergency_stop();
    if GATE_MODE.load(SeqCst) == 1 {
        estop_release(ReleaseAuthority::for_test());
    }
    op()
}

fn spray_on() -> PayloadCmd {
    PayloadCmd { payload_type: PAYLOAD_TYPE_SPRAY, channel: 0, value: PAYLOAD_OFF + 1, duration_ms: 0 }
}

fn payload_stopped_by(mode: u32) -> bool {
    let _g = super::flight_recorder::begin(0);
    estop_release(ReleaseAuthority::for_test());
    let _ = payload_spray(false);
    GATE_MODE.store(mode, SeqCst);
    set_payload_gate(stop_in_gate);
    let issued = payload_exec(spray_on());
    clear_payload_gate_for_test();
    let off = azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY) == 0 && !payload_spray_active();
    estop_release(ReleaseAuthority::for_test());
    let _ = payload_spray(false);
    !issued && off
}

/// A pump that runs is a live machine; one switched off never was.
///
/// Mutant `payload-move-unmarked`.
#[test]
fn a_running_pump_is_live() {
    let _g = super::flight_recorder::begin(0);
    estop_release(ReleaseAuthority::for_test());
    azos_common::order::clear_moving_for_tests();
    let off = PayloadCmd { value: PAYLOAD_OFF, ..spray_on() };
    assert!(payload_exec(off) && !azos_common::order::moved_since(estop_arming()));
    assert!(payload_exec(spray_on()) && azos_common::order::moved_since(estop_arming()));
    assert!(payload_exec(off));
    azos_common::order::clear_moving_for_tests();
}

/// Nothing acts before the signed stop has its reader. The pump may still be switched off.
///
/// Mutant `payload-before-reader`.
#[test]
fn payload_waits_for_reader() {
    use super::estop::{set_boot_done, set_stop_reader, StopReader};
    let _g = super::flight_recorder::begin(0);
    estop_release(ReleaseAuthority::for_test());
    let off = PayloadCmd { value: PAYLOAD_OFF, ..spray_on() };
    set_stop_reader(StopReader::Awaited);
    let early = (payload_exec(spray_on()), payload_spray_active(), payload_exec(off));
    set_stop_reader(StopReader::Begun);
    let booting = payload_exec(spray_on());
    set_boot_done(true);
    let late = payload_exec(spray_on());
    set_boot_done(false);
    set_stop_reader(StopReader::None);
    assert!(payload_exec(off));
    assert_eq!((early, booting, late), ((false, false, true), false, true));
}

/// Canary `payload-no-look-canary`: the write is not looked at again, so the pump stays on.
#[test]
fn payload_stop_after_check() {
    assert!(payload_stopped_by(0), "a stop between the check and the write left the pump on");
}

/// Canary `payload-no-look-canary`. The latch reads clear again, so only the arming number shows the stop.
#[test]
fn payload_stop_and_release() {
    assert!(payload_stopped_by(1), "a stop and its release between the check and the write left the pump on");
}

/// Canary `stop-look-skipped-canary`: the look never runs.
#[test]
fn write_then_fence_then_look() {
    let _g = super::envelope::serial();
    let mut at_write = 0;
    let at_look = std::cell::Cell::new(0);
    let mut order = Vec::new();
    let (_, stands) = write_fenced(
        Permit::at(1),
        || 1,
        || {
            at_look.set(MB_CALLS.load(SeqCst));
            false
        },
        |d| {
            order.push(d);
            if d == Drive::Asked {
                at_write = MB_CALLS.load(SeqCst);
            }
        },
    );
    assert!(!stands, "the look must run and its answer must be returned");
    assert_eq!(order, vec![Drive::Asked, Drive::Safe], "the retraction is the last write");
    assert!(at_look.get() > at_write, "no device fence between the write and the look");
}

#[test]
fn standing_write_kept() {
    let _g = super::envelope::serial();
    let mut order = Vec::new();
    let (_, stands) = write_fenced(Permit::at(1), || 1, || true, |d| order.push(d));
    assert!(stands);
    assert_eq!(order, vec![Drive::Asked]);
}

/// Canary `stop-look-skipped-canary`. The latch reads clear again, so only the arming number against the permit shows the stop.
#[test]
fn permit_older_than_arming() {
    let _g = super::envelope::serial();
    let mut order = Vec::new();
    let (_, stands) = write_fenced(Permit::at(1), || 2, || true, |d| order.push(d));
    assert!(!stands, "a permit from before a stop and its release stood");
    assert_eq!(order, vec![Drive::Asked, Drive::Safe]);
}

static INSIDE: AtomicBool = AtomicBool::new(false);

fn critical(f: &mut dyn FnMut()) {
    INSIDE.store(true, SeqCst);
    f();
    INSIDE.store(false, SeqCst);
}

/// Canary `write-preemptible-canary`: the write and its look run with preemption on.
#[test]
fn write_and_look_not_preempted() {
    let _g = super::envelope::serial();
    azos_common::order::set_critical(critical);
    let mut at_write = false;
    let at_look = std::cell::Cell::new(false);
    let _ = write_fenced(
        Permit::at(1),
        || 1,
        || {
            at_look.set(INSIDE.load(SeqCst));
            true
        },
        |_| at_write = INSIDE.load(SeqCst),
    );
    azos_common::order::clear_critical_for_tests();
    assert!(at_write, "the write ran with preemption on");
    assert!(at_look.get(), "the look ran with preemption on: a task switched out between the two leaves the write standing");
}

mod wheel {
    use super::*;
    use azos_robot::motor_real as motor;
    use azos_robot::{MotorDir, MOTOR_REFUSED_HALTED};

    const WHEEL: u32 = 0;
    static HALT: AtomicBool = AtomicBool::new(false);
    static ARMING: AtomicU64 = AtomicU64::new(7);

    struct Scene {
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for Scene {
        fn drop(&mut self) {
            motor::clear_motor_gate_for_test();
            motor::set_motor_halt(|| false);
            motor::set_motor_arming(|| 0);
        }
    }

    fn scene() -> Scene {
        let g = super::super::envelope::serial();
        HALT.store(false, SeqCst);
        ARMING.store(7, SeqCst);
        motor::set_motor_cap(|| 100);
        motor::set_motor_halt(|| HALT.load(SeqCst));
        motor::set_motor_arming(|| ARMING.load(SeqCst));
        assert_eq!(motor::motor_init(WHEEL, 0, 10, 11), 0);
        Scene { _serial: g }
    }

    fn pass(_id: u32, pct: u32) -> u32 {
        pct
    }

    /// The stop lands after the halt query and before the writes.
    fn stop(_id: u32, pct: u32) -> u32 {
        HALT.store(true, SeqCst);
        pct
    }

    /// A stop and its signed release land there: the latch reads clear again.
    fn stop_and_release(_id: u32, pct: u32) -> u32 {
        ARMING.fetch_add(1, SeqCst);
        pct
    }

    fn duty() -> Option<u32> {
        azos_drv_actuator::pwm::pwm_duty_pct(0)
    }

    /// Canary `stop-look-skipped-canary`: the permit is the number at the decision, not one read when the write starts. A stop and its release between the two leave the write retracted.
    #[test]
    fn wheel_permit_before_entry() {
        let _s = scene();
        motor::set_motor_gate(pass);
        let permit = Permit::at(ARMING.load(SeqCst));
        ARMING.fetch_add(1, SeqCst);
        let (rc, _) = motor::motor_set_reporting_at(permit, WHEEL, MotorDir::Forward, 60);
        assert_eq!(rc, MOTOR_REFUSED_HALTED);
        assert_eq!(duty(), Some(0), "a write granted before a stop and its release stood");
    }

    #[test]
    fn a_clear_write_stands() {
        let _s = scene();
        motor::set_motor_gate(pass);
        assert_eq!(motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60), (0, Some(60)));
        assert_eq!(duty(), Some(60));
        let _ = motor::motor_set_reporting(WHEEL, MotorDir::Coast, 0);
    }

    /// A wheel that turns is a live machine, and one that stood again still is; a command to rest, or one the stop refuses, moves nothing.
    ///
    /// Mutants `wheel-move-unmarked`, `wheel-rest-marked`.
    #[test]
    fn a_turning_wheel_is_live() {
        use azos_common::order::{clear_moving_for_tests, moved_since};
        let _s = scene();
        motor::set_motor_gate(pass);
        clear_moving_for_tests();
        let now = || ARMING.load(SeqCst);
        for (dir, pct) in [(MotorDir::Coast, 0), (MotorDir::Brake, 0), (MotorDir::Forward, 0)] {
            let _ = motor::motor_set_reporting(WHEEL, dir, pct);
        }
        HALT.store(true, SeqCst);
        let _ = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60);
        HALT.store(false, SeqCst);
        assert!(!moved_since(now()), "a wheel at rest makes the machine live");
        assert_eq!(motor::motor_set_reporting(WHEEL, MotorDir::Backward, 1).0, 0);
        assert!(moved_since(now()));
        let _ = motor::motor_set_reporting(WHEEL, MotorDir::Coast, 0);
        assert!(moved_since(now()), "a pause between two moves unlocks the button");
        ARMING.fetch_add(1, SeqCst);
        assert!(!moved_since(now()), "the stop ends it");
        clear_moving_for_tests();
    }

    /// Canary `stop-look-skipped-canary`: no second look.
    #[test]
    fn wheel_stop_after_check() {
        let _s = scene();
        motor::set_motor_gate(stop);
        let (rc, _) = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60);
        assert_eq!(rc, MOTOR_REFUSED_HALTED);
        assert_eq!(duty(), Some(0), "the wheel kept the duty written after the stop");
        assert_eq!(motor::motor_state(WHEEL), Some((MotorDir::Coast, 0)));
    }

    /// Canary `stop-look-skipped-canary`: a halt query alone would read this as clear.
    #[test]
    fn wheel_stop_and_release() {
        let _s = scene();
        motor::set_motor_gate(stop_and_release);
        let (rc, _) = motor::motor_set_reporting(WHEEL, MotorDir::Forward, 60);
        assert_eq!(rc, MOTOR_REFUSED_HALTED);
        assert_eq!(duty(), Some(0), "a write granted before a stop and its release stood");
    }
}

mod esc {
    use super::super::esc_rule::esc_write_looked;
    use azos_common::order::Permit;
    use std::cell::{Cell, RefCell};

    /// Canary `esc-no-look-canary`.
    #[test]
    fn esc_stop_after_check() {
        let seen = RefCell::new(Vec::new());
        let mut write = |t: u16| {
            seen.borrow_mut().push(t);
            true
        };
        let p = Permit::at(1);
        assert!(!esc_write_looked(300, p, || 1, || false, &mut write), "a throttle that did not stand reported landed");
        assert_eq!(*seen.borrow(), vec![300, 0], "the throttle was not written back to zero, last");
        seen.borrow_mut().clear();
        assert!(esc_write_looked(300, p, || 1, || true, &mut write));
        assert_eq!(*seen.borrow(), vec![300]);
        seen.borrow_mut().clear();
        assert!(!esc_write_looked(300, p, || 2, || true, &mut write), "a throttle granted before a stop and its release stood");
        assert_eq!(*seen.borrow(), vec![300, 0]);
    }

    #[test]
    fn esc_zero_skips_look() {
        let looked = Cell::new(false);
        let mut write = |_: u16| true;
        assert!(esc_write_looked(0, Permit::at(1), || 1, || { looked.set(true); false }, &mut write));
        assert!(!looked.get(), "the stop's own level was held to a look");
    }
}

/// Canary `payload-unclaimed-canary`: a generic port could write the pump, the shutter line or the gripper channel.
#[test]
fn payload_outputs_claimed() {
    payload_init();
    assert!(azos_drv_gpio::claim::claimed(PAYLOAD_GPIO_SPRAY), "the pump pin is open to a Gpio endpoint");
    assert!(azos_drv_gpio::claim::claimed(PAYLOAD_GPIO_CAM_TRIGGER), "the shutter pin is open to a Gpio endpoint");
    assert!(azos_drv_actuator::pwm_claim::claimed(PAYLOAD_PWM_GRIPPER), "the gripper channel is open to a Pwm endpoint");
}

/// Canary `esc-unclaimed-canary`: a generic port could set an ESC's throttle.
#[test]
fn esc_channels_claimed() {
    crate::esc::esc_init(4);
    for ch in 0..4 {
        assert!(azos_drv_actuator::pwm_claim::claimed(ch), "ESC channel {ch} is open to a Pwm endpoint");
    }
}
