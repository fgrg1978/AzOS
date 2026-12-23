// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device write that did not happen is an error to whoever asked: the ring-3 stop (`stopask.rs`) and the pump and shutter lines (`payload.rs`).

use super::companion_protocol::{PayloadCmd, PAYLOAD_OFF, PAYLOAD_TYPE_SPRAY};
use super::payload::*;
use super::safety::*;
use super::outcome;
use super::stopask::{at_rest, stop_or_latch, Stop};
use std::cell::Cell;

/// **Canary** `stop-unconfirmed-canary`: a refused zero and a refused latch read as a stop, and the latch is never asked.
#[test]
fn refused_zero_retries_then_latches() {
    let (zeros, latches) = (Cell::new(0), Cell::new(0));
    let ask = |zero_lands_at: u32, latch_takes: bool| {
        zeros.set(0);
        latches.set(0);
        stop_or_latch(
            || {
                zeros.set(zeros.get() + 1);
                zeros.get() == zero_lands_at
            },
            || {
                latches.set(latches.get() + 1);
                latch_takes.then_some("landing")
            },
        )
    };
    assert_eq!(ask(1, false), Stop::Zeroed);
    assert_eq!((zeros.get(), latches.get()), (1, 0), "a stop that landed asked for more");
    assert_eq!(ask(2, false), Stop::Zeroed, "the second ask landed");
    assert_eq!((zeros.get(), latches.get()), (2, 0));
    assert_eq!(ask(0, true), Stop::Latched("landing"), "two refused zeros did not reach the latch, or what it did was lost");
    assert_eq!((zeros.get(), latches.get()), (2, 1));
    let none = ask(0, false);
    assert_eq!(none, Stop::Unconfirmed, "nothing the kernel did was reported as a stop");
    assert!(!none.taken());
}

/// Mutant `no-wheel-asks-latch`: a machine with no wheels lands its drone, or latches on the ground, for a wheel that does not exist.
#[test]
fn missing_wheel_has_no_stop() {
    assert!(at_rest(Ok(())) && at_rest(Err(outcome::UNSUPPORTED)));
    for refused in [outcome::FAULT, outcome::REFUSED, outcome::DENIED, outcome::NO_SERVER] {
        assert!(!at_rest(Err(refused)), "outcome {refused} read as a stop");
    }
}

/// The companion answers with what the retried stop did, in both places it takes an e-stop.
///
/// Mutant `companion-retry-unsaid`.
#[test]
fn companion_says_what_retry_took() {
    let main = include_str!("../../../../userspace/services/companion_client/src/main.rs");
    assert_eq!(main.matches(".or_else(stop_after_refusal);").count(), 2);
    assert!(main.contains("stopask::Stop::Latched(did) => Mode::of_stop(did),"), "the companion never learns that its e-stop was taken");
}

fn pump_on() {
    estop_release(ReleaseAuthority::for_test());
    let on = PayloadCmd { payload_type: PAYLOAD_TYPE_SPRAY, channel: 0, value: PAYLOAD_OFF + 1, duration_ms: 0 };
    assert!(payload_exec(on));
    assert!(payload_spray_active(), "precondition: the pump is running");
}

/// **Canary** `payload-write-failure-ignored-canary`: the refused off clears the flag while the line stays high.
#[test]
fn refused_pump_off_keeps_on() {
    let _g = super::flight_recorder::begin(0);
    pump_on();
    let lock = azos_drv_gpio::gpio::lock_pin_for_test(PAYLOAD_GPIO_SPRAY);
    let off = payload_spray(false);
    drop(lock);
    assert!(!off, "a refused write was reported done");
    assert_eq!(azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY), 1);
    assert!(payload_spray_active(), "the pump reads off while its line is high");
    assert!(payload_spray(false));
    assert!(!payload_spray_active());
}

/// **Canary** `payload-stop-unconfirmed-canary`: the refused stop is not asked again, and the pump runs on.
#[test]
fn pump_stop_retries_on_hold() {
    let _g = super::flight_recorder::begin(0);
    pump_on();
    let lock = azos_drv_gpio::gpio::lock_pin_for_test(PAYLOAD_GPIO_SPRAY);
    let stopped = payload_emergency_stop();
    drop(lock);
    assert!(stopped);
    assert_eq!(azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_SPRAY), 0, "the pump line stayed high after its stop");
    assert!(!payload_spray_active());
    payload_release_holds();
}

/// Mutant `cam-trigger-refused-active`: a refused shutter line leaves the pulse in flight, and every later trigger is refused.
#[test]
fn refused_shutter_has_no_pulse() {
    use azos_drv_irqchip::clint;
    let _g = super::envelope::serial();
    const T0: u64 = 2_000_000;
    clint::set_test_time(T0);
    let lock = azos_drv_gpio::gpio::lock_pin_for_test(PAYLOAD_GPIO_CAM_TRIGGER);
    let fired = payload_cam_trigger();
    drop(lock);
    assert!(!fired, "a refused line was reported as a pulse");
    assert!(!payload_cam_trigger_active());
    assert!(payload_cam_trigger(), "the next trigger fires");
    // A refused drop keeps the pulse in flight; the next tick drops it.
    clint::set_test_time(T0 + CAM_TRIGGER_PULSE_TICKS);
    let lock = azos_drv_gpio::gpio::lock_pin_for_test(PAYLOAD_GPIO_CAM_TRIGGER);
    payload_tick();
    drop(lock);
    assert!(payload_cam_trigger_active(), "the pulse retired while its line stayed high");
    payload_tick();
    clint::clear_test_time();
    assert!(!payload_cam_trigger_active());
    assert_eq!(azos_drv_gpio::gpio::gpio_read(PAYLOAD_GPIO_CAM_TRIGGER), 0);
}
