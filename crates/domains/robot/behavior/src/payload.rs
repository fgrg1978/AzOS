// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Spray and shutter are plain GPIO, so QEMU's in-memory drivers and the board take the same path. The gripper does not.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use azos_time::now;
use azos_drv_gpio::gpio::{GpioDir, gpio_set_direction, gpio_write, gpio_write_panic};
use azos_drv_actuator::pwm::{pwm_enable, pwm_set_period, pwm_set_duty};

use crate::companion_protocol::{
    PayloadCmd,
    PAYLOAD_TYPE_SPRAY, PAYLOAD_TYPE_GRIPPER, PAYLOAD_TYPE_CAM_TRIGGER,
    PAYLOAD_OFF,
};

pub const PAYLOAD_GPIO_SPRAY: u32 = 20;
pub const PAYLOAD_GPIO_CAM_TRIGGER: u32 = 21;
/// Does nothing on real hardware. `pwm_set_duty` is unimplemented, and channel 4 is outside the JH7110 PWM8 block (channels 0-3). A servo wants about 50 Hz and a 1-2 ms pulse; the 10 ms tick is too coarse to form it.
/// Channel 2 or 3 is not a substitute. All four channels share one `PWMCFG`, and `pwm_set_period` writes that scale, so a 50 Hz period would retune the drivetrain PWM.
pub const PAYLOAD_PWM_GRIPPER: u32 = 4;

/// Hobby-servo frame, 20 ms, 50 Hz.
pub const GRIPPER_PWM_PERIOD_NS: u32 = 20_000_000;
/// Fully open, about 180 degrees. 2 ms pulse.
pub const GRIPPER_PWM_OPEN_NS: u32 = 2_000_000;
/// Fully closed. 1 ms pulse.
pub const GRIPPER_PWM_CLOSED_NS: u32 = 1_000_000;
pub const GRIPPER_PWM_RANGE_NS: u32 = GRIPPER_PWM_OPEN_NS - GRIPPER_PWM_CLOSED_NS;

/// Shutter pulse, 50 ms in timer ticks (`TIMER_FREQ / 20`).
/// A raw `500_000` count is 50 ms only on the 10 MHz QEMU timer. On VF2 (4 MHz) that count is 125 ms, and on K1 (24 MHz) it is 20.8 ms.
pub const CAM_TRIGGER_PULSE_TICKS: u64 = azos_time::TIMER_FREQ / 20;

static SPRAY_ACTIVE: AtomicBool = AtomicBool::new(false);

/// 0 is fully closed, 100 fully open.
static GRIPPER_POS: AtomicU8 = AtomicU8::new(0);

static CAM_TRIGGER_ACTIVE: AtomicBool = AtomicBool::new(false);
/// [`now`] when the in-flight pulse was raised.
static CAM_TRIGGER_SINCE: AtomicU64 = AtomicU64::new(0);

/// Call once, after `gpio_init` and `pwm_init`. `false` when the pump or shutter line did not become a low output.
pub fn payload_init() -> bool {
    claim_outputs();
    let lines = [PAYLOAD_GPIO_SPRAY, PAYLOAD_GPIO_CAM_TRIGGER]
        .map(|pin| gpio_set_direction(pin, GpioDir::Output) == 0 && gpio_write(pin, 0) == 0);
    if lines != [true, true] {
        azos_records::kerr!("[PAYLOAD] spray and shutter lines not set low (spray {}, shutter {})", lines[0], lines[1]);
    }

    // These fail on vf2 and k1. `pwm_set_duty` is unimplemented until the JH7110 TRM duty-comparator numbers are known, and a dropped error would leave the gripper dead with no record.
    if pwm_set_period(PAYLOAD_PWM_GRIPPER, GRIPPER_PWM_PERIOD_NS) != 0 {
        azos_records::kerr!(
            "[PAYLOAD] gripper: pwm_set_period(ch={}) failed", PAYLOAD_PWM_GRIPPER
        );
    }
    if pwm_set_duty(PAYLOAD_PWM_GRIPPER, GRIPPER_PWM_CLOSED_NS) != 0 {
        azos_records::kerr!(
            "[PAYLOAD] gripper: pwm_set_duty(ch={}) failed — gripper will not move \
             to the closed position on this platform", PAYLOAD_PWM_GRIPPER
        );
    }
    if pwm_enable(PAYLOAD_PWM_GRIPPER) != 0 {
        azos_records::kerr!(
            "[PAYLOAD] gripper: pwm_enable(ch={}) failed", PAYLOAD_PWM_GRIPPER
        );
    }
    lines == [true, true]
}

/// The pump, shutter and gripper outputs are kept from the generic `Gpio` and `Pwm` ports: no capability for them reaches the pin. The image declares an actuator output by claiming it here, and only this module writes it, past the effect gate, the latch and the stop's hold.
fn claim_outputs() {
    #[cfg(not(feature = "payload-unclaimed-canary"))]
    {
        let _ = azos_drv_gpio::claim::claim(PAYLOAD_GPIO_SPRAY);
        let _ = azos_drv_gpio::claim::claim(PAYLOAD_GPIO_CAM_TRIGGER);
        let _ = azos_drv_actuator::pwm_claim::claim(PAYLOAD_PWM_GRIPPER);
    }
}

/// Base `actuator_type` in `log_actuator_cmd`. Motor ids occupy 0-3, so payload records sit at this offset.
pub const PAYLOAD_ACTUATOR_TYPE_BASE: u8 = 0x10;

/// `true` when the type was recognised, acted on, and not refused.
/// Without the e-stop check a latched stop leaves the 12 V pump running.
pub fn payload_exec(cmd: PayloadCmd) -> bool {
    if !matches!(cmd.payload_type, PAYLOAD_TYPE_SPRAY | PAYLOAD_TYPE_GRIPPER | PAYLOAD_TYPE_CAM_TRIGGER) {
        return false;
    }
    let effect = PayloadEffect {
        payload_type: cmd.payload_type,
        value: cmd.value,
        toward_safe: toward_safe(cmd.payload_type, cmd.value),
    };
    // The arming number first, then the latch: a stop and its signed release between the two moves the number, and the look after the write sees it.
    let arming = crate::safety::estop_arming();
    // The latch refuses what acts. A command toward the safe state (pump off, gripper to rest) still goes through.
    #[cfg(not(feature = "payload-latch-blocks-safe-canary"))]
    let refused = (crate::safety::estop_is_active() || crate::estop::stop_reader_missing()) && !effect.toward_safe;
    #[cfg(feature = "payload-latch-blocks-safe-canary")]
    let refused = crate::safety::estop_is_active();
    if refused {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_PAYLOAD_REFUSED, cmd.payload_type, 0);
        return false;
    }
    let (mut wrote, mut raced) = (false, false);
    let mut write = || {
        let (w, stands) = payload_write_looked(&cmd, effect.toward_safe, arming);
        raced = !stands;
        wrote = w && stands;
        wrote
    };
    // The write is the gate's op, and the record is committed before the device is touched. With Kconfig `EFFECT_WRITE_AHEAD` off there is no gate, and the write just runs.
    #[cfg(not(feature = "payload-ungated-canary"))]
    let issued = match PAYLOAD_GATE.get() {
        Some(gate) => gate(&effect, &mut write),
        None => {
            write();
            true
        }
    };
    #[cfg(feature = "payload-ungated-canary")]
    let issued = {
        let done = write();
        match PAYLOAD_GATE.get() {
            Some(gate) => gate(&effect, &mut || done),
            None => true,
        }
    };
    if raced {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_PAYLOAD_REFUSED, cmd.payload_type, 0);
    }
    if !issued || !wrote {
        return false;
    }
    crate::logger::log_actuator_cmd(
        PAYLOAD_ACTUATOR_TYPE_BASE + cmd.payload_type, cmd.value as i16, 0, 0, 0);
    true
}

fn payload_write(cmd: &PayloadCmd) -> bool {
    match cmd.payload_type {
        PAYLOAD_TYPE_SPRAY   => payload_spray(cmd.value != PAYLOAD_OFF),
        PAYLOAD_TYPE_GRIPPER => payload_gripper(cmd.value),
        _                    => payload_cam_trigger(),
    }
}

/// What a write that did not stand is put back to: pump off, gripper at rest, shutter line low.
fn payload_retract(payload_type: u8) -> bool {
    match payload_type {
        PAYLOAD_TYPE_SPRAY => payload_spray(false),
        PAYLOAD_TYPE_GRIPPER => payload_gripper(GRIPPER_REST_POS),
        _ => cam_line_low(),
    }
}

/// Drop the shutter line. The pulse stays in flight until the line took the level.
fn cam_line_low() -> bool {
    let low = gpio_write(PAYLOAD_GPIO_CAM_TRIGGER, 0) == 0;
    if low {
        CAM_TRIGGER_ACTIVE.store(false, Ordering::Release);
    }
    low
}

/// Write, order the write, look again at the latch and the arming number. A command toward the safe state needs no look. Returns whether the write happened and whether it stood.
fn payload_write_looked(cmd: &PayloadCmd, toward_safe: bool, arming: u64) -> (bool, bool) {
    #[cfg(not(feature = "payload-no-look-canary"))]
    {
        let permit = azos_common::order::Permit::at(arming);
        if !toward_safe {
            azos_common::order::note_moving(permit);
        }
        azos_common::order::write_fenced(
            permit,
            crate::safety::estop_arming,
            || toward_safe || !crate::safety::estop_is_active(),
            |d| match d {
                azos_common::order::Drive::Asked => payload_write(cmd),
                azos_common::order::Drive::Safe => payload_retract(cmd.payload_type),
            },
        )
    }
    #[cfg(feature = "payload-no-look-canary")]
    {
        let _ = (toward_safe, arming);
        (payload_write(cmd), true)
    }
}

/// Gripper rest. Closed, which is also where it starts.
pub const GRIPPER_REST_POS: u8 = 0;

/// Pump off, or gripper to rest. The effect gate does not refuse these.
const fn toward_safe(payload_type: u8, value: u8) -> bool {
    match payload_type {
        PAYLOAD_TYPE_SPRAY => value == PAYLOAD_OFF,
        PAYLOAD_TYPE_GRIPPER => value == GRIPPER_REST_POS,
        _ => false,
    }
}

pub struct PayloadEffect {
    pub payload_type: u8,
    pub value: u8,
    pub toward_safe: bool,
}

/// Commits the record, then runs the op, or returns `false` without running it.
pub type PayloadGate = fn(&PayloadEffect, &mut dyn FnMut() -> bool) -> bool;

azos_common::ro_hook! {
    static PAYLOAD_GATE: PayloadGate;
}

/// Boot, once. Until then a payload write is not recorded first.
pub fn set_payload_gate(f: PayloadGate) {
    PAYLOAD_GATE.set(f);
}

/// Drop the gate installed by [`set_payload_gate`]. Host tests only.
#[cfg(not(target_os = "none"))]
pub fn clear_payload_gate_for_test() {
    PAYLOAD_GATE.clear_for_tests();
}

/// A command already in flight must not keep running until the next `payload_exec`.
/// Only the pump is cut. The gripper and shutter do not keep doing something irreversible the way a 12 V pump does.
/// A refused write is asked again through the lock-free holding write. `false`: the pump line did not take 0, and the pump still reads on.
pub fn payload_emergency_stop() -> bool {
    #[cfg(not(feature = "payload-stop-unconfirmed-canary"))]
    let low = gpio_write(PAYLOAD_GPIO_SPRAY, 0) == 0 || gpio_write_panic(PAYLOAD_GPIO_SPRAY, 0) == 0;
    #[cfg(feature = "payload-stop-unconfirmed-canary")]
    let low = {
        let _ = gpio_write(PAYLOAD_GPIO_SPRAY, 0);
        true
    };
    if low {
        SPRAY_ACTIVE.store(false, Ordering::Relaxed);
    }
    low
}

/// Lift the hold [`payload_emergency_stop_panic`] took on the pump pin. The pin stays off until the next command.
pub fn payload_release_holds() {
    let _ = azos_drv_gpio::gpio::gpio_release(PAYLOAD_GPIO_SPRAY);
}

/// Lock-free, so a panic handler or a timer interrupt that sees another hart panicked never waits on `GPIO_MMIO_LOCK`.
pub fn payload_emergency_stop_panic() {
    #[cfg(not(feature = "payload-panic-lock-canary"))]
    let low = gpio_write_panic(PAYLOAD_GPIO_SPRAY, 0) == 0;
    #[cfg(feature = "payload-panic-lock-canary")]
    let low = gpio_write(PAYLOAD_GPIO_SPRAY, 0) == 0;
    if low {
        SPRAY_ACTIVE.store(false, Ordering::Relaxed);
    }
}

/// `false` when the pin refused the write (a stop holds it, no controller, not an output): the pump keeps the state it read before, and the caller is told.
pub fn payload_spray(on: bool) -> bool {
    let wrote = gpio_write(PAYLOAD_GPIO_SPRAY, if on { 1 } else { 0 }) == 0;
    #[cfg(not(feature = "payload-write-failure-ignored-canary"))]
    if wrote {
        SPRAY_ACTIVE.store(on, Ordering::Relaxed);
    }
    #[cfg(feature = "payload-write-failure-ignored-canary")]
    SPRAY_ACTIVE.store(on && wrote, Ordering::Relaxed);
    wrote
}

/// `pos` is clamped to 0..=100, closed to open, mapped linearly onto a 1 ms to 2 ms pulse.
pub fn payload_gripper(pos: u8) -> bool {
    let clamped = pos.min(100) as u32;
    let duty_ns = GRIPPER_PWM_CLOSED_NS + clamped * GRIPPER_PWM_RANGE_NS / 100;
    if pwm_set_duty(PAYLOAD_PWM_GRIPPER, duty_ns) != 0 {
        azos_records::kerr!(
            "[PAYLOAD] gripper: pwm_set_duty(ch={}, pos={}) failed — gripper did not move",
            PAYLOAD_PWM_GRIPPER, clamped
        );
        return false;
    }
    GRIPPER_POS.store(clamped as u8, Ordering::Relaxed);
    true
}

#[inline]
pub const fn cam_pulse_is_done(since: u64, now: u64) -> bool {
    now.wrapping_sub(since) >= CAM_TRIGGER_PULSE_TICKS
}

/// `false` if a pulse is already in flight. Waiting out the 50 ms here would stall the dispatch loop.
/// 23 frames in one 256-byte read is 1.15 s, long enough that L0 does not run and a queued `PKT_ESTOP` sits unread. [`payload_tick`] drops the line later. A tick can only make the pulse longer.
pub fn payload_cam_trigger() -> bool {
    // Two harts can arrive together, and only one may raise the line. A load then a store would let both.
    if CAM_TRIGGER_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    CAM_TRIGGER_SINCE.store(now(), Ordering::Relaxed);
    if gpio_write(PAYLOAD_GPIO_CAM_TRIGGER, 1) != 0 {
        CAM_TRIGGER_ACTIVE.store(false, Ordering::Release);
        return false;
    }
    true
}

pub fn payload_tick() {
    if !CAM_TRIGGER_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let since = CAM_TRIGGER_SINCE.load(Ordering::Relaxed);
    if cam_pulse_is_done(since, now()) {
        cam_line_low();
    }
}

pub fn payload_cam_trigger_active() -> bool {
    CAM_TRIGGER_ACTIVE.load(Ordering::Acquire)
}

pub fn payload_spray_active() -> bool {
    SPRAY_ACTIVE.load(Ordering::Relaxed)
}

pub fn payload_gripper_pos() -> u8 {
    GRIPPER_POS.load(Ordering::Relaxed)
}
