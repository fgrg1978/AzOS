// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Spray pump, gripper servo and camera shutter.
//!
//! Companion `PKT_PAYLOAD` frames land here. Spray and shutter are plain
//! GPIO, so QEMU's in-memory drivers and the board take the same path. The
//! gripper does not. See [`PAYLOAD_PWM_GRIPPER`].

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use azos_time::now;
use azos_drv_gpio::gpio::{GpioDir, gpio_set_direction, gpio_write, gpio_write_panic};
use azos_drv_actuator::pwm::{pwm_enable, pwm_set_period, pwm_set_duty};

use crate::companion_protocol::{
    PayloadCmd,
    PAYLOAD_TYPE_SPRAY, PAYLOAD_TYPE_GRIPPER, PAYLOAD_TYPE_CAM_TRIGGER,
    PAYLOAD_OFF,
};

/// GPIO pin on the spray-pump MOSFET gate.
pub const PAYLOAD_GPIO_SPRAY: u32 = 20;
/// GPIO pin on the external camera shutter input.
pub const PAYLOAD_GPIO_CAM_TRIGGER: u32 = 21;
/// PWM channel wired to the gripper servo.
///
/// Does nothing on real hardware. `pwm_set_duty` is unimplemented (see
/// `drivers::pwm::pwm_set_duty`) and channel 4 is out of range on the JH7110
/// PWM8 block, which has channels 0-3. A working gripper needs its own
/// high-resolution timer. The servo pulse is about 50 Hz and 1-2 ms wide,
/// and the scheduler tick is 10 ms, too coarse to form that pulse.
///
/// Channel 2 or 3 is not a substitute. The JH7110 has one `PWMCFG` for all
/// four channels, and `pwm_set_period` writes the shared scale. A 50 Hz
/// period from `payload_init` would retune the drivetrain PWM at boot,
/// before anything moves. The gripper needs its own PWM instance or a
/// dedicated timer, picked at bring-up. Until then every call on `vf2`
/// fails the channel check.
pub const PAYLOAD_PWM_GRIPPER: u32 = 4;

/// Hobby-servo frame, 20 ms, 50 Hz.
pub const GRIPPER_PWM_PERIOD_NS: u32 = 20_000_000;
/// Fully open, about 180 degrees. 2 ms pulse.
pub const GRIPPER_PWM_OPEN_NS: u32 = 2_000_000;
/// Fully closed. 1 ms pulse.
pub const GRIPPER_PWM_CLOSED_NS: u32 = 1_000_000;
/// Open minus closed. [`payload_gripper`] maps 0..=100 across this span.
pub const GRIPPER_PWM_RANGE_NS: u32 = GRIPPER_PWM_OPEN_NS - GRIPPER_PWM_CLOSED_NS;

/// Shutter pulse, 50 ms in timer ticks (`TIMER_FREQ / 20`).
///
/// Long enough for a DSLR or mirrorless shutter to register. A raw
/// `500_000` count is 50 ms only on the 10 MHz QEMU timer. On VF2 (4 MHz)
/// that count is 125 ms, and on K1 (24 MHz) it is 20.8 ms. [`payload_exec`]
/// is the one caller, from both companion paths in
/// `crates/domains/robot/safety-core/src/frames.rs`.
pub const CAM_TRIGGER_PULSE_TICKS: u64 = azos_time::TIMER_FREQ / 20;

static SPRAY_ACTIVE: AtomicBool = AtomicBool::new(false);

/// 0 is fully closed, 100 fully open.
static GRIPPER_POS: AtomicU8 = AtomicU8::new(0);

static CAM_TRIGGER_ACTIVE: AtomicBool = AtomicBool::new(false);
/// [`now`] when the in-flight pulse was raised.
static CAM_TRIGGER_SINCE: AtomicU64 = AtomicU64::new(0);

/// Park every payload output. Call once, after `gpio_init` and `pwm_init`.
pub fn payload_init() {
    gpio_set_direction(PAYLOAD_GPIO_SPRAY, GpioDir::Output);
    gpio_write(PAYLOAD_GPIO_SPRAY, 0);

    gpio_set_direction(PAYLOAD_GPIO_CAM_TRIGGER, GpioDir::Output);
    gpio_write(PAYLOAD_GPIO_CAM_TRIGGER, 0);

    // These fail on vf2 and k1. `pwm_set_duty` is unimplemented until the
    // JH7110 TRM duty-comparator numbers are known, and a dropped error
    // would leave the gripper dead with no record.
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
}

/// Base `actuator_type` for a payload record in `log_actuator_cmd`.
///
/// Motor ids occupy 0-3 (`MAX_MOTORS` is 4). A reader separates the two
/// domains by this offset, not by which file wrote the record.
pub const PAYLOAD_ACTUATOR_TYPE_BASE: u8 = 0x10;

/// Run a decoded [`PayloadCmd`].
///
/// `true` when the type was recognised, acted on, and not refused. Companion
/// frames reach the payload only through here (`azos_safety_core::frames`,
/// from the ring-3 engine through `Authority`), the same role
/// `motor_set_reporting` has for the wheels. Without the e-stop check a
/// latched stop leaves the 12 V pump running. While the machine is
/// contained, a frame that acts needs the operator's signed warrant first
/// (`companion_protocol::relax_body_len`). There is no `Cap<Payload>` yet,
/// so the authority grant stands in for it.
pub fn payload_exec(cmd: PayloadCmd) -> bool {
    if !matches!(cmd.payload_type, PAYLOAD_TYPE_SPRAY | PAYLOAD_TYPE_GRIPPER | PAYLOAD_TYPE_CAM_TRIGGER) {
        return false;
    }
    let effect = PayloadEffect {
        payload_type: cmd.payload_type,
        value: cmd.value,
        toward_safe: toward_safe(cmd.payload_type, cmd.value),
    };
    // The latch refuses what acts. A command toward the safe state (pump off,
    // gripper to rest) still goes through, the way a stop does for the wheels.
    #[cfg(not(feature = "payload-latch-blocks-safe-canary"))]
    let refused = crate::safety::estop_is_active() && !effect.toward_safe;
    #[cfg(feature = "payload-latch-blocks-safe-canary")]
    let refused = crate::safety::estop_is_active();
    if refused {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_PAYLOAD_REFUSED, cmd.payload_type, 0);
        return false;
    }
    let mut wrote = false;
    let mut write = || {
        wrote = match cmd.payload_type {
            PAYLOAD_TYPE_SPRAY   => payload_spray(cmd.value != PAYLOAD_OFF),
            PAYLOAD_TYPE_GRIPPER => payload_gripper(cmd.value),
            _                    => payload_cam_trigger(),
        };
        wrote
    };
    // The write is the gate's op. The record is committed before the device
    // is touched. With Kconfig `EFFECT_WRITE_AHEAD` off there is no gate,
    // and the write just runs.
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
    if !issued || !wrote {
        return false;
    }
    crate::logger::log_actuator_cmd(
        PAYLOAD_ACTUATOR_TYPE_BASE + cmd.payload_type, cmd.value as i16, 0, 0, 0);
    true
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

/// A payload command, as the effect gate sees it.
pub struct PayloadEffect {
    pub payload_type: u8,
    pub value: u8,
    pub toward_safe: bool,
}

/// Effect-gate callback. Commits the record, then runs the op, or returns
/// `false` without running it. The gate lives in the actuation core.
/// `azos_safety_core::actuation` installs it. This crate sits below that.
pub type PayloadGate = fn(&PayloadEffect, &mut dyn FnMut() -> bool) -> bool;

azos_common::ro_hook! {
    static PAYLOAD_GATE: PayloadGate;
}

/// Install the payload effect gate. Boot, once. Until then a payload write
/// is not recorded first.
pub fn set_payload_gate(f: PayloadGate) {
    PAYLOAD_GATE.set(f);
}

/// Drop the gate installed by [`set_payload_gate`]. Host tests only.
#[cfg(not(target_os = "none"))]
pub fn clear_payload_gate_for_test() {
    PAYLOAD_GATE.clear_for_tests();
}

/// Cut the spray pump.
///
/// Called from `estop_activate`'s callers through
/// `azos_safety_core::actuation::latch_and_stop`, the one place that sequence
/// lives. A command already in flight must not keep running until the next
/// `payload_exec` refuses whatever follows.
///
/// Writes the pin directly. This is the stop, so it does not call
/// [`payload_spray`]. The gripper and shutter stay where they are. Neither
/// keeps doing something irreversible the way a 12 V pump does. Only the
/// pump needs an active cut.
pub fn payload_emergency_stop() {
    gpio_write(PAYLOAD_GPIO_SPRAY, 0);
    SPRAY_ACTIVE.store(false, Ordering::Relaxed);
}

/// [`payload_emergency_stop`] for a panic handler, or for the timer interrupt
/// of a hart that sees another hart panicked. The lock-free GPIO write, so
/// it never waits on `GPIO_MMIO_LOCK` held by a stalled hart.
pub fn payload_emergency_stop_panic() {
    #[cfg(not(feature = "payload-panic-lock-canary"))]
    gpio_write_panic(PAYLOAD_GPIO_SPRAY, 0);
    #[cfg(feature = "payload-panic-lock-canary")]
    gpio_write(PAYLOAD_GPIO_SPRAY, 0);
    SPRAY_ACTIVE.store(false, Ordering::Relaxed);
}

/// Drive the spray-pump MOSFET. `on` is gate high.
pub fn payload_spray(on: bool) -> bool {
    gpio_write(PAYLOAD_GPIO_SPRAY, if on { 1 } else { 0 });
    SPRAY_ACTIVE.store(on, Ordering::Relaxed);
    true
}

/// Move the gripper. `pos` is clamped to 0..=100, closed to open, and mapped
/// linearly onto a 1 ms to 2 ms pulse.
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

/// Whether the pulse raised at `since` has run its width by `now`.
#[inline]
pub const fn cam_pulse_is_done(since: u64, now: u64) -> bool {
    now.wrapping_sub(since) >= CAM_TRIGGER_PULSE_TICKS
}

/// Raise the shutter line. `false` if a pulse is already in flight.
///
/// The caller is [`payload_exec`], inside `behavior_task`'s dispatch loop.
/// Waiting out the 50 ms pulse here would let a peer stall hart 2. 23 frames
/// in one 256-byte read is 1.15 s, long enough that L0 does not run and a
/// `PKT_ESTOP` queued behind the pulses sits unread. [`payload_tick`] drops
/// the line on a later pass. Tick granularity can only make the pulse
/// longer. A re-trigger during the pulse is refused. A shutter cannot fire
/// twice inside its own pulse.
pub fn payload_cam_trigger() -> bool {
    // `compare_exchange`, because two harts can be in here at once and only
    // one of them may raise the line. A load then a store would let both.
    if CAM_TRIGGER_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    CAM_TRIGGER_SINCE.store(now(), Ordering::Relaxed);
    gpio_write(PAYLOAD_GPIO_CAM_TRIGGER, 1);
    true
}

/// Drop the shutter line once its pulse has run its width. Once per pass of
/// `behavior_task`. With no pulse in flight it returns on one load.
pub fn payload_tick() {
    if !CAM_TRIGGER_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let since = CAM_TRIGGER_SINCE.load(Ordering::Relaxed);
    if cam_pulse_is_done(since, now()) {
        gpio_write(PAYLOAD_GPIO_CAM_TRIGGER, 0);
        CAM_TRIGGER_ACTIVE.store(false, Ordering::Release);
    }
}

/// Whether the shutter line is still held high.
pub fn payload_cam_trigger_active() -> bool {
    CAM_TRIGGER_ACTIVE.load(Ordering::Acquire)
}

/// Whether the spray MOSFET is on.
pub fn payload_spray_active() -> bool {
    SPRAY_ACTIVE.load(Ordering::Relaxed)
}

/// Gripper position, 0 closed to 100 open.
pub fn payload_gripper_pos() -> u8 {
    GRIPPER_POS.load(Ordering::Relaxed)
}
