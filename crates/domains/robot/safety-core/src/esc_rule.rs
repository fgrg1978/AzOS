// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_sync::kmutex::Mutex;

/// Allowed throttle, in tenths of a percent: 0 while halted, otherwise `asked` capped by the envelope.
pub const fn esc_allowed_tenths(asked: u16, halted: bool, envelope_pct: u32) -> u16 {
    #[cfg(not(feature = "esc-halt-canary"))]
    if halted {
        return 0;
    }
    let cap = if envelope_pct > 100 { 1000 } else { envelope_pct as u16 * 10 };
    if asked < cap { asked } else { cap }
}

/// The throttle write with its second look. `permit` is the arming number the caller read before it decided anything; `still` is the halt rule now. A throttle that does not stand is written back to zero, last.
/// `false` when the write did not happen or did not stand. A throttle of 0 is the stop's own level and is not looked at.
pub fn esc_write_looked(
    allowed: u16,
    permit: azos_common::order::Permit,
    arming_now: impl Fn() -> u64,
    still: impl Fn() -> bool,
    write: &mut dyn FnMut(u16) -> bool,
) -> bool {
    #[cfg(not(feature = "esc-no-look-canary"))]
    {
        if allowed == 0 {
            return write(0);
        }
        let (wrote, ok) = azos_common::order::write_fenced(
            permit,
            arming_now,
            still,
            |d| write(match d { azos_common::order::Drive::Asked => allowed, azos_common::order::Drive::Safe => 0 }),
        );
        wrote && ok
    }
    #[cfg(feature = "esc-no-look-canary")]
    {
        let _ = (permit, arming_now, still);
        write(allowed)
    }
}

/// Throttle step, in tenths of a percent, before another record is worth it. A record every tick fills the ring, and later throttles get refused.
pub const ESC_RECORD_STEP_TENTHS: u16 = 50;

/// Whether `now` needs a record against `last`. Crossing zero always does. `last` is the applied throttle, and 0 when the channel reads zero.
pub const fn esc_needs_record(last: u16, now: u16) -> bool {
    #[cfg(not(feature = "esc-record-canary"))]
    {
        (last == 0) != (now == 0) || last.abs_diff(now) >= ESC_RECORD_STEP_TENTHS
    }
    #[cfg(feature = "esc-record-canary")]
    {
        false
    }
}

/// The throttle nearest to `asked`, above `last`, that is still too small a move to need a record.
pub const fn esc_unrecorded_raise(last: u16, asked: u16) -> u16 {
    if last == 0 {
        return 0;
    }
    let top = last + ESC_RECORD_STEP_TENTHS - 1;
    if asked < top { asked } else { top }
}

/// What [`esc_write_recorded`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EscWrite {
    /// The channel took a throttle and it stood. `false`: this tick cannot command the motor.
    pub stood: bool,
    /// The throttle the record says, when one was written now.
    pub recorded: Option<u16>,
    /// The raise found no room for its record and stopped short of it.
    pub held: bool,
}

/// One throttle write with its record. `last` is the recorded throttle, `room` whether the recorder has a slot for an effect.
/// `issue(down, throttle, write)` records and then writes, and answers `None` when it did neither. A move down is toward the ESC's safe state, which nothing refuses.
/// A raise that cannot be recorded is not made: the motor gets as much of it as needs no record, so a full recorder never costs the motor. It costs balance while it lasts: a motor that made a large correction comes back only part of the way.
pub fn esc_write_recorded(
    last: u16,
    allowed: u16,
    room: bool,
    issue: &mut dyn FnMut(bool, u16, &mut dyn FnMut(u16) -> bool) -> Option<bool>,
    write: &mut dyn FnMut(u16) -> bool,
) -> EscWrite {
    if !esc_needs_record(last, allowed) {
        return EscWrite { stood: write(allowed), recorded: None, held: false };
    }
    let down = allowed < last;
    if down || room {
        if let Some(stood) = issue(down, allowed, &mut *write) {
            return EscWrite { stood, recorded: if stood { Some(allowed) } else { None }, held: false };
        }
        if down {
            return EscWrite { stood: false, recorded: None, held: false };
        }
    }
    EscWrite { stood: write(esc_unrecorded_raise(last, allowed)), recorded: None, held: true }
}

static ONE_OP: Mutex<()> = Mutex::new(());

/// Run an arm or a disarm that a program asked for with no other one in between: what it saw of the flight before it touched the ESCs still holds when it does.
/// No stop and no loop takes this lock, so a person's stop does not wait for a program's op: it cuts under it, and the op finds the arming number moved.
pub fn alone<R>(op: impl FnOnce() -> R) -> R {
    let _one = ONE_OP.lock();
    op()
}

/// The ESC half of an arm. A disarm that the locked write refused leaves the channel held by the write that took, and no stop stands behind that hold, so no signed release lifts it: the next arm does.
/// `stopped`: a stop holds the outputs, or the latch does. One that lands while the holds are lifted has them taken again by `hold`.
pub fn arm_past_own_holds(stopped: fn() -> bool, lift: fn(), hold: fn(), arm: fn() -> bool) -> bool {
    if !stopped() {
        lift();
        azos_common::order::device_mb();
        if stopped() {
            hold();
            return false;
        }
    }
    arm()
}

/// The steps of an arm, so the console and a smoke run the same order.
pub struct ArmSteps {
    /// `false`: a channel is held by a stop, or refused its zero.
    pub arm_escs: fn() -> bool,
    pub disarm_escs: fn(),
    pub arm_flight: fn() -> bool,
    /// `false`: the vehicle is in the air already, and it lands. Its ESCs are left alone.
    pub end_flight: fn() -> bool,
    /// The e-stop latch, or a cause that would land the vehicle at once.
    pub refused: fn() -> bool,
    /// The e-stop arming number: a stop and its signed release during the arm leave the latch clear and move this.
    pub arming: fn() -> u64,
    /// The controller and the ESCs are armed already: an arm step now would write 0 to a drone that may be flying.
    pub armed: fn() -> bool,
}

/// Arms the ESCs, then the controller: the 1 kHz flight tick writes throttles the moment the controller is armed, and an unarmed ESC refuses them.
/// `false` leaves nothing armed but a vehicle that took off meanwhile, which lands. A held latch is refused before any output is touched, and one seen after the arm disarms both.
/// The latch is stored before its stop runs, so this read and that stop cover the gap. The arming number read first closes a stop that was released again before the second read.
/// The caller runs it [`alone`]. The pilot may take off between the arm and the second read, so what backs the arm out asks for the ground too.
pub fn arm_escs_then_flight(s: &ArmSteps) -> bool {
    let arming = (s.arming)();
    #[cfg(not(feature = "esc-arm-unconditional-canary"))]
    if (s.refused)() {
        return false;
    }
    if (s.armed)() {
        return true;
    }
    #[cfg(not(feature = "esc-arm-order-canary"))]
    let accepted = (s.arm_escs)() && (s.arm_flight)();
    #[cfg(feature = "esc-arm-order-canary")]
    let accepted = {
        let accepted = (s.arm_flight)();
        (s.arm_escs)() && accepted
    };
    #[cfg(feature = "esc-arm-unconditional-canary")]
    let accepted = {
        let _ = accepted;
        true
    };
    #[cfg(not(any(feature = "esc-arm-recheck-canary", feature = "esc-arm-unconditional-canary")))]
    let accepted = {
        azos_common::order::device_mb();
        accepted && !(s.refused)() && (s.arming)() == arming
    };
    if !accepted && (s.end_flight)() {
        (s.disarm_escs)();
    }
    accepted
}
