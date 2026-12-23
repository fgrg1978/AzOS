// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stop that a fault of the machine, a program or the companion asks for. A ground machine stops at once. A vehicle in the air lands with its motors on, and the same stop is taken once it is disarmed: there is no ground detector, so no clock ends the landing.
//! A person's stop (the stop pin, the receiver's kill switch, a STOP frame whose tag verified) and an overturned vehicle do not come through here: those cut.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use azos_common::envelope::StopSetting;

use crate::estop::{self, StopReader, KEEP_FAULT};
use crate::logger::{log_safety_violation_durable, SAFETY_ESTOP, SAFETY_LANDING};
use crate::liveness::Liveness;
use crate::watchdog;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fault {
    /// `ESTOP_ACTION_*`, of the stop and of the landing's record.
    pub source: u8,
    pub detail: u32,
    /// The latch is recorded, so the next boot comes up latched.
    pub durable: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// This call took the latch.
    Stopped,
    /// The latch held already, and is armed again.
    Held,
    /// The vehicle comes down first. `first`: this source had not asked in this flight.
    Landing { first: bool },
}

impl Outcome {
    /// Worth a console line: not the repeat of a polled fault.
    pub fn is_new(self) -> bool {
        matches!(self, Outcome::Stopped | Outcome::Landing { first: true })
    }

    /// The motors still run: whoever asked is told so.
    pub fn is_landing(self) -> bool {
        matches!(self, Outcome::Landing { .. })
    }
}

/// The stop that waits for the landing, the first one asked for: [`ASKED`], [`DURABLE`], the source, the detail. 0: none.
static WAITING: AtomicU64 = AtomicU64::new(0);
const ASKED: u64 = 1 << 63;
const DURABLE: u64 = 1 << 40;
/// Bit per source whose landing is recorded in this flight.
static RECORDED: AtomicU32 = AtomicU32::new(0);

/// The motors are the vehicle's lift. No other type is let arm its ESCs, and one that did has nothing to land.
static DRONE: AtomicBool = AtomicBool::new(false);

/// The flight loop, each tick, before it publishes that it is armed.
pub fn set_drone(drone: bool) {
    DRONE.store(drone, Ordering::Release);
}

/// The flight loop holds a drone up. Not under a latch: that took its ESCs already.
pub fn in_flight() -> bool {
    watchdog::FLIGHT_ARMED.load(Ordering::Acquire) && DRONE.load(Ordering::Acquire) && !estop::estop_is_active()
}

/// Stands where a `safety-line` record names a GPIO controller.
const SETTING: u64 = 0xFF;

/// Something runs that a person may want to stop: a drone in the air, or any machine whose wheels or payload moved since the latch was last taken. It stays live while it stands between two moves; the next stop ends it.
pub fn live() -> bool {
    in_flight() || (!estop::estop_is_active() && azos_common::order::moved_since(estop::estop_arming()))
}

/// Whether task `tid` may not change `s` now: a program never takes a person's stop away from a machine that is live. The refusal is recorded.
pub fn holds_setting(tid: u32, s: StopSetting) -> bool {
    if !live() {
        return false;
    }
    let (value, op) = s.words();
    azos_decision::record(azos_decision::Rule::SafetyLine, azos_decision::Verdict::Refuse, tid, [SETTING, value, op]);
    true
}

/// Run `stop` unless a drone is held up. The look and the stop are one step: a caller switched out between them would cut a drone that took off meanwhile. `stop` must not sleep.
pub(crate) fn unless_flying<R>(stop: impl FnOnce() -> R) -> Option<R> {
    let _step = azos_sync::critical_section();
    (!in_flight()).then(stop)
}

fn latch(source: u8, detail: u32, durable: bool) -> bool {
    recorded(estop::estop_stop(source, detail), source, detail, durable)
}

fn recorded(fresh: bool, source: u8, detail: u32, durable: bool) -> bool {
    if fresh && durable {
        let _ = log_safety_violation_durable(SAFETY_ESTOP, source, detail);
    }
    fresh
}

// REQ: SC-ESTOP-009
/// Task context. A caller that goes on to take the machine down asks again until the answer is not `Landing`.
pub fn stop(f: Fault) -> Outcome {
    stop_with(f, || estop::estop_stop(f.source, f.detail))
}

/// [`stop`] for a caller that must not wait for a driver's lock, which a stalled op may hold. On the ground it is the latch and the lock-free stops alone: the control loops ask an output that refuses them again on every tick.
pub fn stop_lock_free(f: Fault) -> Outcome {
    stop_with(f, || {
        let fresh = estop::estop_latch_from_isr();
        azos_common::order::device_mb();
        crate::gate::run_panic_stops();
        fresh
    })
}

fn stop_with(f: Fault, take_latch: impl FnOnce() -> bool) -> Outcome {
    if let Some(fresh) = unless_flying(take_latch) {
        return if recorded(fresh, f.source, f.detail, f.durable) { Outcome::Stopped } else { Outcome::Held };
    }
    estop::keep_ground(KEEP_FAULT);
    estop::request_land();
    let bit = 1u32 << (f.source & 31);
    let first = RECORDED.fetch_or(bit, Ordering::AcqRel) & bit == 0;
    // Last: `landed` lifts the holds of what it finds here, so they are taken by then.
    let durable = if f.durable { DURABLE } else { 0 };
    let _ = WAITING.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| {
        Some(durable | if w == 0 { ASKED | (f.source as u64) << 32 | f.detail as u64 } else { w })
    });
    if first {
        let _ = log_safety_violation_durable(SAFETY_LANDING, f.source, f.detail);
    }
    Outcome::Landing { first }
}

/// The companion asks: its `PKT_ESTOP`, over the link or the UART line. The frame has no key, so nothing in it says that a person sent it: only a STOP frame whose tag verified does.
pub fn by_companion() -> Outcome {
    stop(Fault { source: estop::ESTOP_ACTION_COMPANION, detail: 0, durable: true })
}

/// Ring-3 task `tid` asks (`motor.estop`, the companion's emergency flag among them).
pub fn by_program(tid: u32) -> Outcome {
    // Read before the stop: arming the latch spends the stamp of the last clear.
    let (source, detail) = estop::ring3_estop_record(tid, estop::estop_cleared_at(), azos_time::now());
    stop(Fault { source, detail, durable: true })
}

/// 1 from the boot, then one for each pass the reader of the signed stop begins. 0: this image has none.
static SIGNED_STOP_BEAT: AtomicU32 = AtomicU32::new(0);
static SIGNED_STOP_LOOK: Liveness = Liveness::new();
/// Passes of the watcher the reader may stand still for, and [`watch_signed_stop`]'s `grace` with them.
const SIGNED_STOP_LIMIT: u32 = 4;

/// How long the reader may take to begin its first pass, from the end of the boot. Nothing moves before it begins ([`estop::stop_reader_missing`]), so this bounds a silence and no motion.
const SIGNED_STOP_START_MS: u64 = 10_000;

/// Boot: make the reader through `create`, which answers whether the task exists. Nothing moves from here until it begins. One that was not made is a stop at once.
pub fn start_signed_stop(create: impl FnOnce() -> bool) -> Option<Outcome> {
    // Before the create: the task may begin on another CPU before it returns.
    estop::set_stop_reader(StopReader::Awaited);
    SIGNED_STOP_BEAT.fetch_add(1, Ordering::Relaxed);
    if create() {
        return None;
    }
    estop::set_stop_reader(StopReader::Unmade);
    Some(reader_lost())
}

fn reader_lost() -> Outcome {
    stop(Fault { source: estop::ESTOP_ACTION_LINE_DEAD, detail: estop::LINE_DEAD_READER, durable: true })
}

/// The task that reads the signed stop, as each pass begins: a pass that hangs has beaten once.
pub fn signed_stop_beat() {
    SIGNED_STOP_BEAT.fetch_add(1, Ordering::Relaxed);
    // After the beat: the watcher that sees the reader begun sees this beat too, and never judges the wait by the short bound.
    if estop::stop_reader() != StopReader::Begun {
        estop::set_stop_reader(StopReader::Begun);
    }
}

/// The enforcement task, each pass: a dead reader takes a person's stop with it, so the machine stops, or a vehicle in the air lands. Each of the two tasks outlives the other.
/// A reader that was not made is a stop on each pass, so a release does not let the machine move without one.
pub fn watch_signed_stop(now: u64, grace: u64) -> Option<Outcome> {
    let grace = match estop::stop_reader() {
        StopReader::Unmade => return Some(reader_lost()),
        // Each wake places the reader again, so begun or not it may be in the queue of a CPU that runs nothing yet. Nothing moves, and the clock starts at the first look after the boot.
        _ if !estop::boot_is_done() => return None,
        StopReader::Awaited => SIGNED_STOP_START_MS * azos_time::TIMER_FREQ / 1000,
        StopReader::None | StopReader::Begun => grace,
    };
    let beat = SIGNED_STOP_BEAT.load(Ordering::Relaxed);
    let alive = SIGNED_STOP_LOOK.alive(beat, now, SIGNED_STOP_LIMIT, grace);
    (!alive).then(reader_lost)
}

/// The flight loop, each armed tick: a stop wants the vehicle down, whatever else flies it.
pub fn waiting() -> bool {
    WAITING.load(Ordering::Acquire) != 0
}

/// Take the stop that waited: the flight loop, each tick with the vehicle disarmed, or the system watchdog when that loop is dead.
pub fn landed() {
    if waiting() {
        take(WAITING.swap(0, Ordering::AcqRel));
    }
}

/// 0: the other of the two took it first. Latching here as well would leave its latch unrecorded.
pub(crate) fn take(w: u64) {
    if w == 0 {
        return;
    }
    RECORDED.store(0, Ordering::Release);
    latch((w >> 32) as u8, w as u32, w & DURABLE != 0);
    estop::lift_ground_hold(KEEP_FAULT);
}

#[cfg(test)]
pub fn test_reset() {
    DRONE.store(true, Ordering::Release);
    WAITING.store(0, Ordering::Release);
    RECORDED.store(0, Ordering::Release);
    SIGNED_STOP_BEAT.store(0, Ordering::Release);
    SIGNED_STOP_LOOK.alive(0, 0, 0, 0);
    estop::set_boot_done(false);
    estop::set_stop_reader(StopReader::None);
    azos_common::order::clear_moving_for_tests();
}
