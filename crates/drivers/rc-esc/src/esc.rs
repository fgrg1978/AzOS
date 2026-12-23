// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};
use azos_drv_actuator::pwm;

pub const ESC_MAX_CH: usize = 8;

static ESC_THROTTLE: [AtomicU16; ESC_MAX_CH] = [
    AtomicU16::new(0), AtomicU16::new(0), AtomicU16::new(0), AtomicU16::new(0),
    AtomicU16::new(0), AtomicU16::new(0), AtomicU16::new(0), AtomicU16::new(0),
];

static ESC_ARMED: AtomicBool = AtomicBool::new(false);
static ESC_COUNT: AtomicU8 = AtomicU8::new(0);
static ESC_READY: AtomicBool = AtomicBool::new(false);

pub fn esc_init(count: u8) {
    let count = if count > ESC_MAX_CH as u8 { ESC_MAX_CH as u8 } else { count };
    ESC_COUNT.store(count, Ordering::Relaxed);

    for i in 0..ESC_MAX_CH {
        ESC_THROTTLE[i].store(0, Ordering::Relaxed);
    }

    ESC_ARMED.store(false, Ordering::Relaxed);
    // No `Pwm` endpoint reaches an ESC channel, whatever capability its holder has: a throttle goes through the gate, the latch and the stop's hold.
    #[cfg(not(feature = "esc-unclaimed-canary"))]
    for ch in 0..count as u32 {
        let _ = azos_drv_actuator::pwm_claim::claim(ch);
    }
    ESC_READY.store(true, Ordering::Release);

    azos_records::kprintln!("[ESC] Initialized {} channels (simulated PWM 400 Hz)", count);
}

/// Arm every ESC at 0. `false`, with nothing armed: a stop still holds a channel (its motor would be dead from the first throttle), or a channel refused its zero or its enable.
pub fn esc_arm() -> bool {
    if !ESC_READY.load(Ordering::Acquire) { return false; }

    let count = ESC_COUNT.load(Ordering::Relaxed) as u32;
    let own = || (0..count).filter(|&ch| !is_wheel_channel(ch));
    if let Some(ch) = own().find(|&ch| pwm::pwm_held(ch).is_some()) {
        azos_records::kerr!("[ESC] ARM refused: a stop holds channel {}, and the signed release lifts it", ch);
        return false;
    }
    for ch in own() {
        if pwm::pwm_set_duty_pct(ch, 0) != 0 || pwm::pwm_enable(ch) != 0 {
            azos_records::kerr!("[ESC] ARM refused: channel {} did not take its zero", ch);
            esc_disarm();
            return false;
        }
        ESC_THROTTLE[ch as usize].store(0, Ordering::Relaxed);
    }

    ESC_ARMED.store(true, Ordering::Release);
    azos_records::kprintln!("[ESC] Armed ({} channels)", count);
    true
}

/// [`esc_disarm_confirmed`], and a refusal is said. The flight loop asks that channel again on every tick ([`esc_zero_or_disarm`]).
pub fn esc_disarm() {
    if !esc_disarm_confirmed() {
        azos_records::kerr!("[ESC] a channel refused its disarm: it keeps its throttle");
    }
}

/// Zero and disable every ESC. `false` when a channel took 0 neither from the locked write nor from the lock-free holding write asked after it: that channel keeps the throttle it reads. A channel the board does not have drives nothing, and refuses nothing.
pub fn esc_disarm_confirmed() -> bool {
    let count = ESC_COUNT.load(Ordering::Relaxed) as usize;
    let mut all = true;
    for i in 0..count {
        // A wheel's channel is the motor layer's: disabling it here would leave
        // the wheel dead after the release, and the latch stops it anyway.
        if is_wheel_channel(i as u32) {
            ESC_THROTTLE[i].store(0, Ordering::Relaxed);
            continue;
        }
        #[cfg(not(feature = "esc-disarm-unconfirmed-canary"))]
        let zero = pwm::pwm_set_duty_pct(i as u32, 0) == 0 || pwm::pwm_set_duty_pct_panic(i as u32, 0) == 0 || pwm::pwm_get(i as u32).is_none();
        #[cfg(feature = "esc-disarm-unconfirmed-canary")]
        let zero = {
            let _ = pwm::pwm_set_duty_pct(i as u32, 0);
            true
        };
        if zero {
            ESC_THROTTLE[i].store(0, Ordering::Relaxed);
        }
        all &= zero;
        // The duty of 0 is the stop; the disable only parks an output already at 0.
        let _ = pwm::pwm_disable(i as u32);
    }
    ESC_ARMED.store(false, Ordering::Release);
    // The latch's stop runs this: no console line, which would take the UART
    // lock (a stalled holder would hold the stop with it).
    #[cfg(feature = "esc-disarm-print-canary")]
    azos_records::kprintln!("[ESC] Disarmed");
    all
}

/// Zero every ESC of a flight that is over. A zero an armed ESC refused does not stand: the ESCs are disarmed, which asks for 0 again through the holding write.
/// Disarmed ESCs are done only when each of them reads 0: a disarm that was refused is asked again. `false`: a channel still keeps its throttle.
pub fn esc_zero_or_disarm(count: u8) -> bool {
    if !esc_is_armed() {
        let turning = |ch: u8| !is_wheel_channel(ch as u32) && esc_get_throttle(ch) != 0;
        return !(0..count).any(turning) || esc_disarm_confirmed();
    }
    let mut refused = false;
    for ch in 0..count {
        refused |= !esc_set_throttle(ch, 0);
    }
    let refused = refused && !cfg!(feature = "esc-zero-refusal-ignored-canary");
    !refused || esc_disarm_confirmed()
}

/// Whether `refused`, the answer of this tick, is news: a 1 kHz loop says it and escalates it once, not on every tick it lasts.
pub fn esc_refusal_is_new(refused: bool) -> bool {
    static STANDS: AtomicBool = AtomicBool::new(false);
    !STANDS.swap(refused, Ordering::AcqRel) && refused
}

/// Lift the holds [`esc_disarm_panic`] took on the ESC channels `keep` does not name. A wheel's channel is the motor layer's to lift, and a channel a safe-state deadline holds stays held.
pub fn esc_release_holds(keep: impl Fn(u32) -> bool) {
    let count = ESC_COUNT.load(Ordering::Relaxed) as usize;
    for i in 0..count {
        if is_wheel_channel(i as u32) || keep(i as u32) { continue; }
        let _ = pwm::pwm_release(i as u32);
    }
}

pub fn esc_disarm_panic() {
    let count = ESC_COUNT.load(Ordering::Relaxed) as usize;
    for i in 0..count {
        // `pwm_set_duty_pct_panic` is lock-free, like `gpio_write_panic`. `pwm_disable` takes the PWM lock and could spin forever in the panic handler.
        // `pwm_disable_panic` ends the output off, not only at 0 %. A wheel's channel stays enabled: the motor layer owns its enable.
        // A refused 0 is asked again, and the throttle kept says it: the locking disarm and the flight loop go on from there.
        if pwm::pwm_set_duty_pct_panic(i as u32, 0) == 0 || pwm::pwm_set_duty_pct_panic(i as u32, 0) == 0 {
            ESC_THROTTLE[i].store(0, Ordering::Relaxed);
        }
        #[cfg(not(feature = "esc-disarm-panic-enabled-canary"))]
        if !is_wheel_channel(i as u32) {
            let _ = pwm::pwm_disable_panic(i as u32);
        }
    }
    ESC_ARMED.store(false, Ordering::Release);
}

/// One throttle write as a recorded, clamped effect. The gate chooses the throttle (tenths of a percent), commits its record, and calls `write`, or returns `false` without calling it.
/// `permit` is the arming number the caller read before it decided the throttle: the gate looks at the write against that number, never a later one.
pub type ThrottleGate = fn(ch: u8, asked_tenths: u16, permit: azos_common::order::Permit, write: &mut dyn FnMut(u16) -> bool) -> bool;

azos_common::ro_hook! {
    /// The latch's arming number, for a caller whose decision and write are one step (a throttle of 0). Unset, 0.
    static ARMING: fn() -> u64;
}

/// Install the arming source (boot, once).
pub fn set_arming(f: fn() -> u64) {
    ARMING.set(f);
}

fn arming_now() -> u64 {
    match ARMING.get() { Some(f) => f(), None => 0 }
}

azos_common::ro_hook! {
    static THROTTLE_GATE: ThrottleGate;
}

azos_common::ro_hook! {
    /// Whether PWM channel `ch` is a wheel's. The motor layer owns that map (`azos_robot::motor::pwm_channel_motor_id`), and this crate sits below it.
    static WHEEL_CHANNEL: fn(u32) -> bool;
}

fn is_wheel_channel(ch: u32) -> bool {
    #[cfg(feature = "esc-disarm-wheel-canary")]
    {
        let _ = ch;
        false
    }
    #[cfg(not(feature = "esc-disarm-wheel-canary"))]
    match WHEEL_CHANNEL.get() {
        Some(is_wheel) => is_wheel(ch),
        None => false,
    }
}

/// Install the throttle gate (boot, once). Unset, a throttle is written as asked.
pub fn set_throttle_gate(f: ThrottleGate) {
    THROTTLE_GATE.set(f);
}

/// Install the wheel-channel query (boot, once). Unset, no channel is a wheel's.
pub fn set_wheel_channel_probe(f: fn(u32) -> bool) {
    WHEEL_CHANNEL.set(f);
}

static WHEEL_REFUSALS: AtomicU32 = AtomicU32::new(0);

/// How many throttle writes were refused for a wheel's channel since boot.
pub fn esc_wheel_refusals() -> u32 {
    WHEEL_REFUSALS.load(Ordering::Relaxed)
}

#[cfg(not(target_os = "none"))]
pub fn clear_hooks_for_test() {
    THROTTLE_GATE.clear_for_tests();
    WHEEL_CHANNEL.clear_for_tests();
    ARMING.clear_for_tests();
}

/// `pct` is tenths of a percent (0-1000 = 0.0%-100.0%). Only while armed.
/// A wheel's channel is refused: the same compare register is the wheel's duty, and a throttle there would bypass the wheel's halt rule, envelope and effect record.
/// `false` when the write did not happen (not armed, a bad channel, a wheel's channel, a refusal by the gate). The caller flying on it must not carry on as if the throttle had been set.
pub fn esc_set_throttle(ch: u8, pct: u16) -> bool {
    esc_set_throttle_at(ch, pct, azos_common::order::Permit::at(arming_now()))
}

/// [`esc_set_throttle`] for a caller that decided `pct` under `permit`: the arming number it read at the top of its loop, before its inputs. A stop and its signed release since then leave the write refused or retracted.
pub fn esc_set_throttle_at(ch: u8, pct: u16, permit: azos_common::order::Permit) -> bool {
    // Never spin an ESC after a panic. `esc_disarm_panic` already stopped it.
    if azos_common::is_panicked() { return false; }
    if !ESC_ARMED.load(Ordering::Acquire) { return false; }
    let chi = ch as usize;
    if chi >= ESC_MAX_CH { return false; }
    #[cfg(not(feature = "esc-wheel-channel-canary"))]
    if let Some(is_wheel) = WHEEL_CHANNEL.get() {
        if is_wheel(ch as u32) {
            WHEEL_REFUSALS.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }

    let pct = if pct > 1000 { 1000 } else { pct };
    // `pct` is tenths of a percent (0-1000). `pwm_set_duty_pct` takes a plain 0-100 percentage.
    // The 1000-2000 µs pulse shaping is `pwm.rs`'s job, not re-derived here.
    // The throttle kept is the one the channel took: a refused write leaves the last.
    let mut write = |tenths: u16| {
        let took = pwm::pwm_set_duty_pct(ch as u32, (tenths / 10) as u32) >= 0;
        #[cfg(not(feature = "esc-write-failure-kept-canary"))]
        if took {
            ESC_THROTTLE[chi].store(tenths, Ordering::Relaxed);
        }
        #[cfg(feature = "esc-write-failure-kept-canary")]
        ESC_THROTTLE[chi].store(tenths, Ordering::Relaxed);
        took
    };
    let issued = match THROTTLE_GATE.get() {
        Some(gate) => gate(ch, pct, permit, &mut write),
        None => write(pct),
    };
    #[cfg(feature = "esc-refusal-silent-canary")]
    {
        let _ = issued;
        return true;
    }
    #[cfg(not(feature = "esc-refusal-silent-canary"))]
    issued
}

pub fn esc_get_throttle(ch: u8) -> u16 {
    let ch = ch as usize;
    if ch >= ESC_MAX_CH { return 0; }
    ESC_THROTTLE[ch].load(Ordering::Relaxed)
}

pub fn esc_is_armed() -> bool {
    ESC_ARMED.load(Ordering::Acquire)
}

pub fn esc_is_ready() -> bool {
    ESC_READY.load(Ordering::Acquire)
}

pub fn esc_count() -> u8 {
    ESC_COUNT.load(Ordering::Relaxed)
}

pub fn esc_info() {
    let ready = ESC_READY.load(Ordering::Acquire);
    if !ready {
        azos_records::kconsoleln!("[ESC] Not initialized");
        return;
    }
    let count = ESC_COUNT.load(Ordering::Relaxed);
    let armed = ESC_ARMED.load(Ordering::Acquire);
    azos_records::kconsoleln!("[ESC] Channels: {}  Armed: {}  PWM: 400 Hz (sim)", count, armed);

    for i in 0..count as usize {
        let thr = ESC_THROTTLE[i].load(Ordering::Relaxed);
        azos_records::kconsoleln!("[ESC]   M{}: {}‰", i + 1, thr);
    }
}
