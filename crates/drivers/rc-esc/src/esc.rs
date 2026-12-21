// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};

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
    ESC_READY.store(true, Ordering::Release);

    azos_records::kprintln!("[ESC] Initialized {} channels (simulated PWM 400 Hz)", count);
}

pub fn esc_arm() {
    if !ESC_READY.load(Ordering::Acquire) { return; }

    let count = ESC_COUNT.load(Ordering::Relaxed) as usize;
    for i in 0..count {
        ESC_THROTTLE[i].store(0, Ordering::Relaxed);
    }

    for i in 0..count {
        if is_wheel_channel(i as u32) { continue; }
        let _ = azos_drv_actuator::pwm::pwm_set_duty_pct(i as u32, 0);
        let _ = azos_drv_actuator::pwm::pwm_enable(i as u32);
    }

    ESC_ARMED.store(true, Ordering::Release);
    azos_records::kprintln!("[ESC] Armed ({} channels)", count);
}

pub fn esc_disarm() {
    let count = ESC_COUNT.load(Ordering::Relaxed) as usize;
    for i in 0..count {
        ESC_THROTTLE[i].store(0, Ordering::Relaxed);
        // A wheel's channel is the motor layer's: disabling it here would leave
        // the wheel dead after the release, and the latch stops it anyway.
        if is_wheel_channel(i as u32) { continue; }
        let _ = azos_drv_actuator::pwm::pwm_set_duty_pct(i as u32, 0);
        let _ = azos_drv_actuator::pwm::pwm_disable(i as u32);
    }
    ESC_ARMED.store(false, Ordering::Release);
    // The latch's stop runs this: no console line, which would take the UART
    // lock (a stalled holder would hold the stop with it).
    #[cfg(feature = "esc-disarm-print-canary")]
    azos_records::kprintln!("[ESC] Disarmed");
}

pub fn esc_disarm_panic() {
    let count = ESC_COUNT.load(Ordering::Relaxed) as usize;
    for i in 0..count {
        ESC_THROTTLE[i].store(0, Ordering::Relaxed);
        // `pwm_set_duty_pct_panic` is lock-free, like `gpio_write_panic`. `pwm_disable` takes the PWM lock and could spin forever in the panic handler.
        // `pwm_disable_panic` ends the output off, not only at 0 %. A wheel's channel stays enabled: the motor layer owns its enable.
        let _ = azos_drv_actuator::pwm::pwm_set_duty_pct_panic(i as u32, 0);
        #[cfg(not(feature = "esc-disarm-panic-enabled-canary"))]
        if !is_wheel_channel(i as u32) {
            let _ = azos_drv_actuator::pwm::pwm_disable_panic(i as u32);
        }
    }
    ESC_ARMED.store(false, Ordering::Release);
}

/// One throttle write as a recorded, clamped effect. The gate chooses the throttle (tenths of a percent), commits its record, and calls `write`, or returns `false` without calling it.
pub type ThrottleGate = fn(ch: u8, asked_tenths: u16, write: &mut dyn FnMut(u16) -> bool) -> bool;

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
}

/// `pct` is tenths of a percent (0-1000 = 0.0%-100.0%). Only while armed.
/// A wheel's channel is refused: the same compare register is the wheel's duty, and a throttle there would bypass the wheel's halt rule, envelope and effect record.
/// `false` when the write did not happen (not armed, a bad channel, a wheel's channel, a refusal by the gate). The caller flying on it must not carry on as if the throttle had been set.
pub fn esc_set_throttle(ch: u8, pct: u16) -> bool {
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
    let mut write = |tenths: u16| {
        ESC_THROTTLE[chi].store(tenths, Ordering::Relaxed);
        azos_drv_actuator::pwm::pwm_set_duty_pct(ch as u32, (tenths / 10) as u32) >= 0
    };
    let issued = match THROTTLE_GATE.get() {
        Some(gate) => gate(ch, pct, &mut write),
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
