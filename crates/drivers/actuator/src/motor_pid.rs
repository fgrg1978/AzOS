// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two-channel velocity loop. Initialize before the RT task and tick every [`PID_DT_MS`].

use core::sync::atomic::{AtomicBool, AtomicI16, AtomicU32, Ordering};
use azos_sync::SpinLock;

/// Proportional gain as a plain integer. Stored as Q16.16.
pub const DEFAULT_KP: i32 = 1;

/// Integral gain, same integer form as [`DEFAULT_KP`].
pub const DEFAULT_KI: i32 = 0;

/// Derivative gain, stored as Q16.16 like [`DEFAULT_KP`].
pub const DEFAULT_KD: i32 = 0;

/// Lowest output, PWM duty percent.
pub const PID_OUTPUT_MIN: i32 = -100;

/// Highest output, PWM duty percent.
pub const PID_OUTPUT_MAX: i32 = 100;

/// Expected period of [`motor_pid_tick`], in milliseconds.
pub const PID_DT_MS: u32 = azos_limits::PID_DT_MS as u32;
// Zero would divide in `motor_pid_tick` when `TIMER_FREQ` is 0.
const _: () = assert!(PID_DT_MS >= 1 && PID_DT_MS <= 1000, "PID_DT_MS out of 1..=1000");

/// Largest |integral| kept, in ticks·ms. A stuck error stops accumulating here.
pub const INTEGRAL_WINDUP_LIMIT: i64 = 10_000;

/// Left pair and right pair.
pub const NUM_CHANNELS: usize = 2;

/// Largest |velocity error| in ticks/s; the clamp keeps gain operands in range.
pub const ERROR_LIMIT: i64 = 1_000_000;

/// Longest sample gap in ms; longer gaps reset the baseline and return zero.
pub const MAX_DT_MS: u64 =
    if cfg!(feature = "pid-max-dt-fixed-canary") { 1_000 } else { azos_limits::PID_MAX_DT_MS as u64 };
const _: () = assert!(MAX_DT_MS >= PID_DT_MS as u64, "PID_MAX_DT_MS below PID_DT_MS");

/// Channel index of the left wheel pair.
pub const CH_LEFT: usize = 0;

/// Channel index of the right wheel pair.
pub const CH_RIGHT: usize = 1;

/// Q16.16. 1.0 is 65536.
const FIXED_SCALE: i64 = 65_536;

/// One channel: Q16.16 gains, ticks/s input and PWM percent output.
#[derive(Clone, Copy)]
pub struct PidController {
    kp: i64,
    ki: i64,
    kd: i64,
    integral: i64,
    prev_error: i64,
    output_min: i32,
    output_max: i32,
}

impl PidController {
    /// Plain integer gains, stored as Q16.16.
    pub const fn new(kp: i32, ki: i32, kd: i32) -> Self {
        PidController {
            kp: kp as i64 * FIXED_SCALE,
            ki: ki as i64 * FIXED_SCALE,
            kd: kd as i64 * FIXED_SCALE,
            integral: 0,
            prev_error: 0,
            output_min: PID_OUTPUT_MIN,
            output_max: PID_OUTPUT_MAX,
        }
    }

    /// Clamped PWM percent. Setpoint and measurement are ticks/s. `dt_ms` is milliseconds.
    /// A zero `dt_ms` returns 0.
    pub fn update(&mut self, setpoint: i32, measurement: i32, dt_ms: u32) -> i32 {
        if dt_ms == 0 {
            return 0;
        }

        // Widen before subtraction to avoid an i32 overflow on untrusted samples.
        let error = (setpoint as i64 - measurement as i64)
            .clamp(-ERROR_LIMIT, ERROR_LIMIT);

        // A Q16.16 gain at `i32::MAX` overflows a clamped error. Saturate before scaling, or the PWM command wraps.
        let p = self.kp.saturating_mul(error) / FIXED_SCALE;

        // `dt_ms` is milliseconds, so the seconds factor is / 1000.
        let i_step = self
            .ki
            .saturating_mul(error)
            .saturating_mul(dt_ms as i64)
            / (FIXED_SCALE * 1000);
        // The clamp on the next line does not save an add that traps first.
        self.integral = self.integral.saturating_add(i_step);
        let windup_limit = INTEGRAL_WINDUP_LIMIT * FIXED_SCALE;
        self.integral = self.integral.clamp(-windup_limit, windup_limit);
        let i = self.integral / FIXED_SCALE;

        // Bounded errors keep the difference in range, and `dt_ms` is nonzero. `FIXED_SCALE * dt_ms` fits in `i64` for every `u32`.
        let de = error - self.prev_error;
        let d = self
            .kd
            .saturating_mul(de)
            .saturating_mul(1000)
            / (FIXED_SCALE * dt_ms as i64);
        let d = d / FIXED_SCALE;

        self.prev_error = error;

        // Saturating so the three terms cannot trap on the way to the motors.
        let output = p.saturating_add(i).saturating_add(d);
        output.clamp(self.output_min as i64, self.output_max as i64) as i32
    }

    /// Clear the integral and the previous error.
    pub fn reset(&mut self) {
        self.integral = 0;
        self.prev_error = 0;
    }
}

static TARGET_SPEED_L: AtomicI16 = AtomicI16::new(0);

static TARGET_SPEED_R: AtomicI16 = AtomicI16::new(0);

/// When disabled, the tick returns zero PWM on both channels so the RT task can drive the motors directly.
static PID_ENABLED: AtomicBool = AtomicBool::new(false);

/// The RT tick updates these controllers under the same lock used to replace gains.
static PID_CONTROLLERS: SpinLock<[PidController; NUM_CHANNELS]> = SpinLock::new([
    PidController::new(DEFAULT_KP, DEFAULT_KI, DEFAULT_KD),
    PidController::new(DEFAULT_KP, DEFAULT_KI, DEFAULT_KD),
]);

struct TickState {
    prev_ticks_l: i64,
    prev_ticks_r: i64,
    /// CLINT time of that sample. Zero means there is no baseline yet.
    prev_time: u64,
}

impl TickState {
    const fn new() -> Self {
        TickState {
            prev_ticks_l: 0,
            prev_ticks_r: 0,
            prev_time: 0,
        }
    }
}

static TICK_STATE: SpinLock<TickState> = SpinLock::new(TickState::new());

/// A wrapping cast could reverse the velocity and drive the motor the other way.
#[inline]
fn clamp_i32(v: i64) -> i32 {
    if v > i32::MAX as i64 { i32::MAX }
    else if v < i32::MIN as i64 { i32::MIN }
    else { v as i32 }
}

/// Initialize once before the RT motor task runs.
pub fn motor_pid_init() {
    {
        let mut pids = PID_CONTROLLERS.lock();
        pids[CH_LEFT] = PidController::new(DEFAULT_KP, DEFAULT_KI, DEFAULT_KD);
        pids[CH_RIGHT] = PidController::new(DEFAULT_KP, DEFAULT_KI, DEFAULT_KD);
    }

    TARGET_SPEED_L.store(0, Ordering::Relaxed);
    TARGET_SPEED_R.store(0, Ordering::Relaxed);

    {
        let mut ts = TICK_STATE.lock();
        *ts = TickState::new();
    }

    PID_ENABLED.store(true, Ordering::Release);

    azos_records::kprintln!(
        "[MOTOR-PID] Initialized: Kp={} Ki={} Kd={} dt={}ms windup_limit={}",
        DEFAULT_KP, DEFAULT_KI, DEFAULT_KD, PID_DT_MS, INTEGRAL_WINDUP_LIMIT
    );
}

/// Target speed for both channels, encoder ticks per second. Positive is forward.
pub fn motor_pid_set_target(speed_l: i16, speed_r: i16) {
    TARGET_SPEED_L.store(speed_l, Ordering::Relaxed);
    TARGET_SPEED_R.store(speed_r, Ordering::Relaxed);
}

/// The RT task passes cumulative counts and CLINT ticks about every `PID_DT_MS`.
/// Apply the returned signed duty percentages to left and right. Positive means forward.
pub fn motor_pid_tick(ticks_l: i64, ticks_r: i64, now: u64) -> (i32, i32) {
    if !motor_pid_enabled() {
        return (0, 0);
    }

    let mut ts = TICK_STATE.lock();

    if ts.prev_time == 0 {
        ts.prev_ticks_l = ticks_l;
        ts.prev_ticks_r = ticks_r;
        ts.prev_time = now;
        return (0, 0);
    }

    // The syscall passes userspace timestamps through unchecked. A plain conversion to milliseconds can overflow and trap before the long-gap check.
    let elapsed_clint = now.wrapping_sub(ts.prev_time);
    let timer_freq = azos_time::TIMER_FREQ;
    let dt_ms = if timer_freq > 0 {
        (elapsed_clint.saturating_mul(1000) / timer_freq).min(u32::MAX as u64) as u32
    } else {
        PID_DT_MS // TIMER_FREQ is 0, so use the nominal period
    };

    if dt_ms == 0 {
        return (0, 0);
    }

    // Rebaseline on long gaps so the integral and derivative do not treat the gap as one control step.
    if dt_ms as u64 > MAX_DT_MS && !cfg!(feature = "pid-no-rebaseline-canary") {
        ts.prev_ticks_l = ticks_l;
        ts.prev_ticks_r = ticks_r;
        ts.prev_time = now;
        drop(ts);
        let mut pids = PID_CONTROLLERS.lock();
        pids[CH_LEFT].reset();
        pids[CH_RIGHT].reset();
        return (0, 0);
    }

    // Tick counts come from userspace and can overflow arithmetic.
    let delta_l = ticks_l.saturating_sub(ts.prev_ticks_l);
    let delta_r = ticks_r.saturating_sub(ts.prev_ticks_r);
    let vel_l = clamp_i32(delta_l.saturating_mul(1000) / dt_ms as i64);
    let vel_r = clamp_i32(delta_r.saturating_mul(1000) / dt_ms as i64);

    ts.prev_ticks_l = ticks_l;
    ts.prev_ticks_r = ticks_r;
    ts.prev_time = now;

    // Drop this before `PID_CONTROLLERS`. Other paths hold that lock and then take this one.
    drop(ts);

    let target_l = TARGET_SPEED_L.load(Ordering::Relaxed) as i32;
    let target_r = TARGET_SPEED_R.load(Ordering::Relaxed) as i32;

    let mut pids = PID_CONTROLLERS.lock();
    let pwm_l = pids[CH_LEFT].update(target_l, vel_l, dt_ms);
    let pwm_r = pids[CH_RIGHT].update(target_r, vel_r, dt_ms);

    (pwm_l, pwm_r)
}

/// Closed-loop control is on.
pub fn motor_pid_enabled() -> bool {
    PID_ENABLED.load(Ordering::Acquire)
}

/// Enable or disable the loop; enabling clears stale error and the tick baseline.
pub fn motor_pid_enable(en: bool) {
    if en && !motor_pid_enabled() {
        let mut pids = PID_CONTROLLERS.lock();
        pids[CH_LEFT].reset();
        pids[CH_RIGHT].reset();
        let mut ts = TICK_STATE.lock();
        ts.prev_time = 0;
    }
    PID_ENABLED.store(en, Ordering::Release);
    if pid_note() {
        azos_records::kprintln!("[MOTOR-PID] PID {}", if en { "ENABLED" } else { "DISABLED" });
    }
}

/// Ring-3 operations can run in an RT submitter. Cap unbounded console writes at `PID_NOTES_MAX` per boot.
static PID_NOTES: AtomicU32 = AtomicU32::new(0);
const PID_NOTES_MAX: u32 = 8;

/// Whether this change may print. The last allowed one says the rest will not.
pub(crate) fn pid_note() -> bool {
    let n = PID_NOTES.fetch_add(1, Ordering::Relaxed);
    if n + 1 == PID_NOTES_MAX {
        azos_records::kprintln!("[MOTOR-PID] further configuration changes are not printed");
    }
    n < PID_NOTES_MAX
}

/// Replace both channels' gains.
pub fn motor_pid_set_gains(kp: i32, ki: i32, kd: i32) {
    {
        let mut pids = PID_CONTROLLERS.lock();
        for pid in pids.iter_mut() {
            *pid = PidController::new(kp, ki, kd);
        }
    }
    // Release the lock before printing so unbounded console output cannot stall the periodic tick.
    if pid_note() {
        azos_records::kprintln!("[MOTOR-PID] Gains updated: Kp={} Ki={} Kd={}", kp, ki, kd);
    }
}

/// Clear both controllers, the targets, and the tick baseline.
pub fn motor_pid_reset() {
    let mut pids = PID_CONTROLLERS.lock();
    pids[CH_LEFT].reset();
    pids[CH_RIGHT].reset();
    TARGET_SPEED_L.store(0, Ordering::Relaxed);
    TARGET_SPEED_R.store(0, Ordering::Relaxed);
    let mut ts = TICK_STATE.lock();
    *ts = TickState::new();
}
