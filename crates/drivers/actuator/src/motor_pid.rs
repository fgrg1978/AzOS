// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Velocity loop for a 4-wheel differential drive.
//!
//! Two channels, the left pair and the right pair, each with an encoder.
//! Call [`motor_pid_init`] once before the RT motor task runs. The
//! deliberative layer sets the target with [`motor_pid_set_target`], in
//! encoder ticks per second. The RT task calls [`motor_pid_tick`] every
//! [`PID_DT_MS`] and applies the signed PWM it returns.
//! `motor_pid_enable(false)` makes the tick return zeros so that task can
//! drive PWM itself.
//! The kernel side that reads encoders and writes motors lives outside this
//! crate.

use core::sync::atomic::{AtomicBool, AtomicI16, AtomicU32, Ordering};
use azos_sync::SpinLock;

/// Default proportional gain, as an integer. Stored internally as Q16.16.
pub const DEFAULT_KP: i32 = 1;

/// Default integral gain. Same integer form as [`DEFAULT_KP`].
pub const DEFAULT_KI: i32 = 0;

/// Default derivative gain. An integer, stored as Q16.16 like [`DEFAULT_KP`].
pub const DEFAULT_KD: i32 = 0;

/// Lowest output, PWM duty percent.
pub const PID_OUTPUT_MIN: i32 = -100;

/// Highest output, PWM duty percent.
pub const PID_OUTPUT_MAX: i32 = 100;

/// Expected period of [`motor_pid_tick`], in milliseconds.
pub const PID_DT_MS: u32 = azos_limits::PID_DT_MS as u32;
// Kconfig allows 1..=1000 (`config/subsys/Kconfig.robot`). Zero would divide
// in `motor_pid_tick` when `TIMER_FREQ` is 0.
const _: () = assert!(PID_DT_MS >= 1 && PID_DT_MS <= 1000, "PID_DT_MS out of 1..=1000");

/// Largest |integral| kept, in ticks·ms. A stuck error stops accumulating here.
pub const INTEGRAL_WINDUP_LIMIT: i64 = 10_000;

/// Left pair and right pair.
pub const NUM_CHANNELS: usize = 2;

/// Largest |velocity error|, in ticks/s, that the gains are allowed to see.
///
/// Past this it is a bad encoder sample or a wild syscall argument, and the
/// multiply overflows. `motor_pid_set_gains` can set a gain to `i32::MAX`,
/// which becomes about 2^47 once stored as Q16.16. [`PidController::update`]
/// saturates the multiply as well. The clamp is what keeps the operands in
/// range. The saturating ops cover a gain that large.
pub const ERROR_LIMIT: i64 = 1_000_000;

/// Longest gap, in ms, that still counts as a velocity sample
/// (Kconfig `PID_MAX_DT_MS`).
///
/// A longer gap says nothing about the current wheel speed. The robot may
/// have moved anywhere in between. The loop takes a new baseline and returns
/// zero for that cycle.
pub const MAX_DT_MS: u64 =
    if cfg!(feature = "pid-max-dt-fixed-canary") { 1_000 } else { azos_limits::PID_MAX_DT_MS as u64 };
const _: () = assert!(MAX_DT_MS >= PID_DT_MS as u64, "PID_MAX_DT_MS below PID_DT_MS");

/// Channel index of the left wheel pair.
pub const CH_LEFT: usize = 0;

/// Channel index of the right wheel pair.
pub const CH_RIGHT: usize = 1;

/// Q16.16. 1.0 is 65536.
const FIXED_SCALE: i64 = 65_536;

/// One channel. Gains are Q16.16. The input is ticks/s and the output is a
/// PWM percent.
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
    /// Gains are plain integers. They are stored as Q16.16.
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

    /// PWM percent for this step, clamped to `[output_min, output_max]`.
    ///
    /// `setpoint` and `measurement` are ticks/s. `dt_ms` is the step in
    /// milliseconds. A zero `dt_ms` returns 0.
    pub fn update(&mut self, setpoint: i32, measurement: i32, dt_ms: u32) -> i32 {
        if dt_ms == 0 {
            return 0;
        }

        // Widen before the subtract. An i32 subtract traps when the operands
        // are far apart (`overflow-checks`), and `measurement` can be
        // `i32::MIN`. That value is the velocity `motor_pid_tick` computes
        // from encoder ticks a ring-3 task passed through `motor.pid_tick`.
        // `panic = "abort"` would reset the board. The clamp is here, on the
        // public method, so a later caller does not have to remember it.
        let error = (setpoint as i64 - measurement as i64)
            .clamp(-ERROR_LIMIT, ERROR_LIMIT);

        // `kp` is Q16.16, so a gain of `i32::MAX` is about 2^47. Against a
        // clamped error the product still exceeds i64. The command is clamped
        // to ±100 anyway, so a saturated term and a huge one are the same PWM.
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

        // Both samples are inside ±ERROR_LIMIT, so `de` fits. `dt_ms == 0`
        // already returned, and `FIXED_SCALE * dt_ms` fits in i64.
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

/// Left target, ticks/s. The deliberative layer writes it.
static TARGET_SPEED_L: AtomicI16 = AtomicI16::new(0);

/// Right target, ticks/s.
static TARGET_SPEED_R: AtomicI16 = AtomicI16::new(0);

/// Closed loop on. Off means [`motor_pid_tick`] returns zeros and the RT
/// task drives the motors itself.
static PID_ENABLED: AtomicBool = AtomicBool::new(false);

/// Left and right controllers. The RT task calls `update`. The shell can
/// replace the gains.
static PID_CONTROLLERS: SpinLock<[PidController; NUM_CHANNELS]> = SpinLock::new([
    PidController::new(DEFAULT_KP, DEFAULT_KI, DEFAULT_KD),
    PidController::new(DEFAULT_KP, DEFAULT_KI, DEFAULT_KD),
]);

/// Last encoder sample, so the next tick can form a velocity.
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

/// Saturate into i32. A wrapping cast turns a large positive velocity
/// negative, and the loop then drives the motor the other way.
#[inline]
fn clamp_i32(v: i64) -> i32 {
    if v > i32::MAX as i64 { i32::MAX }
    else if v < i32::MIN as i64 { i32::MIN }
    else { v as i32 }
}

/// Build both controllers, clear the baseline, and turn the loop on.
/// Call once before the RT motor task runs.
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

/// One control step. `ticks_l` and `ticks_r` are cumulative encoder counts.
/// `now` is a CLINT timestamp (`timebase::now`).
///
/// Returns `(pwm_left, pwm_right)`, signed duty percent, positive forward.
/// The RT motor task calls this about every [`PID_DT_MS`].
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

    // `now` comes from userspace with no range check (`motor.pid_tick` passes
    // a0..a3 through `motor_cap::motor_tick_cap`). A bare `elapsed * 1000`
    // overflows u64 under `overflow-checks`: `now = 1`, then
    // `now = 0x8000_0000_0000_0001`. `panic = "abort"` would reset the board.
    // A saturated `dt_ms` makes the velocity about 0, which this loop reads
    // as no motion.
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

    // Longer than MAX_DT_MS is not a velocity. The integral and the derivative
    // would treat the whole gap as one step. Start again from this sample.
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

    // The tick counts are userspace values too. The subtract and the * 1000
    // saturate, and `clamp_i32` keeps the sign.
    let delta_l = ticks_l.saturating_sub(ts.prev_ticks_l);
    let delta_r = ticks_r.saturating_sub(ts.prev_ticks_r);
    let vel_l = clamp_i32(delta_l.saturating_mul(1000) / dt_ms as i64);
    let vel_r = clamp_i32(delta_r.saturating_mul(1000) / dt_ms as i64);

    ts.prev_ticks_l = ticks_l;
    ts.prev_ticks_r = ticks_r;
    ts.prev_time = now;

    // Let go of this lock before `PID_CONTROLLERS`. The tick path takes them
    // in that order.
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

/// Turn the loop on or off. Turning it back on clears the integral and the
/// tick baseline, so a stale error does not kick the motors.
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

/// At most [`PID_NOTES_MAX`] configuration lines a boot. These ops run in
/// ring 3 (the `Motor` interface, including an io_ring pass inside a
/// real-time submitter), and a console line has no bound.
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
    // After the lock. `motor_pid_tick` takes `PID_CONTROLLERS` every period,
    // and a console line has no bound.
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
