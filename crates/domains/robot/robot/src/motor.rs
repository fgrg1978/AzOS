// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::pid::Pid;

pub const MAX_MOTORS: usize = 4;

/// Matches `PwmChannel::new()`'s default `period_ns`, the value QEMU and the sim use. On vf2/k1, 1 kHz is a brushed-DC default to confirm against the driver IC datasheet.
pub const MOTOR_PWM_PERIOD_NS: u32 = 1_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MotorDir {
    Forward  = 0,
    Backward = 1,
    Brake    = 2,
    Coast    = 3,
}

#[derive(Clone, Copy)]
pub struct Motor {
    pub id:          u32,
    pub pwm_ch:      u32,
    pub dir_pin_a:   u32,
    pub dir_pin_b:   u32,
    pub direction:   MotorDir,
    pub speed_pct:   u32,    // 0-100%
    pub initialized: bool,
    pub pid:         Pid,
}

impl Motor {
    pub const fn new() -> Self {
        Motor {
            id:          0,
            pwm_ch:      0,
            dir_pin_a:   0,
            dir_pin_b:   0,
            direction:   MotorDir::Coast,
            speed_pct:   0,
            initialized: false,
            pid:         Pid::new(),
        }
    }
}

use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
static MOTORS: SpinLock<[Motor; MAX_MOTORS]> = SpinLock::new([Motor::new(); MAX_MOTORS]);

/// Bit 63 initialised, then the PWM channel, direction pin A and pin B in 16 bits each. One word, so a reader never pairs a channel of one `motor_init` with a pin of another.
static WIRING: [AtomicU64; MAX_MOTORS] = [const { AtomicU64::new(0) }; MAX_MOTORS];
const WIRED: u64 = 1 << 63;

/// A bit per wheel the kernel drove to its safe state while `MOTORS` was held. The table still shows the last command until the next holder settles it.
static SAFED: AtomicU32 = AtomicU32::new(0);

/// If the kernel coasted this wheel while `MOTORS` was held, the table still says so. Apply that before reading the entry.
fn settle(m: &mut Motor, id: u32) {
    let bit = 1u32 << id;
    if SAFED.load(Ordering::Relaxed) & bit != 0 && SAFED.fetch_and(!bit, Ordering::AcqRel) & bit != 0 {
        m.direction = MotorDir::Coast;
        m.speed_pct = 0;
    }
}

pub fn motor_init(id: u32, pwm_ch: u32, dir_a: u32, dir_b: u32) -> i32 {
    if id as usize >= MAX_MOTORS { return -1; }
    // The wiring is published in 16-bit fields (`WIRING`).
    if pwm_ch > u16::MAX as u32 || dir_a > u16::MAX as u32 || dir_b > u16::MAX as u32 { return -1; }

    azos_drv_gpio::gpio::gpio_set_direction(dir_a, azos_drv_gpio::gpio::GpioDir::Output);
    azos_drv_gpio::gpio::gpio_set_direction(dir_b, azos_drv_gpio::gpio::GpioDir::Output);

    // Period before duty. On vf2/k1, `pwm_set_duty_pct` writes the same compare register that holds the period count (TRM-blocked register aliasing, not fixed here).
    if azos_drv_actuator::pwm::pwm_set_period(pwm_ch, MOTOR_PWM_PERIOD_NS) != 0 {
        azos_records::kerr!(
            "[MOTOR] motor {}: pwm_set_period(ch={}) failed", id, pwm_ch
        );
    }
    azos_drv_actuator::pwm::pwm_enable(pwm_ch);
    azos_drv_actuator::pwm::pwm_set_duty_pct(pwm_ch, 0);

    let mut motors = MOTORS.lock();
    let m = &mut motors[id as usize];
    // Re-init makes the wheel a new device for capabilities granted on the old one. The first init bumps nothing. A full table refuses the re-init, so old capabilities cannot stay valid for a rewired wheel.
    if m.initialized && azos_common::devgen::bump(azos_common::devgen::KEY_MOTOR, id).is_none() {
        return -1;
    }
    m.id          = id;
    m.pwm_ch      = pwm_ch;
    m.dir_pin_a   = dir_a;
    m.dir_pin_b   = dir_b;
    m.direction   = MotorDir::Coast;
    m.speed_pct   = 0;
    m.initialized = true;
    SAFED.fetch_and(!(1 << id), Ordering::AcqRel);
    WIRING[id as usize].store(
        WIRED | (pwm_ch as u64) << 32 | (dir_a as u64) << 16 | dir_b as u64, Ordering::Release);
    0
}

azos_common::ro_hook! {
    /// Requested speed in percent, permitted speed out. 0 refuses. `None` clamps to 0 until boot installs a gate.
    /// A passthrough would move the motors in the window before `azos_safety_core::actuation::install()`, and on any boot that skipped that call.
    static MOTOR_GATE: fn(u32, u32) -> u32;
}
azos_common::ro_hook! {
    /// Live cap on every motor write, in percent. The L0 verdict while it is fresh, 0 once it is stale, applied after [`MOTOR_GATE`]. Unset means 0.
    static MOTOR_CAP: fn() -> u32;
}

pub fn set_motor_cap(f: fn() -> u32) {
    MOTOR_CAP.set(f);
}

pub fn set_motor_gate(f: fn(id: u32, speed_pct: u32) -> u32) {
    MOTOR_GATE.set(f);
}

// REQ-008
#[inline]
fn gate_speed(id: u32, speed_pct: u32) -> u32 {
    let gated = match MOTOR_GATE.get() { Some(f) => f(id, speed_pct), None => 0 };
    match MOTOR_CAP.get() { Some(cap) => gated.min(cap()), None => 0 }
}

/// Stop every running wheel now above what the gate and the cap allow. Duty sticks until the next write.
/// A wheel over the cap is written `Coast` at 0, not its old direction at a lower duty. The check and the write are not one step, and a stop landing between them must stay a stop.
pub fn motor_recap() {
    for id in 0..MAX_MOTORS as u32 {
        let running = |id: u32| match motor_state(id) {
            Some((dir @ (MotorDir::Forward | MotorDir::Backward), speed)) if speed > 0 => Some((dir, speed)),
            _ => None,
        };
        let Some((dir, speed)) = running(id) else { continue };
        let allowed = if motor_halted() { 0 } else { gate_speed(id, speed) };
        if allowed < speed && running(id) == Some((dir, speed)) {
            let _ = motor_set(id, MotorDir::Coast, 0);
        }
    }
}

/// Whether [`set_motor_gate`] has been called. Same `Option` [`gate_speed`] uses, not a second flag.
pub fn motor_gate_installed() -> bool {
    MOTOR_GATE.is_set()
}

azos_common::ro_hook! {
    /// Beside the gate, which decides the duty. While this answers true, `Brake` and `Coast` are written as asked and `Forward` and `Backward` are refused.
    /// The kernel installs it for a latched e-stop or companion-loss containment, which this crate cannot see. `None` means nothing is halted.
    static MOTOR_HALT: fn() -> bool;
}
pub fn set_motor_halt(f: fn() -> bool) {
    MOTOR_HALT.set(f);
}

#[inline]
pub fn motor_halted() -> bool {
    let h = MOTOR_HALT.get();
    match h { Some(f) => f(), None => false }
}

azos_common::ro_hook! {
    /// Records a change in applied direction and effective speed. A function pointer, because this crate cannot depend on the flight recorder. `None` records nothing.
    /// Only when `(direction, speed)` changes. The control loop rewrites both wheels every tick, and a held command is one record, not one per tick.
    static MOTOR_RECORD: fn(id: u32, dir: MotorDir, speed_pct: u32);
}
pub fn set_motor_recorder(f: fn(id: u32, dir: MotorDir, speed_pct: u32)) {
    MOTOR_RECORD.set(f);
}

#[inline]
fn record_motor_change(id: u32, dir: MotorDir, speed_pct: u32) {
    let r = MOTOR_RECORD.get();
    if let Some(f) = r { f(id, dir, speed_pct); }
}

/// Forward or back refused while halted. Not `-1` (bad id, uninitialised, panicked), so the caller can return the containment errno.
pub const MOTOR_REFUSED_HALTED: i32 = -2;

/// Recorded direction and speed for `id`, or `None` if the id is bad or the motor is uninitialised. A refused command clears the speed and leaves the direction.
pub fn motor_state(id: u32) -> Option<(MotorDir, u32)> {
    if id as usize >= MAX_MOTORS { return None; }
    let mut m = MOTORS.lock();
    settle(&mut m[id as usize], id);
    let r = &m[id as usize];
    if r.initialized { Some((r.direction, r.speed_pct)) } else { None }
}

/// The motor whose H-bridge direction pin is `pin`, or `None`.
/// Both pins high brake, flipping one reverses a wheel already turning, and Input floats the bridge. None of that passes through `gate_speed`.
pub fn gpio_pin_motor_id(pin: u32) -> Option<u32> {
    let m = MOTORS.lock();
    for i in 0..MAX_MOTORS {
        if m[i].initialized && (m[i].dir_pin_a == pin || m[i].dir_pin_b == pin) {
            return Some(m[i].id);
        }
    }
    None
}

/// Lock-free, off the published wiring, for the hard real-time flight loop.
pub fn pwm_channel_is_wheel(ch: u32) -> bool {
    WIRING.iter().any(|w| {
        let w = w.load(Ordering::Acquire);
        w & WIRED != 0 && ((w >> 32) & 0xFFFF) as u32 == ch
    })
}

pub fn pwm_channel_motor_id(ch: u32) -> Option<u32> {
    let m = MOTORS.lock();
    for i in 0..MAX_MOTORS {
        if m[i].initialized && m[i].pwm_ch == ch {
            return Some(m[i].id);
        }
    }
    None
}

pub fn motor_set(id: u32, dir: MotorDir, speed_pct: u32) -> i32 {
    motor_set_reporting(id, dir, speed_pct).0
}

/// [`motor_set`] plus the duty this command left on the channel. `None` if nothing was driven (bad id, uninitialised, or the machine has panicked).
/// That duty is from the same critical section as the write. A later channel read can see the other writer. A halt refusal is not `None`: duty 0, and `MOTOR_REFUSED_HALTED`.
pub fn motor_set_reporting(id: u32, dir: MotorDir, speed_pct: u32) -> (i32, Option<u32>) {
    // A panicked machine has already been coasted by `motor_stop_panic`. Another hart must not undo that.
    if azos_common::is_panicked() { return (-1, None); }
    if id as usize >= MAX_MOTORS { return (-1, None); }
    let (pwm_ch, dir_a, dir_b) = {
        let mut m = MOTORS.lock();
        settle(&mut m[id as usize], id);
        if !m[id as usize].initialized { return (-1, None); }
        (m[id as usize].pwm_ch, m[id as usize].dir_pin_a, m[id as usize].dir_pin_b)
    };

    // A refused forward or back still writes duty 0. The control loop's refused rewrites are what hold the wheel at 0. While halted the duty is 0 without asking the gate, and the halt query is read once.
    let halted = motor_halted();
    if halted && matches!(dir, MotorDir::Forward | MotorDir::Backward) {
        let applied = azos_drv_actuator::pwm::pwm_set_duty_pct_reporting(pwm_ch, 0);
        // The pins stay as they were. Record the last applied direction, not the refused one. The duty falling to 0 is the effect.
        let (changed, last_dir) = {
            let mut motors = MOTORS.lock();
            let m = &mut motors[id as usize];
            settle(m, id);
            let changed = m.speed_pct != 0;
            m.speed_pct = 0;
            (changed, m.direction)
        };
        if changed { record_motor_change(id, last_dir, 0); }
        return (MOTOR_REFUSED_HALTED, applied);
    }
    let speed = if halted { 0 } else { gate_speed(id, speed_pct.min(100)) };

    let (level_a, level_b) = pin_levels(dir);
    azos_drv_gpio::gpio::gpio_write(dir_a, level_a);
    azos_drv_gpio::gpio::gpio_write(dir_b, level_b);
    let applied = azos_drv_actuator::pwm::pwm_set_duty_pct_reporting(pwm_ch, speed);

    // `motor_safe_state` or `motor_stop_panic` may have landed after the table was read, while this command was still on its way to the pins. The drivers hold the coast, so those writes were refused or written back. The table records the coast.
    if overtaken(dir_a, level_a, dir_b, level_b, pwm_ch, speed) {
        let mut motors = MOTORS.lock();
        let m = &mut motors[id as usize];
        settle(m, id);
        m.direction = MotorDir::Coast;
        m.speed_pct = 0;
        return (-1, applied);
    }

    // `azos_actuation::gate::latch_and_stop` (latch, fence, then a coast through here) can run between the halt check and these writes. This fence pairs with the latch's: either the latch is seen here, or that coast lands after these writes. If it is seen, coast again, last.
    if !halted && matches!(dir, MotorDir::Forward | MotorDir::Backward) {
        core::sync::atomic::fence(Ordering::SeqCst);
        if motor_halted() {
            azos_drv_gpio::gpio::gpio_write(dir_a, 0);
            azos_drv_gpio::gpio::gpio_write(dir_b, 0);
            let applied = azos_drv_actuator::pwm::pwm_set_duty_pct_reporting(pwm_ch, 0);
            let mut motors = MOTORS.lock();
            let m = &mut motors[id as usize];
            settle(m, id);
            m.direction = MotorDir::Coast;
            m.speed_pct = 0;
            return (MOTOR_REFUSED_HALTED, applied);
        }
    }

    let changed = {
        let mut motors = MOTORS.lock();
        let m = &mut motors[id as usize];
        settle(m, id);
        let changed = m.direction != dir || m.speed_pct != speed;
        m.direction  = dir;
        m.speed_pct  = speed;
        changed
    };
    // `speed` is the post-gate value, not the caller's ask. The lock is already released, so the recorder runs holding nothing of this crate.
    if changed { record_motor_change(id, dir, speed); }
    (0, applied)
}

fn pin_levels(dir: MotorDir) -> (u32, u32) {
    match dir {
        MotorDir::Forward  => (1, 0),
        MotorDir::Backward => (0, 1),
        MotorDir::Brake    => (1, 1),
        MotorDir::Coast    => (0, 0),
    }
}

/// Called after the writes. The drivers' own fences order it after them.
fn overtaken(a: u32, la: u32, b: u32, lb: u32, ch: u32, pct: u32) -> bool {
    use azos_drv_actuator::pwm::pwm_held;
    use azos_drv_gpio::gpio::gpio_held;
    matches!(gpio_held(a), Some(h) if h != la)
        || matches!(gpio_held(b), Some(h) if h != lb)
        || matches!(pwm_held(ch), Some(h) if h != pct)
}

pub fn motor_stop(id: u32) -> i32 {
    motor_stop_reporting(id).0
}

pub fn motor_stop_reporting(id: u32) -> (i32, Option<u32>) {
    motor_set_reporting(id, MotorDir::Coast, 0)
}

/// Panic stop. Skips every lock on the way to the pins. Waiting would spin forever, and the panic would never reach UART.
///
/// # Safety
/// May race with a concurrent `motor_init`/`motor_set` on another hart
/// for the same `id`, producing a torn read of `Motor` (e.g. a stale
/// `pwm_ch` paired with a fresher `dir_pin_a`). Only call this from the
/// panic handler.
pub fn motor_stop_panic(id: u32) {
    if id as usize >= MAX_MOTORS { return; }

    let (pwm_ch, dir_a, dir_b, initialized) = {
        // SAFETY: the panic path cannot take `MOTORS`: the holder may be the
        // code this hart interrupted, and a `try_lock` that fails would leave
        // the motor running. A race with a concurrent `motor_init`/`motor_set`
        // is the price, stated above: the fields read are three `u32`s and a
        // `bool`, each stored whole, so the worst case is a stale mix of them.
        let motors = unsafe { MOTORS.get_mut_unchecked() };
        let m = &motors[id as usize];
        (m.pwm_ch, m.dir_pin_a, m.dir_pin_b, m.initialized)
    };
    if !initialized { return; }

    azos_drv_gpio::gpio::gpio_write_panic(dir_a, 0);
    azos_drv_gpio::gpio::gpio_write_panic(dir_b, 0);
    azos_drv_actuator::pwm::pwm_set_duty_pct_panic(pwm_ch, 0);
}

/// Coast wheel `id` without waiting on `MOTORS`, `GPIO`, or `PWM`. `false` if it is not initialised. The writers hold the pins and channel at the coast until [`motor_release`], and the JH7110 GPIO re-asserts held pins after any locked read-modify-write of their word.
/// The table becomes `Coast` at 0 now, or on the next holder via [`SAFED`], so `motor_state` never reports the command just undone.
pub fn motor_safe_state(id: u32) -> bool {
    if id as usize >= MAX_MOTORS { return false; }
    let w = WIRING[id as usize].load(Ordering::Acquire);
    if w & WIRED == 0 { return false; }
    azos_drv_gpio::gpio::gpio_write_panic(((w >> 16) & 0xFFFF) as u32, 0);
    azos_drv_gpio::gpio::gpio_write_panic((w & 0xFFFF) as u32, 0);
    azos_drv_actuator::pwm::pwm_set_duty_pct_panic(((w >> 32) & 0xFFFF) as u32, 0);
    match MOTORS.try_lock() {
        Some(mut m) => {
            let m = &mut m[id as usize];
            m.direction = MotorDir::Coast;
            m.speed_pct = 0;
        }
        None => { SAFED.fetch_or(1 << id, Ordering::AcqRel); }
    }
    true
}

/// Lift [`motor_safe_state`]'s hold on wheel `id`'s pins and PWM channel. Nothing else lifts it. The coast stays until the next command. `false` if the wheel is not initialised.
pub fn motor_release(id: u32) -> bool {
    if id as usize >= MAX_MOTORS { return false; }
    let w = WIRING[id as usize].load(Ordering::Acquire);
    if w & WIRED == 0 { return false; }
    azos_drv_gpio::gpio::gpio_release(((w >> 16) & 0xFFFF) as u32);
    azos_drv_gpio::gpio::gpio_release((w & 0xFFFF) as u32);
    azos_drv_actuator::pwm::pwm_release(((w >> 32) & 0xFFFF) as u32);
    true
}

/// Brake a motor (short-circuit for fast stop).
pub fn motor_brake(id: u32) -> i32 {
    motor_set(id, MotorDir::Brake, 0)
}

/// Hold the motor table across `f`, so [`motor_safe_state`] defers the table update instead of waiting.
#[cfg(any(test, feature = "test-util"))]
pub fn with_motor_table_held_for_test<R>(f: impl FnOnce() -> R) -> R {
    let _held = MOTORS.lock();
    f()
}

/// Put the gate back to `None` so a later test in this process sees the fail-closed default. `feature = "test-util"` covers a `#[path]` host test.
#[cfg(any(test, feature = "test-util"))]
pub fn clear_motor_gate_for_test() {
    MOTOR_GATE.clear_for_tests();
}

#[cfg(any(test, feature = "test-util"))]
pub fn clear_motor_cap_for_test() {
    MOTOR_CAP.clear_for_tests();
}

#[cfg(any(test, feature = "test-util"))]
pub fn clear_motor_recorder_for_test() {
    MOTOR_RECORD.clear_for_tests();
}
