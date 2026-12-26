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

    /// Keep what the outputs hold: what each write took, and what was there where a write was refused.
    fn keep(&mut self, left: Left) {
        let (was_a, was_b) = pin_levels(self.direction);
        self.direction = dir_of(left.a.unwrap_or(was_a), left.b.unwrap_or(was_b));
        self.speed_pct = left.duty.unwrap_or(self.speed_pct);
    }
}

/// What a write left on a wheel: each direction pin's level and the duty, `None` where the write was refused.
#[derive(Clone, Copy, Default)]
struct Left {
    a:    Option<u32>,
    b:    Option<u32>,
    duty: Option<u32>,
}

impl Left {
    fn whole(self) -> bool {
        self.a.is_some() && self.b.is_some() && self.duty.is_some()
    }

    /// This write after `earlier`: where it was refused, the earlier one stands.
    fn over(self, earlier: Left) -> Left {
        Left { a: self.a.or(earlier.a), b: self.b.or(earlier.b), duty: self.duty.or(earlier.duty) }
    }

    /// The writes that rest a wheel, in [`SAFED_BITS`] bits: whether pin A, pin B and the duty of 0 were taken, then the level of each pin.
    fn pack(self) -> u32 {
        self.a.is_some() as u32
            | (self.b.is_some() as u32) << 1
            | (self.duty.is_some() as u32) << 2
            | self.a.unwrap_or(0) << 3
            | self.b.unwrap_or(0) << 4
    }

    fn unpack(bits: u32) -> Left {
        let pin = |i: u32| (bits & (1 << i) != 0).then_some((bits >> (i + 3)) & 1);
        Left { a: pin(0), b: pin(1), duty: (bits & (1 << 2) != 0).then_some(0) }
    }
}

use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
/// Always taken with interrupts off, so a stop in an interrupt never finds this CPU holding it. That stop only tries: another CPU may hold it.
static MOTORS: SpinLock<[Motor; MAX_MOTORS]> = SpinLock::new([Motor::new(); MAX_MOTORS]);

/// Bit 63 initialised, then the PWM channel, direction pin A and pin B in 16 bits each. One word, so a reader never pairs a channel of one `motor_init` with a pin of another.
static WIRING: [AtomicU64; MAX_MOTORS] = [const { AtomicU64::new(0) }; MAX_MOTORS];
const WIRED: u64 = 1 << 63;

/// What the kernel's safe-state drives left on each wheel while `MOTORS` was held ([`Left::pack`]). The table still shows the last command until the next holder settles it.
static SAFED: AtomicU32 = AtomicU32::new(0);
const SAFED_BITS: u32 = 5;
const _: () = assert!(MAX_MOTORS as u32 * SAFED_BITS <= u32::BITS);

const fn safed_mask(id: u32) -> u32 {
    ((1 << SAFED_BITS) - 1) << (id * SAFED_BITS)
}

/// If the kernel rested this wheel while `MOTORS` was held, the table does not say so yet. Apply that before reading the entry.
fn settle(m: &mut Motor, id: u32) {
    let mask = safed_mask(id);
    if SAFED.load(Ordering::Relaxed) & mask == 0 { return; }
    let took = (SAFED.fetch_and(!mask, Ordering::AcqRel) & mask) >> (id * SAFED_BITS);
    m.keep(Left::unpack(took));
}

/// A wheel whose setup was refused is nobody's: no table entry names its bridge, so the generic ports would drive it past the latch and the envelope. Its pins and channel are claimed, and the duty is 0.
fn refuse_wiring(id: u32, pwm_ch: u32, dir_a: u32, dir_b: u32) -> i32 {
    use azos_drv_actuator::pwm::{pwm_set_duty_pct, pwm_set_duty_pct_panic};
    azos_drv_gpio::claim::claim(dir_a);
    azos_drv_gpio::claim::claim(dir_b);
    azos_drv_actuator::pwm_claim::claim(pwm_ch);
    if pwm_set_duty_pct(pwm_ch, 0) == 0 || pwm_set_duty_pct_panic(pwm_ch, 0) == 0 {
        let mut motors = MOTORS.lock_irqsave();
        let m = &mut motors[id as usize];
        if m.initialized && m.pwm_ch == pwm_ch { m.speed_pct = 0; }
    } else {
        azos_records::kerr!("[MOTOR] motor {}: channel {} did not take a duty of 0", id, pwm_ch);
    }
    -1
}

pub fn motor_init(id: u32, pwm_ch: u32, dir_a: u32, dir_b: u32) -> i32 {
    if id as usize >= MAX_MOTORS { return -1; }
    // The wiring is published in 16-bit fields (`WIRING`).
    if pwm_ch > u16::MAX as u32 || dir_a > u16::MAX as u32 || dir_b > u16::MAX as u32 { return -1; }

    // A wheel whose pins or channel did not take the setup is not wired: no table entry, no published wiring.
    let out = azos_drv_gpio::gpio::GpioDir::Output;
    let pins = [dir_a, dir_b].map(|p| azos_drv_gpio::gpio::gpio_set_direction(p, out));
    // Period before duty. On vf2/k1, `pwm_set_duty_pct` writes the same compare register that holds the period count (TRM-blocked register aliasing, not fixed here).
    let period = azos_drv_actuator::pwm::pwm_set_period(pwm_ch, MOTOR_PWM_PERIOD_NS);
    let enable = azos_drv_actuator::pwm::pwm_enable(pwm_ch);
    let duty = azos_drv_actuator::pwm::pwm_set_duty_pct(pwm_ch, 0);
    #[cfg(not(feature = "motor-init-ignores-setup-canary"))]
    if pins != [0, 0] || period != 0 || enable != 0 || duty != 0 {
        azos_records::kerr!(
            "[MOTOR] motor {}: setup refused (pins {:?}, period {}, enable {}, duty {})", id, pins, period, enable, duty
        );
        return refuse_wiring(id, pwm_ch, dir_a, dir_b);
    }
    #[cfg(feature = "motor-init-ignores-setup-canary")]
    let _ = (pins, period, enable, duty);

    let mut motors = MOTORS.lock_irqsave();
    let m = &mut motors[id as usize];
    // Re-init makes the wheel a new device for capabilities granted on the old one. The first init bumps nothing. A full table refuses the re-init, so old capabilities cannot stay valid for a rewired wheel.
    if m.initialized && azos_common::devgen::bump(azos_common::devgen::KEY_MOTOR, id).is_none() {
        drop(motors);
        return refuse_wiring(id, pwm_ch, dir_a, dir_b);
    }
    m.id          = id;
    m.pwm_ch      = pwm_ch;
    m.dir_pin_a   = dir_a;
    m.dir_pin_b   = dir_b;
    m.direction   = MotorDir::Coast;
    m.speed_pct   = 0;
    m.initialized = true;
    SAFED.fetch_and(!safed_mask(id), Ordering::AcqRel);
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

azos_common::ro_hook! {
    /// The arming number of the e-stop latch: how many stops have landed. A write that reads a different number after it wrote was granted before a stop, whether or not the latch is clear again. `None` reads 0.
    static MOTOR_ARMING: fn() -> u64;
}
pub fn set_motor_arming(f: fn() -> u64) {
    MOTOR_ARMING.set(f);
}

/// The arming number now, 0 before the kernel installs it.
#[inline]
pub fn motor_arming() -> u64 {
    match MOTOR_ARMING.get() { Some(f) => f(), None => 0 }
}

azos_common::ro_hook! {
    /// Whether a stop or a safe-state deadline owns the holds on wheel `id`, so that someone lifts them. `None` reads true: nothing is lifted that this crate cannot show to be nobody's.
    static MOTOR_HOLD_OWNED: fn(id: u32) -> bool;
}
pub fn set_motor_hold_owned(f: fn(id: u32) -> bool) {
    MOTOR_HOLD_OWNED.set(f);
}

#[inline]
fn hold_owned(id: u32) -> bool {
    match MOTOR_HOLD_OWNED.get() { Some(f) => f(id), None => true }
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
    let mut m = MOTORS.lock_irqsave();
    settle(&mut m[id as usize], id);
    let r = &m[id as usize];
    if r.initialized { Some((r.direction, r.speed_pct)) } else { None }
}

/// The motor whose H-bridge direction pin is `pin`, or `None`.
/// Both pins high brake, flipping one reverses a wheel already turning, and Input floats the bridge. None of that passes through `gate_speed`.
pub fn gpio_pin_motor_id(pin: u32) -> Option<u32> {
    let m = MOTORS.lock_irqsave();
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
    let m = MOTORS.lock_irqsave();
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
    motor_set_reporting_at(azos_common::order::Permit::at(motor_arming()), id, dir, speed_pct)
}

/// [`motor_set_reporting`] for a caller that decided under `permit`: the arming number it read before its first check (the syscall's entry, a control loop's tick). This never reads a newer number to decide with, so a stop and its signed release since then leave the write retracted.
pub fn motor_set_reporting_at(permit: azos_common::order::Permit, id: u32, dir: MotorDir, speed_pct: u32) -> (i32, Option<u32>) {
    // A panicked machine has already been coasted by `motor_stop_panic`. Another hart must not undo that.
    if azos_common::is_panicked() { return (-1, None); }
    if id as usize >= MAX_MOTORS { return (-1, None); }
    let (pwm_ch, dir_a, dir_b) = {
        let mut m = MOTORS.lock_irqsave();
        settle(&mut m[id as usize], id);
        if !m[id as usize].initialized { return (-1, None); }
        (m[id as usize].pwm_ch, m[id as usize].dir_pin_a, m[id as usize].dir_pin_b)
    };

    // A refused forward or back still writes duty 0. The control loop's refused rewrites are what hold the wheel at 0. While halted the duty is 0 without asking the gate, and the halt query is read once.
    let halted = motor_halted();
    if halted && matches!(dir, MotorDir::Forward | MotorDir::Backward) {
        let applied = write_duty(pwm_ch, 0);
        // The pins stay as they were. Record the last applied direction, not the refused one. The duty falling to 0 is the effect, and a refused 0 is none.
        let (changed, last_dir, speed) = {
            let mut motors = MOTORS.lock_irqsave();
            let m = &mut motors[id as usize];
            settle(m, id);
            let was = m.speed_pct;
            m.keep(Left { duty: applied, ..Left::default() });
            (m.speed_pct != was, m.direction, m.speed_pct)
        };
        if changed { record_motor_change(id, last_dir, speed); }
        return (MOTOR_REFUSED_HALTED, applied);
    }
    let speed = if halted { 0 } else { gate_speed(id, speed_pct.min(100)) };

    let (level_a, level_b) = pin_levels(dir);
    // A wheel a stop holds takes a command to rest, Brake or Coast, by moving the hold to that level (both are safe): the stop's own coast would otherwise refuse the brake of a robot on a slope until the signed release.
    #[cfg(not(feature = "held-brake-refused-canary"))]
    if matches!(dir, MotorDir::Brake | MotorDir::Coast) && wheel_held(dir_a, dir_b, pwm_ch) {
        let wheel = (pwm_ch, dir_a, dir_b);
        let left = hold_at(wheel, level_a, level_b);
        // The holds can be lifted between the look and these writes (the signed release, the end of a landing's stall), and then they are ours alone and nobody lifts them. A lift that comes after the writes takes them itself. Look at who owns them now: nobody means take them off, and a stop that landed since means take them back.
        #[cfg(not(feature = "held-reheld-canary"))]
        let left = if hold_owned(id) {
            left
        } else {
            let _ = motor_release(id);
            if hold_owned(id) { hold_at(wheel, 0, 0).over(left) } else { left }
        };
        let (changed, now) = {
            let mut motors = MOTORS.lock_irqsave();
            let m = &mut motors[id as usize];
            settle(m, id);
            let was = (m.direction, m.speed_pct);
            // A stop that landed since moved the holds: the pins are at its levels.
            m.keep(Left {
                a: left.a.map(|l| azos_drv_gpio::gpio::gpio_held(dir_a).unwrap_or(l)),
                b: left.b.map(|l| azos_drv_gpio::gpio::gpio_held(dir_b).unwrap_or(l)),
                duty: left.duty,
            });
            (was != (m.direction, m.speed_pct), (m.direction, m.speed_pct))
        };
        if changed { record_motor_change(id, now.0, now.1); }
        return (if left.whole() { 0 } else { -1 }, left.duty);
    }
    // Resting is no motion: its second look compares the number now, because a stop that landed since only asks for the same rest.
    let permit = if matches!(dir, MotorDir::Forward | MotorDir::Backward) { permit } else { azos_common::order::Permit::at(motor_arming()) };
    // `azos_actuation::gate::latch_and_stop` (latch, fence, then a coast through here) can run between the halt check and these writes, and a stop with its signed release can pass wholly. The write is followed by the device fence and a second look at the permit's arming number: either it sees the stop and coasts again, last, or that coast lands after these writes.
    let moving = !halted && matches!(dir, MotorDir::Forward | MotorDir::Backward);
    if moving && speed > 0 {
        azos_common::order::note_moving(permit);
    }
    let mut left = Left::default();
    let ((pins, applied), stands) = azos_common::order::write_fenced(
        permit,
        motor_arming,
        || !moving || !motor_halted(),
        |d| {
            let (la, lb, duty) = match d {
                azos_common::order::Drive::Asked => (level_a, level_b, speed),
                azos_common::order::Drive::Safe => (0, 0, 0),
            };
            let (a, b) = drive_pins(dir_a, la, dir_b, lb);
            // A direction the pins did not take is not driven: duty 0, so a half-written bridge never turns the wheel the wrong way.
            let pins = a.is_some() && b.is_some();
            let applied = write_duty(pwm_ch, if pins { duty } else { 0 });
            left = Left { a, b, duty: applied }.over(left);
            (pins, applied)
        },
    );
    let refused = !cfg!(feature = "motor-write-failure-ignored-canary") && (!pins || applied.is_none());

    let changed = {
        let mut motors = MOTORS.lock_irqsave();
        let m = &mut motors[id as usize];
        settle(m, id);
        // `motor_safe_state` or `motor_stop_panic` may have landed after the table was read, while this command was still on its way to the pins. The drivers hold their level, so those writes were refused or written back, and the table records it. Looked at with the table held: a stop that lands later finds it held and leaves its mark in `SAFED`.
        if overtaken(dir_a, level_a, dir_b, level_b, pwm_ch, speed) {
            let held = Left {
                a: azos_drv_gpio::gpio::gpio_held(dir_a),
                b: azos_drv_gpio::gpio::gpio_held(dir_b),
                duty: azos_drv_actuator::pwm::pwm_held(pwm_ch),
            };
            m.keep(held.over(left));
            return (-1, applied);
        }
        // A write that did not reach the pins or the channel is an error, and one a stop retracted is a refusal.
        if refused || !stands {
            m.keep(left);
            return (if refused { -1 } else { MOTOR_REFUSED_HALTED }, applied);
        }
        let changed = m.direction != dir || m.speed_pct != speed;
        m.direction = dir;
        m.speed_pct = speed;
        changed
    };
    // `speed` is the post-gate value, not the caller's ask. The lock is already released, so the recorder runs holding nothing of this crate.
    if changed { record_motor_change(id, dir, speed); }
    (0, applied)
}

/// A channel a stop holds at `pct` has it already, and only the stop writes there. `None`: refused.
fn write_duty(ch: u32, pct: u32) -> Option<u32> {
    if azos_drv_actuator::pwm::pwm_held(ch) == Some(pct) { return Some(pct); }
    azos_drv_actuator::pwm::pwm_set_duty_pct_reporting(ch, pct)
}

/// Duty 0 and both pins at a level that rests the wheel, held there without a lock. `wheel` is the channel, pin A and pin B.
fn hold_at((ch, a, b): (u32, u32, u32), la: u32, lb: u32) -> Left {
    let took = |rc: i32, level: u32| (rc == 0).then_some(level);
    Left {
        duty: took(azos_drv_actuator::pwm::pwm_set_duty_pct_panic(ch, 0), 0),
        a: took(azos_drv_gpio::gpio::gpio_write_panic(a, la), la),
        b: took(azos_drv_gpio::gpio::gpio_write_panic(b, lb), lb),
    }
}

/// Both direction pins written, both attempted even when the first is refused. Each is the level its pin took, or `None` when the write was refused.
fn drive_pins(a: u32, la: u32, b: u32, lb: u32) -> (Option<u32>, Option<u32>) {
    let took = |pin: u32, level: u32| (azos_drv_gpio::gpio::gpio_write(pin, level) == 0).then_some(level);
    let ra = took(a, la);
    (ra, took(b, lb))
}

/// The direction two pin levels drive: the inverse of [`pin_levels`].
fn dir_of(a: u32, b: u32) -> MotorDir {
    match (a != 0, b != 0) {
        (true, false) => MotorDir::Forward,
        (false, true) => MotorDir::Backward,
        (true, true) => MotorDir::Brake,
        (false, false) => MotorDir::Coast,
    }
}

/// Whether a stop holds either direction pin or the PWM channel of a wheel.
#[cfg(not(feature = "held-brake-refused-canary"))]
fn wheel_held(a: u32, b: u32, ch: u32) -> bool {
    azos_drv_gpio::gpio::gpio_held(a).is_some()
        || azos_drv_gpio::gpio::gpio_held(b).is_some()
        || azos_drv_actuator::pwm::pwm_held(ch).is_some()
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

/// Coast each wheel of the bit mask `wheels`, as [`motor_rest_wheels`].
pub fn motor_stop_wheels(wheels: u32) -> u32 {
    motor_rest_wheels(wheels, |_| MotorDir::Coast)
}

/// Rest each wheel of the bit mask `wheels` at duty 0 in the direction `rest` names, Coast or Brake, and answer the ones that keep turning: wired, and the command was refused. None after a panic, whose stop is the lock-free one.
pub fn motor_rest_wheels(wheels: u32, rest: impl Fn(u32) -> MotorDir) -> u32 {
    let refuses = |id: u32| motor_set(id, rest(id), 0) != 0 && motor_state(id).is_some() && !azos_common::is_panicked();
    (0..MAX_MOTORS as u32).filter(|&id| wheels & (1 << id) != 0 && refuses(id)).fold(0, |left, id| left | (1 << id))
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

/// Coast wheel `id` without waiting on `MOTORS`, `GPIO`, or `PWM`. `false` if it is not initialised, or an output refused the coast twice. The writers hold the pins and channel at the coast until [`motor_release`], and the JH7110 GPIO re-asserts held pins after any locked read-modify-write of their word.
/// The table takes what the outputs took now, or on the next holder via [`SAFED`], so `motor_state` never reports the command just undone.
pub fn motor_safe_state(id: u32) -> bool {
    safe_state_at(id, MotorDir::Coast)
}

/// [`motor_safe_state`] with the brake: a wheel on a slope does not roll. Its pins are held at the brake's level.
pub fn motor_safe_brake(id: u32) -> bool {
    safe_state_at(id, MotorDir::Brake)
}

fn safe_state_at(id: u32, rest: MotorDir) -> bool {
    if id as usize >= MAX_MOTORS { return false; }
    let w = WIRING[id as usize].load(Ordering::Acquire);
    if w & WIRED == 0 { return false; }
    let field = |shift: u32| ((w >> shift) & 0xFFFF) as u32;
    let wheel = (field(32), field(16), field(0));
    let (level_a, level_b) = pin_levels(rest);
    let mut left = hold_at(wheel, level_a, level_b);
    if !left.whole() {
        left = hold_at(wheel, level_a, level_b).over(left);
    }
    match MOTORS.try_lock_irqsave() {
        Some(mut m) => {
            let m = &mut m[id as usize];
            settle(m, id);
            m.keep(left);
        }
        None => {
            let at = id * SAFED_BITS;
            let _ = SAFED.fetch_update(Ordering::AcqRel, Ordering::Acquire, |was| {
                let now = left.over(Left::unpack(was >> at)).pack();
                Some((was & !safed_mask(id)) | (now << at))
            });
        }
    }
    left.whole()
}

/// Lift [`motor_safe_state`]'s hold on wheel `id`'s pins and PWM channel. Nothing else lifts it. The coast or the brake stays until the next command. `false` if the wheel is not initialised.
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
    let _held = MOTORS.lock_irqsave();
    f()
}

/// Run `f` with wheel `id` as a boot that never wired it leaves it.
#[cfg(any(test, feature = "test-util"))]
pub fn with_wheel_unwired_for_test<R>(id: u32, f: impl FnOnce() -> R) -> R {
    let was = WIRING[id as usize].swap(0, Ordering::AcqRel);
    MOTORS.lock_irqsave()[id as usize].initialized = false;
    let r = f();
    MOTORS.lock_irqsave()[id as usize].initialized = was & WIRED != 0;
    WIRING[id as usize].store(was, Ordering::Release);
    r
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
