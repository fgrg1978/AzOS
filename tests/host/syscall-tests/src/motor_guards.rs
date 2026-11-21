// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host tests for the `Motor` interface the kernel hosts (D6 part A) --
// `crates/core/devhost/src/motor_host.rs`. They restate the typed motor calls'
// tests for the endpoint ops:
//
// * the halt rule: while an e-stop is latched or containment is armed, a stop
//   (speed 0, brake, coast) is CARRIED OUT and forward and backward are refused
//   in the motor layer, with the pins untouched and duty 0 written; the
//   capability check in front of it does not refuse the stop first;
// * the pair rule: a PID op commands the whole drivetrain, so it needs `WRITE`
//   on BOTH wheels' endpoints and is contained; `pid_enabled` observes and
//   needs `READ` on any wheel;
// * the wheel is the badge, there is no id argument that could disagree;
// * `estop` needs `WRITE` on the wheel used and is never contained;
// * `command` publishes the drivetrain's command to its effect loop: both
//   wheels' `WRITE`, both wheels' effects through the gate, never contained
//   for a stop and refused for motion while halted.
//
// Included inside `mod handlers { .. }`. The real motor layer
// (`crates/domains/robot/robot/src/motor.rs`, `shims/robot`) runs under a halt query
// and a gate that read the test's e-stop latch together with the containment
// level, the two conditions the kernel's `actuation_halt` and `actuation_gate`
// answer on; that wiring is covered by the kernel build.

use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_devif::motor::{DIR_BACKWARD, DIR_BRAKE, DIR_COAST, DIR_FORWARD};
use azos_devif::{key, outcome, Motor, Out};
use azos_drv_actuator::pwm::{set_pwm_probe, PwmOp};
use azos_drv_gpio::gpio::{set_gpio_probe, GpioOp};
use crate::khost::Caller;
use crate::motor_host::{set_effect_gate, set_provider_check, MotorEffect, MotorServer};
use azos_robot::MotorDir;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::Mutex;

/// Cap-store pool slot for this file; no other file in this crate binds 47.
const SLOT: usize = 47;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e47_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, SeqCst)
}

// ── The halt rule's inputs ────────────────────────────────────────────────

static ESTOP: AtomicBool = AtomicBool::new(false);

fn test_halt() -> bool {
    ESTOP.load(SeqCst) || azos_caps::cap::degraded_active()
}

/// The kernel's gate answers 0 for a latched e-stop and at the CONTAINED
/// degrade level (speed cap 0 %), and passes the request otherwise.
fn test_gate(_id: u32, speed_pct: u32) -> u32 {
    if test_halt() { 0 } else { speed_pct }
}

/// The safety layer's live cap the motor layer applies after the gate: 100
/// (no cap) unless a test sets [`L0_CAP`].
static L0_CAP: AtomicU32 = AtomicU32::new(100);

fn test_cap() -> u32 {
    L0_CAP.load(SeqCst)
}

/// A gate that allows everything, to show the halt zeroes the duty alone.
fn open_gate(_id: u32, speed_pct: u32) -> u32 {
    speed_pct
}

// ── The effect gate (write-ahead receipts, B1) ───────────────────────────────
//
// A stand-in for the kernel's gate (`azos_actuation::effect_gate`, covered by
// `actuation-tests`): it keeps what it was asked to record, and, when told to,
// refuses a motion op the way the real one refuses it on a full ring. A stop
// (`toward_safe`) is never refused.

static GATE_SEEN: Mutex<Vec<MotorEffect>> = Mutex::new(Vec::new());
static GATE_REFUSES: AtomicBool = AtomicBool::new(false);

fn recording_gate(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push(*e);
    if GATE_REFUSES.load(SeqCst) && !e.toward_safe {
        return false;
    }
    op();
    true
}

/// What no gate at all does: run the op.
fn pass_gate(_e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    op();
    true
}

fn gate_seen() -> Vec<(u32, u32, u32, u32, bool)> {
    GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).iter()
        .map(|e| (e.wheel, e.tid, e.dir, e.pct, e.toward_safe)).collect()
}

fn install_recording_gate(refuses: bool) {
    GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).clear();
    GATE_REFUSES.store(refuses, SeqCst);
    set_effect_gate(recording_gate);
}

// ── Probes ───────────────────────────────────────────────────────────────

static GPIO_CALLS: Mutex<Vec<(GpioOp, u32, u32)>> = Mutex::new(Vec::new());
static PWM_CALLS: Mutex<Vec<(PwmOp, u32, u32)>> = Mutex::new(Vec::new());
/// `(kind code, reason code)` of every typed capability denial recorded.
static DENIALS: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());

fn gpio_probe(op: GpioOp, pin: u32, arg: u32) -> i32 {
    GPIO_CALLS.lock().unwrap_or_else(|e| e.into_inner()).push((op, pin, arg));
    0
}

/// Records the call; a duty write reports the percentage it was given as the
/// applied one, which is what the real simulated channel does.
fn pwm_probe(op: PwmOp, ch: u32, arg: u32) -> i32 {
    PWM_CALLS.lock().unwrap_or_else(|e| e.into_inner()).push((op, ch, arg));
    if op == PwmOp::SetDutyPct { arg as i32 } else { 0 }
}

fn typed_recorder(kind: u8, reason: u32) {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).push((kind, reason));
}

fn gpio_calls() -> Vec<(GpioOp, u32, u32)> {
    GPIO_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn pwm_calls() -> Vec<(PwmOp, u32, u32)> {
    PWM_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn denials() -> Vec<(u8, u32)> {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn clear_probes() {
    GPIO_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    PWM_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

const WHEELS: [(u32, u32, u32); 2] = [(4, 20, 21), (5, 22, 23)];
const ENDPOINT_CODE: u8 = azos_abi::cap::ty::ENDPOINT.denial_code();
const MISSING_PERMS: u32 = 3;

/// Puts back every process static a test here can touch, panic or not.
struct Scene {
    tid: u32,
    pid_enabled: bool,
}

/// A kernel whose robot provider owns the motor kind.
fn served(_e: &MotorEffect) -> bool {
    true
}

/// `(wheel, tid, toward_safe)` of every op the provider check refused.
static UNSERVED: Mutex<Vec<(u32, u32, bool)>> = Mutex::new(Vec::new());

/// A kernel no provider gives wheels: every op is refused, with its receipt.
fn unserved(e: &MotorEffect) -> bool {
    UNSERVED.lock().unwrap_or_else(|x| x.into_inner()).push((e.wheel, e.tid, e.toward_safe));
    false
}

impl Drop for Scene {
    fn drop(&mut self) {
        set_provider_check(served);
        set_effect_gate(pass_gate);
        GATE_REFUSES.store(false, SeqCst);
        ESTOP.store(false, SeqCst);
        L0_CAP.store(100, SeqCst);
        azos_caps::cap::degraded_set(false);
        set_gpio_probe(None);
        set_pwm_probe(None);
        for id in 0..WHEELS.len() as u32 {
            azos_robot::motor_release(id);
        }
        azos_drv_actuator::motor_pid::motor_pid_enable(self.pid_enabled);
        azos_caps::cap_store::reset(self.tid);
        ipc_task_pool::shim_kill(self.tid);
    }
}

/// A ring-3 caller with an empty table, both wheels initialised on the real
/// motor layer under the test's halt query and gate, the probes armed and the
/// logs empty of the initialisation.
fn scene() -> Scene {
    set_provider_check(served);
    let tid = fresh_tid();
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
    ESTOP.store(false, SeqCst);
    azos_caps::cap::degraded_set(false);
    azos_robot::motor::set_motor_halt(test_halt);
    azos_robot::motor::set_motor_gate(test_gate);
    azos_robot::motor::set_motor_cap(test_cap);
    set_gpio_probe(Some(gpio_probe));
    set_pwm_probe(Some(pwm_probe));
    for (id, (ch, a, b)) in WHEELS.iter().enumerate() {
        assert_eq!(azos_robot::motor_init(id as u32, *ch, *a, *b), 0);
        // A test that panicked kept a wheel held.
        azos_robot::motor_release(id as u32);
    }
    clear_probes();
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_cap_deny_typed_recorder(typed_recorder);
    let pid_enabled = azos_drv_actuator::motor_pid::motor_pid_enabled();
    Scene { tid, pid_enabled }
}

fn who(s: &Scene, wheel: u32, rights: CapPerms) -> MotorServer {
    MotorServer(Caller { tid: s.tid, badge: wheel, rights, ep: 0 })
}

/// A server for a caller that really holds `motor.<wheel>` with `rights` in
/// its table (the pair rule reads the table).
fn holding(s: &Scene, wheel: u32, rights: CapPerms) -> MotorServer {
    let cap = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, rights, key::MOTOR, wheel).expect("grant");
    MotorServer(crate::khost::caller(s.tid, cap.raw().0).expect("the capability resolves"))
}

fn pins(wheel: usize, a: u32, b: u32) -> Vec<(GpioOp, u32, u32)> {
    vec![(GpioOp::Write, WHEELS[wheel].1, a), (GpioOp::Write, WHEELS[wheel].2, b)]
}

fn duty(wheel: usize, pct: u32) -> Vec<(PwmOp, u32, u32)> {
    vec![(PwmOp::SetDutyPct, WHEELS[wheel].0, pct)]
}

fn recorded(wheel: u32, dir: MotorDir, speed: u32) -> bool {
    matches!(azos_robot::motor_state(wheel), Some((d, s)) if d == dir && s == speed)
}

#[derive(Clone, Copy, Debug)]
enum Halt {
    Estop,
    Contained,
}

fn arm(h: Halt) {
    match h {
        Halt::Estop => ESTOP.store(true, SeqCst),
        Halt::Contained => azos_caps::cap::degraded_set(true),
    }
}

fn disarm() {
    ESTOP.store(false, SeqCst);
    azos_caps::cap::degraded_set(false);
}

// ── Per-wheel ops: the halt rule ───────────────────────────────────────────

/// **The kernel's own writes are held to the same rule.** A kernel-context
/// forward or backward -- `rt_motor_task` asks `Forward` at 0 % every tick
/// under an e-stop -- is refused without touching the pins, reports duty 0 so
/// the control loop's readback still reads 0, and leaves the recorded
/// direction alone.
///
/// **Canary.** Delete the refusal branch in `motor_set_reporting`: the call
/// returns `(0, Some(0))` and the probe sees the pins.
#[test]
fn a_kernel_direction_change_is_refused_while_halted() {
    for cause in [Halt::Estop, Halt::Contained] {
        let _g = serial();
        let _s = scene();
        arm(cause);
        for (dir, ask) in [(MotorDir::Forward, 0), (MotorDir::Forward, 60), (MotorDir::Backward, 60)] {
            clear_probes();
            assert_eq!(
                azos_robot::motor_set_reporting(0, dir, ask),
                (azos_robot::MOTOR_REFUSED_HALTED, Some(0)),
                "{cause:?}: ask {ask}"
            );
            assert!(gpio_calls().is_empty(), "{cause:?}: the pins were written: {:?}", gpio_calls());
            assert_eq!(pwm_calls(), duty(0, 0), "{cause:?}");
        }
        assert!(recorded(0, MotorDir::Coast, 0), "{cause:?}: motor_init records Coast");
    }
}

/// **`speed` gives the halt rule's answer.** While halted: a forward is
/// `REFUSED` with the pins untouched and duty 0 written, and a stop is carried
/// out -- while contained too, where a capability resolved WITH containment
/// would refuse it. Authority is unchanged: a READ-only capability is still
/// refused the stop.
///
/// **Canaries.** Ask `allows(WRITE)` (containment-aware) in `command`: the
/// contained stop reads `DENIED`. Answer `OK` for the halt rule's refusal: the
/// forward reads served. Delete the refusal branch in `motor_set_reporting`:
/// the probe sees the pins.
#[test]
fn speed_gives_the_halt_rules_answer_while_halted() {
    for cause in [Halt::Estop, Halt::Contained] {
        let _g = serial();
        let s = scene();
        arm(cause);

        let mut w = who(&s, 0, CapPerms::RW);
        assert_eq!(w.speed(60), Out::err(outcome::REFUSED), "{cause:?}: forward");
        assert!(gpio_calls().is_empty(), "{cause:?}: the pins were written: {:?}", gpio_calls());
        assert_eq!(pwm_calls(), duty(0, 0), "{cause:?}: a refused forward writes duty 0");

        clear_probes();
        assert_eq!(w.speed(0), Out::ok(()), "{cause:?}: the stop is carried out");
        assert_eq!(gpio_calls(), pins(0, 0, 0), "{cause:?}");

        let mut ro = who(&s, 0, CapPerms::READ);
        assert_eq!(ro.speed(0), Out::err(outcome::DENIED), "{cause:?}: a READ-only capability stopped a wheel");
    }
}

/// **A speed past 100 is refused, not clamped**: the motor layer clamps to
/// 100, so a reverse written as `u32` (-40 is 4294967256) would run the wheel
/// forward at full speed. Nothing reaches the PWM.
///
/// **Canary.** Delete the `pct > 100` test from `MotorServer::speed`: the
/// probe sees duty 100.
#[test]
fn a_speed_past_100_is_refused_not_clamped() {
    let _g = serial();
    let s = scene();
    let mut w = who(&s, 0, CapPerms::RW);
    for pct in [101, (-40i32) as u32, u32::MAX] {
        assert_eq!(w.speed(pct), Out::err(outcome::BAD_ARGUMENT), "speed {pct}");
    }
    assert!(pwm_calls().is_empty(), "an out-of-range speed reached the PWM: {:?}", pwm_calls());
    assert_eq!(w.speed(100), Out::ok(()));
}

/// **`direction` applies the halt rule.** After a brake while not halted, a
/// forward and a reverse are refused without touching the pins, each writing
/// duty 0, and the motor table still records the brake; a coast and a brake
/// are carried out at duty 0; a kernel-context brake asking 80 % through a gate
/// that allows everything still lands at duty 0; once cleared the reverse
/// writes the pins at duty 50. The endpoint names one wheel and is enough: no
/// pair rule.
///
/// **Canaries.** Resolve with containment: the contained coast reads
/// `DENIED`. Refuse every direction while halted: the brake reads `REFUSED`.
/// Take the duty from the gate while halted: the kernel brake reports 80.
#[test]
fn direction_applies_the_halt_rule() {
    for cause in [Halt::Estop, Halt::Contained] {
        let _g = serial();
        let s = scene();
        let mut w = who(&s, 0, CapPerms::RW);
        assert_eq!(w.direction(DIR_BRAKE), Out::ok(()), "{cause:?}: brake before halting");
        clear_probes();

        arm(cause);
        assert_eq!(w.direction(DIR_FORWARD), Out::err(outcome::REFUSED), "{cause:?}: forward");
        assert_eq!(w.direction(DIR_BACKWARD), Out::err(outcome::REFUSED), "{cause:?}: reverse");
        assert!(gpio_calls().is_empty(), "{cause:?}: the pins were written: {:?}", gpio_calls());
        assert_eq!(pwm_calls(), [duty(0, 0), duty(0, 0)].concat(), "{cause:?}");
        assert!(recorded(0, MotorDir::Brake, 0), "{cause:?}: the table records a direction that was not applied");

        clear_probes();
        assert_eq!(w.direction(DIR_COAST), Out::ok(()), "{cause:?}: coast while halted");
        assert_eq!(gpio_calls(), pins(0, 0, 0), "{cause:?}");
        assert_eq!(pwm_calls(), duty(0, 0), "{cause:?}");
        assert!(recorded(0, MotorDir::Coast, 0), "{cause:?}");

        clear_probes();
        assert_eq!(w.direction(DIR_BRAKE), Out::ok(()), "{cause:?}: brake while halted");
        assert_eq!(gpio_calls(), pins(0, 1, 1), "{cause:?}");
        assert_eq!(pwm_calls(), duty(0, 0), "{cause:?}");
        assert!(recorded(0, MotorDir::Brake, 0), "{cause:?}");

        azos_robot::motor::set_motor_gate(open_gate);
        clear_probes();
        assert_eq!(
            azos_robot::motor_set_reporting(0, MotorDir::Brake, 80),
            (0, Some(0)),
            "{cause:?}: kernel brake"
        );
        assert_eq!(gpio_calls(), pins(0, 1, 1), "{cause:?}");
        azos_robot::motor::set_motor_gate(test_gate);

        disarm();
        clear_probes();
        assert_eq!(w.direction(DIR_BACKWARD), Out::ok(()), "{cause:?}: reverse once cleared");
        assert_eq!(gpio_calls(), pins(0, 0, 1), "{cause:?}");
        assert_eq!(pwm_calls(), duty(0, 50), "{cause:?}");
        assert!(recorded(0, MotorDir::Backward, 50), "{cause:?}");
    }
}

/// **The wheel is the badge, and the class is checked before the argument.**
/// A READ-only endpoint is refused with one record and reaches no wheel; the
/// endpoint of wheel 1 drives wheel 1 (its channel and pins) and not wheel 0;
/// a badge past the drivetrain names no wheel.
///
/// **Canaries.** Command wheel 0 whatever the badge names: the wheel-1 line
/// writes wheel 0's pins. Resolve with `READ`: the READ-only line is served.
#[test]
fn the_wheel_comes_from_the_badge_and_the_class_is_checked_first() {
    let _g = serial();
    let s = scene();
    let mut ro = who(&s, 0, CapPerms::READ);
    assert_eq!(ro.direction(DIR_BACKWARD), Out::err(outcome::DENIED), "READ-only");
    assert_eq!(ro.drive(DIR_BACKWARD, 30), Out::err(outcome::DENIED));
    assert_eq!(ro.direction(9), Out::err(outcome::DENIED), "the class is checked before the argument");
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a refused call reached a wheel");
    assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS); 3], "one record per refused call");

    let mut right = who(&s, 1, CapPerms::RW);
    assert_eq!(right.direction(DIR_BACKWARD), Out::ok(()));
    assert_eq!(gpio_calls(), pins(1, 0, 1));
    assert_eq!(pwm_calls(), duty(1, 50));

    clear_probes();
    let mut stray = who(&s, 2, CapPerms::RW);
    assert_eq!(stray.speed(0), Out::err(outcome::BAD_ARGUMENT), "a badge past the drivetrain names no wheel");
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty());
}

/// **`drive` carries direction and magnitude, and refuses what it cannot
/// carry out.** A direction past coast or a speed over 100 is `BAD_ARGUMENT`
/// with no pin, no duty and no motor-table change; an honest reverse at 30 %
/// writes the pins at duty 30.
///
/// **Canary.** Map any other direction to coast: the dir=4 line is served and
/// the probes see the pins. Clamp instead of refusing the 101: it is served.
#[test]
fn drive_refuses_what_it_cannot_carry_out_and_honours_the_magnitude() {
    let _g = serial();
    let s = scene();
    let mut w = who(&s, 0, CapPerms::RW);
    assert_eq!(w.direction(DIR_BRAKE), Out::ok(()), "precondition");
    let before = azos_robot::motor_state(0);
    clear_probes();
    for (dir, pct) in [(4, 10), (u32::MAX, 10), (DIR_FORWARD, 101)] {
        assert_eq!(w.drive(dir, pct), Out::err(outcome::BAD_ARGUMENT), "dir {dir} pct {pct}");
    }
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a refused drive reached the wheel");
    assert!(azos_robot::motor_state(0) == before, "a refused drive changed the motor table");
    assert_eq!(denials(), vec![], "an argument refusal is not a capability denial");

    assert_eq!(w.drive(DIR_BACKWARD, 30), Out::ok(()));
    assert_eq!(gpio_calls(), pins(0, 0, 1));
    assert_eq!(pwm_calls(), duty(0, 30));
    assert!(recorded(0, MotorDir::Backward, 30));
}

// ── Reading the encoder ───────────────────────────────────────────────────

/// `angle` needs `READ`, reads the wheel the badge names, and stays live while
/// contained; a refusal reads no encoder at all.
///
/// **Canary.** Read before the gate: the refused call counts a read.
#[test]
fn angle_reads_the_named_wheel_and_a_refusal_reads_nothing() {
    let _g = serial();
    let s = scene();
    azos_robot::shim_set_encoder(1234, -5678);
    let reads = azos_robot::shim_encoder_reads();
    assert_eq!(who(&s, 0, CapPerms::WRITE).angle(), Out::err(outcome::DENIED), "WRITE-only");
    assert_eq!(azos_robot::shim_encoder_reads(), reads, "a refused call read the encoders");
    assert_eq!(who(&s, 0, CapPerms::READ).angle(), Out::ok(1234));
    assert_eq!(who(&s, 1, CapPerms::READ).angle(), Out::ok(-5678));
    azos_caps::cap::degraded_set(true);
    assert_eq!(who(&s, 1, CapPerms::READ).angle(), Out::ok(-5678), "a read stays live while contained");
    azos_caps::cap::degraded_set(false);
    assert_eq!(who(&s, 2, CapPerms::READ).angle(), Out::err(outcome::BAD_ARGUMENT));
}

// ── The pair-wide ops ──────────────────────────────────────────────────────

fn every_pid_write(m: &mut MotorServer) -> [(&'static str, u32); 5] {
    [
        ("pid_target", m.pid_target(10, 10).code),
        ("pid_tick", m.pid_tick(0, 0, 0).code),
        ("pid_enable", m.pid_enable(false).code),
        ("pid_gains", m.pid_gains(1, 0, 0).code),
        ("pid_reset", m.pid_reset().code),
    ]
}

/// **A pair holder drives the controller.** `WRITE` on both wheels' endpoints:
/// every op is served, `pid_enabled` reads what `pid_enable` set, and `tick`
/// answers a pair.
#[test]
fn the_pair_holder_drives_the_controller() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    assert_eq!(left.pid_enable(false), Out::ok(()));
    assert_eq!(left.pid_enabled(), Out::ok(false));
    assert_eq!(left.pid_enable(true), Out::ok(()));
    assert_eq!(left.pid_enabled(), Out::ok(true));
    assert_eq!(left.pid_gains(2, 1, 0), Out::ok(()));
    assert_eq!(left.pid_target(100, 100), Out::ok(()));
    assert_eq!(left.pid_reset(), Out::ok(()));
    assert!(left.pid_tick(0, 0, 0).is_ok());
    assert_eq!(denials(), vec![]);
}

/// **One wheel is not the pair.** `WRITE` on one wheel's endpoint and `READ`
/// (or nothing) on the other: every pair-wide op is `DENIED`, each refusal
/// recorded, and the refused `pid_enable(false)` left the controller enabled.
///
/// **Canary.** Skip the other wheel's check in `pair`: the lone holder is
/// served.
#[test]
fn one_wheel_is_not_the_pair() {
    let _g = serial();
    let s = scene();
    azos_drv_actuator::motor_pid::motor_pid_enable(true);
    for other in [None, Some(CapPerms::READ)] {
        DENIALS.lock().unwrap().clear();
        azos_caps::cap_store::reset(s.tid);
        let mut left = holding(&s, 0, CapPerms::RW);
        if let Some(p) = other {
            let _ = holding(&s, 1, p);
        }
        for (name, code) in every_pid_write(&mut left) {
            assert_eq!(code, outcome::DENIED, "{name} with one wheel (other: {other:?})");
        }
        assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS); 5], "one record per refused op");
        assert_eq!(left.pid_enabled(), Out::ok(true), "a refused pid_enable(false) disabled the controller");
    }
}

/// **`pid_enabled` is the one observation:** `READ` on any wheel, refused to
/// a `WRITE`-only capability, and the writes refuse a `READ`-only pair.
#[test]
fn a_read_only_pair_can_read_and_not_write() {
    let _g = serial();
    let s = scene();
    let _r = holding(&s, 1, CapPerms::READ);
    let mut l = holding(&s, 0, CapPerms::READ);
    assert!(l.pid_enabled().is_ok(), "the READ was refused");
    for (name, code) in every_pid_write(&mut l) {
        assert_eq!(code, outcome::DENIED, "{name} with READ");
    }
    assert_eq!(who(&s, 0, CapPerms::WRITE).pid_enabled(), Out::err(outcome::DENIED), "enabled with WRITE only");
}

/// **The PID ops stay contained, disabling the loop included.** None of them
/// leaves a wheel stopped: `pid_enable(false)` only clears `PID_ENABLED`,
/// after which `rt_motor_task` applies the motor command open-loop, and a zero
/// target or a reset is overwritten by the loop's next tick. The READ stays
/// live, nothing is recorded (containment is the safety system working), and
/// the same caller is served once cleared.
///
/// **Canary.** Resolve the pair with `holds` instead of `gate`: the contained
/// disable is served.
#[test]
fn the_pid_ops_stay_contained_disable_included() {
    let _g = serial();
    let s = scene();
    let _r = holding(&s, 1, CapPerms::RW);
    let mut l = holding(&s, 0, CapPerms::RW);
    azos_drv_actuator::motor_pid::motor_pid_enable(true);

    azos_caps::cap::degraded_set(true);
    for (name, code) in every_pid_write(&mut l) {
        assert_eq!(code, outcome::DENIED, "{name} while contained");
    }
    assert!(l.pid_enabled().is_ok(), "the READ went dark while contained");
    assert_eq!(denials(), vec![], "containment is not a denial");

    azos_caps::cap::degraded_set(false);
    assert_eq!(l.pid_enable(true), Out::ok(()), "the pair holder was refused once cleared");
}

/// A target past 100 percent (and past the loop's `i16`) is refused, not
/// truncated or clamped.
///
/// **Canary.** Drop the `> 100` test from `MotorServer::pid_target`: the
/// 101 and the -32768 are taken.
#[test]
fn a_pid_target_past_100_percent_is_refused_not_clamped() {
    let _g = serial();
    let s = scene();
    let _r = holding(&s, 1, CapPerms::RW);
    let mut l = holding(&s, 0, CapPerms::RW);
    assert_eq!(l.pid_target(32768, 0), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(l.pid_target(0, -32769), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(l.pid_target(101, 0), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(l.pid_target(32767, -32768), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(l.pid_target(100, -100), Out::ok(()));
    assert_eq!(l.pid_target(0, 0), Out::ok(()));
}

/// The register form (four words each way): `pid_tick` is header + three
/// arguments in, status + outcome + two duties out.
///
/// **Canary.** Declare the interface without `words = 4`: the macro refuses to
/// compile it. Route `key::MOTOR` to the wrong arm: the status word is not 0.
#[test]
fn a_pid_tick_fits_the_register_form() {
    use azos_devif::MotorIdl;
    let _g = serial();
    let s = scene();
    let _r = holding(&s, 1, CapPerms::RW);
    let l = holding(&s, 0, CapPerms::RW);
    let who = l.0;
    let words = [
        azos_idl::header(MotorIdl::ID, MotorIdl::LEVEL, MotorIdl::OP_PID_TICK),
        7,
        9,
        123,
    ];
    let rep = crate::khost::serve_regs(key::MOTOR, &who, words);
    assert_eq!((rep[0], rep[1] as u32), (azos_idl::STATUS_OK, outcome::OK));
}

// ── The emergency stop ─────────────────────────────────────────────────────

static ESTOPS: AtomicU32 = AtomicU32::new(0);

fn count_estop() {
    ESTOPS.fetch_add(1, SeqCst);
}

/// **An e-stop from a holder of WRITE on a wheel is carried out while
/// contained.** Containment is armed when something has gone wrong, which is
/// when a stop is issued; refusing it there would leave a program that may
/// drive unable to stop. A capability without `WRITE` is one refusal and one
/// record per call, and no stop. With no handler armed the answer is a fault:
/// success for an emergency nothing carried out is not an answer.
///
/// **Canaries.** Resolve with `gate` (containment-aware): the contained stop
/// is `DENIED`. Ask `READ`: the READ line is served. Answer `OK` without a
/// handler: the last line reads served.
#[test]
fn an_estop_is_carried_out_while_contained() {
    let _g = serial();
    let s = scene();
    set_estop_handler(count_estop);
    ESTOPS.store(0, SeqCst);

    let mut ro = who(&s, 1, CapPerms::READ);
    assert_eq!(ro.estop(), Out::err(outcome::DENIED), "a READ-only wheel");
    assert_eq!(who(&s, 0, CapPerms::NONE).estop(), Out::err(outcome::DENIED), "no right at all");
    assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS); 2], "one record per refused call");
    assert_eq!(ESTOPS.load(SeqCst), 0, "a refused e-stop was carried out");

    azos_caps::cap::degraded_set(true);
    DENIALS.lock().unwrap().clear();
    assert_eq!(who(&s, 1, CapPerms::WRITE).estop(), Out::ok(()), "refused while contained");
    assert_eq!(ESTOPS.load(SeqCst), 1);
    assert_eq!(denials(), vec![], "an e-stop that was carried out wrote a denial");
    azos_caps::cap::degraded_set(false);

    __estop_handler_clear_for_tests();
    assert_eq!(who(&s, 0, CapPerms::WRITE).estop(), Out::err(outcome::FAULT), "no handler armed");
}

// ── Write-ahead receipts: the gate in front of the three motion ops ───────

/// **The gate is asked the right question.** Each per-wheel op reaches the
/// effect gate with the wheel the badge names, the caller's task, the
/// direction and duty it asked, and whether it moves toward rest: `speed(0)`
/// is a coast, a brake or coast is toward rest at ANY duty, a duty of 0 is
/// toward rest in any direction, and `direction` asks a fixed 50.
///
/// **Canaries.** Bypass `through_gate` in an op: that op leaves no entry.
/// Compute `toward_safe` from the direction alone: `drive(FORWARD, 0)` reads
/// unsafe. Change `direction`'s 50: the last two entries differ.
#[test]
fn each_motion_op_asks_the_effect_gate_what_it_does() {
    let _g = serial();
    let s = scene();
    install_recording_gate(false);
    let mut w0 = who(&s, 0, CapPerms::RW);
    let mut w1 = who(&s, 1, CapPerms::RW);
    let t = s.tid;

    assert_eq!(w0.speed(0), Out::ok(()));
    assert_eq!(w0.speed(60), Out::ok(()));
    assert_eq!(w1.drive(DIR_BACKWARD, 40), Out::ok(()));
    assert_eq!(w1.drive(DIR_BRAKE, 80), Out::ok(()));
    assert_eq!(w1.drive(DIR_FORWARD, 0), Out::ok(()));
    assert_eq!(w0.direction(DIR_BACKWARD), Out::ok(()));
    assert_eq!(w0.direction(DIR_COAST), Out::ok(()));
    assert_eq!(
        gate_seen(),
        vec![
            (0, t, DIR_COAST, 0, true),
            (0, t, DIR_FORWARD, 60, false),
            (1, t, DIR_BACKWARD, 40, false),
            (1, t, DIR_BRAKE, 80, true),
            (1, t, DIR_FORWARD, 0, true),
            (0, t, DIR_BACKWARD, 50, false),
            (0, t, DIR_COAST, 50, true),
        ]
    );
    // The ops still reached the wheels: the gate runs them, it does not replace them.
    assert!(!gpio_calls().is_empty() && !pwm_calls().is_empty());
}

/// **Each motion op hands the gate its contract (B2).** The op's IDL
/// deadline and server bound reach the gate as the deadline and the placement
/// latency; wheel 1 has no `[device.motor.N]` row, so its safe state defaults
/// to a coast with no commit time and no inverse. Wheel 0's row (see
/// `subtree_policy::CAPS`) adds its commit time, its `stop` inverse, the
/// call budget of its ring-3 driver when that is the larger placement latency,
/// and a `brake` safe state, which the kernel cannot drive lock-free and so
/// reaches the gate as the unsupported op (the miss is then recorded as a
/// safe state not reached). A stop carries no contract at all (it is never
/// refused or watched).
///
/// **Canary.** Hand every op `MotorTiming::NONE`, take the deadline from the
/// wrong op's row (`OP_DRIVE` in `speed`), or ignore the row: the equality
/// fails.
#[test]
fn each_motion_op_hands_the_gate_its_contract_and_a_stop_hands_none() {
    use crate::motor_host::{MotorTiming, OP_COAST, OP_STOP, OP_UNSUPPORTED};
    use azos_devif::motor::MotorIdl;
    super::subtree_policy::topology();
    let _g = serial();
    let s = scene();
    install_recording_gate(false);
    let mut w0 = who(&s, 0, CapPerms::RW);
    let mut w1 = who(&s, 1, CapPerms::RW);

    assert_eq!(w1.speed(60), Out::ok(()));
    assert_eq!(w1.drive(DIR_BACKWARD, 40), Out::ok(()));
    assert_eq!(w1.direction(DIR_FORWARD), Out::ok(()));
    assert_eq!(w1.speed(0), Out::ok(()));
    assert_eq!(w0.speed(60), Out::ok(()));
    let seen: Vec<MotorTiming> = GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).iter().map(|e| e.timing).collect();
    let contract = |op: u16| {
        let i = &MotorIdl::OPS[(op - 1) as usize];
        MotorTiming { deadline_ns: i.deadline_ns, placement_ns: i.budget_us as u64 * 1_000, commit_ns: 0, safe_op: OP_COAST, compensate_op: 0 }
    };
    assert_eq!((contract(MotorIdl::OP_SPEED).deadline_ns, contract(MotorIdl::OP_SPEED).placement_ns), (2_000_000, 200_000),
        "the motor interface's declared contract moved");
    let row = MotorTiming {
        placement_ns: 900_000, // the driver's call budget, above the server bound
        commit_ns: 400_000,
        safe_op: OP_UNSUPPORTED,
        compensate_op: OP_STOP,
        ..contract(MotorIdl::OP_SPEED)
    };
    assert_eq!(seen, vec![
        contract(MotorIdl::OP_SPEED), contract(MotorIdl::OP_DRIVE), contract(MotorIdl::OP_DIRECTION),
        MotorTiming::NONE,
        row,
    ]);
}

/// **The kernel's drive of a wheel to its safe state** writes both direction
/// pins low and the duty 0 for the ops it implements, whichever wheel; it
/// refuses an op it does not implement (a row naming `brake`: there is no
/// lock-free brake) and a wheel the interface does not have, writing nothing.
///
/// **Canary.** Accept every op: the unsupported one writes pins.
#[test]
fn the_kernels_drive_to_a_safe_state_is_a_coast_and_refuses_what_it_cannot_do() {
    use crate::motor_host::{drive_safe, OP_COAST, OP_STOP, OP_UNSUPPORTED};
    let _g = serial();
    let _s = scene();
    for wheel in [0u16, 1] {
        for op in [OP_COAST, OP_STOP] {
            clear_probes();
            assert!(drive_safe(wheel, op));
            let w = wheel as usize;
            assert_eq!(gpio_calls(), pins(w, 0, 0), "wheel {wheel} op {op}");
            assert_eq!(pwm_calls(), duty(w, 0), "wheel {wheel} op {op}");
        }
    }
    clear_probes();
    assert!(!drive_safe(0, OP_UNSUPPORTED) && !drive_safe(0, 0) && !drive_safe(2, OP_COAST));
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a refused drive wrote to the wheel");
}

/// **The kernel's safe-state drive keeps the motor table honest.** A wheel
/// commanded forward reads back coast at duty 0 after the drive, also when the
/// drive found the table owned by a command (the update waits for the next
/// holder), and a wheel that was never initialised is refused, writing
/// nothing. The drive holds the wheel: the next command is refused and the
/// table keeps the coast, until the release; then the command is the wheel's.
///
/// **Canary.** Drop the table update in `motor_safe_state`: the first read
/// still says forward 50. Drop the `overtaken` check in
/// `motor_set_reporting`: the command after the drive reads back backward 30.
#[test]
fn the_kernels_drive_to_a_safe_state_leaves_the_motor_table_saying_coast() {
    use crate::motor_host::{drive_safe, OP_COAST};
    let _g = serial();
    let _s = scene();
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 50)));
    assert!(drive_safe(0, OP_COAST));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)));

    // The table is owned by another command: the drive does not wait for it.
    assert_eq!(azos_robot::motor_set_reporting(1, MotorDir::Backward, 30).0, 0);
    clear_probes();
    azos_robot::with_motor_table_held_for_test(|| assert!(drive_safe(1, OP_COAST)));
    assert_eq!(gpio_calls(), pins(1, 0, 0));
    assert_eq!(pwm_calls(), duty(1, 0));
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Coast, 0)));
    // ... and a command after it does not move the held wheel.
    clear_probes();
    assert_eq!(azos_robot::motor_set_reporting(1, MotorDir::Backward, 30), (-1, Some(0)));
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Coast, 0)));
    assert!(pwm_calls().is_empty(), "a held channel took a duty: {:?}", pwm_calls());
    // Released: the settled table is the base of the next command.
    assert!(crate::motor_host::release_safe(1));
    assert_eq!(azos_robot::motor_set_reporting(1, MotorDir::Backward, 30).0, 0);
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Backward, 30)));

    // A wheel nobody initialised: refused, nothing written.
    clear_probes();
    assert!(!azos_robot::motor_safe_state(3));
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty());
    assert!(!azos_robot::motor_release(3) && !crate::motor_host::release_safe(2));
}

/// The last level the log shows written to `pin`, and the last duty to `ch`.
fn last_pin(pin: u32) -> Option<u32> {
    gpio_calls().iter().rev().find(|(op, p, _)| *op == GpioOp::Write && *p == pin).map(|c| c.2)
}
fn last_duty(ch: u32) -> Option<u32> {
    pwm_calls().iter().rev().find(|(op, c, _)| *op == PwmOp::SetDutyPct && *c == ch).map(|c| c.2)
}

/// Set by the racing probes below once they have run their interleaving.
static RACED: AtomicBool = AtomicBool::new(false);

/// Records like [`gpio_probe`]; the first write of pin A of wheel 0 high runs
/// the kernel's safe-state drive of the wheel from inside it: the command has
/// read the table and is on its way to the pins when the drive lands (N345).
fn gpio_probe_drive_lands(op: GpioOp, pin: u32, arg: u32) -> i32 {
    gpio_probe(op, pin, arg);
    if op == GpioOp::Write && pin == WHEELS[0].1 && arg == 1 && !RACED.swap(true, SeqCst) {
        assert!(crate::motor_host::drive_safe(0, crate::motor_host::OP_COAST));
    }
    0
}

/// **A command the kernel's drive overtook does not re-drive the wheel.** The
/// drive lands after the command read the table and before its pin and duty
/// writes: the pins end low, the duty at 0, the table says coast and the
/// command reports that nothing was applied.
///
/// **Canary.** Drop the hold in the GPIO/PWM stand-in's `_panic` writes (or
/// the `overtaken` check in `motor_set_reporting`): the command answers 0 and
/// the table, or the duty, says forward 50.
#[test]
fn a_command_overtaken_by_the_kernels_drive_leaves_the_wheel_coasting() {
    let _g = serial();
    let _s = scene();
    RACED.store(false, SeqCst);
    set_gpio_probe(Some(gpio_probe_drive_lands));
    let (rc, applied) = azos_robot::motor_set_reporting(0, MotorDir::Forward, 50);
    assert!(RACED.load(SeqCst), "the interleaving did not run");
    assert_eq!((rc, applied), (-1, Some(0)), "the overtaken command reported it applied");
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)));
    let (ch, a, b) = WHEELS[0];
    assert_eq!((last_pin(a), last_pin(b), last_duty(ch)), (Some(0), Some(0), Some(0)),
        "the command wrote over the drive: {:?} {:?}", gpio_calls(), pwm_calls());
}

/// Records like [`gpio_probe`]; the first write of pin A of wheel 0 high
/// latches the e-stop and runs its stop of the wheel (what
/// `latch_and_stop` does) from inside it: the command has passed its halt
/// check and computed its duty.
fn gpio_probe_estop_lands(op: GpioOp, pin: u32, arg: u32) -> i32 {
    gpio_probe(op, pin, arg);
    if op == GpioOp::Write && pin == WHEELS[0].1 && arg == 1 && !RACED.swap(true, SeqCst) {
        ESTOP.store(true, SeqCst);
        azos_robot::motor_stop(0);
    }
    0
}

/// **A motion command the e-stop overtook does not outlast its stop.** The
/// latch and the e-stop's coast land between the command's halt check and its
/// writes: the command's duty landed after the coast, so it writes the coast
/// again and answers the halt refusal.
///
/// **Canary.** Drop the re-check of the halt query after the writes in
/// `motor_set_reporting`: the last duty is 50.
#[test]
fn a_motion_command_overtaken_by_the_estop_writes_the_coast_last() {
    let _g = serial();
    let _s = scene();
    RACED.store(false, SeqCst);
    set_gpio_probe(Some(gpio_probe_estop_lands));
    let (rc, applied) = azos_robot::motor_set_reporting(0, MotorDir::Forward, 50);
    assert!(RACED.load(SeqCst), "the interleaving did not run");
    assert_eq!((rc, applied), (azos_robot::MOTOR_REFUSED_HALTED, Some(0)));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)));
    let (ch, a, b) = WHEELS[0];
    assert_eq!((last_pin(a), last_pin(b), last_duty(ch)), (Some(0), Some(0), Some(0)),
        "the command outlasted the e-stop: {:?} {:?}", gpio_calls(), pwm_calls());
}

/// **A refusal reaches no wheel.** A gate that refuses a motion op: the three
/// ops answer `REFUSED`, no pin and no duty is written, and the motor table
/// still holds what it held. A stop is still carried out.
///
/// **Canary.** Answer `Ok(())` instead of `REFUSED` where an op's gate
/// refusal is turned into a reply (`speed`, `drive` or `direction`): that op's
/// first assertion fails.
#[test]
fn a_refused_motion_op_reaches_no_wheel_and_a_stop_still_does() {
    let _g = serial();
    let s = scene();
    install_recording_gate(true);
    let mut w = who(&s, 0, CapPerms::RW);

    assert_eq!(w.speed(60), Out::err(outcome::REFUSED), "speed");
    assert_eq!(w.drive(DIR_FORWARD, 30), Out::err(outcome::REFUSED), "drive");
    assert_eq!(w.direction(DIR_BACKWARD), Out::err(outcome::REFUSED), "direction");
    assert!(gpio_calls().is_empty(), "a refused op wrote the pins: {:?}", gpio_calls());
    assert!(pwm_calls().is_empty(), "a refused op wrote the duty: {:?}", pwm_calls());
    assert!(recorded(0, MotorDir::Coast, 0), "a refused op changed the motor table");
    assert_eq!(gate_seen().len(), 3, "each refused op was put to the gate once");

    assert_eq!(w.speed(0), Out::ok(()), "a stop is never refused");
    assert_eq!(w.direction(DIR_BRAKE), Out::ok(()), "a brake is never refused");
    assert_eq!(w.drive(DIR_COAST, 70), Out::ok(()), "a coast is never refused");
    assert!(!gpio_calls().is_empty() && matches!(azos_robot::motor_state(0), Some((MotorDir::Coast, _))));
}

/// **No provider, no wheel.** On an image whose providers own no motor kind,
/// every op, a stop included, answers `UNSUPPORTED` with a receipt, before the
/// effect gate is asked and before the motor layer runs: no pin, no duty, no
/// write-ahead record. With the kind served the same ops are carried out.
///
/// **Canary.** Delete the provider check in `through_gate`: the ops reach the
/// gate and the wheel.
#[test]
fn an_image_no_provider_gives_wheels_refuses_every_op_with_a_receipt() {
    let _g = serial();
    let s = scene();
    install_recording_gate(false);
    UNSERVED.lock().unwrap_or_else(|x| x.into_inner()).clear();
    set_provider_check(unserved);
    let mut w = who(&s, 0, CapPerms::RW);

    assert_eq!(w.speed(60), Out::err(outcome::UNSUPPORTED), "speed");
    assert_eq!(w.drive(DIR_FORWARD, 30), Out::err(outcome::UNSUPPORTED), "drive");
    assert_eq!(w.direction(DIR_BACKWARD), Out::err(outcome::UNSUPPORTED), "direction");
    assert_eq!(w.speed(0), Out::err(outcome::UNSUPPORTED), "a stop of a wheel the image has not");
    assert!(gate_seen().is_empty(), "an unserved op was put to the effect gate: {:?}", gate_seen());
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "an unserved op reached the wheel");
    assert_eq!(*UNSERVED.lock().unwrap_or_else(|x| x.into_inner()),
               [(0, s.tid, false), (0, s.tid, false), (0, s.tid, false), (0, s.tid, true)],
               "one receipt per refused op");

    set_provider_check(served);
    assert_eq!(w.speed(60), Out::ok(()), "the same op with the kind served");
    assert_eq!(gate_seen().len(), 1);
}

/// **No provider check, no wheel.** Before the kernel installs the check, a
/// motor op is refused as no device: the seam fails closed.
///
/// **Canary.** Treat an unset check as served in `through_gate`: the op
/// reaches the gate and the wheel.
#[test]
fn an_unset_provider_check_refuses_every_op() {
    let _g = serial();
    let s = scene();
    install_recording_gate(false);
    crate::motor_host::clear_provider_check_for_tests();
    let mut w = who(&s, 0, CapPerms::RW);
    assert_eq!(w.speed(60), Out::err(outcome::UNSUPPORTED), "speed");
    assert_eq!(w.drive(DIR_FORWARD, 30), Out::err(outcome::UNSUPPORTED), "drive");
    assert!(gate_seen().is_empty() && gpio_calls().is_empty() && pwm_calls().is_empty(),
            "an op with no provider check reached the gate or the wheel");
}

/// **A halted machine commits no record for a motion op.** While an e-stop is
/// latched or containment holds, the motor layer refuses forward and backward
/// itself: nothing moves, so the gate is not asked, the caller still reads
/// `REFUSED` with duty 0 written, and a task spamming motion ops cannot fill
/// the recorder's queue with effect records. A stop is still put to the gate
/// and carried out. Once the halt lifts, motion goes through the gate again.
///
/// **Canary.** Delete the `motor_halted()` pre-check in `through_gate`: the
/// halted motion ops appear in the gate's list.
#[test]
fn a_halted_machine_commits_no_record_for_a_motion_op() {
    for cause in [Halt::Estop, Halt::Contained] {
        let _g = serial();
        let s = scene();
        install_recording_gate(false);
        let mut w = who(&s, 0, CapPerms::RW);
        arm(cause);

        assert_eq!(w.speed(60), Out::err(outcome::REFUSED), "{cause:?}: speed");
        assert_eq!(w.drive(DIR_BACKWARD, 30), Out::err(outcome::REFUSED), "{cause:?}: drive");
        assert_eq!(w.direction(DIR_FORWARD), Out::err(outcome::REFUSED), "{cause:?}: direction");
        assert!(gate_seen().is_empty(), "{cause:?}: a refused motion op was recorded: {:?}", gate_seen());
        assert!(gpio_calls().is_empty(), "{cause:?}: the pins were written");
        assert_eq!(pwm_calls(), [duty(0, 0), duty(0, 0), duty(0, 0)].concat(), "{cause:?}: each refusal writes duty 0");

        clear_probes();
        assert_eq!(w.speed(0), Out::ok(()), "{cause:?}: the stop is carried out");
        assert_eq!(gate_seen(), vec![(0, s.tid, DIR_COAST, 0, true)], "{cause:?}: a stop is recorded");
        assert_eq!(gpio_calls(), pins(0, 0, 0), "{cause:?}");

        disarm();
        assert_eq!(w.speed(60), Out::ok(()), "{cause:?}: motion after the halt lifts");
        assert_eq!(gate_seen().len(), 2, "{cause:?}: the gate sees motion again");
    }
}

// ── The drivetrain's command (the effect loop's input) ─────────────────────

/// **A pair holder commands the effect loop through the gate.** Each wheel's
/// effect is asked of the gate (left, then right, sign as direction), and only
/// then does the command reach the loop's channel, once and as asked; no wheel
/// is written directly.
///
/// **Canaries.** Publish before the right wheel's gate: the refusing-gate test
/// below sees a command. Map a negative speed to forward: the gate's entry
/// for the right wheel differs.
#[test]
fn the_drivetrain_command_reaches_the_loop_through_the_gate() {
    let _g = serial();
    let s = scene();
    install_recording_gate(false);
    let _ = azos_robot::shim_take_motor_cmds();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    let t = s.tid;
    assert_eq!(left.command(60, -40), Out::ok(()));
    assert_eq!(gate_seen(), vec![(0, t, DIR_FORWARD, 60, false), (1, t, DIR_BACKWARD, 40, false)]);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![Some((60, -40))]);
    assert!(pwm_calls().is_empty(), "the command wrote a wheel instead of the loop's channel");
    assert_eq!(denials(), vec![]);
}

/// **A refused effect publishes nothing.** The gate refuses motion (a full
/// ring): `REFUSED`, and the loop's channel is untouched; a stop still goes
/// through (the gate never refuses one).
#[test]
fn a_refused_drivetrain_effect_publishes_nothing() {
    let _g = serial();
    let s = scene();
    install_recording_gate(true);
    let _ = azos_robot::shim_take_motor_cmds();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    assert_eq!(left.command(30, 30).code, outcome::REFUSED);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![]);
    assert_eq!(left.command(0, 0), Out::ok(()));
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![Some((0, 0))]);
}

/// `(wheel, landed)` of every op the right-refusing gate saw run.
static LANDED: Mutex<Vec<(u32, bool)>> = Mutex::new(Vec::new());

/// The real gate's order for a refusal and a failed op: the right wheel's
/// motion is refused (its record does not fit); an op that ran and did not
/// land is compensated, which would put the kernel's hold on its wheel.
fn refuse_right_gate(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    if e.wheel == 1 && !e.toward_safe {
        return false;
    }
    let landed = op();
    LANDED.lock().unwrap_or_else(|x| x.into_inner()).push((e.wheel, landed));
    true
}

/// **A refused right wheel publishes nothing and compensates nothing.** The
/// left's op ran and landed (no inverse, so no hold on wheel 0); the right's
/// refusal is `REFUSED` with nothing on the loop's channel.
///
/// **Canary.** Publish from the left wheel's op and report it unlanded when
/// the right is refused (the nested form): the left wheel reads unlanded.
#[test]
fn a_refused_right_wheel_compensates_nothing() {
    let _g = serial();
    let s = scene();
    LANDED.lock().unwrap().clear();
    set_effect_gate(refuse_right_gate);
    let _ = azos_robot::shim_take_motor_cmds();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    assert_eq!(left.command(30, 30).code, outcome::REFUSED);
    assert_eq!(*LANDED.lock().unwrap(), vec![(0, true)]);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![]);
}

/// A gate that refuses the left wheel's motion and admits everything else.
fn refuse_left_gate(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    if e.wheel == 0 && !e.toward_safe {
        return false;
    }
    op()
}

/// **Each half stands on its own record.** The wheel that is refused leaves
/// the other wheel's stop applied: the stop half is published with the
/// partner's last command unchanged, whichever side the refusal is on.
///
/// **Canary** (`drivetrain-half-canary`): the left stop is published only
/// inside the right wheel's op, so a refused right leaves it unapplied.
#[test]
fn a_stop_half_is_applied_when_its_partner_is_refused() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);

    set_effect_gate(refuse_right_gate);
    let _ = azos_robot::shim_take_motor_cmds();
    assert_eq!(left.command(20, 40).code, outcome::REFUSED);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![]);
    azos_robot::motor_cmd_publish(20, 40);
    let _ = azos_robot::shim_take_motor_cmds();
    azos_robot::motor_cmd_publish(20, 40);
    assert_eq!(left.command(0, 30).code, outcome::REFUSED);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![Some((20, 40)), Some((0, 40))],
               "the left stop must be applied with the right's last command kept");

    set_effect_gate(refuse_left_gate);
    let _ = azos_robot::shim_take_motor_cmds();
    azos_robot::motor_cmd_publish(20, 40);
    assert_eq!(left.command(30, 0).code, outcome::REFUSED);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![Some((20, 40)), Some((20, 0))],
               "the right stop must be applied with the left's last command kept");
}

/// **A half-publish does not revive a command from before the release.** The
/// partner's "last command" is read through `motor_cmd_read`, which floors at
/// the e-stop's last release; the shim models that floor. (The real floor,
/// `motor_cmd::zero_floor`, has its own canary row, `cleared-at-canary`.)
#[test]
fn a_half_publish_does_not_revive_a_command_from_before_the_release() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    set_effect_gate(refuse_right_gate);
    let _ = azos_robot::shim_take_motor_cmds();
    azos_robot::motor_cmd_publish(20, 40);
    azos_robot::shim_note_release();
    let _ = azos_robot::shim_take_motor_cmds();
    azos_robot::shim_note_release();
    assert_eq!(left.command(0, 30).code, outcome::REFUSED);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![Some((0, 0))],
               "the stale right command must not be re-published with a fresh stamp");
}

/// **One wheel is not the drivetrain**, and a percentage past 100 is refused,
/// not clamped: `DENIED` (recorded) or `BAD_ARGUMENT`, nothing published.
///
/// **Canary.** Skip the other wheel's check in `command`: the lone holder
/// publishes.
#[test]
fn one_wheel_cannot_command_the_drivetrain() {
    let _g = serial();
    let s = scene();
    let _ = azos_robot::shim_take_motor_cmds();
    for other in [None, Some(CapPerms::READ)] {
        DENIALS.lock().unwrap().clear();
        azos_caps::cap_store::reset(s.tid);
        let mut left = holding(&s, 0, CapPerms::RW);
        if let Some(p) = other {
            let _ = holding(&s, 1, p);
        }
        assert_eq!(left.command(20, 20).code, outcome::DENIED, "other: {other:?}");
        assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS)]);
    }
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    assert_eq!(left.command(101, 0).code, outcome::BAD_ARGUMENT);
    assert_eq!(left.command(0, -101).code, outcome::BAD_ARGUMENT);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![]);
}

/// **While halted a stop reaches the loop and motion does not**, under an
/// e-stop and under containment: `(0, 0)` is published, anything else is
/// `REFUSED` with nothing published.
///
/// **Canary.** Drop the halt check in `command`: the motion is published.
#[test]
fn a_halted_drivetrain_takes_the_stop_and_refuses_motion() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    for h in [Halt::Estop, Halt::Contained] {
        let _ = azos_robot::shim_take_motor_cmds();
        arm(h);
        assert_eq!(left.command(50, 50).code, outcome::REFUSED, "{h:?}");
        assert_eq!(left.command(0, 0), Out::ok(()), "{h:?}: the stop was refused");
        assert_eq!(azos_robot::shim_take_motor_cmds(), vec![Some((0, 0))], "{h:?}");
        disarm();
    }
}

/// **A dead commander's drivetrain command no longer stands.** The command
/// names its caller on both wheels; its exit takes them and puts a stop on
/// the loop's channel, so the loop does not drive the last command until its
/// watchdog.
///
/// **Canary.** Drop `motor_cmd_zero` from `exit_stop`: no stop reaches the
/// channel.
#[test]
fn a_dead_commanders_drivetrain_command_is_stopped() {
    let _g = serial();
    let s = scene();
    let _ = azos_robot::shim_take_motor_cmds();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    assert_eq!(left.command(40, 40), Out::ok(()));
    // Kconfig `MOTOR_COMMANDER_EXIT_STOP` off: the kernel keeps no commanders.
    let on = azos_limits::MOTOR_COMMANDER_EXIT_STOP;
    let named = if on { s.tid } else { 0 };
    assert_eq!(crate::motor_commander::commander(0), named);
    assert_eq!(crate::motor_commander::commander(1), named);
    let (taken, _) = crate::motor_commander::exit_stop(s.tid);
    assert_eq!(taken, if on { 0b11 } else { 0 });
    let want = if on { vec![Some((40, 40)), None] } else { vec![Some((40, 40))] };
    assert_eq!(azos_robot::shim_take_motor_cmds(), want);
}

// ── The safety layer's live cap on every write ─────────────────────────────

/// **A per-wheel op cannot drive past L0.** With the safety layer's cap at 0
/// (a fall, an obstacle, or a stale verdict from a stalled enforcer) a
/// `drive(FORWARD, 100)` and a `speed(80)` write duty 0; at a cap of 30 they
/// write 30; a stop is a stop. The per-wheel ops write the wheel once and
/// leave the drivetrain loop out, so the cap must be the motor layer's.
///
/// **Canary.** Skip the cap in `gate_speed`: the forward drive writes 100.
#[test]
fn a_per_wheel_op_is_capped_by_the_safety_layer() {
    let _g = serial();
    let s = scene();
    azos_robot::motor::set_motor_gate(open_gate);
    let mut w0 = who(&s, 0, CapPerms::RW);
    let mut w1 = who(&s, 1, CapPerms::RW);
    L0_CAP.store(0, SeqCst);
    let _ = w0.drive(DIR_FORWARD, 100);
    let _ = w1.speed(80);
    assert_eq!(pwm_calls().iter().filter(|c| c.0 == PwmOp::SetDutyPct).map(|c| c.2).collect::<Vec<_>>(),
               vec![0, 0], "a capped write drove a wheel");
    clear_probes();
    L0_CAP.store(30, SeqCst);
    let _ = w0.drive(DIR_FORWARD, 100);
    assert_eq!(pwm_calls().iter().filter(|c| c.0 == PwmOp::SetDutyPct).map(|c| c.2).collect::<Vec<_>>(),
               vec![30], "the cap did not bound the write");
    azos_robot::motor::set_motor_gate(test_gate);
}

/// **A wheel already running is re-capped.** A per-wheel drive admitted while
/// the safety layer was clear keeps its duty until someone writes again; the
/// next tick's re-cap brings it to the new cap (0: a stop or a stale verdict, 30:
/// a slow-down), leaves a wheel within the cap alone and keeps its direction.
///
/// **Canary.** Make `motor_recap` do nothing (the wheel keeps 100), or write the
/// wheel's old direction at the capped duty (it would restart a wheel a stop
/// reached between the check and the write).
#[test]
fn a_running_wheel_is_recapped_when_the_verdict_tightens() {
    let _g = serial();
    let s = scene();
    azos_robot::motor::set_motor_gate(open_gate);
    let mut w0 = who(&s, 0, CapPerms::RW);
    let mut w1 = who(&s, 1, CapPerms::RW);
    let _ = w0.drive(DIR_FORWARD, 100);
    let _ = w1.drive(DIR_BACKWARD, 20);
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 100)));
    clear_probes();
    L0_CAP.store(30, SeqCst);
    azos_robot::motor::motor_recap();
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)), "a running wheel above the cap was not stopped");
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Backward, 20)), "a wheel within the cap was touched");
    assert_eq!(pwm_calls().iter().filter(|c| c.0 == PwmOp::SetDutyPct).map(|c| c.2).collect::<Vec<_>>(),
               vec![0], "the re-cap did not stop the wheel above the cap on its channel, or wrote another wheel");
    L0_CAP.store(0, SeqCst);
    azos_robot::motor::motor_recap();
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)), "a stop verdict left a wheel running");
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Coast, 0)), "a stop verdict left a wheel running");
    azos_robot::motor::set_motor_gate(test_gate);
}

// ── Speculative drives (R6): `dry_drive`, `hold_drive`, `spec_end` ────────────
//
// The chain and the gate's admission are `actuation-tests`' (the real code
// there); here the test stands in for them with a list and the recording gate,
// and holds what `motor_host.rs` itself owns: the op class, the answers, that
// a stop is carried out at once, and that a commit replays each held drive
// through the provider check, the halt rule and the gate as they are NOW.

use crate::motor_host::{self, Ended, HoldReply, Receipt, Replayed};

static HELD: Mutex<Vec<MotorEffect>> = Mutex::new(Vec::new());
/// What the replay of each step of a commit came to.
static REPLAYED: Mutex<Vec<Replayed>> = Mutex::new(Vec::new());

fn spec_dry(e: &MotorEffect, halted: bool) -> Receipt {
    if halted {
        return Receipt { rule: motor_host::RULE_NONE, verdict: 1, why: 0, n: [0; 3] };
    }
    if GATE_REFUSES.load(SeqCst) && !e.toward_safe {
        return Receipt { rule: 34, verdict: 1, why: 6, n: [(1 << 8) | 1, 7, 99] };
    }
    Receipt { rule: 34, verdict: 0, why: 0, n: [(1 << 8) | e.toward_safe as u64, 2, 0] }
}

fn spec_hold(e: &MotorEffect, halted: bool) -> HoldReply {
    if halted {
        return HoldReply::Halted;
    }
    if GATE_REFUSES.load(SeqCst) {
        return HoldReply::Refused(5150);
    }
    let mut h = HELD.lock().unwrap_or_else(|x| x.into_inner());
    h.push(*e);
    HoldReply::Held(h.len() as u32)
}

fn spec_end(tid: u32, commit: bool, allowed: &dyn Fn(u32) -> bool) -> Ended {
    let held = core::mem::take(&mut *HELD.lock().unwrap_or_else(|x| x.into_inner()));
    let mut end = Ended { issued: 0, dropped: held.len() as u32, step: u32::MAX, expired: false, receipt: 0 };
    if !commit {
        return end;
    }
    end.dropped = 0;
    for (i, e) in held.iter().enumerate() {
        let r = motor_host::replay(e, tid, allowed);
        REPLAYED.lock().unwrap_or_else(|x| x.into_inner()).push(r);
        match r {
            Replayed::Issued => end.issued += 1,
            other => {
                end.step = i as u32;
                end.dropped = (held.len() - i - 1) as u32;
                end.receipt = if let Replayed::Refused(id) = other { id } else { 0 };
                break;
            }
        }
    }
    end
}

/// A step of a commit goes through the recording gate: the world as it is now.
fn spec_receipt_gate(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> Result<(), u64> {
    GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push(*e);
    if GATE_REFUSES.load(SeqCst) && !e.toward_safe {
        return Err(6060);
    }
    op();
    Ok(())
}

struct Spec;

impl Spec {
    fn on(s: &Scene) -> Spec {
        // The scene's task is a live member of a Domain, as the commit asks.
        azos_sched::shim_bind_domain(s.tid, 0x5eed);
        HELD.lock().unwrap_or_else(|x| x.into_inner()).clear();
        REPLAYED.lock().unwrap_or_else(|x| x.into_inner()).clear();
        GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).clear();
        set_effect_gate(pass_gate);
        motor_host::set_spec_gates(spec_dry, spec_hold, spec_end, spec_receipt_gate);
        Spec
    }
}

impl Drop for Spec {
    fn drop(&mut self) {
        azos_sched::shim_unbind_domains();
        motor_host::clear_spec_gates_for_tests();
    }
}

/// **The ops need the gates, and `WRITE`.** Without the feature's gates every
/// op answers `UNSUPPORTED`; with them a READ-only capability is `DENIED`.
#[test]
fn the_speculative_ops_need_the_gates_and_write() {
    let _g = serial();
    let s = scene();
    motor_host::clear_spec_gates_for_tests();
    let mut w = who(&s, 0, CapPerms::RW);
    assert_eq!(w.dry_drive(DIR_FORWARD, 30), Out::err(outcome::UNSUPPORTED));
    assert_eq!(w.hold_drive(DIR_FORWARD, 30), Out::err(outcome::UNSUPPORTED));
    assert_eq!(w.spec_end(true), Out::err(outcome::UNSUPPORTED));
    let _spec = Spec::on(&s);
    let mut ro = who(&s, 0, CapPerms::READ);
    assert_eq!(ro.dry_drive(DIR_FORWARD, 30), Out::err(outcome::DENIED));
    assert_eq!(ro.hold_drive(DIR_FORWARD, 30), Out::err(outcome::DENIED));
    assert_eq!(ro.spec_end(true), Out::err(outcome::DENIED));
    assert_eq!(w.dry_drive(9, 30), Out::err(outcome::BAD_ARGUMENT), "a direction past coast");
    assert_eq!(w.dry_drive(DIR_FORWARD, 101), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(w.hold_drive(DIR_FORWARD, 101), Out::err(outcome::BAD_ARGUMENT));
}

/// **A dry drive answers and moves nothing.** The receipt comes in one reply;
/// a halted machine answers rule 255 without asking the gate; nothing reaches
/// the pins or the PWM, and nothing is held.
#[test]
fn a_dry_drive_answers_with_the_receipt_and_touches_no_wheel() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    let w = who(&s, 0, CapPerms::RW);
    // One reply: [rule << 56 | verdict << 48 | why << 40 | n2, n1].
    assert_eq!(w.dry_drive(DIR_FORWARD, 30), Out::ok([34u64 << 56 | 0 << 48 | 0 << 40 | 0, 2]));
    GATE_REFUSES.store(true, SeqCst);
    assert_eq!(w.dry_drive(DIR_FORWARD, 30), Out::ok([34u64 << 56 | 1 << 48 | 6 << 40 | 99, 7]));
    GATE_REFUSES.store(false, SeqCst);
    arm(Halt::Estop);
    assert_eq!(w.dry_drive(DIR_FORWARD, 30), Out::ok([255u64 << 56 | 1 << 48, 0]));
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a dry drive reached the wheel");
    assert!(HELD.lock().unwrap().is_empty());
}

/// **Held drives write nothing until the commit, which issues them in order.**
/// **Canary:** none here (the order is the list's); the commit-time checks
/// below have theirs.
#[test]
fn held_drives_write_no_wheel_until_commit_then_issue_in_order() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    let mut w = who(&s, 0, CapPerms::RW);
    for (i, pct) in [20u32, 30, 40].into_iter().enumerate() {
        assert_eq!(w.hold_drive(DIR_FORWARD, pct), Out::ok(i as u64 + 1));
    }
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a hold reached the wheel");
    assert_eq!(w.spec_end(true), Out::ok([3u64 << 48 | 0xFFFF << 16, 0]));
    let duties: Vec<u32> = pwm_calls().iter().filter(|c| c.0 == PwmOp::SetDutyPct).map(|c| c.2).collect();
    assert_eq!(duties, [20, 30, 40], "the commit did not issue the chain in order");
    assert_eq!(w.spec_end(true), Out::ok([0xFFFF << 16, 0]), "a second commit has nothing");
    // An abort drops the held drives without writing.
    clear_probes();
    w.hold_drive(DIR_FORWARD, 50);
    assert_eq!(w.spec_end(false), Out::ok([1u64 << 32 | 0xFFFF << 16, 0]));
    assert!(pwm_calls().is_empty());
}

/// **A stop is carried out at once and never held.** With a gate that would
/// hold anything, a coast, a brake and a zero duty reach the wheel through
/// `drive` and the chain stays empty.
///
/// **Canary** `spec-hold-stop-canary`: the stop is handed to the hold gate.
#[test]
fn a_stop_is_carried_out_at_once_and_never_held() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    let mut w = who(&s, 0, CapPerms::RW);
    w.hold_drive(DIR_FORWARD, 40);
    clear_probes();
    for (dir, pct) in [(DIR_COAST, 0), (DIR_BRAKE, 0), (DIR_FORWARD, 0)] {
        assert_eq!(w.hold_drive(dir, pct), Out::ok(0u64), "dir {dir} pct {pct}");
    }
    assert!(!gpio_calls().is_empty(), "the stops did not reach the pins");
    assert_eq!(HELD.lock().unwrap().len(), 1, "a stop was parked in the chain");
    // Even halted: a stop passes where a motion hold is refused.
    arm(Halt::Estop);
    assert_eq!(w.hold_drive(DIR_COAST, 0), Out::ok(0u64));
    assert_eq!(w.hold_drive(DIR_FORWARD, 40), Out::err(outcome::REFUSED));
}

/// **The world at commit decides.** A drive held while running is refused at
/// commit once an e-stop is latched (nothing is written, the chain ends at
/// step 0), and once the gate's envelope refuses it (the receipt is the
/// gate's).
///
/// **Canary** `spec-replay-halted-canary`: the commit does not ask the halt
/// rule, so the first case writes the wheel.
#[test]
fn an_estop_between_hold_and_commit_refuses_the_commit_and_so_does_a_tightened_envelope() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    let mut w = who(&s, 0, CapPerms::RW);
    w.hold_drive(DIR_FORWARD, 40);
    w.hold_drive(DIR_FORWARD, 50);
    arm(Halt::Estop);
    clear_probes();
    assert_eq!(w.spec_end(true), Out::ok([1u64 << 32 | 0 << 16, 0]), "step 0 stopped the chain, one dropped");
    assert_eq!(REPLAYED.lock().unwrap().as_slice(), [Replayed::Halted]);
    assert!(gpio_calls().is_empty(), "a halted commit reached the pins: {:?}", gpio_calls());
    assert!(pwm_calls().iter().all(|c| c.2 == 0), "a halted commit wrote a duty: {:?}", pwm_calls());
    disarm();

    w.hold_drive(DIR_FORWARD, 40);
    GATE_REFUSES.store(true, SeqCst);
    clear_probes();
    REPLAYED.lock().unwrap().clear();
    let dom = own_domain(&s);
    let on = azos_decision::OWN_IDS;
    assert_eq!(w.spec_end(true), Out::ok([0 << 32 | 0 << 16, on as u64]), "the caller's receipt comes back");
    assert_eq!(azos_decision::owned::resolve(s.tid, 1), on.then_some(6060), "and names the gate's record");
    leave_domain(&s, dom);
    assert_eq!(REPLAYED.lock().unwrap().as_slice(), [Replayed::Refused(6060)]);
    assert!(pwm_calls().is_empty(), "a refused commit wrote the wheel");
}

/// The scene's task in a Domain of its own, as every task is.
fn own_domain(s: &Scene) -> azos_sched::domain::Key {
    let dom = azos_sched::domain::create().expect("a free Domain");
    azos_sched::shim_bind_domain(s.tid, dom);
    dom
}

fn leave_domain(s: &Scene, dom: azos_sched::domain::Key) {
    azos_sched::shim_unbind_domain(s.tid);
    azos_sched::domain::leave(dom);
}

/// **A refused hold answers the caller's receipt.** The value of `REFUSED`
/// is the Domain's own count, which resolves to the hold gate's record; the
/// record's id is not handed out.
#[test]
fn refused_hold_answers_a_receipt() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    let mut w = who(&s, 0, CapPerms::RW);
    GATE_REFUSES.store(true, SeqCst);
    let dom = own_domain(&s);
    let on = azos_decision::OWN_IDS as u64;
    assert_eq!(w.hold_drive(DIR_FORWARD, 40), Out::new(outcome::REFUSED, on));
    assert_eq!(w.hold_drive(DIR_FORWARD, 40), Out::new(outcome::REFUSED, 2 * on));
    assert_eq!(azos_decision::owned::resolve(s.tid, 2), (on == 1).then_some(5150));
    leave_domain(&s, dom);
    assert_eq!(w.hold_drive(DIR_FORWARD, 40), Out::new(outcome::REFUSED, 0), "a task with no Domain gets none");
}

/// **The committer's authority decides, wheel by wheel.** A drive held on
/// wheel 1 is not issued by a `spec_end` whose caller holds only wheel 0: the
/// step is denied and the wheel stays still; once the caller holds wheel 1
/// too, the same chain runs.
///
/// **Canary** `spec-end-any-wheel-canary`: the commit asks no capability, so
/// the first commit drives wheel 1.
#[test]
fn a_commit_does_not_drive_a_wheel_its_caller_no_longer_holds() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    // The holder's server carries a right in its hand only; the table has wheel 0.
    let mut holder = who(&s, 1, CapPerms::RW);
    assert_eq!(holder.hold_drive(DIR_FORWARD, 40), Out::ok(1u64));
    let mut committer = holding(&s, 0, CapPerms::RW);
    clear_probes();
    assert_eq!(committer.spec_end(true), Out::ok([0, 0]), "the chain stopped at step 0 with nothing issued");
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a wheel the committer does not hold was driven");
    assert_eq!(REPLAYED.lock().unwrap().as_slice(), [Replayed::Denied]);

    // Positive control: the table now holds wheel 1 as well.
    holder.hold_drive(DIR_FORWARD, 40);
    let _ = holding(&s, 1, CapPerms::RW);
    REPLAYED.lock().unwrap().clear();
    committer.spec_end(true);
    assert_eq!(REPLAYED.lock().unwrap().as_slice(), [Replayed::Issued]);
}

/// **The holder must still be here.** A drive held by a task that has since
/// gone (its tid may be reused under another label) is not replayed.
///
/// **Canary** `spec-replay-holder-canary`: the holder is not asked about.
#[test]
fn a_drive_held_by_a_task_that_is_gone_is_not_replayed() {
    let _g = serial();
    let s = scene();
    let _spec = Spec::on(&s);
    let gone = MotorServer(Caller { tid: 0x7e47_9999, badge: 0, rights: CapPerms::RW, ep: 0 });
    let mut gone = gone;
    assert_eq!(gone.hold_drive(DIR_FORWARD, 40), Out::ok(1u64));
    let mut w = who(&s, 0, CapPerms::RW);
    clear_probes();
    w.spec_end(true);
    assert_eq!(REPLAYED.lock().unwrap().as_slice(), [Replayed::Denied]);
    assert!(gpio_calls().is_empty() && pwm_calls().is_empty(), "a gone holder's drive reached the wheel");
}

/// **A dry drive takes no `QUOTA` use; a hold takes one.** A call's use is
/// taken in `admit`, where the op is known, and an op the IDL declares
/// `#[idempotent]` (`dry_drive`) takes none.
///
/// **Canary** `quota-idempotent-charged-canary`: a dry drive is charged like any op.
#[test]
fn a_dry_drive_takes_no_quota_use_and_a_hold_takes_one() {
    use azos_caps::cap::{caveat, CapExt, Caveat, Caveats, Warrant};
    let _g = serial();
    let s = scene();
    let base = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant");
    let w = Warrant {
        caveats: Caveats::NONE.with(Caveat::new(caveat::QUOTA, 3)).expect("QUOTA"),
        ..Warrant::ROOT
    };
    let raw = azos_caps::cap_store::with_table(s.tid, |t| {
        let h = azos_abi::cap::CapHandle::from_raw(base.raw().0);
        let (ty, perms, resource) = t.peek_raw(h).expect("live");
        let ext = t.ext_of(h).unwrap_or(CapExt::NONE);
        t.grant_warranted(ty, perms, resource, ext, w).expect("slot").as_raw()
    })
    .expect("table");
    let left = || {
        azos_caps::cap_store::read_table(s.tid, |t| {
            t.warrant_of(azos_abi::cap::CapHandle::from_raw(raw)).unwrap().caveats.as_slice()[0].arg
        })
        .unwrap()
    };
    let call = |op: u16| {
        azos_ipc::endpoint::endpoint_resolve(s.tid, raw).expect("resolves");
        crate::khost::admit(key::MOTOR, s.tid, raw, azos_idl::header(azos_devif::motor::MOTOR_ID, 1, op)).expect("admitted");
    };
    use azos_devif::motor::MotorIdl;
    call(MotorIdl::OP_DRY_DRIVE);
    call(MotorIdl::OP_DRY_DRIVE);
    assert_eq!(left(), 3, "a dry drive took a use");
    call(MotorIdl::OP_HOLD_DRIVE);
    assert_eq!(left(), 2, "a hold did not take its use");
    call(MotorIdl::OP_SPEC_END);
    assert_eq!(left(), 1);
}

// ── The capability's QUOTA, charged where the op is known ───────────────────
//
// `azos_caps::cap` (`quota`, `charge_hosted`, `charge_effect`) and the two
// places that call them: `khost::admit` (the call) and `motor_host::through_gate`
// (the effect).

/// A grant of the hosted interface `key` for `badge` whose warrant carries
/// `caveats`: the handle (raw) in `s`'s table.
fn caveated(s: &Scene, key: u16, badge: u32, rights: CapPerms, caveats: &[(u8, u64)]) -> u32 {
    use azos_caps::cap::{ty, Caveat, Caveats, Warrant};
    let cap = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, rights, key, badge).expect("grant");
    let caveats = caveats.iter().fold(Caveats::NONE, |c, &(k, a)| c.with(Caveat::new(k, a)).unwrap());
    azos_caps::cap_store::with_table(s.tid, |t| {
        let (_, perms, res) = t.peek_raw(cap.raw()).expect("live");
        let ext = t.ext_of(cap.raw()).expect("live");
        t.grant_warranted(ty::ENDPOINT, perms, res, ext, Warrant { caveats, ..Warrant::ROOT })
            .expect("a slot")
    })
    .expect("a table")
    .0
}

fn quota_records(since: u64) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > since && r.rule == azos_decision::Rule::CapQuota as u8 {
            v.push(*r);
        }
    });
    v
}

fn newest_seq() -> u64 {
    let mut s = 0;
    azos_decision::for_each(|r| s = s.max(r.seq));
    s
}

fn config_hdr(op: u16) -> u64 {
    use azos_devif::ConfigIdl as C;
    azos_idl::header(C::ID, C::LEVEL, op)
}

/// **A hosted call is charged where its op is known.** A capability to the
/// `Config` interface with a quota of 2: each `set` (a write) takes one,
/// through the resolve and `admit` together (once, not twice); a `get`, which
/// the IDL declares `#[idempotent]`, takes none and is not refused by a spent
/// quota; the third `set` is refused with a record that names the caveat.
///
/// **Canaries.** `quota-idempotent-charged-canary`: the `get`s take the
/// counts and the second `set` is refused. Charge at the first resolve
/// (`Probe::Call` as `Probe::Use`): every call is charged twice and the
/// second `set` is refused.
#[test]
fn a_hosted_call_takes_one_use_and_a_query_takes_none() {
    use azos_devif::ConfigIdl as C;
    let _g = serial();
    let s = scene();
    let ep = caveated(&s, key::CONFIG, 0, CapPerms::RW, &[(azos_caps::cap::caveat::QUOTA, azos_caps::cap::quota::count(2).unwrap())]);
    let since = newest_seq();
    let call = |op: u16| {
        azos_ipc::endpoint::endpoint_resolve(s.tid, ep).expect("a hosted endpoint resolves whatever the quota");
        crate::khost::admit(key::CONFIG, s.tid, ep, config_hdr(op)).ok()
    };
    for _ in 0..4 {
        assert!(call(C::OP_GET).is_some(), "a query is free");
    }
    assert!(call(C::OP_SET).is_some());
    assert!(call(C::OP_GET).is_some());
    assert!(call(C::OP_SET).is_some(), "the second use of two");
    assert!(call(C::OP_SET).is_none(), "the third is past the quota");
    assert!(call(C::OP_GET).is_some(), "a query is not refused by a spent quota");
    let r = quota_records(since);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].n[0], azos_caps::cap::caveat::QUOTA as u64 | azos_caps::cap::QUOTA_SPENT << 16);
}

/// **An effect is charged where the gate sees it, and a stop never.** A wheel's
/// capability with a quota of 2 effects per window: two drives pass the gate,
/// the third is `REFUSED` (and nothing reaches the wheel); `speed(0)` and a
/// brake still go through the spent quota, and the overrun is a record. The
/// calls themselves (`admit`) took nothing.
///
/// **Canary.** `quota-stop-refused-canary`: the stop is charged like a drive
/// and refused.
#[test]
fn a_wheels_quota_counts_reversible_effects_and_never_refuses_a_stop() {
    let _g = serial();
    let s = scene();
    azos_robot::motor::set_motor_gate(open_gate);
    set_effect_gate(pass_gate);
    let ep = caveated(&s, key::MOTOR, 0, CapPerms::RW, &[(azos_caps::cap::caveat::QUOTA, azos_caps::cap::quota::window(2, 40))]);
    let since = newest_seq();
    let mut w = MotorServer(
        crate::khost::admit(key::MOTOR, s.tid, ep, azos_idl::header(azos_devif::MotorIdl::ID, azos_devif::MotorIdl::LEVEL, azos_devif::MotorIdl::OP_SPEED)).ok().expect("a call to the wheel is not charged"),
    );
    assert_eq!(w.0.ep, ep);
    assert_eq!(w.drive(DIR_FORWARD, 20), Out::ok(()));
    assert_eq!(w.drive(DIR_FORWARD, 30), Out::ok(()));
    clear_probes();
    assert_eq!(w.drive(DIR_FORWARD, 40).code, outcome::REFUSED, "the third effect of the window");
    assert!(pwm_calls().is_empty(), "the refused effect reached the wheel");
    assert_eq!(w.speed(0), Out::ok(()), "a stop through a spent quota");
    assert_eq!(w.drive(DIR_BRAKE, 50), Out::ok(()), "a brake too");
    assert_eq!(w.drive(DIR_FORWARD, 10).code, outcome::REFUSED, "the quota stays spent");
    let r = quota_records(since);
    assert!(r.iter().any(|x| x.verdict == azos_decision::Verdict::Refuse as u8), "{r:?}");
    assert!(r.iter().any(|x| x.verdict == azos_decision::Verdict::Admit as u8 && x.n[0] >> 16 & 0xff == azos_caps::cap::QUOTA_OVERRUN), "{r:?}");
}

// ── The generation of the device a capability names ─────────────────────────

fn motor_hdr() -> u64 {
    azos_idl::header(azos_devif::MotorIdl::ID, azos_devif::MotorIdl::LEVEL, azos_devif::MotorIdl::OP_SPEED)
}

/// **A wheel initialised again is a new device.** A capability granted for a
/// wheel, and a copy of it, stop being admitted when the wheel's pins are
/// wired again (`motor_init`): `Stale`, with a typed denial record. The other
/// wheel's capability is untouched, and a capability granted after the
/// re-initialisation is admitted.
///
/// **Canary** (`device-gen-unchecked-canary`): `admit` does not compare the
/// generation, and the old capability is still admitted.
#[test]
fn a_wheel_initialised_again_makes_its_old_capabilities_stale() {
    use azos_caps::cap::CapError;
    let _g = serial();
    let s = scene();
    let grant = |wheel: u32| azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, wheel).expect("grant").raw().0;
    let (old0, old1) = (grant(0), grant(1));
    assert!(crate::khost::admit(key::MOTOR, s.tid, old0, motor_hdr()).is_ok());
    let (ch, a, b) = WHEELS[0];
    assert_eq!(azos_robot::motor_init(0, ch, a, b), 0, "a second initialisation of the wheel");
    assert_eq!(
        crate::khost::admit(key::MOTOR, s.tid, old0, azos_idl::header(azos_devif::MotorIdl::ID, azos_devif::MotorIdl::LEVEL, azos_devif::MotorIdl::OP_PID_TARGET)).err(),
        Some(CapError::Stale),
        "the capability of the wheel as it was"
    );
    assert!(denials().iter().any(|d| d.1 == CapError::Stale.code()), "no denial was recorded: {:?}", denials());
    assert!(crate::khost::admit(key::MOTOR, s.tid, old1, motor_hdr()).is_ok(), "the other wheel was not initialised again");
    assert!(crate::khost::admit(key::MOTOR, s.tid, grant(0), motor_hdr()).is_ok(), "a capability granted after it");
}

/// **Only the effect ops are charged per effect.** A wheel's capability with a
/// quota of 2 uses: a PID op (`pid_target`, which moves both wheels through the
/// motor PID loop and never reaches the effect gate) takes one use in `admit`,
/// the third is refused; the effect ops (`speed`) and the idempotent `angle`
/// take none there.
///
/// **Canary** (`quota-motor-all-per-effect-canary`): every Motor op is treated
/// as an effect, and the PID op is free.
#[test]
fn a_motor_pid_op_takes_a_use_and_the_effect_ops_do_not() {
    use azos_devif::MotorIdl as M;
    let _g = serial();
    let s = scene();
    let ep = caveated(&s, key::MOTOR, 0, CapPerms::RW, &[(azos_caps::cap::caveat::QUOTA, azos_caps::cap::quota::count(2).unwrap())]);
    let hdr = |op| azos_idl::header(M::ID, M::LEVEL, op);
    let call = |op| crate::khost::admit(key::MOTOR, s.tid, ep, hdr(op)).is_ok();
    for _ in 0..3 {
        assert!(call(M::OP_SPEED) && call(M::OP_ANGLE), "an effect op and a query are free in admit");
    }
    assert!(call(M::OP_PID_TARGET));
    assert!(call(M::OP_PID_ENABLE));
    assert!(!call(M::OP_PID_GAINS), "the third use is past the quota");
    assert!(!call(M::OP_PID_RESET));
}

/// **A capability of a wheel as it was still stops it.** After the wheel is
/// wired again, a call through its old capability is refused unless it can be
/// a stop: `estop` and the effect ops are admitted (recorded), and the effect
/// gate then carries out a stop (`speed(0)`, a brake) and refuses motion; the
/// PID ops are refused in `admit`.
///
/// **Canary** (`device-gen-stop-refused-canary`): `admit` refuses every op, and
/// the stop assertions go red.
#[test]
fn a_stale_wheel_capability_still_stops_the_wheel_and_does_nothing_else() {
    use azos_devif::MotorIdl as M;
    use azos_caps::cap::CapError;
    let _g = serial();
    let s = scene();
    azos_robot::motor::set_motor_gate(open_gate);
    set_effect_gate(pass_gate);
    let old = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant").raw().0;
    let (ch, a, b) = WHEELS[0];
    assert_eq!(azos_robot::motor_init(0, ch, a, b), 0, "the wheel is wired again");
    let hdr = |op| azos_idl::header(M::ID, M::LEVEL, op);
    let mut w = MotorServer(crate::khost::admit(key::MOTOR, s.tid, old, hdr(M::OP_SPEED)).expect("a call that can be a stop"));
    assert!(crate::khost::admit(key::MOTOR, s.tid, old, hdr(M::OP_ESTOP)).is_ok());
    assert_eq!(w.speed(0), Out::ok(()), "a stop");
    assert_eq!(w.drive(DIR_BRAKE, 40), Out::ok(()), "a brake");
    assert_eq!(w.speed(30).code, outcome::REFUSED, "motion through the wheel as it was");
    assert_eq!(w.drive(DIR_FORWARD, 30).code, outcome::REFUSED);
    for op in [M::OP_PID_TARGET, M::OP_PID_ENABLE, M::OP_ANGLE] {
        assert_eq!(crate::khost::admit(key::MOTOR, s.tid, old, hdr(op)).err(), Some(CapError::Stale), "op {op}");
    }
}

/// **Without CAP_SLOT_EXT there is no stamp, so nothing is stale.** The default
/// build has no extension word: a capability reads as generation 0, and a wheel
/// wired again must not refuse every capability of it for good. (Under
/// CAP_SLOT_EXT the stale case is `a_wheel_initialised_again_makes_...`.)
///
/// **Canary** (`device-gen-without-ext-canary`, run on a configuration without
/// CAP_SLOT_EXT): the generation is compared anyway, and the old capability is
/// refused.
#[test]
fn a_wheel_wired_again_without_slot_ext_keeps_its_capabilities() {
    let _g = serial();
    let s = scene();
    if azos_caps::cap::SLOT_EXT {
        return;
    }
    let old = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant").raw().0;
    let (ch, a, b) = WHEELS[0];
    assert_eq!(azos_robot::motor_init(0, ch, a, b), 0);
    let pid = azos_idl::header(azos_devif::MotorIdl::ID, azos_devif::MotorIdl::LEVEL, azos_devif::MotorIdl::OP_PID_TARGET);
    assert!(crate::khost::admit(key::MOTOR, s.tid, old, pid).is_ok(), "the capability of a wheel wired again, with no stamp to tell");
}

/// Cost of `khost::admit` for a hosted call through a plain capability
/// (`cargo test --release admit_cost -- --ignored --nocapture`): ns a call,
/// best of five runs of 200,000.
#[test]
#[ignore]
fn admit_cost() {
    use azos_devif::ConfigIdl as C;
    let _g = serial();
    let s = scene();
    let ep = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::CONFIG, 0).expect("grant").raw().0;
    let motor = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant").raw().0;
    let mh = azos_idl::header(azos_devif::MotorIdl::ID, azos_devif::MotorIdl::LEVEL, azos_devif::MotorIdl::OP_SPEED);
    let mut best = [f64::MAX; 2];
    for _ in 0..5 {
        for (k, (key, ep, hdr)) in [(key::CONFIG, ep, config_hdr(C::OP_GET)), (key::MOTOR, motor, mh)].into_iter().enumerate() {
            let t = std::time::Instant::now();
            for _ in 0..200_000 {
                std::hint::black_box(crate::khost::admit(key, s.tid, ep, std::hint::black_box(hdr)).is_ok());
            }
            best[k] = best[k].min(t.elapsed().as_nanos() as f64 / 200_000.0);
        }
    }
    eprintln!("ADMIT_COST config.get {:.1} ns, motor.speed {:.1} ns", best[0], best[1]);
}

/// **A stale partner wheel's capability may only stop.** `command` and the pair
/// ops need `WRITE` on both wheels. After wheel 1 is wired again its old
/// capability is a partner as it was: `command(0, 0)` still carries out (a stop
/// goes toward rest), `command(30, 30)` and the PID ops are `DENIED`; a
/// partner capability granted after the re-initialisation is accepted.
///
/// **Canary** (`device-gen-partner-unchecked-canary`): the partner is accepted
/// whatever its generation and the motion command goes through.
#[test]
fn a_stale_partner_wheel_capability_may_only_stop() {
    let _g = serial();
    let s = scene();
    azos_robot::motor::set_motor_gate(open_gate);
    set_effect_gate(pass_gate);
    let _old_partner = holding(&s, 1, CapPerms::RW);
    let (ch, a, b) = WHEELS[1];
    assert_eq!(azos_robot::motor_init(1, ch, a, b), 0, "wheel 1 is wired again");
    let mut left = holding(&s, 0, CapPerms::RW);
    assert_eq!(left.command(0, 0), Out::ok(()), "a stop through the stale partner");
    assert_eq!(left.command(30, 30).code, outcome::DENIED, "motion needs a partner as it is");
    assert_eq!(left.pid_enable(true).code, outcome::DENIED);
    let _fresh_partner = holding(&s, 1, CapPerms::RW);
    assert_eq!(left.command(30, 30), Out::ok(()), "a partner granted after the re-initialisation");
}
