// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A halt carries a stop and refuses motion. A PID op needs `WRITE` on both wheels. The wheel is the badge.

use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_devif::motor::{DIR_BACKWARD, DIR_BRAKE, DIR_COAST, DIR_FORWARD};
use azos_devif::{key, outcome, Motor, Out, StopTaken};
use azos_drv_actuator::pwm::{set_pwm_probe, PwmOp};
use azos_drv_gpio::gpio::{set_gpio_probe, GpioOp};
use crate::khost::Caller;
use crate::motor_host::{set_effect_gate, set_manual_drive, set_provider_check, MotorEffect, MotorServer};
use azos_robot::MotorDir;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::Mutex;

/// Cap-store pool slot for this file; no other file in this crate binds 47.
const SLOT: usize = 47;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e47_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, SeqCst)
}


static ESTOP: AtomicBool = AtomicBool::new(false);

/// Whether a stop or a safe-state deadline owns the wheels' holds, as the kernel's hook answers it.
static OWNED: AtomicBool = AtomicBool::new(true);
/// With this set, the hook answers "nobody" once and "a stop" after that.
static OWNED_FLIPS: AtomicBool = AtomicBool::new(false);

fn test_owned(_id: u32) -> bool {
    if OWNED_FLIPS.load(SeqCst) {
        return !OWNED_FLIPS.swap(false, SeqCst);
    }
    OWNED.load(SeqCst)
}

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

// A stop (`toward_safe`) is never refused.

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
fn sticks_off() -> bool {
    false
}

fn sticks_on() -> bool {
    true
}

fn scene() -> Scene {
    set_provider_check(served);
    let tid = fresh_tid();
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
    ESTOP.store(false, SeqCst);
    set_manual_drive(sticks_off);
    azos_caps::cap::degraded_set(false);
    azos_robot::motor::set_motor_halt(test_halt);
    OWNED.store(true, SeqCst);
    OWNED_FLIPS.store(false, SeqCst);
    azos_robot::motor::set_motor_hold_owned(test_owned);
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
    MotorServer(crate::khost::caller(s.tid, cap.raw().to_word()).expect("the capability resolves"))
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


// Canary: delete the refusal branch in `motor_set_reporting`: the call returns `(0, Some(0))` and the probe sees the pins.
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

// Canaries: ask `allows(WRITE)` (containment-aware) in `command`: the contained stop reads `DENIED`. Answer `OK` for the halt rule's refusal: the forward reads served. Delete the refusal branch in `motor_set_reporting`: the probe sees the pins.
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

// Canary: delete the `pct > 100` test from `MotorServer::speed`: the probe sees duty 100.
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

// Canaries: resolve with containment: the contained coast reads `DENIED`. Refuse every direction while halted: the brake reads `REFUSED`. Take the duty from the gate while halted: the kernel brake reports 80.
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

// Canaries: command wheel 0 whatever the badge names: the wheel-1 line writes wheel 0's pins. Resolve with `READ`: the READ-only line is served.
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

// Canary: map any other direction to coast: the dir=4 line is served and the probes see the pins. Clamp instead of refusing the 101: it is served.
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


// Canary: read before the gate: the refused call counts a read.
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

// Canary: skip the other wheel's check in `pair`: the lone holder is served.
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

// Canary: resolve the pair with `holds` instead of `gate`: the contained disable is served.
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

// Canary: drop the `> 100` test from `MotorServer::pid_target`: the 101 and the -32768 are taken.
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

// Canary: declare the interface without `words = 4`: the macro refuses to compile it. Route `key::MOTOR` to the wrong arm: the status word is not 0.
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


static ESTOPS: AtomicU32 = AtomicU32::new(0);

fn count_estop() -> StopTaken {
    if ESTOPS.fetch_add(1, SeqCst) == 0 { StopTaken::Stopped } else { StopTaken::Landing }
}

// Mutant `estop-answer-untyped`. Canaries: resolve with `gate` (containment-aware): the contained stop is `DENIED`. Ask `READ`: the READ line is served. Answer `OK` without a handler: the last line reads served.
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
    assert_eq!(who(&s, 1, CapPerms::WRITE).estop(), Out::ok(StopTaken::Stopped), "refused while contained");
    assert_eq!(ESTOPS.load(SeqCst), 1);
    assert_eq!(who(&s, 1, CapPerms::WRITE).estop(), Out::ok(StopTaken::Landing), "the program is told of a stop that waits for a landing");
    assert_eq!(denials(), vec![], "an e-stop that was carried out wrote a denial");
    azos_caps::cap::degraded_set(false);

    __estop_handler_clear_for_tests();
    assert_eq!(who(&s, 0, CapPerms::WRITE).estop(), Out::err(outcome::FAULT), "no handler armed");
}


// Canaries: bypass `through_gate` in an op: that op leaves no entry. Compute `toward_safe` from the direction alone: `drive(FORWARD, 0)` reads unsafe. Change `direction`'s 50: the last two entries differ.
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

// Canary: hand every op `MotorTiming::NONE`, take the deadline from the wrong op's row (`OP_DRIVE` in `speed`), or ignore the row: the equality fails.
#[test]
fn each_motion_op_hands_the_gate_its_contract_and_a_stop_hands_none() {
    use crate::motor_host::{MotorTiming, OP_BRAKE, OP_COAST, OP_STOP};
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
        safe_op: OP_BRAKE,
        compensate_op: OP_STOP,
        ..contract(MotorIdl::OP_SPEED)
    };
    assert_eq!(seen, vec![
        contract(MotorIdl::OP_SPEED), contract(MotorIdl::OP_DRIVE), contract(MotorIdl::OP_DIRECTION),
        MotorTiming::NONE,
        row,
    ]);
}

// Canary: accept every op: the unsupported one writes pins.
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

// Canary: drop the table update in `motor_safe_state`: the first read still says forward 50. Drop the `overtaken` check in `motor_set_reporting`: the command after the drive reads back backward 30.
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

/// No command, look or stop holds the motor table with interrupts on: a stop in an interrupt of that CPU would find it held.
///
/// Mutants `motor-write-open`, `motor-look-open`, `motor-stop-open`.
#[test]
fn motor_table_masks_interrupts() {
    use crate::motor_host::{drive_safe, OP_COAST};
    let _g = serial();
    let _s = scene();
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 50)));
    azos_robot::motor::motor_recap();
    assert_eq!(azos_robot::motor_real::pwm_channel_motor_id(WHEELS[0].0), Some(0));
    assert_eq!(azos_robot::motor_real::gpio_pin_motor_id(WHEELS[0].1), Some(0));
    ESTOP.store(true, SeqCst);
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, azos_robot::MOTOR_REFUSED_HALTED);
    assert!(drive_safe(0, OP_COAST));
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Brake, 0).0, 0);
    assert_eq!(azos_robot::shim_open_holds(), 0, "the motor table was taken with interrupts on");
}

/// A stop that finds the table held writes the outputs at once and leaves the table to the holder. Waiting panics in the stand-in lock.
///
/// Mutant `motor-stop-waits`.
#[test]
fn stop_never_waits_for_table() {
    let _g = serial();
    let _s = scene();
    for wheel in [0, 1] {
        assert_eq!(azos_robot::motor_set_reporting(wheel, MotorDir::Forward, 50).0, 0);
    }
    azos_robot::with_motor_table_held_for_test(|| {
        assert!(azos_robot::motor_safe_state(0) && azos_robot::motor_safe_brake(1));
        assert_eq!((held_pins(0), held_pins(1)), ((Some(0), Some(0), Some(0)), (Some(1), Some(1), Some(0))), "the outputs waited");
    });
    assert_eq!([0, 1].map(azos_robot::motor_state), [Some((MotorDir::Coast, 0)), Some((MotorDir::Brake, 0))]);
}

fn held_pins(wheel: usize) -> (Option<u32>, Option<u32>, Option<u32>) {
    let (ch, a, b) = WHEELS[wheel];
    (azos_drv_gpio::gpio::gpio_held(a), azos_drv_gpio::gpio::gpio_held(b), azos_drv_actuator::pwm::pwm_held(ch))
}

/// A row that names the brake gets it, and the control loop's tick puts it back after a stop that coasts every wheel.
///
/// Mutants `brake-row-unknown`, `safe-brake-coasts`, `held-brake-loop-coasts`, `safed-first-level-kept`.
#[test]
fn brake_row_stays_braked() {
    use crate::motor_host::{drive_safe, op_code, release_safe, rests_at_brake, say_unknown_safe_states, OP_BRAKE, OP_COAST, OP_UNSUPPORTED};
    super::subtree_policy::topology();
    let _g = serial();
    let _s = scene();
    assert_eq!([&b"brake"[..], b"coast", b"hold"].map(op_code), [OP_BRAKE, OP_COAST, OP_UNSUPPORTED]);
    assert_eq!(say_unknown_safe_states(), 0, "a brake row was said to stop the machine");
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    assert!(drive_safe(0, OP_BRAKE), "a healthy wheel refused its brake");
    assert_eq!(held_pins(0), (Some(1), Some(1), Some(0)));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Brake, 0)));

    // The table is owned by another command: it learns the level of the last drive.
    assert_eq!(azos_robot::motor_set_reporting(1, MotorDir::Backward, 30).0, 0);
    azos_robot::with_motor_table_held_for_test(|| assert!(drive_safe(1, OP_BRAKE)));
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Brake, 0)));
    azos_robot::with_motor_table_held_for_test(|| assert!(drive_safe(1, OP_BRAKE) && drive_safe(1, OP_COAST)));
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Coast, 0)));

    let rest = |id: u32| if rests_at_brake(if id == 0 { OP_BRAKE } else { OP_COAST }) { MotorDir::Brake } else { MotorDir::Coast };
    ESTOP.store(true, SeqCst);
    assert!(azos_robot::motor_safe_state(0));
    assert_eq!(azos_robot::motor_stop_wheels(0b11), 0);
    assert_eq!(held_pins(0), (Some(0), Some(0), Some(0)), "the stop coasts");
    assert_eq!(azos_robot::motor_rest_wheels(0b11, rest), 0);
    assert_eq!((held_pins(0), held_pins(1)), ((Some(1), Some(1), Some(0)), (Some(0), Some(0), Some(0))), "the loop left a braked wheel to roll");
    refuse(&[WHEELS[0].1], &[]);
    assert!(!drive_safe(0, OP_BRAKE));
    assert_eq!(azos_robot::motor_rest_wheels(0b11, rest), 0b01, "a refused brake reads as done");
    refuse(&[], &[]);
    assert!(release_safe(0) && release_safe(1));
}

// Canary `held-brake-refused-canary`: a wheel a stop holds refuses Brake, so a robot on a slope cannot be braked until the signed release.
#[test]
fn held_wheel_takes_brake() {
    use crate::motor_host::{drive_safe, release_safe, OP_COAST};
    let _g = serial();
    let _s = scene();
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    assert!(drive_safe(0, OP_COAST));
    let (ch, a, b) = WHEELS[0];
    assert_eq!(azos_drv_gpio::gpio::gpio_held(a), Some(0));
    clear_probes();
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Brake, 0), (0, Some(0)), "a held wheel refused the brake");
    assert_eq!((azos_drv_gpio::gpio::gpio_held(a), azos_drv_gpio::gpio::gpio_held(b)), (Some(1), Some(1)));
    assert_eq!(azos_drv_actuator::pwm::pwm_held(ch), Some(0));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Brake, 0)));
    // Motion is still refused, and the held level stays the brake.
    clear_probes();
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 30).0, -1);
    assert_eq!(azos_drv_gpio::gpio::gpio_held(a), Some(1));
    // Mutant `held-brake-reads-coast`.
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Brake, 0)), "the table left the level the stop holds");
    assert!(pwm_calls().iter().all(|c| c.2 == 0), "a held wheel took a duty: {:?}", pwm_calls());
    // The stop's release lifts the hold the brake moved.
    assert!(release_safe(0));
    assert_eq!(azos_drv_gpio::gpio::gpio_held(a), None);
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 30).0, 0);
}

/// A stop's brake command read the wheel held; the signed release lands before its writes.
fn gpio_probe_release_lands(op: GpioOp, pin: u32, arg: u32) -> i32 {
    gpio_probe(op, pin, arg);
    if op == GpioOp::Write && pin == WHEELS[0].1 && !RACED.swap(true, SeqCst) {
        if LATCH_CLEARS.load(SeqCst) {
            ESTOP.store(false, SeqCst);
        }
        OWNED.store(false, SeqCst);
        assert!(crate::motor_host::release_safe(0));
    }
    0
}

/// Whether the release that lands also clears the latch: a containment that stands keeps the halt query true.
static LATCH_CLEARS: AtomicBool = AtomicBool::new(true);

// Canary `held-reheld-canary`: the hold the brake took after the release stays, one wheel dead and the other alive.
#[test]
fn brake_after_release_unheld() {
    let _g = serial();
    let _s = scene();
    ESTOP.store(true, SeqCst);
    LATCH_CLEARS.store(true, SeqCst);
    assert!(crate::motor_host::drive_safe(0, crate::motor_host::OP_COAST));
    RACED.store(false, SeqCst);
    set_gpio_probe(Some(gpio_probe_release_lands));
    let rc = azos_robot::motor_set_reporting(0, MotorDir::Brake, 0).0;
    set_gpio_probe(Some(gpio_probe));
    assert!(RACED.load(SeqCst), "the interleaving did not run");
    let _ = rc;
    let (ch, a, b) = WHEELS[0];
    assert_eq!((azos_drv_gpio::gpio::gpio_held(a), azos_drv_gpio::gpio::gpio_held(b), azos_drv_actuator::pwm::pwm_held(ch)),
               (None, None, None), "the wheel stayed held with the latch clear");
}

fn wheel_zero_held() -> (Option<u32>, Option<u32>, Option<u32>) {
    let (ch, a, b) = WHEELS[0];
    (azos_drv_gpio::gpio::gpio_held(a), azos_drv_gpio::gpio::gpio_held(b), azos_drv_actuator::pwm::pwm_held(ch))
}

// Canary `held-reheld-canary`: a landing's ground hold lifted while the brake runs leaves the wheel held with no latch to clear.
#[test]
fn ground_hold_lift_unheld() {
    let _g = serial();
    let _s = scene();
    assert!(crate::motor_host::drive_safe(0, crate::motor_host::OP_COAST));
    LATCH_CLEARS.store(false, SeqCst);
    RACED.store(false, SeqCst);
    set_gpio_probe(Some(gpio_probe_release_lands));
    let _ = azos_robot::motor_set_reporting(0, MotorDir::Brake, 0);
    set_gpio_probe(Some(gpio_probe));
    assert!(RACED.load(SeqCst), "the interleaving did not run");
    assert_eq!(wheel_zero_held(), (None, None, None), "the wheel stayed held with no stop to lift it");
}

// Canary `held-reheld-canary`: the lift lands while a containment still stands: the halt query stays true and the hold stays with it.
#[test]
fn lift_in_containment_unheld() {
    let _g = serial();
    let _s = scene();
    ESTOP.store(true, SeqCst);
    LATCH_CLEARS.store(false, SeqCst);
    assert!(crate::motor_host::drive_safe(0, crate::motor_host::OP_COAST));
    RACED.store(false, SeqCst);
    set_gpio_probe(Some(gpio_probe_release_lands));
    let _ = azos_robot::motor_set_reporting(0, MotorDir::Brake, 0);
    set_gpio_probe(Some(gpio_probe));
    assert!(RACED.load(SeqCst), "the interleaving did not run");
    assert!(azos_robot::motor_halted(), "the containment did not stand");
    assert_eq!(wheel_zero_held(), (None, None, None), "the wheel stayed held after the stop's lift");
}

// Canary `held-reheld-canary`: the hold is taken back whenever a stop owns the wheel again: this one lands between the release and the second look.
#[test]
fn stop_after_unhold_reheld() {
    let _g = serial();
    let _s = scene();
    assert!(crate::motor_host::drive_safe(0, crate::motor_host::OP_COAST));
    OWNED_FLIPS.store(true, SeqCst);
    let _ = azos_robot::motor_set_reporting(0, MotorDir::Brake, 0);
    assert!(!OWNED_FLIPS.load(SeqCst), "the hook was not asked twice");
    let (a, b, ch) = wheel_zero_held();
    assert!(a.is_some() && b.is_some() && ch.is_some(), "a stop that landed since found the wheel free: {:?}", (a, b, ch));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)), "the table says brake while the stop holds a coast");
}

/// The outputs that refuse every write, holding or not: a bit per pin and a bit per channel.
static REFUSED_PINS: AtomicU32 = AtomicU32::new(0);
static REFUSED_CHS: AtomicU32 = AtomicU32::new(0);

fn gpio_probe_refusing(op: GpioOp, pin: u32, arg: u32) -> i32 {
    if op == GpioOp::Write && REFUSED_PINS.load(SeqCst) & (1 << pin) != 0 { return -1; }
    gpio_probe(op, pin, arg)
}

fn pwm_probe_refusing(op: PwmOp, ch: u32, arg: u32) -> i32 {
    if op == PwmOp::SetDutyPct && REFUSED_CHS.load(SeqCst) & (1 << ch) != 0 { return -1; }
    pwm_probe(op, ch, arg)
}

fn refuse(pins: &[u32], chs: &[u32]) {
    let mask = |of: &[u32]| of.iter().fold(0u32, |m, &n| m | (1u32 << n));
    REFUSED_PINS.store(mask(pins), SeqCst);
    REFUSED_CHS.store(mask(chs), SeqCst);
    set_gpio_probe(Some(gpio_probe_refusing));
    set_pwm_probe(Some(pwm_probe_refusing));
}

/// Mutants `held-rest-reads-done`, `safe-state-reads-done`, `safe-state-forgets-refusal`: a wheel that turns on reads stopped to whoever asked.
#[test]
fn held_wheel_refusal_is_fault() {
    use crate::motor_host::{drive_safe, OP_COAST};
    let _g = serial();
    let s = scene();
    let (ch, a, _) = WHEELS[0];
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    refuse(&[], &[ch]);
    assert!(!drive_safe(0, OP_COAST), "a coast the channel refused was reported done");
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 50)), "the duty that turns the wheel was forgotten");
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Coast, 0), (-1, None));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 50)));
    let mut w = who(&s, 0, CapPerms::RW);
    assert_eq!(w.speed(0).code, outcome::FAULT, "the caller was told that the wheel stopped");
    refuse(&[a], &[]);
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Brake, 0), (-1, Some(0)));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Backward, 0)), "pin A stayed low and pin B took its brake level");
    refuse(&[], &[]);
    assert_eq!(w.speed(0), Out::ok(()));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Coast, 0)));
}

/// The wheels that keep turning are named, asked again alone, and forgotten once they take the stop. An unwired wheel has nothing to stop.
///
/// Mutants `wheel-stop-forgets-refusal`, `wheel-stop-asks-all`.
#[test]
fn refused_stop_names_the_wheel() {
    let _g = serial();
    let _s = scene();
    for wheel in [0, 1] {
        assert_eq!(azos_robot::motor_set_reporting(wheel, MotorDir::Forward, 50).0, 0);
    }
    refuse(&[], &[WHEELS[1].0]);
    assert_eq!(azos_robot::motor_stop_wheels(0b1011), 0b10);
    assert_eq!([0, 1].map(azos_robot::motor_state), [Some((MotorDir::Coast, 0)), Some((MotorDir::Coast, 50))]);
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    assert_eq!(azos_robot::motor_stop_wheels(0b10), 0b10);
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 50)), "a wheel nobody named was stopped");
    refuse(&[], &[]);
    assert_eq!(azos_robot::motor_stop_wheels(0b10), 0);
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Coast, 0)));
}

/// Mutant `safed-forgets-refusal`: the refusal is lost when the table is owned by another command.
#[test]
fn refused_coast_waits_for_table() {
    use crate::motor_host::{drive_safe, OP_COAST};
    let _g = serial();
    let _s = scene();
    let (ch, _, b) = WHEELS[1];
    assert_eq!(azos_robot::motor_set_reporting(1, MotorDir::Backward, 30).0, 0);
    refuse(&[b], &[ch]);
    azos_robot::with_motor_table_held_for_test(|| assert!(!drive_safe(1, OP_COAST)));
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Backward, 30)));
    refuse(&[], &[]);
    azos_robot::with_motor_table_held_for_test(|| assert!(drive_safe(1, OP_COAST)));
    assert_eq!(azos_robot::motor_state(1), Some((MotorDir::Coast, 0)));
}

/// Mutant `halted-refusal-reads-zero`: the table says 0 while the channel keeps its 50 %.
#[test]
fn halted_refusal_keeps_duty() {
    let _g = serial();
    let _s = scene();
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50).0, 0);
    ESTOP.store(true, SeqCst);
    refuse(&[], &[WHEELS[0].0]);
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 60), (azos_robot::MOTOR_REFUSED_HALTED, None));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 50)));
    refuse(&[], &[]);
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 60), (azos_robot::MOTOR_REFUSED_HALTED, Some(0)));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 0)));
}

/// The e-stop latches as pin A goes high, and from then on pin A refuses.
fn gpio_probe_sticks_high(op: GpioOp, pin: u32, arg: u32) -> i32 {
    if op == GpioOp::Write && pin == WHEELS[0].1 && RACED.swap(true, SeqCst) { return -1; }
    ESTOP.store(true, SeqCst);
    gpio_probe(op, pin, arg)
}

/// Mutant `fenced-first-write-forgotten`: the level the first of the two writes left is lost, and the table says coast over a pin that is high.
#[test]
fn retracted_command_keeps_level() {
    let _g = serial();
    let _s = scene();
    RACED.store(false, SeqCst);
    set_gpio_probe(Some(gpio_probe_sticks_high));
    assert_eq!(azos_robot::motor_set_reporting(0, MotorDir::Forward, 50), (-1, Some(0)));
    assert_eq!(azos_robot::motor_state(0), Some((MotorDir::Forward, 0)));
}

/// Mutants `unwired-wheel-driven`, `missing-wheel-hides-refusal`: a wheel that does not exist sends its caller to the e-stop, or answers for the one that refused.
#[test]
fn unwired_wheel_has_no_stop() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    install_recording_gate(false);
    azos_robot::with_wheel_unwired_for_test(0, || {
        assert_eq!(left.speed(0), Out::err(outcome::UNSUPPORTED), "speed");
        assert_eq!(left.drive(DIR_COAST, 0), Out::err(outcome::UNSUPPORTED), "coast");
        assert_eq!(left.drive(DIR_FORWARD, 30), Out::err(outcome::UNSUPPORTED), "drive");
        assert!(gate_seen().is_empty() && gpio_calls().is_empty() && pwm_calls().is_empty(), "an op on no wheel left a trace");
        assert_eq!(left.command(0, 0), Out::err(outcome::UNSUPPORTED));
        assert_eq!(gpio_calls(), pins(1, 0, 0), "the wheel that is there was not stopped");
        refuse(&[WHEELS[1].1, WHEELS[1].2], &[]);
        assert_eq!(left.command(0, 0).code, outcome::FAULT, "the missing wheel hid the one that refused its stop");
        refuse(&[], &[]);
    });
    assert_eq!(left.command(0, 0), Out::ok(()));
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

// Canary: drop the hold in the GPIO/PWM stand-in's `_panic` writes (or the `overtaken` check in `motor_set_reporting`): the command answers 0 and the table, or the duty, says forward 50.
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

// Canary: drop the re-check of the halt query after the writes in `motor_set_reporting`: the last duty is 50.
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

// Canary: answer `Ok(())` instead of `REFUSED` where an op's gate refusal is turned into a reply (`speed`, `drive` or `direction`): that op's first assertion fails.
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

// Canary: delete the provider check in `through_gate`: the ops reach the gate and the wheel.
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

// Canary: treat an unset check as served in `through_gate`: the op reaches the gate and the wheel.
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

// Canary: delete the `motor_halted()` pre-check in `through_gate`: the halted motion ops appear in the gate's list.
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


// Canaries: publish before the right wheel's gate: the refusing-gate test below sees a command. Map a negative speed to forward: the gate's entry for the right wheel differs.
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

// Canary: publish from the left wheel's op and report it unlanded when the right is refused (the nested form): the left wheel reads unlanded.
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

// Canary (`drivetrain-half-canary`): the left stop is published only inside the right wheel's op, so a refused right leaves it unapplied.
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

/// The left wheel's direction pins refuse every write.
fn gpio_probe_left_refuses(op: GpioOp, pin: u32, arg: u32) -> i32 {
    gpio_probe(op, pin, arg);
    if op == GpioOp::Write && (pin == WHEELS[0].1 || pin == WHEELS[0].2) { -1 } else { 0 }
}

// Canary (`drivetrain-unlanded-stop-canary`): the stop answers OK while the left wheel never took it.
#[test]
fn refused_half_stop_is_fault() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    set_gpio_probe(Some(gpio_probe_left_refuses));
    assert_eq!(left.command(0, 0).code, outcome::FAULT, "a stop the left wheel refused was reported done");
    set_gpio_probe(Some(gpio_probe));
    assert_eq!(left.command(0, 0).code, outcome::OK);
}

// `motor_cmd_read` floors the partner's last command at the e-stop's last release. The real floor, `motor_cmd::zero_floor`, has its own canary row, `cleared-at-canary`.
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

// Canary: skip the other wheel's check in `command`: the lone holder publishes.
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

// Canary: drop the halt check in `command`: the motion is published.
/// Give `s` wheel 1 through a capability whose mask lets the methods `ops` through, and no other one for it.
fn masked_partner(s: &Scene, ops: &[u16]) {
    let mask = ops.iter().fold(0u64, |m, op| m | 1 << op);
    let kept = caveated(s, key::MOTOR, 1, CapPerms::RW, &[(azos_caps::cap::caveat::OP_MASK, mask)]);
    azos_caps::cap_store::with_table(s.tid, |t| {
        let all: Vec<_> = t.handles_where(azos_caps::cap::ty::ENDPOINT, |_, badge, _| badge == 1).collect();
        for h in all.into_iter().filter(|h| h.to_word() != kept) {
            t.delete_raw(h);
        }
    });
}

/// The other wheel's capability is asked for the method that uses it, as a call through it would be.
#[test]
fn masked_partner_cannot_move() {
    use azos_devif::motor::MotorIdl;
    let _g = serial();
    let s = scene();
    let mut left = holding(&s, 0, CapPerms::RW);
    let _ = azos_robot::shim_take_motor_cmds();
    masked_partner(&s, &[MotorIdl::OP_SPEED]);
    assert_eq!(left.command(20, 20).code, outcome::DENIED);
    assert_eq!(left.pid_target(10, 10).code, outcome::DENIED);
    assert_eq!(azos_robot::shim_take_motor_cmds(), vec![]);
    assert_eq!(left.command(0, 0), Out::ok(()), "a stop asks for possession alone");
    masked_partner(&s, &[MotorIdl::OP_COMMAND]);
    assert_eq!(left.command(101, 0).code, outcome::BAD_ARGUMENT, "the mask names this method: past the authority check");
    assert_eq!(left.pid_target(10, 10).code, outcome::DENIED, "and not this one");
}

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

// Canary: drop `motor_cmd_zero` from `exit_stop`: no stop reaches the channel.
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


/// The owner of the ring loses its capabilities while its drive is on its way in the poller: an exec's or an exit's last stop runs here,
/// between the check of the capability and the write to the wheel, and finds no wheel to stop.
fn take_and_stop(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    if !e.toward_safe {
        azos_caps::cap_store::with_table(e.tid, |t| t.delete_where(|kind, _| kind == azos_abi::cap::ty::ENDPOINT));
        let _ = crate::motor_commander::exit_stop(e.tid);
    }
    op();
    true
}

/// The old server of a live update ends while its drive is on its way: its last stop runs here, and its table stays, the successor's.
fn end_and_stop(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    if !e.toward_safe {
        azos_sched::shim_set_exiting(e.tid, true);
        let _ = crate::motor_commander::exit_stop(e.tid);
    }
    op();
    true
}

/// Mutant `motor-late-drive-of-ended-kept`: the capability is still there, so the wheel stays with a task that has ended.
#[test]
fn ending_task_drive_stops() {
    if !azos_limits::MOTOR_COMMANDER_EXIT_STOP {
        return;
    }
    let _g = serial();
    crate::motor_commander::set_on_lost(note_lost);
    let s = scene();
    LOST.lock().unwrap().clear();
    let mut left = holding(&s, 0, CapPerms::RW);
    set_effect_gate(end_and_stop);
    let _ = left.speed(40);
    azos_sched::shim_set_exiting(s.tid, false);
    assert_eq!(crate::motor_commander::commander(0), 0, "no task is left to stop it");
    assert_eq!(*LOST.lock().unwrap(), vec![(s.tid, 0b1, 0b1)], "taken, and read back at duty 0");
}

fn take_and_stop_receipt(e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> Result<(), u64> {
    take_and_stop(e, op);
    Ok(())
}

/// A drive that lands after its capability was taken stops its own wheel, whatever op brought it.
///
/// Mutants `motor-late-drive-kept`, `motor-late-commit-kept`.
#[test]
fn drive_past_taken_capability_stops() {
    if !azos_limits::MOTOR_COMMANDER_EXIT_STOP {
        return;
    }
    let _g = serial();
    crate::motor_commander::set_on_lost(note_lost);
    let ops: [(&str, u32, fn(&mut MotorServer)); 5] = [
        ("speed", 0b1, |w| { let _ = w.speed(40); }),
        ("drive", 0b1, |w| { let _ = w.drive(DIR_BACKWARD, 40); }),
        ("direction", 0b1, |w| { let _ = w.direction(DIR_FORWARD); }),
        ("command", 0b11, |w| { let _ = w.command(40, 40); }),
        ("commit", 0b1, |w| {
            assert_eq!(w.hold_drive(DIR_FORWARD, 40).code, outcome::OK);
            let _ = w.spec_end(true);
        }),
    ];
    for (name, wheels, op) in ops {
        let s = scene();
        let _spec = Spec::on(&s);
        motor_host::set_spec_gates(spec_dry, spec_hold, spec_end, take_and_stop_receipt);
        let _ = azos_robot::shim_take_motor_cmds();
        // A wheel an earlier test left to its commander.
        for wheel in [0, 1] {
            let _ = crate::motor_commander::exit_stop(crate::motor_commander::commander(wheel));
        }
        LOST.lock().unwrap().clear();
        let _right = holding(&s, 1, CapPerms::RW);
        let mut left = holding(&s, 0, CapPerms::RW);
        set_effect_gate(take_and_stop);
        op(&mut left);
        assert_eq!([0, 1].map(crate::motor_commander::commander), [0, 0], "{name}: a wheel nobody may stop");
        assert_eq!(*LOST.lock().unwrap(), vec![(s.tid, wheels, wheels)], "{name}: taken, and read back at duty 0");
        if name == "command" {
            assert_eq!(azos_robot::shim_take_motor_cmds().last(), Some(&None), "the loop would write the old command back");
        }
    }
    // A capability that stays keeps its wheel.
    let s = scene();
    LOST.lock().unwrap().clear();
    let mut left = holding(&s, 0, CapPerms::RW);
    let _ = left.speed(40);
    assert_eq!((crate::motor_commander::commander(0), LOST.lock().unwrap().len()), (s.tid, 0));
    let _ = crate::motor_commander::exit_stop(s.tid);
}

static LOST: std::sync::Mutex<Vec<(u32, u32, u32)>> = std::sync::Mutex::new(Vec::new());

fn note_lost(tid: u32, taken: u32, stopped: u32) {
    LOST.lock().unwrap().push((tid, taken, stopped));
}

/// A commander that goes, by its exit or by an exec into another row, leaves its wheel at duty 0 and one report; asked again there is
/// nothing left to stop or to say.
///
/// Mutant `commander-loss-unsaid`.
#[test]
fn lost_commander_stops_and_reports() {
    let _g = serial();
    let s = scene();
    crate::motor_commander::set_on_lost(note_lost);
    LOST.lock().unwrap().clear();
    let mut w0 = who(&s, 0, CapPerms::RW);
    let _ = w0.speed(40);
    let on = azos_limits::MOTOR_COMMANDER_EXIT_STOP;
    assert_eq!(crate::motor_commander::commander(0), if on { s.tid } else { 0 });
    let first = crate::motor_commander::exit_stop(s.tid);
    assert_eq!(first, if on { (0b1, 0b1) } else { (0, 0) }, "taken, and read back at duty 0");
    assert_eq!(crate::motor_commander::exit_stop(s.tid), (0, 0));
    assert_eq!(*LOST.lock().unwrap(), if on { vec![(s.tid, 0b1, 0b1)] } else { vec![] });
}

// Canary: skip the cap in `gate_speed`: the forward drive writes 100.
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

// Canary: make `motor_recap` do nothing (the wheel keeps 100), or write the wheel's old direction at the capped duty (it would restart a wheel a stop reached between the check and the write).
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

// A commit replays each held drive through the halt rule and the gate as they are now.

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
    let permit = azos_common::order::Permit::at(azos_robot::motor_arming());
    for (i, e) in held.iter().enumerate() {
        let r = motor_host::replay(e, tid, allowed, permit);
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

// Canary: none here (the order is the list's); the commit-time checks below have theirs.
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

// Canary `spec-hold-stop-canary`: the stop is handed to the hold gate.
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

// Canary `spec-replay-halted-canary`: the commit does not ask the halt rule, so the first case writes the wheel.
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

// Canary `spec-end-any-wheel-canary`: the commit asks no capability, so the first commit drives wheel 1.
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

// Canary `spec-replay-holder-canary`: the holder is not asked about.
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

// Canary `quota-idempotent-charged-canary`: a dry drive is charged like any op.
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
        let h = azos_abi::cap::CapHandle::from_wire((base.raw().to_word()) as u64).unwrap_or(azos_abi::cap::CAP_NULL);
        let (ty, perms, resource) = t.peek_raw(h).expect("live");
        let ext = t.ext_of(h).unwrap_or(CapExt::NONE);
        t.grant_warranted(ty, perms, resource, ext, w).expect("slot").to_word()
    })
    .expect("table");
    let left = || {
        azos_caps::cap_store::read_table(s.tid, |t| {
            t.warrant_of(azos_abi::cap::CapHandle::from_wire((raw) as u64).unwrap_or(azos_abi::cap::CAP_NULL)).unwrap().caveats.as_slice()[0].arg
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


/// A grant of the hosted interface `key` for `badge` whose warrant carries
/// `caveats`: the handle (raw) in `s`'s table.
fn caveated(s: &Scene, key: u16, badge: u32, rights: CapPerms, caveats: &[(u8, u64)]) -> azos_abi::cap::HandleWord {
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
    .to_word()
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

// Canaries: `quota-idempotent-charged-canary`: the `get`s take the counts and the second `set` is refused. Charge at the first resolve (`Probe::Call` as `Probe::Use`): every call is charged twice and the second `set` is refused.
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

// Canary `quota-stop-refused-canary`: the stop is charged like a drive and refused.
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


fn motor_hdr() -> u64 {
    azos_idl::header(azos_devif::MotorIdl::ID, azos_devif::MotorIdl::LEVEL, azos_devif::MotorIdl::OP_SPEED)
}

// Canary (`device-gen-unchecked-canary`): `admit` does not compare the generation, and the old capability is still admitted.
#[test]
fn a_wheel_initialised_again_makes_its_old_capabilities_stale() {
    use azos_caps::cap::CapError;
    let _g = serial();
    let s = scene();
    let grant = |wheel: u32| azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, wheel).expect("grant").raw().to_word();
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

// Canary (`quota-motor-all-per-effect-canary`): every Motor op is treated as an effect, and the PID op is free.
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

// Canary (`device-gen-stop-refused-canary`): `admit` refuses every op, and the stop assertions go red.
#[test]
fn a_stale_wheel_capability_still_stops_the_wheel_and_does_nothing_else() {
    use azos_devif::MotorIdl as M;
    use azos_caps::cap::CapError;
    let _g = serial();
    let s = scene();
    azos_robot::motor::set_motor_gate(open_gate);
    set_effect_gate(pass_gate);
    let old = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant").raw().to_word();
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

// Canary (`device-gen-without-ext-canary`, run on a configuration without CAP_SLOT_EXT): the generation is compared anyway, and the old capability is refused.
#[test]
fn a_wheel_wired_again_without_slot_ext_keeps_its_capabilities() {
    let _g = serial();
    let s = scene();
    if azos_caps::cap::SLOT_EXT {
        return;
    }
    let old = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant").raw().to_word();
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
    let ep = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::CONFIG, 0).expect("grant").raw().to_word();
    let motor = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::MOTOR, 0).expect("grant").raw().to_word();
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

// Canary (`device-gen-partner-unchecked-canary`): the partner is accepted whatever its generation and the motion command goes through.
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

// Canary (`wheel-stop-keeps-command-canary`): the stop leaves the wheel's half of the published command, and the control loop rewrites the wheel from it.
#[test]
fn wheel_stop_zeroes_command() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    let _ = azos_robot::shim_take_motor_cmds();
    azos_robot::motor_cmd_publish(60, 40);
    assert_eq!(left.speed(0), Out::ok(()));
    let cmd = azos_robot::motor_cmd_read();
    assert_eq!((cmd.speed_l, cmd.speed_r), (0, 40), "the loop would rewrite the stopped wheel from its standing command");
}

/// What the gate saw its ops report.
static OP_LANDED: Mutex<Vec<bool>> = Mutex::new(Vec::new());

fn reporting_gate(_e: &MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    let landed = op();
    OP_LANDED.lock().unwrap_or_else(|x| x.into_inner()).push(landed);
    true
}

/// The stop lands after the halt query and before the writes.
fn stopping_gate(_id: u32, speed_pct: u32) -> u32 {
    ESTOP.store(true, SeqCst);
    speed_pct
}

// Canary (`halted-drive-landed-canary`): a drive the halt rule refused reports landed, and the gate leaves a receipt for a wheel that never moved.
#[test]
fn halted_drive_unlanded() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    OP_LANDED.lock().unwrap_or_else(|x| x.into_inner()).clear();
    set_effect_gate(reporting_gate);
    azos_robot::motor::set_motor_gate(stopping_gate);
    let r = left.speed(60);
    azos_robot::motor::set_motor_gate(test_gate);
    assert_eq!(r, Out::err(outcome::REFUSED));
    assert_eq!(*OP_LANDED.lock().unwrap(), vec![false], "a drive the stop overtook was reported landed");
}

// Canary (`stop-under-sticks-landed-canary`): a stop reports landed while the sticks write the wheel again, and the gate leaves a receipt for a stop that does not stand.
#[test]
fn stop_under_sticks_unlanded() {
    let _g = serial();
    let s = scene();
    let _right = holding(&s, 1, CapPerms::RW);
    let mut left = holding(&s, 0, CapPerms::RW);
    set_effect_gate(reporting_gate);
    OP_LANDED.lock().unwrap_or_else(|x| x.into_inner()).clear();
    assert_eq!(left.speed(0), Out::ok(()), "no sticks: the stop stands");
    assert_eq!(*OP_LANDED.lock().unwrap(), vec![true]);
    OP_LANDED.lock().unwrap_or_else(|x| x.into_inner()).clear();
    set_manual_drive(sticks_on);
    assert_eq!(left.speed(0), Out::ok(()));
    assert_eq!(left.command(0, 0), Out::ok(()));
    set_manual_drive(sticks_off);
    assert_eq!(*OP_LANDED.lock().unwrap(), vec![false, false, false], "a stop the sticks overwrite was reported landed");
    OP_LANDED.lock().unwrap_or_else(|x| x.into_inner()).clear();
    assert_eq!(left.command(0, 0), Out::ok(()));
    assert_eq!(*OP_LANDED.lock().unwrap(), vec![true, true], "no sticks: the drivetrain stop stands");
    ESTOP.store(true, SeqCst);
    set_manual_drive(sticks_on);
    OP_LANDED.lock().unwrap_or_else(|x| x.into_inner()).clear();
    let _ = left.speed(0);
    set_manual_drive(sticks_off);
    assert_eq!(*OP_LANDED.lock().unwrap(), vec![true], "a halted wheel is stopped whatever the sticks say");
}
