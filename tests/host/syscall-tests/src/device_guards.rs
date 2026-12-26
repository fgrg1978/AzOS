// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Which class each op demands, which resource the badge names, and that a wheel's pin is refused. The driver probe is the admission.

use super::harness::{dead_words, serial, stale_record, table_handle, UserHandle};
use azos_abi::cap::CapPerms;
use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_USER};
use azos_devif::i2c::{self, Bytes};
use azos_devif::{gpio, key, outcome, Gpio, GpioIdl, I2c, Out, Pwm};
use azos_drv_actuator::pwm::{set_pwm_probe, PwmOp};
use azos_drv_bus::i2c::{set_i2c_detect_probe, set_i2c_read_probe, set_i2c_transfer_probe, set_i2c_write_probe};
use azos_drv_gpio::gpio::{set_gpio_probe, GpioOp};
use azos_ipc::endpoint::label;
use azos_idl::{header, MsgDesc, Writer, MSG_VERSION};
use crate::devices::{GpioServer, I2cServer, PwmServer};
use crate::khost::Caller;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering::SeqCst};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

/// Cap-store pool slot for this file; no other file in this crate binds 46.
const SLOT: usize = 46;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e46_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, SeqCst)
}


/// Every driver call, in order: `(what, resource, arg)`.
static CALLS: Mutex<Vec<(&'static str, u32, u32)>> = Mutex::new(Vec::new());
/// The driver's return code for GPIO and PWM calls.
static RC: AtomicI32 = AtomicI32::new(0);
/// Sample the caller's cap-table lock at each driver call?
static OBSERVE: AtomicBool = AtomicBool::new(false);
static OBS_TID: AtomicU32 = AtomicU32::new(0);
static OBSERVED: Mutex<Vec<LockObs>> = Mutex::new(Vec::new());
/// `(kind code, reason code)` of every typed capability denial recorded.
static DENIALS: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LockObs {
    Free,
    Held,
    TidUnresolvable,
}

/// Is `tid`'s cap table lockable right now? From a second thread: the probe
/// runs on a stack that may already hold the lock, and asking on this one
/// would deadlock rather than answer.
fn observe_table_lock(tid: u32) -> LockObs {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let resolved = azos_caps::cap_store::with_table(tid, |_t| ()).is_some();
        let _ = tx.send(resolved);
    });
    match rx.recv_timeout(Duration::from_millis(750)) {
        Ok(true) => LockObs::Free,
        Ok(false) => LockObs::TidUnresolvable,
        Err(_) => LockObs::Held,
    }
}

fn note(what: &'static str, res: u32, arg: u32) {
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).push((what, res, arg));
    if OBSERVE.load(SeqCst) {
        let o = observe_table_lock(OBS_TID.load(SeqCst));
        OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).push(o);
    }
}

fn gpio_probe(op: GpioOp, pin: u32, arg: u32) -> i32 {
    note(
        match op {
            GpioOp::Read => "gpio.read",
            GpioOp::Write => "gpio.write",
            GpioOp::SetDirection => "gpio.dir",
        },
        pin,
        arg,
    );
    // `RC` is the level a read answers; a write or a direction change
    // succeeds unless `RC` is negative (a driver fault).
    let rc = RC.load(SeqCst);
    if op == GpioOp::Read || rc < 0 { rc } else { 0 }
}

fn pwm_probe(op: PwmOp, ch: u32, arg: u32) -> i32 {
    note(
        match op {
            PwmOp::Enable => "pwm.enable",
            PwmOp::Disable => "pwm.disable",
            PwmOp::SetPeriod => "pwm.period",
            PwmOp::SetDuty => "pwm.duty",
            PwmOp::SetDutyPct => "pwm.pct",
        },
        ch,
        arg,
    );
    RC.load(SeqCst)
}

fn i2c_read_probe(bus: u8, addr: u8, reg: u8, buf: &mut [u8]) -> i32 {
    note("i2c.read", i2c::badge(bus, addr), reg as u32);
    if RC.load(SeqCst) < 0 {
        return -1;
    }
    for (i, b) in buf.iter_mut().enumerate() {
        *b = reg.wrapping_add(i as u8);
    }
    buf.len() as i32
}

fn i2c_write_probe(bus: u8, addr: u8, data: &[u8]) -> i32 {
    note("i2c.write", i2c::badge(bus, addr), data.len() as u32);
    RC.load(SeqCst)
}

fn i2c_detect_probe(bus: u8, addr: u8) -> bool {
    note("i2c.detect", i2c::badge(bus, addr), 0);
    addr == 0x68
}

/// Answers every byte with the first one sent plus its place, or a NACK after half of them.
fn i2c_transfer_probe(bus: u8, addr: u8, wr: &[u8], rd: &mut [u8]) -> Out<u32> {
    note("i2c.transfer", i2c::badge(bus, addr), (wr.len() << 16 | rd.len()) as u32);
    let first = wr.first().copied().unwrap_or(0);
    let failed = RC.load(SeqCst) < 0;
    let moved = if failed { rd.len() / 2 } else { rd.len() };
    for (i, b) in rd[..moved].iter_mut().enumerate() {
        *b = first.wrapping_add(i as u8);
    }
    if failed { Out::new(outcome::FAULT, i2c::fault::NO_ACK) } else { Out::ok(rd.len() as u32) }
}

fn typed_recorder(kind_code: u8, reason_code: u32) {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).push((kind_code, reason_code));
}

fn calls() -> Vec<(&'static str, u32, u32)> {
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn denials() -> Vec<(u8, u32)> {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A caller with an empty table, the probes armed and nothing recorded, and
/// no motor bound to a channel or a pin. Dropping it disarms the probes.
struct Scene {
    tid: u32,
}

impl Drop for Scene {
    fn drop(&mut self) {
        set_gpio_probe(None);
        set_pwm_probe(None);
        set_i2c_read_probe(None);
        set_i2c_write_probe(None);
        set_i2c_detect_probe(None);
        set_i2c_transfer_probe(None);
        azos_caps::cap::degraded_set(false);
        azos_robot::motor::shim_clear_motor_channels();
        azos_robot::motor::shim_clear_motor_pins();
        azos_drv_gpio::gpio::shim_clear_keys();
        azos_config::CFG_ESTOP_GPIO_PIN.store(azos_config::ESTOP_GPIO_PIN_FAIL_CLOSED, SeqCst);
        OBSERVE.store(false, SeqCst);
        ipc_task_pool::shim_kill(self.tid);
    }
}

fn scene(rc: i32) -> Scene {
    scene_as(fresh_tid(), rc)
}

fn scene_as(tid: u32, rc: i32) -> Scene {
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    RC.store(rc, SeqCst);
    set_gpio_probe(Some(gpio_probe));
    set_pwm_probe(Some(pwm_probe));
    set_i2c_read_probe(Some(i2c_read_probe));
    set_i2c_write_probe(Some(i2c_write_probe));
    set_i2c_detect_probe(Some(i2c_detect_probe));
    set_i2c_transfer_probe(Some(i2c_transfer_probe));
    azos_robot::motor::shim_clear_motor_channels();
    azos_robot::motor::shim_clear_motor_pins();
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
    set_cap_deny_typed_recorder(typed_recorder);
    Scene { tid }
}

fn caller(s: &Scene, badge: u32, rights: CapPerms) -> Caller {
    Caller { tid: s.tid, badge, rights, ep: 0 }
}

/// Endpoint's recorder code: the refusal of a kernel-hosted op is recorded
/// under the endpoint, with the reason (`CapError::MissingPerms` = 3).
const ENDPOINT_CODE: u8 = azos_abi::cap::ty::ENDPOINT.denial_code();
const MISSING_PERMS: u32 = 3;


// Canary: ask `WRITE` of `read` (or `READ` of `write`): the matching line fails.
#[test]
fn a_gpio_endpoint_demands_the_op_class_in_both_directions() {
    let _g = serial();
    let s = scene(1);
    let mut ro = GpioServer(caller(&s, 6, CapPerms::READ));
    assert_eq!(ro.read(), Out::ok(1));
    assert_eq!(ro.write(1), Out::err(outcome::DENIED));
    assert_eq!(ro.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::DENIED));
    assert_eq!(calls(), vec![("gpio.read", 6, 0)], "only the read reached the driver");

    CALLS.lock().unwrap().clear();
    let mut wo = GpioServer(caller(&s, 6, CapPerms::WRITE));
    assert_eq!(wo.write(1), Out::ok(()));
    assert_eq!(wo.set_dir(gpio::DIR_OUTPUT), Out::ok(()));
    assert_eq!(wo.read(), Out::err(outcome::DENIED));
    assert_eq!(calls(), vec![("gpio.write", 6, 1), ("gpio.dir", 6, 1)]);
}

// Canary: drop the `level > 1` test from `GpioServer::write`: the driver sees the 2 and the 3.
#[test]
fn the_driver_gets_the_pin_from_the_badge_and_a_level_of_0_or_1() {
    let _g = serial();
    let s = scene(0);
    let mut g = GpioServer(caller(&s, 17, CapPerms::RW));
    assert_eq!(g.write(3), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(g.write(2), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(g.write(1), Out::ok(()));
    assert_eq!(g.write(0), Out::ok(()));
    assert_eq!(g.set_dir(gpio::DIR_INPUT), Out::ok(()));
    assert_eq!(calls(), vec![("gpio.write", 17, 1), ("gpio.write", 17, 0), ("gpio.dir", 17, 0)]);
}

// Canary: move the range check after the driver call: the driver sees pin 64.
#[test]
fn a_pin_out_of_range_and_a_bad_direction_never_reach_the_driver() {
    let _g = serial();
    let s = scene(0);
    let mut g = GpioServer(caller(&s, 64, CapPerms::RW));
    assert_eq!(g.read(), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(g.write(1), Out::err(outcome::BAD_ARGUMENT));
    let mut ok = GpioServer(caller(&s, 3, CapPerms::RW));
    assert_eq!(ok.set_dir(2), Out::err(outcome::BAD_ARGUMENT));
    let mut ro = GpioServer(caller(&s, 3, CapPerms::READ));
    assert_eq!(ro.set_dir(2), Out::err(outcome::DENIED), "the class is checked before the argument");
    assert_eq!(calls(), vec![]);
}

/// A driver refusal is `FAULT`, for a read as for a write.
#[test]
fn a_gpio_driver_fault_is_fault() {
    let _g = serial();
    let s = scene(-5);
    let mut g = GpioServer(caller(&s, 3, CapPerms::RW));
    assert_eq!(g.read(), Out::err(outcome::FAULT));
    assert_eq!(g.write(1), Out::err(outcome::FAULT));
    assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::FAULT));
}

// Canary: delete the `gpio_pin_is_motor_bound` checks: the writes reach the driver.
#[test]
fn a_motor_direction_pin_is_refused_to_a_holder_of_its_endpoint() {
    let _g = serial();
    let s = scene(0);
    azos_robot::motor::shim_bind_motor_pin(2);
    let mut g = GpioServer(caller(&s, 2, CapPerms::RW));
    assert_eq!(g.write(1), Out::err(outcome::REFUSED));
    assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::REFUSED));
    assert_eq!(calls(), vec![]);
    assert_eq!(g.read(), Out::ok(0));
    let mut other = GpioServer(caller(&s, 3, CapPerms::RW));
    assert_eq!(other.write(1), Out::ok(()), "a pin no motor claims is not refused");
}

// Canary: ignore containment in `Caller::allows`: the contained write reaches the driver.
#[test]
fn containment_denies_the_write_keeps_the_read_and_records_nothing() {
    let _g = serial();
    let s = scene(1);
    let mut g = GpioServer(caller(&s, 6, CapPerms::RW));
    azos_caps::cap::degraded_set(true);
    let write = g.write(1);
    let read = g.read();
    azos_caps::cap::degraded_set(false);
    assert_eq!(write, Out::err(outcome::DENIED));
    assert_eq!(read, Out::ok(1));
    assert_eq!(calls(), vec![("gpio.read", 6, 0)]);
    assert_eq!(denials(), vec![]);
}

// Canary: return from `Caller::gate` without `deny`: the list is empty.
#[test]
fn every_refused_op_reaches_the_recorder() {
    let _g = serial();
    let s = scene(0);
    let mut ro = GpioServer(caller(&s, 7, CapPerms::READ));
    assert_eq!(ro.write(1), Out::err(outcome::DENIED));
    let none = GpioServer(caller(&s, 7, CapPerms::NONE));
    assert_eq!(none.read(), Out::err(outcome::DENIED));
    assert_eq!(denials(), vec![(ENDPOINT_CODE, MISSING_PERMS), (ENDPOINT_CODE, MISSING_PERMS)]);
    assert_eq!(calls(), vec![]);
}

// Canary: route `key::GPIO` to the wrong arm: the status word is not 0.
#[test]
fn gpio_is_served_through_its_host_key_in_both_forms() {
    let _g = serial();
    let s = scene(0);
    let who = caller(&s, 9, CapPerms::RW);
    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(GpioIdl::ID, GpioIdl::LEVEL, GpioIdl::OP_WRITE));
        w.word(1);
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::GPIO, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32), (azos_idl::STATUS_OK, outcome::OK));
    let regs = crate::khost::serve_regs(key::GPIO, &who, [req.words[0], 0, 0, 0]);
    assert_eq!((regs[0], regs[1] as u32), (azos_idl::STATUS_OK, outcome::OK));
    assert_eq!(calls(), vec![("gpio.write", 9, 1), ("gpio.write", 9, 0)]);
}


/// A second controller (an expander) whose every op is recorded as `x.*`, so
/// a call that lands on controller 0's stand-in (`gpio.*`) is told apart.
struct Expander;

impl azos_drv_gpio::chips::GpioChip for Expander {
    fn pins(&self) -> u32 {
        16
    }
    fn read(&self, pin: u32) -> Result<u32, azos_drv_gpio::chips::Fault> {
        note("x.read", pin, 0);
        Ok(1)
    }
    fn write(&self, pin: u32, level: u32) -> Result<(), azos_drv_gpio::chips::Fault> {
        note("x.write", pin, level);
        Ok(())
    }
    fn set_dir(&self, pin: u32, dir: azos_drv_gpio::gpio::GpioDir) -> Result<(), azos_drv_gpio::chips::Fault> {
        note("x.dir", pin, dir as u32);
        Ok(())
    }
    fn write_lines(&self, first: u32, n: u32, levels: u32) -> Result<(), azos_drv_gpio::chips::Fault> {
        note("x.lines", first << 8 | n, levels);
        Ok(())
    }
    fn may_sleep(&self) -> bool {
        false
    }
}

static EXPANDER: Expander = Expander;


/// The expander registered for one test (controller 1: the first number after
/// the board's), withdrawn when it drops.
struct Bound;

impl Drop for Bound {
    fn drop(&mut self) {
        let _ = azos_drv_gpio::chips::unregister(super::harness::GPIO_EXPANDER_DEV, &mut || false);
    }
}

fn expander() -> Bound {
    assert_eq!(azos_drv_gpio::chips::register(super::harness::GPIO_EXPANDER_DEV, &EXPANDER), Ok(1));
    Bound
}

// Canary `gpio-badge-canary` (the badge is stamped without its controller): the expander's capability drives controller 0's pin 3 and the first list goes red.
#[test]
fn a_capability_on_controller_1_never_reaches_controller_0() {
    let _g = serial();
    let s = scene(0);
    let _x = expander();
    let (iface, badge) = azos_devif::parse_target("gpio.1.3").unwrap();
    assert_eq!(iface.key, key::GPIO);
    let mut g = GpioServer(caller(&s, badge, CapPerms::RW));
    assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::ok(()));
    assert_eq!(g.write(1), Out::ok(()));
    assert_eq!(g.read(), Out::ok(1));
    assert_eq!(calls(), vec![("x.dir", 3, 1), ("x.write", 3, 1), ("x.read", 3, 0)], "controller 0 was not touched");

    CALLS.lock().unwrap().clear();
    let (_, own) = azos_devif::parse_target("gpio.3").unwrap();
    let mut board = GpioServer(caller(&s, own, CapPerms::RW));
    assert_eq!(board.write(1), Out::ok(()));
    assert_eq!(calls(), vec![("gpio.write", 3, 1)]);
}

// Canary: look the pin up on controller 0 when the badge's controller is not registered: the first line answers `OK` and the board's stand-in is called.
#[test]
fn a_controller_not_bound_is_no_resource_and_a_pin_past_its_last_is_bad_argument() {
    let _g = serial();
    let s = scene(0);
    let mut absent = GpioServer(caller(&s, gpio::badge(2, 0), CapPerms::RW));
    assert_eq!(absent.write(1), Out::err(outcome::NO_RESOURCE));
    {
        let _x = expander();
        let mut past = GpioServer(caller(&s, gpio::badge(1, 16), CapPerms::RW));
        assert_eq!(past.write(1), Out::err(outcome::BAD_ARGUMENT));
    }
    let mut gone = GpioServer(caller(&s, gpio::badge(1, 3), CapPerms::RW));
    assert_eq!(gone.write(1), Out::err(outcome::NO_RESOURCE), "the unbound expander answers as absent");
    assert_eq!(gone.read(), Out::err(outcome::NO_RESOURCE));
    assert_eq!(calls(), vec![]);
    let _x = expander();
    assert_eq!(gone.write(1), Out::ok(()), "bound again, the same number names it");
    assert_eq!(calls(), vec![("x.write", 3, 1)]);
}

// Canary: drop the controller from `GpioPin::motor_bound`: the expander's write is `REFUSED`.
#[test]
fn a_motor_pin_number_on_another_controller_is_not_the_motors() {
    let _g = serial();
    let s = scene(0);
    let _x = expander();
    azos_robot::motor::shim_bind_motor_pin(2);
    let mut board = GpioServer(caller(&s, gpio::badge(0, 2), CapPerms::RW));
    assert_eq!(board.write(1), Out::err(outcome::REFUSED));
    let mut x = GpioServer(caller(&s, gpio::badge(1, 2), CapPerms::RW));
    assert_eq!(x.write(1), Out::ok(()));
    assert_eq!(calls(), vec![("x.write", 2, 1)]);
}


/// One held line keeps the whole range: the levels of a range change together or not at all.
#[test]
fn range_with_motor_pin_refused() {
    let _g = serial();
    let s = scene(0);
    let _x = expander();
    azos_robot::motor::shim_bind_motor_pin(2);
    let range = |t: &str| GpioServer(caller(&s, azos_devif::parse_target(t).unwrap().1, CapPerms::RW));
    let mut board = range("gpio.0-3");
    assert_eq!(board.write(0), Out::err(outcome::REFUSED));
    assert_eq!(board.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::REFUSED));
    let mut x = range("gpio.1.0-3");
    assert_eq!(x.write(0b1001), Out::ok(()));
    assert_eq!(x.write(0b1_0000), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(range("gpio.1.13-16").write(0), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(calls(), vec![("x.lines", 4, 0b1001)]);
}


fn safety_records(tid: u32) -> Vec<[u64; 3]> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::SafetyLine as u8 && r.subject == tid {
            v.push(r.n);
        }
    });
    v
}

// Canary `gpio-safety-guard-canary` (the safety lines are not kept): the set_dir reaches the driver and the first assertion goes red.
#[test]
fn the_kill_switch_line_is_refused_to_a_holder_of_its_endpoint() {
    let _g = serial();
    let s = scene(1);
    let _x = expander();
    azos_config::CFG_ESTOP_GPIO_PIN.store(4, SeqCst);
    let mut g = GpioServer(caller(&s, gpio::badge(0, 4), CapPerms::RW));
    assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::REFUSED));
    assert_eq!(g.write(0), Out::err(outcome::REFUSED));
    assert_eq!(calls(), vec![], "the driver saw an op on the kill switch's line");
    assert_eq!(g.read(), Out::ok(1), "reading the line is observation");
    let (dir, write) = (GpioIdl::OP_SET_DIR as u64, GpioIdl::OP_WRITE as u64);
    assert_eq!(safety_records(s.tid), vec![[0, 4, dir], [0, 4, write]]);

    CALLS.lock().unwrap().clear();
    azos_drv_gpio::gpio::shim_describe_key(6);
    let mut key = GpioServer(caller(&s, gpio::badge(0, 6), CapPerms::RW));
    assert_eq!(key.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::REFUSED));
    let mut x = GpioServer(caller(&s, gpio::badge(1, 4), CapPerms::RW));
    assert_eq!(x.write(1), Out::ok(()), "the expander's pin 4 is not the kill switch's");
    assert_eq!(calls(), vec![("x.write", 4, 1)]);
}

/// The configuration names another pin by now, and the kill switch still reads the one the drone armed with: that line is kept too.
///
/// Mutant `read-stop-line-driven`.
#[test]
fn line_read_now_is_kept() {
    let _g = serial();
    let s = scene(1);
    azos_drv_gpio::gpio::shim_edge_pin(Some(4));
    let mut g = GpioServer(caller(&s, gpio::badge(0, 4), CapPerms::RW));
    assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::REFUSED));
    assert_eq!(g.write(1), Out::err(outcome::REFUSED), "a program holds the button released");
    assert_eq!(calls(), vec![]);
}

// Canary: run the op inside `cap_store::read_table`'s closure in `khost::caller`: the observation reads `Held`.
#[test]
fn the_driver_is_not_called_while_the_cap_table_lock_is_held() {
    let _g = serial();
    let s = scene(0);
    let cap = azos_ipc::endpoint::kernel_endpoint_cap(s.tid, CapPerms::RW, key::GPIO, 12).expect("grant");
    let who = crate::khost::caller(s.tid, cap.raw().to_word()).expect("the capability resolves");
    assert_eq!((who.badge, who.rights), (12, CapPerms::RW));

    OBS_TID.store(s.tid, SeqCst);
    OBSERVE.store(true, SeqCst);
    let mut g = GpioServer(who);
    assert_eq!(g.read(), Out::ok(0));
    assert_eq!(g.write(1), Out::ok(()));
    assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::ok(()));
    OBSERVE.store(false, SeqCst);

    assert_eq!(calls().len(), 3, "the driver was not reached: nothing was observed");
    assert_eq!(observed(), vec![LockObs::Free; 3], "a driver call ran with the caller's cap-table lock held");
}

fn observed() -> Vec<LockObs> {
    OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}


// Canary: swap the halves in `unbadge`: the driver sees address 0.
#[test]
fn the_i2c_badge_names_the_device_and_the_register_travels_in_the_call() {
    let _g = serial();
    let s = scene(0);
    let mut d = I2cServer(caller(&s, i2c::badge(1, 0x40), CapPerms::READ));
    let r = d.read(0x75, 4);
    assert!(r.is_ok());
    let mut got = [0u8; 4];
    assert_eq!(r.value.copy_to(&mut got), 4);
    assert_eq!(got, [0x75, 0x76, 0x77, 0x78], "the bytes the driver filled arrive in order");
    assert_eq!(calls(), vec![("i2c.read", i2c::badge(1, 0x40), 0x75)]);
}

// Canary: allow `len == 0`: the zero-length read reaches the bus. Check `reg` as `u8` after the cast: register 0x175 reads register 0x75.
#[test]
fn i2c_classes_and_argument_bounds() {
    let _g = serial();
    let s = scene(0);
    let mut ro = I2cServer(caller(&s, i2c::badge(0, 0x68), CapPerms::READ));
    assert_eq!(ro.write(Bytes::from_slice(&[0x6B, 0])), Out::err(outcome::DENIED));
    assert_eq!(ro.detect(), Out::ok(1));
    assert_eq!(ro.read(0x100, 1).code, outcome::BAD_ARGUMENT);
    assert_eq!(ro.read(0, 0).code, outcome::BAD_ARGUMENT);
    assert_eq!(ro.read(0, i2c::MAX_BYTES as u32 + 1).code, outcome::BAD_ARGUMENT);
    assert!(ro.read(0, i2c::MAX_BYTES as u32).is_ok());
    assert_eq!(calls(), vec![("i2c.detect", i2c::badge(0, 0x68), 0), ("i2c.read", i2c::badge(0, 0x68), 0)]);

    CALLS.lock().unwrap().clear();
    let mut wo = I2cServer(caller(&s, i2c::badge(0, 0x68), CapPerms::WRITE));
    assert_eq!(wo.read(0, 1).code, outcome::DENIED);
    assert_eq!(wo.detect().code, outcome::DENIED);
    assert_eq!(wo.write(Bytes::default()).code, outcome::BAD_ARGUMENT, "an empty write is not a transfer");
    assert!(wo.write(Bytes::from_slice(&[0x6B, 0, 1])).is_ok());
    assert_eq!(calls(), vec![("i2c.write", i2c::badge(0, 0x68), 3)]);
}

/// The driver of a device reads its row through the device it holds, and only that device's.
/// **Mutant** `i2c-row-of-any`: the first row answers for every device.
#[test]
fn i2c_row_of_held_device() {
    let _g = serial();
    super::subtree_policy::topology();
    let s = scene(0);
    let row = |badge, rights| I2cServer(caller(&s, badge, rights)).row();
    let power = i2c::Row { chip: i2c::chip::INA219, shunt_uohm: 10_000, max_current_ma: 32_000 };
    assert_eq!(row(i2c::badge(1, 0x40), CapPerms::READ), Out::ok(power));
    assert_eq!(row(i2c::badge(0, 0x40), CapPerms::READ).code, outcome::NO_RESOURCE);
    assert_eq!(row(i2c::badge(1, 0x40), CapPerms::WRITE).code, outcome::DENIED);
    assert!(calls().is_empty(), "the bus is not touched");
}

/// A bus fault is `FAULT`; a short answer from the driver is a short answer
/// (the count says how much is meaningful), never padded with garbage.
#[test]
fn an_i2c_bus_fault_is_fault() {
    let _g = serial();
    let s = scene(-1);
    let mut d = I2cServer(caller(&s, i2c::badge(0, 0x68), CapPerms::RW));
    assert_eq!(d.read(0, 2).code, outcome::FAULT);
    assert_eq!(d.write(Bytes::from_slice(&[1])).code, outcome::FAULT);
}

/// A one-page read-write memory object of the scene's task, in a Domain of its own.
struct Page {
    tid: u32,
    dom: azos_sched::domain::Key,
    cap: azos_abi::cap::HandleWord,
}

impl Page {
    fn new(s: &Scene) -> Page {
        use azos_ipc::memobj::{memobj_create_cap, MemPerms, MemSpec};
        let dom = azos_sched::domain::create().expect("a free Domain slot");
        azos_sched::shim_bind_domain(s.tid, dom);
        let cap = memobj_create_cap(s.tid, 1, &MemSpec::anon(MemPerms::ReadWrite)).expect("a buffer").raw().user_word(s.tid) as usize;
        Page { tid: s.tid, dom, cap }
    }

    fn wire(&self) -> azos_devif::Cap<i2c::TransferBuf> {
        azos_devif::Cap::from_raw(self.cap)
    }

    /// Copy `new` over its start, and read `len` bytes back.
    fn swap(&self, new: &[u8], len: usize) -> Vec<u8> {
        let named = azos_caps::cap_store::read_table(self.tid, |t| t.peek_raw(table_handle(self.tid, self.cap as u64)));
        let region = named.flatten().unwrap().2;
        let mut out = vec![0; len];
        let done = azos_ipc::memobj::memobj_with_span_ref(region, len.max(new.len()), |map| {
            // SAFETY: `map` is that many bytes of the object, held under the table's lock.
            unsafe {
                core::ptr::copy_nonoverlapping(new.as_ptr(), map.base() as *mut u8, new.len());
                core::ptr::copy_nonoverlapping(map.base() as *const u8, out.as_mut_ptr(), len);
            }
        });
        assert_eq!(done.unwrap(), Some(()));
        out
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        azos_ipc::memobj::memobj_release_all(self.tid);
        azos_sched::shim_unbind_domains();
        azos_sched::domain::leave(self.dom);
    }
}

const LONGEST: u32 = azos_limits::I2C_TRANSFER_BYTES as u32;

/// The bytes sent come from the buffer and the answer goes over them, in one driver call whatever the length.
#[test]
fn i2c_transfer_uses_the_buffer() {
    let _g = serial();
    let s = scene(0);
    let page = Page::new(&s);
    let mut d = I2cServer(caller(&s, i2c::badge(1, 0x51), CapPerms::RW));
    page.swap(&[0x40, 0x10], 0);
    assert_eq!(d.transfer(2, 100, page.wire()), Out::ok(100));
    assert_eq!(page.swap(&[], 100), (0..100).map(|i| 0x40 + i).collect::<Vec<u8>>());
    assert_eq!(d.transfer(3, 0, page.wire()), Out::ok(0));
    assert_eq!(calls(), vec![("i2c.transfer", i2c::badge(1, 0x51), 2 << 16 | 100), ("i2c.transfer", i2c::badge(1, 0x51), 3 << 16)]);
}

/// Every refusal comes before the bus moves, and sending is a write even when it only sets a register.
#[test]
fn i2c_transfer_refused_untouched() {
    let _g = serial();
    let s = scene(0);
    let page = Page::new(&s);
    let at = i2c::badge(0, 0x68);
    let mut ro = I2cServer(caller(&s, at, CapPerms::READ));
    assert_eq!(ro.transfer(1, 4, page.wire()).code, outcome::DENIED);
    let mut wo = I2cServer(caller(&s, at, CapPerms::WRITE));
    assert_eq!(wo.transfer(1, 4, page.wire()).code, outcome::DENIED);
    let mut d = I2cServer(caller(&s, at, CapPerms::RW));
    for (send, len) in [(0, 0), (LONGEST + 1, 0), (0, LONGEST + 1), (1, LONGEST), (u32::MAX, 2), (2, u32::MAX)] {
        assert_eq!(d.transfer(send, len, page.wire()).code, outcome::BAD_ARGUMENT, "{send} + {len}");
    }
    assert_eq!(d.transfer(0, 4, azos_devif::Cap::from_raw(0)).code, outcome::BAD_ARGUMENT, "no buffer");
    azos_caps::cap::degraded_set(true);
    let contained = d.transfer(1, 0, page.wire()).code;
    azos_caps::cap::degraded_set(false);
    assert_eq!(contained, outcome::DENIED);
    assert_eq!(calls(), vec![]);
    assert!(ro.transfer(0, 4, page.wire()).is_ok() && d.transfer(1, LONGEST - 1, page.wire()).is_ok());
}

/// A buffer handle that names nothing is recorded under the type it claims, and the bus does not move.
#[test]
fn i2c_transfer_records_dead_buffer() {
    let _g = serial();
    let s = scene(0);
    let _page = Page::new(&s);
    let mut d = I2cServer(caller(&s, i2c::badge(0, 0x68), CapPerms::RW));
    let shm = azos_abi::cap::ty::SHM;
    for dead in dead_words(s.tid, shm) {
        DENIALS.lock().unwrap().clear();
        assert_eq!(d.transfer(1, 4, azos_devif::Cap::from_raw(dead)).code, outcome::BAD_ARGUMENT);
        assert_eq!(denials(), vec![stale_record(shm)], "{dead:#x}");
    }
    assert_eq!(calls(), vec![]);
}

/// A bus that fails half way says how, and the caller's buffer keeps what it had.
#[test]
fn i2c_transfer_fault_keeps_buffer() {
    let _g = serial();
    let s = scene(-1);
    let page = Page::new(&s);
    page.swap(&[9; 8], 0);
    let mut d = I2cServer(caller(&s, i2c::badge(0, 0x68), CapPerms::RW));
    assert_eq!(d.transfer(1, 8, page.wire()), Out::new(outcome::FAULT, i2c::fault::NO_ACK));
    assert_eq!(page.swap(&[], 8), [9; 8]);
}

/// Containment refuses the write and leaves the read and the probe live.
#[test]
fn containment_refuses_an_i2c_write_and_leaves_reads_live() {
    let _g = serial();
    let s = scene(0);
    let mut d = I2cServer(caller(&s, i2c::badge(0, 0x68), CapPerms::RW));
    azos_caps::cap::degraded_set(true);
    let w = d.write(Bytes::from_slice(&[1, 2]));
    let r = d.read(0, 1);
    let p = d.detect();
    azos_caps::cap::degraded_set(false);
    assert_eq!(w.code, outcome::DENIED);
    assert!(r.is_ok() && p.is_ok());
    assert_eq!(calls().iter().filter(|c| c.0 == "i2c.write").count(), 0);
    assert_eq!(denials(), vec![]);
}


fn every_pwm_op(p: &mut PwmServer) -> [(&'static str, Out<()>); 5] {
    [
        ("enable", p.enable()),
        ("disable", p.disable()),
        ("set_period", p.set_period(1_000_000)),
        ("set_duty", p.set_duty(500_000)),
        ("set_duty_pct", p.set_duty_pct(40)),
    ]
}

// Canary: ask `READ` of one op: it is served to the read-only holder.
#[test]
fn every_pwm_op_needs_write() {
    let _g = serial();
    let s = scene(0);
    let mut ro = PwmServer(caller(&s, 4, CapPerms::READ));
    for (name, out) in every_pwm_op(&mut ro) {
        assert_eq!(out, Out::err(outcome::DENIED), "{name}");
    }
    assert_eq!(calls(), vec![]);
    assert_eq!(denials().len(), 5, "one record per refused op");

    let mut wo = PwmServer(caller(&s, 4, CapPerms::WRITE));
    for (name, out) in every_pwm_op(&mut wo) {
        assert_eq!(out, Out::ok(()), "{name}");
    }
    assert_eq!(
        calls(),
        vec![
            ("pwm.enable", 4, 0),
            ("pwm.disable", 4, 0),
            ("pwm.period", 4, 1_000_000),
            ("pwm.duty", 4, 500_000),
            ("pwm.pct", 4, 40),
        ]
    );
}

/// A channel the PWM domain does not have is `BAD_ARGUMENT`, before the driver.
#[test]
fn a_pwm_channel_the_board_lacks_is_a_bad_argument() {
    let _g = serial();
    let s = scene(0);
    let channels = azos_drv_actuator::pwm_domain::PWM_DOMAIN.channels;
    let mut p = PwmServer(caller(&s, channels, CapPerms::WRITE));
    assert_eq!(p.enable(), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(calls(), vec![]);
}

// Canary: delete the guard: the motor channel's ops reach the driver.
#[test]
fn a_motor_bound_pwm_channel_is_refused_to_a_holder() {
    let _g = serial();
    let s = scene(0);
    azos_robot::motor::shim_bind_motor_channel(1);
    let mut p = PwmServer(caller(&s, 1, CapPerms::WRITE));
    for (name, out) in every_pwm_op(&mut p) {
        assert_eq!(out, Out::err(outcome::REFUSED), "{name}");
    }
    assert_eq!(calls(), vec![]);
    let mut free = PwmServer(caller(&s, 2, CapPerms::WRITE));
    assert_eq!(free.set_duty_pct(10), Out::ok(()), "a channel no motor claims is served");
}

// Canary (`fan-claim-canary`): the claim is not checked, and the writes reach the driver.
#[cfg(feature = "fan")]
#[test]
fn a_claimed_fan_channel_and_pins_are_refused_to_a_holder() {
    let _g = serial();
    let s = scene(0);
    assert!(azos_drv_actuator::pwm_claim::claim(6));
    assert!(!azos_drv_actuator::pwm_claim::claim(6), "one claim per channel");
    assert!(azos_drv_gpio::claim::claim(40) && azos_drv_gpio::claim::claim(41));
    let mut p = PwmServer(caller(&s, 6, CapPerms::WRITE));
    for (name, out) in every_pwm_op(&mut p) {
        assert_eq!(out, Out::err(outcome::REFUSED), "{name}");
    }
    for pin in [40, 41] {
        let mut g = GpioServer(caller(&s, pin, CapPerms::RW));
        assert_eq!(g.write(1), Out::err(outcome::REFUSED));
        assert_eq!(g.set_dir(gpio::DIR_OUTPUT), Out::err(outcome::REFUSED));
    }
    assert_eq!(calls(), vec![]);
    assert!(GpioServer(caller(&s, 40, CapPerms::RW)).read().is_ok());
    assert_eq!(PwmServer(caller(&s, 4, CapPerms::WRITE)).set_duty_pct(10), Out::ok(()));
}

// Canary (`fan-claim-canary`): the claim is not checked. An output a payload or an ESC acts through is claimed, and a holder of its endpoint writes nothing to it: the gated path, with the latch and the stop's hold, is the only one.
#[test]
fn claimed_output_refused() {
    let _g = serial();
    let s = scene(0);
    assert!(azos_drv_actuator::pwm_claim::claim(7));
    assert!(azos_drv_gpio::claim::claim(42) && azos_drv_gpio::claim::claim(43));
    let mut p = PwmServer(caller(&s, 7, CapPerms::WRITE));
    for (name, out) in every_pwm_op(&mut p) {
        assert_eq!(out, Out::err(outcome::REFUSED), "{name}");
    }
    for pin in [42, 43] {
        let mut g = GpioServer(caller(&s, pin, CapPerms::RW));
        assert_eq!(g.write(1), Out::err(outcome::REFUSED), "pin {pin}");
        assert_eq!(g.write(0), Out::err(outcome::REFUSED), "the safe level too, pin {pin}");
        assert_eq!(g.set_dir(gpio::DIR_INPUT), Out::err(outcome::REFUSED), "pin {pin}");
    }
    assert_eq!(calls(), vec![], "no write reached a claimed output");
}

/// Containment refuses a PWM write, unrecorded.
#[test]
fn containment_refuses_pwm_writes_unrecorded() {
    let _g = serial();
    let s = scene(0);
    let mut p = PwmServer(caller(&s, 4, CapPerms::WRITE));
    azos_caps::cap::degraded_set(true);
    let out = every_pwm_op(&mut p);
    azos_caps::cap::degraded_set(false);
    for (name, o) in out {
        assert_eq!(o, Out::err(outcome::DENIED), "{name}");
    }
    assert_eq!(calls(), vec![]);
    assert_eq!(denials(), vec![]);
}

// Canary: delete the holder check in `PwmServer::run`: the writes of the non-holder reach the driver.
#[test]
fn the_buzzer_channel_is_written_only_by_its_holder() {
    let _g = serial();
    let s = scene(0);
    let ch = azos_drv_actuator::buzzer_channel::CHANNEL;
    let mut p = PwmServer(caller(&s, ch, CapPerms::WRITE));

    // The kernel host holds the channel (the state before any promotion to ring 3).
    azos_drv_actuator::buzzer_channel::set_ring3_holds_channel(false);
    for (name, out) in every_pwm_op(&mut p) {
        assert_eq!(out, Out::err(outcome::REFUSED), "{name}");
    }
    assert_eq!(calls(), vec![], "a refused write never reaches the driver");
    assert_eq!(denials(), vec![], "it is not a capability denial");

    // A demotion hands it to the ring-3 host.
    azos_drv_actuator::buzzer_channel::set_ring3_holds_channel(true);
    for (name, out) in every_pwm_op(&mut p) {
        assert_eq!(out, Out::ok(()), "{name}");
    }
    assert_eq!(calls().len(), 5);

    // A promotion takes it back: the old holder's next (stale) step is refused.
    azos_drv_actuator::buzzer_channel::set_ring3_holds_channel(false);
    let before = calls().len();
    assert_eq!(p.disable(), Out::err(outcome::REFUSED));
    assert_eq!(calls().len(), before);

    // Another channel is not the buzzer's.
    let mut other = PwmServer(caller(&s, ch - 1, CapPerms::WRITE));
    assert_eq!(other.set_duty_pct(10), Out::ok(()));
}

fn neverallow_records(tid: u32) -> Vec<[u64; 3]> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::Neverallow as u8 && r.subject == tid {
            v.push(r.n);
        }
    });
    v
}

// Canary `i2c-actuator-gate-off-canary` (the gate admits every write): the first write reaches the bus and the first assertion goes red.
// Mutants `i2c-read-byte-free`, `i2c-detect-byte-free`.
// Drop the row test in `bus_actuator::row_admitted`: the actuation row's write is refused and the second part goes red.
#[test]
fn actuator_write_needs_actuation_row() {
    let _g = serial();
    super::subtree_policy::topology();
    let topo = azos_topology::get().expect("the test topology");
    let row = |name: &[u8]| topo.tasks().iter().position(|r| r.name.as_bytes() == name).expect("a row");
    assert_eq!(row(b"JOBS.ELF"), 0, "a task is seeded from row 0 unless a test says otherwise");
    let s = scene(0);
    let device = i2c::badge(1, 0x50);
    let mut d = I2cServer(caller(&s, device, CapPerms::RW));

    assert_eq!(d.write(Bytes::from_slice(&[1, 2])), Out::err(outcome::REFUSED));
    assert_eq!(calls(), vec![], "the bus saw a write of a row that is no actuation row");
    let write = azos_devif::I2cIdl::OP_WRITE as u64;
    assert_eq!(neverallow_records(s.tid), vec![[0, (key::I2C as u64) << 32 | device as u64, write]]);

    // A register byte is the output on some parts, and a probe is judged as one.
    assert_eq!(d.read(1, 1).code, outcome::REFUSED);
    assert_eq!(d.detect().code, outcome::REFUSED);
    assert_eq!(calls(), vec![], "the bus saw a read or a probe of a row that is no actuation row");
    let refusals = neverallow_records(s.tid);
    assert_eq!(refusals.iter().map(|r| r[2]).collect::<Vec<_>>(), vec![write, azos_devif::I2cIdl::OP_READ as u64, azos_devif::I2cIdl::OP_DETECT as u64]);
    let mut looker = I2cServer(caller(&s, device, CapPerms::READ));
    assert_eq!(looker.read(1, 1).code, outcome::DENIED, "READ alone drives nothing");
    let mut other = I2cServer(caller(&s, i2c::badge(1, 0x51), CapPerms::RW));
    assert!(other.read(1, 1).is_ok() && other.detect().is_ok());
    assert!(other.write(Bytes::from_slice(&[1])).is_ok(), "a device nobody marks is open to the capability alone");

    azos_sched::seed_row::shim_bind_row(s.tid, row(b"FLIGHT.ELF"));
    assert!(d.write(Bytes::from_slice(&[1, 2])).is_ok(), "an actuation row writes it");
    assert!(d.read(1, 1).is_ok());
    assert_eq!(calls().iter().filter(|c| c.0 == "i2c.write" && c.1 == device).count(), 1);
    assert_eq!(neverallow_records(s.tid).len(), 3, "an admitted op leaves no refusal");
}

/// Sending with `transfer` writes the device as `write` does.
/// **Mutant** `i2c-transfer-row-unasked`.
#[test]
fn actuator_transfer_needs_actuation_row() {
    let _g = serial();
    super::subtree_policy::topology();
    let topo = azos_topology::get().expect("the test topology");
    let flight = topo.tasks().iter().position(|r| r.name.as_bytes() == b"FLIGHT.ELF").expect("a row");
    let s = scene(0);
    let page = Page::new(&s);
    let device = i2c::badge(1, 0x50);
    let mut d = I2cServer(caller(&s, device, CapPerms::RW));

    assert_eq!(d.transfer(2, 4, page.wire()).code, outcome::REFUSED);
    assert_eq!(calls(), vec![], "the bus saw a write of a row that is no actuation row");
    let transfer = azos_devif::I2cIdl::OP_TRANSFER as u64;
    assert_eq!(neverallow_records(s.tid), vec![[0, (key::I2C as u64) << 32 | device as u64, transfer]]);
    assert!(d.transfer(0, 4, page.wire()).is_ok(), "reading an actuator device is observation");

    azos_sched::seed_row::shim_bind_row(s.tid, flight);
    assert!(d.transfer(2, 4, page.wire()).is_ok(), "an actuation row writes it");
    assert_eq!(neverallow_records(s.tid).len(), 1, "an admitted write leaves no refusal");
}

static SAFE_CALLS: Mutex<Vec<(u16, u32)>> = Mutex::new(Vec::new());

fn drive_safe(iface: u16, badge: u32) -> bool {
    SAFE_CALLS.lock().unwrap_or_else(|e| e.into_inner()).push((iface, badge));
    badge != i2c::badge(2, 0x52)
}

static SAFE: crate::bus_stale::SafeOp = crate::bus_stale::SafeOp {
    name: "Safe",
    serves: |iface, badge| iface == key::I2C && badge != i2c::badge(1, 0x54),
    apply: drive_safe,
    is_safe: |_, _, sent| sent == [0],
};
static ASLEEP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static CLOCK: crate::bus_stale::Clock =
    crate::bus_stale::Clock { now: || 0, asleep: || ASLEEP.load(std::sync::atomic::Ordering::SeqCst), ticks_per_second: 1_000_000 };

fn safe_records(row: u32) -> Vec<(u8, u64)> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::SafeState as u8 && r.subject == row {
            v.push((r.verdict, r.n[2]));
        }
    });
    v
}

// Canary `bus-stale-never-canary` (an output is never found stale): the first `due` goes red.
// Drop the claim in `apply_at` (`APPLIED.swap`): the second pass drives the devices again and the call count goes red.
// Drop the stamp in `output_gate::bus`: the write leaves no stamp and the row is never stale.
#[test]
fn stale_row_is_driven_safe() {
    let _g = serial();
    super::subtree_policy::topology();
    let topo = azos_topology::get().expect("the test topology");
    let flight = topo.tasks().iter().position(|r| r.name.as_bytes() == b"FLIGHT.ELF").expect("a row");
    crate::bus_stale::set_clock(&CLOCK);
    crate::bus_stale::register_safe_op(&SAFE).expect("a free slot");
    SAFE_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    crate::bus_stale::forget_writes_for_test();
    let (first, second) = (i2c::badge(1, 0x50), i2c::badge(2, 0x52));
    let wrote = |now| {
        for badge in [first, second] {
            let nth = crate::bus_actuator::position(key::I2C, badge).expect("a marked device");
            crate::bus_stale::end_move(flight, nth, true);
            crate::bus_stale::note_write_at(flight, now);
        }
    };

    assert!(!crate::bus_stale::due(1_000_000), "a row that never wrote has no output to go stale");
    wrote(1_000);
    assert!(!crate::bus_stale::due(51_000), "at the bound the output still holds");
    assert!(crate::bus_stale::due(51_001), "one tick later it is stale");
    crate::bus_stale::apply_at(topo, 51_001);
    let key_i2c = key::I2C;
    assert_eq!(*SAFE_CALLS.lock().unwrap(), vec![(key_i2c, first), (key_i2c, second)], "both devices of the row");
    assert!(!crate::bus_stale::due(900_000), "once per stale output");
    crate::bus_stale::apply_at(topo, 900_000);
    assert_eq!(SAFE_CALLS.lock().unwrap().len(), 2);
    let cause = crate::bus_stale::CAUSE_STALE;
    let records = safe_records(flight as u32);
    assert_eq!(records.iter().map(|r| r.0).collect::<Vec<_>>(), vec![azos_decision::Verdict::Admit as u8, azos_decision::Verdict::Refuse as u8]);
    assert!(records.iter().all(|r| r.1 & 0xff == cause), "the cause byte says stale");

    wrote(1_000_000);
    assert!(!crate::bus_stale::due(1_000_001), "a write renews the output");
    assert!(crate::bus_stale::due(1_050_001));

    // The clock stands in a sleep, and nobody can renew the output: it does not wait for the bound.
    ASLEEP.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(crate::bus_stale::due(1_000_001), "an output is left on for the whole sleep");
    crate::bus_stale::apply_at(topo, 1_000_001);
    assert_eq!(SAFE_CALLS.lock().unwrap().len(), 4);
    assert!(!crate::bus_stale::due(1_000_001), "once per sleep");
    ASLEEP.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(!crate::bus_stale::due(1_050_001), "the wake finds nothing stale");

    crate::bus_stale::forget_writes_for_test();
    SAFE_CALLS.lock().unwrap().clear();
    let s = scene(0);
    azos_sched::seed_row::shim_bind_row(s.tid, flight);
    let mut d = I2cServer(caller(&s, first, CapPerms::RW));
    {
        let _gone = GateGone;
        crate::output_gate::set_output_gate(|_, _| false);
        assert_eq!(d.write(Bytes::from_slice(&[1])), Out::err(outcome::REFUSED));
        assert!(!crate::bus_stale::due(50_002), "a refused write renewed the output");
    }
    assert!(d.read(1, 1).is_ok());
    assert!(!crate::bus_stale::due(50_002), "a driver that only polls renewed the output");
    assert!(d.write(Bytes::from_slice(&[1])).is_ok());
    assert!(crate::bus_stale::due(50_002), "an admitted write stamps the row at the clock's tick");
    crate::bus_stale::apply_at(topo, 50_002);
    assert_eq!(*SAFE_CALLS.lock().unwrap(), vec![(key_i2c, first)], "the row never wrote its other device");
}

/// A row's silence stops the devices it moved last and no other: the one that took a device over goes on driving it.
/// **Mutants** `stale-stops-anothers`, `stale-mover-forgotten`, `stale-late-move-kept`.
#[test]
fn stale_row_stops_own_devices() {
    let _g = serial();
    crate::bus_stale::set_clock(&CLOCK);
    crate::bus_stale::register_safe_op(&SAFE).expect("a free slot");
    let row = |name: &str| format!(
        "[task.{name}]\nperiod_us = 10000\nstale_after_us = 30000\nsafe_op = \"Safe\"\ncaps = [\n\
         {{ kind = \"endpoint\", target = \"i2c.1.0x50\", perm = \"w\", class = \"actuator\" }},\n]\n");
    let text = format!("format = \"1.{}\"\n{}{}", azos_topology::parser::CAPS_FORMAT_MINOR, row("FIRST.ELF"), row("SECOND.ELF"));
    let mut topo = Box::new(azos_topology::Topology::empty());
    azos_topology::parse_caps(text.as_bytes(), &mut topo).expect("the rows parse");
    let nth = crate::bus_actuator::position_in(&topo, key::I2C, DEVICE).expect("a marked device");
    let (first, second) = (0, 1);
    let calls = || SAFE_CALLS.lock().unwrap_or_else(|e| e.into_inner()).len();
    // Each entry: the row that writes, whether it moves the device, and the tick. Then the ticks the watchdog looks at.
    let stops = |writes: &[(usize, bool, u64)], looks: &[u64]| {
        crate::bus_stale::forget_writes_for_test();
        SAFE_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        for &(row, moves, now) in writes {
            crate::bus_stale::note_write_at(row, now);
            if moves {
                crate::bus_stale::end_move(row, nth, true);
            }
        }
        looks.iter().map(|&now| {
            crate::bus_stale::apply_at(&topo, now);
            calls()
        }).collect::<Vec<_>>()
    };
    let taken_over = [(first, true, 1_000), (second, true, 20_000)];
    assert_eq!(stops(&taken_over, &[40_000, 60_000, 90_000]), [0, 1, 1], "the first is silent, then the second");
    let stopped_by_other = [(first, true, 1_000), (second, false, 2_000)];
    assert_eq!(stops(&stopped_by_other, &[31_500]), [1], "a stop takes the device from nobody");

    // The row is found silent while its bytes are on the bus.
    assert_eq!(stops(&[(second, true, 1_000), (first, false, 1_000)], &[2_000]), [0]);
    crate::bus_stale::apply_at(&topo, 31_500);
    let before = calls();
    crate::bus_stale::end_move(first, nth, true);
    crate::bus_stale::apply_at(&topo, 31_600);
    assert_eq!(calls(), before + 1, "a move that landed late is stopped as well");
    crate::bus_stale::forget_writes_for_test();
}

/// A move that fails on the bus takes the device from nobody, and one nobody drove is its own: some row's silence stops
/// it either way. **Mutants** `stale-failed-move-takes-device`, `stale-failed-move-is-nobodys`, `stale-stop-takes-device`.
#[test]
fn failed_move_keeps_mover() {
    let _g = serial();
    super::subtree_policy::topology();
    let topo = azos_topology::get().expect("the test topology");
    let row = |name: &[u8]| topo.tasks().iter().position(|r| r.name.as_bytes() == name).expect("a row");
    // Both may move the device, and only the flight row has a period.
    let (flight, other) = (row(b"FLIGHT.ELF"), row(b"autorun"));
    crate::bus_stale::set_clock(&CLOCK);
    crate::bus_stale::register_safe_op(&SAFE).expect("a free slot");
    // A task keeps the row it was first bound to, so each row has its own.
    let task = |row: usize| {
        let tid = fresh_tid();
        azos_sched::seed_row::shim_bind_row(tid, row);
        assert_eq!(azos_sched::seed_row::row_of(tid), Some(row));
        tid
    };
    let (flight, other) = (task(flight), task(other));
    let stops = |writes: &[(u32, u8, bool)]| {
        crate::bus_stale::forget_writes_for_test();
        SAFE_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        for &(tid, byte, lands) in writes {
            let who = Caller { tid, badge: DEVICE, rights: CapPerms::RW, ep: 0 };
            let out = if lands { Out::ok(()) } else { Out::err(outcome::FAULT) };
            assert_eq!(crate::output_gate::bus(&who, key::I2C, 1, true, &[byte], || out), out);
        }
        crate::bus_stale::apply_at(topo, 50_002);
        SAFE_CALLS.lock().unwrap().clone()
    };
    let stopped = vec![(key::I2C, DEVICE)];
    assert_eq!(stops(&[(flight, 1, true), (other, 1, false)]), stopped, "the row that drove it went silent");
    assert_eq!(stops(&[(flight, 1, false)]), stopped, "its bytes may have arrived in part");
    assert_eq!(stops(&[(flight, 1, true), (other, 1, true)]), vec![], "the other row drives it now");
    assert_eq!(stops(&[(other, 1, true), (flight, 0, true)]), vec![], "a stop takes the device from nobody");
    crate::bus_stale::forget_writes_for_test();
}

// ── Marked outputs ────────────────────────────────────────────────────────

/// Two tasks the label layer knows (a slot under `MAX_TASKS`): one of an actuation row, one of a row that is none.
const DRIVER: u32 = 47;
const OUTSIDER: u32 = 48;

const VALVE: u32 = gpio::badge(0, 50);
/// Rests high.
const BRAKE: u32 = gpio::badge(0, 52);
const SERVO: u32 = 3;
const DEVICE: u32 = i2c::badge(1, 0x50);

/// What the gate was asked, and the label of the data behind it.
static ASKED: Mutex<Vec<(crate::output_gate::OutputEffect, u32)>> = Mutex::new(Vec::new());

fn asked() -> Vec<(crate::output_gate::OutputEffect, u32)> {
    core::mem::take(&mut *ASKED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// The real gate's answer (`actuation-tests` `marked_output` has the real one): a move fits the envelope of its label, a stop always does.
fn envelope_gate(e: &crate::output_gate::OutputEffect, op: &mut dyn FnMut() -> bool) -> bool {
    let (label, level) = label::provenance_of(e.tid);
    ASKED.lock().unwrap_or_else(|x| x.into_inner()).push((*e, label));
    if e.pct > [100, 70, 30, 0][level as usize] {
        return false;
    }
    op();
    true
}

struct GateGone;
impl Drop for GateGone {
    fn drop(&mut self) {
        crate::output_gate::clear_output_gate_for_test();
        label::__reset_for_tests();
        azos_sched::shim_unbind_domains();
    }
}

/// Agents are held to 30 %. `tid` is in a Domain, so it has a label, and works on data labelled `label`.
fn marked_scene(tid: u32, label: u32) -> (GateGone, Scene) {
    super::subtree_policy::topology();
    let topo = azos_topology::get().expect("the test topology");
    let flight = topo.tasks().iter().position(|r| r.name.as_bytes() == b"FLIGHT.ELF").expect("a row");
    azos_sched::seed_row::shim_bind_row(DRIVER, flight);
    let s = scene_as(tid, 0);
    azos_sched::shim_bind_domain(tid, 7);
    label::__reset_for_tests();
    label::set_envelope(3, 2);
    label::enter(tid, label);
    crate::output_gate::set_output_gate(envelope_gate);
    asked();
    (GateGone, s)
}

/// **Mutants** `output-pin-unasked`, `output-dir-unasked`, `output-pwm-unasked`, `output-pwm-duty-free`, `output-enable-free`.
#[test]
fn agent_held_on_marked_output() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_AGENT);
    let refused = Out::err(outcome::REFUSED);

    let mut valve = GpioServer(caller(&s, VALVE, CapPerms::WRITE));
    assert_eq!(valve.write(1), refused);
    assert_eq!(valve.set_dir(gpio::DIR_OUTPUT), refused);
    let mut servo = PwmServer(caller(&s, SERVO, CapPerms::WRITE));
    assert_eq!(servo.set_duty_pct(31), refused);
    assert_eq!(servo.set_duty(300_001), refused, "31 % of the period, rounded up");
    assert_eq!(servo.set_period(2_000_000), refused);
    assert_eq!(calls(), vec![], "a refused move reached a driver");
    let seen = asked();
    assert_eq!(seen.iter().map(|a| a.0.pct).collect::<Vec<_>>(), vec![100, 100, 31, 31, 100]);
    assert!(seen.iter().all(|a| a.0.tid == DRIVER && a.1 & LABEL_AGENT != 0), "the gate is told whose data it is: {seen:?}");
    assert_eq!((seen[0].0.iface, seen[0].0.badge, seen[2].0.iface, seen[2].0.badge), (key::GPIO, VALVE, key::PWM, SERVO));

    assert_eq!(servo.set_duty_pct(30), Out::ok(()), "its envelope is 30 %");
    assert_eq!(servo.set_duty(300_000), Out::ok(()));
    asked();
    assert_eq!(servo.enable(), refused, "a duty may change before the channel is on: any but the rest is a full move");
    assert_eq!(asked().iter().map(|a| a.0.pct).collect::<Vec<_>>(), vec![100]);
    assert_eq!(servo.set_duty(0), Out::ok(()));
    assert_eq!(servo.enable(), Out::ok(()), "at its rest");
}

/// A channel switched on at rest while another thread sets it a duty is not standing still: the next stop is news.
/// **Mutants** `output-enable-unchecked`, `output-check-ignored`.
#[test]
fn enable_looks_at_rest_again() {
    fn raced(op: PwmOp, ch: u32, _arg: u32) -> i32 {
        if op == PwmOp::Enable { azos_drv_actuator::pwm::pwm_set_duty(ch, 800_000) } else { 0 }
    }
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let mut servo = PwmServer(caller(&s, SERVO, CapPerms::WRITE));
    let pcts = || asked().iter().map(|a| a.0.pct).collect::<Vec<_>>();
    assert_eq!((servo.set_duty(0), servo.enable(), servo.disable()), (Out::ok(()), Out::ok(()), Out::ok(())));
    assert_eq!(pcts(), vec![0], "nothing moved it");
    set_pwm_probe(Some(raced));
    assert_eq!(servo.enable(), Out::ok(()));
    assert_eq!(pcts(), vec![], "it stood at rest when it was asked");
    assert_eq!(servo.set_duty(0), Out::ok(()));
    assert_eq!(pcts(), vec![0]);
}

/// A duty that lands after the channel was judged at rest and before it is on: that enable is a full move, for whoever
/// asks it. **Mutants** `pwm-enable-in-two-steps`, `pwm-enable-moved-is-answer`.
#[test]
fn enable_judges_the_duty_it_turns_on() {
    fn duty_between(e: &crate::output_gate::OutputEffect, op: &mut dyn FnMut() -> bool) -> bool {
        if e.pct == 0 {
            assert_eq!(azos_drv_actuator::pwm::pwm_set_duty(SERVO, 800_000), 0);
        }
        envelope_gate(e, op)
    }
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = serial();
    for (label, answer, turned_on) in [(LABEL_AGENT, Out::err(outcome::REFUSED), 0), (LABEL_USER, Out::ok(()), 1)] {
        let (_gone, s) = marked_scene(DRIVER, label);
        crate::output_gate::clear_output_gate_for_test();
        crate::output_gate::set_output_gate(duty_between);
        assert_eq!(azos_drv_actuator::pwm::pwm_set_duty(SERVO, 0), 0);
        let mut servo = PwmServer(caller(&s, SERVO, CapPerms::WRITE));
        assert_eq!(servo.enable(), answer);
        assert_eq!(asked().iter().map(|a| a.0.pct).collect::<Vec<_>>(), vec![0, 100]);
        assert_eq!(calls().iter().filter(|c| c.0 == "pwm.enable").count(), turned_on, "the channel is on at a duty nobody judged");
        assert_eq!(azos_drv_actuator::pwm::pwm_set_duty(SERVO, 0), 0);
    }
}

/// **Mutants** `i2c-write-gate-unasked`, `i2c-transfer-row-unasked`, `i2c-detect-sends-stop`.
#[test]
fn agent_held_on_marked_bus() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_AGENT);
    let page = Page::new(&s);
    label::enter(DRIVER, LABEL_AGENT);
    crate::bus_stale::register_safe_op(&SAFE).expect("a free slot");
    let mut d = I2cServer(caller(&s, DEVICE, CapPerms::RW));
    assert_eq!(d.write(Bytes::from_slice(&[1, 2])), Out::err(outcome::REFUSED));
    assert_eq!(d.transfer(2, 4, page.wire()).code, outcome::REFUSED);
    assert_eq!(d.read(1, 1).code, outcome::REFUSED, "its register byte is a move");
    assert_eq!(d.detect().code, outcome::REFUSED, "a probe sends no byte, so not the row's stop");
    assert_eq!(calls(), vec![], "a refused move reached the bus");
    let full = crate::output_gate::OutputEffect { tid: DRIVER, iface: key::I2C, badge: DEVICE, pct: 100, stop_known: true };
    let seen = asked();
    assert_eq!(seen.iter().map(|a| a.0).collect::<Vec<_>>(), vec![full; 4]);
    assert!(seen.iter().all(|a| a.1 & LABEL_AGENT != 0));
    assert!(d.transfer(0, 4, page.wire()).is_ok(), "a read that sends nothing is observation");
    assert_eq!(asked(), vec![]);
}

/// Bytes the row's `safe_op` knows as its stop are one, and no others are.
/// **Mutant** `bus-stop-unknown`.
#[test]
fn agent_bus_stop_lands() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_AGENT);
    crate::bus_stale::register_safe_op(&SAFE).expect("a free slot");
    let mut d = I2cServer(caller(&s, DEVICE, CapPerms::RW));
    assert_eq!(d.write(Bytes::from_slice(&[0])), Out::ok(()));
    assert_eq!(d.write(Bytes::from_slice(&[0, 1])), Out::err(outcome::REFUSED));
    assert_eq!(asked().iter().map(|a| a.0.pct).collect::<Vec<_>>(), vec![0, 100]);
}

/// The row `autorun` has no `safe_op`: the gate is told that no stop of the device would be seen.
/// **Mutant** `output-stop-always-known`.
#[test]
fn unreadable_bus_stop_is_told() {
    const STARTER: u32 = 49;
    let _g = serial();
    let (_gone, s) = marked_scene(STARTER, LABEL_USER);
    let topo = azos_topology::get().expect("the test topology");
    let row = topo.tasks().iter().position(|r| r.name.as_bytes() == b"autorun").expect("a row");
    azos_sched::seed_row::shim_bind_row(STARTER, row);
    assert_eq!(I2cServer(caller(&s, DEVICE, CapPerms::WRITE)).write(Bytes::from_slice(&[0])), Out::ok(()));
    assert_eq!(asked().iter().map(|a| (a.0.pct, a.0.stop_known)).collect::<Vec<_>>(), vec![(100, false)]);
}

#[test]
fn person_drives_marked_outputs() {
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    assert_eq!(GpioServer(caller(&s, VALVE, CapPerms::WRITE)).write(1), Out::ok(()));
    assert_eq!(PwmServer(caller(&s, SERVO, CapPerms::WRITE)).set_duty_pct(100), Out::ok(()));
    assert_eq!(I2cServer(caller(&s, DEVICE, CapPerms::WRITE)).write(Bytes::from_slice(&[1])), Out::ok(()));
    assert_eq!(calls(), vec![("gpio.write", 50, 1), ("pwm.pct", SERVO, 100), ("i2c.write", DEVICE, 1)]);
    assert_eq!(asked().len(), 3, "each move was the gate's to record");
}

/// A stop needs the right to write and nothing else: not the row, not the envelope, not the end of containment.
/// **Mutants** `output-stop-contained`, `output-stop-gated-right`, `output-rest-always-low`, `output-row-unasked`.
#[test]
fn marked_output_stop_always_lands() {
    let _g = serial();
    let (_gone, s) = marked_scene(OUTSIDER, LABEL_AGENT);
    let rights = CapPerms::WRITE;
    let (mut valve, mut brake) = (GpioServer(caller(&s, VALVE, rights)), GpioServer(caller(&s, BRAKE, rights)));
    let mut servo = PwmServer(caller(&s, SERVO, rights));
    assert_eq!(valve.write(1), Out::err(outcome::REFUSED), "a row that is no actuation row moved it");
    assert_eq!(asked(), vec![], "refused before the gate");
    assert_eq!(neverallow_records(OUTSIDER).last(), Some(&[0, (key::GPIO as u64) << 32 | VALVE as u64, GpioIdl::OP_WRITE as u64]));

    for contained in [false, true] {
        azos_caps::cap::degraded_set(contained);
        CALLS.lock().unwrap().clear();
        assert_eq!(valve.write(0), Out::ok(()));
        assert_eq!(brake.write(1), Out::ok(()), "this one rests high");
        assert_eq!(servo.set_duty_pct(0), Out::ok(()));
        assert_eq!(servo.disable(), Out::ok(()));
        assert_eq!(calls(), vec![("gpio.write", 50, 0), ("gpio.write", 52, 1), ("pwm.pct", SERVO, 0), ("pwm.disable", SERVO, 0)]);
        assert!(asked().iter().all(|a| a.0.pct == 0));
        assert!(!brake.write(0).is_ok(), "low is the far end of a line that rests high");
    }
    let mut none = GpioServer(caller(&s, VALVE, CapPerms::READ));
    assert_eq!(none.write(0), Out::err(outcome::DENIED), "a stop too is the holder's of the right");
}

/// A task that may only stop cannot fill the recorder: a stop is on record once until something moves the output. Each
/// one still reaches the driver, one that fails included.
/// **Mutants** `output-repeat-stop-recorded`, `output-move-keeps-stop`, `output-retry-unrecorded`, `output-result-forgotten`.
#[test]
fn repeated_stop_recorded_once() {
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let mut valve = GpioServer(caller(&s, VALVE, CapPerms::WRITE));
    let pcts = || asked().iter().map(|a| a.0.pct).collect::<Vec<_>>();

    azos_caps::cap::degraded_set(true);
    for _ in 0..100 {
        assert_eq!(valve.write(0), Out::ok(()));
        assert!(!valve.write(1).is_ok(), "contained");
    }
    azos_caps::cap::degraded_set(false);
    assert_eq!(calls(), vec![("gpio.write", 50, 0); 100], "a stop was held back");
    assert_eq!(pcts(), vec![0], "a refused move in between makes no stop news");

    assert_eq!(valve.write(1), Out::ok(()));
    RC.store(-5, SeqCst);
    for _ in 0..3 {
        assert_eq!(valve.write(0), Out::err(outcome::FAULT));
    }
    assert_eq!(pcts(), vec![100, 0], "the first stop after a move is news");
    for (rc, answer) in [(0, Out::ok(())), (-5, Out::err(outcome::FAULT))] {
        RC.store(rc, SeqCst);
        for _ in 0..3 {
            assert_eq!(valve.write(0), answer);
        }
        assert_eq!(pcts(), vec![0], "another result is news once");
    }
    assert_eq!(calls().len(), 110, "a stop ran twice or not at all");
}

/// A stop the driver refuses for its argument says nothing of the device: between two that land it adds no record.
/// **Mutant** `output-refusal-is-result`.
#[test]
fn refused_stop_is_no_result() {
    use crate::output_gate::{issue, pins, Level};
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let who = caller(&s, VALVE, CapPerms::WRITE);
    for _ in 0..10 {
        for answer in [Out::ok(()), Out::err(outcome::BAD_ARGUMENT)] {
            assert_eq!(issue(&who, key::GPIO, GpioIdl::OP_WRITE, pins(VALVE, |_| Level::LOW), || answer), answer);
        }
    }
    assert_eq!(asked().len(), 1);
}

/// A stop whose record was lost is recorded when there is room again, and no answer of the gate holds one back.
/// **Mutants** `output-lost-stop-kept`, `output-stop-gate-may-hold`.
#[test]
fn lost_stop_record_is_retried() {
    fn full(e: &crate::output_gate::OutputEffect, op: &mut dyn FnMut() -> bool) -> bool {
        envelope_gate(e, op);
        false
    }
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let mut valve = GpioServer(caller(&s, VALVE, CapPerms::WRITE));
    let gates: [(crate::output_gate::OutputGate, usize); 3] = [(full, 3), (|_, _| false, 0), (envelope_gate, 1)];
    for (gate, asks) in gates {
        crate::output_gate::clear_output_gate_for_test();
        crate::output_gate::set_output_gate(gate);
        CALLS.lock().unwrap().clear();
        for _ in 0..3 {
            assert_eq!(valve.write(0), Out::ok(()));
        }
        assert_eq!(calls(), vec![("gpio.write", 50, 0); 3], "each stop ran once");
        assert_eq!(asked().len(), asks);
    }
}

/// A stop that comes while a move runs is news, and so is the next one: the output may have moved after it.
/// **Mutants** `output-move-late-only`, `output-move-early-only`.
#[test]
fn stop_inside_move_is_recorded() {
    use crate::output_gate::{issue, pins, Level};
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let who = caller(&s, VALVE, CapPerms::WRITE);
    let ask = |level, op: &mut dyn FnMut()| {
        issue(&who, key::GPIO, GpioIdl::OP_WRITE, pins(VALVE, |_| level), || {
            op();
            Out::ok(())
        })
    };
    let stop = || assert_eq!(ask(Level::LOW, &mut || {}), Out::ok(()));
    stop();
    assert_eq!(ask(Level::HIGH, &mut || stop()), Out::ok(()));
    stop();
    stop();
    assert_eq!(asked().iter().map(|a| a.0.pct).collect::<Vec<_>>(), vec![0, 100, 0, 0]);
}

/// A range that moves takes back the stop of every marked line in it, not of the farthest alone.
/// **Mutant** `output-range-one-line`.
#[test]
fn range_move_renews_every_stop() {
    use crate::output_gate::{issue, pins, Level};
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let (_, lines) = azos_devif::parse_target("gpio.49-52").expect("a range");
    let who = caller(&s, lines, CapPerms::WRITE);
    let range = |high: u32| {
        let ask = pins(lines, |n| if high >> n & 1 == 1 { Level::HIGH } else { Level::LOW });
        assert_eq!(issue(&who, key::GPIO, GpioIdl::OP_WRITE, ask, || Out::ok(())), Out::ok(()));
    };
    let (mut valve, mut brake) =
        (GpioServer(caller(&s, VALVE, CapPerms::WRITE)), GpioServer(caller(&s, BRAKE, CapPerms::WRITE)));
    range(0b1000);
    assert_eq!((valve.write(0), brake.write(1)), (Out::ok(()), Out::ok(())));
    assert_eq!(asked().len(), 1, "the range's stop is each line's");
    range(0b0010);
    assert_eq!((valve.write(0), brake.write(1)), (Out::ok(()), Out::ok(())));
    let seen: Vec<_> = asked().into_iter().map(|a| (a.0.badge, a.0.pct)).collect();
    assert_eq!(seen, vec![(VALVE, 100), (VALVE, 0), (BRAKE, 0)]);
}

/// A line nobody marks is the capability's alone, for an agent as for anybody.
/// **Mutant** `output-marks-every-pin`.
#[test]
fn unmarked_output_never_asks() {
    let _g = serial();
    let (_gone, s) = marked_scene(OUTSIDER, LABEL_AGENT);
    let mut led = GpioServer(caller(&s, gpio::badge(0, 51), CapPerms::WRITE));
    assert_eq!((led.write(1), led.set_dir(gpio::DIR_OUTPUT)), (Out::ok(()), Out::ok(())));
    assert_eq!(PwmServer(caller(&s, 2, CapPerms::WRITE)).set_duty_pct(100), Out::ok(()));
    assert_eq!(I2cServer(caller(&s, i2c::badge(1, 0x51), CapPerms::WRITE)).write(Bytes::from_slice(&[1])), Out::ok(()));
    assert_eq!(asked(), vec![]);
}

/// A range is judged on the marked line it moves the most, whichever lines go with it.
/// **Mutant** `output-range-first-mark`.
#[test]
fn range_judged_by_farthest_line() {
    let _g = serial();
    let (_gone, s) = marked_scene(DRIVER, LABEL_USER);
    let (_, lines) = azos_devif::parse_target("gpio.49-52").expect("a range");
    let mut range = GpioServer(caller(&s, lines, CapPerms::WRITE));
    // Bit 1 is the valve, bit 3 the brake, the others nobody marks.
    for (level, badge, pct) in [(0b1000, VALVE, 0), (0b1010, VALVE, 100), (0b1101, VALVE, 0), (0b0000, BRAKE, 100)] {
        let _ = range.write(level);
        let seen: Vec<_> = asked().into_iter().map(|a| (a.0.badge, a.0.pct)).collect();
        assert_eq!(seen, vec![(badge, pct)], "levels {level:#06b}");
    }
}

/// The boot names each marked bus device a row may write no registered stop serves, and no other device: a mark is the
/// device's, whichever grant carries it. **Mutants**
/// `unknown-stop-of-another-device`, `bus-mark-own-grant-only`, `unknown-stop-unnamed-row`, `unknown-stop-known-row`, `unknown-stop-readers`, `unknown-stop-unsaid`.
#[test]
fn unknown_bus_stop_is_named() {
    let _g = serial();
    crate::bus_stale::register_safe_op(&SAFE).expect("a free slot");
    let period = "period_us = 10000\nstale_after_us = 30000\nsafe_op";
    let grant = |target: &str, perm: &str, mark: &str| format!("  {{ kind = \"endpoint\", target = \"{target}\", perm = \"{perm}\"{mark} }},\n");
    let marked = ", class = \"actuator\"";
    let text = format!(
        "format = \"1.{}\"\n[task.KNOWN.ELF]\n{period} = \"Safe\"\ncaps = [\n{}{}]\n[task.TYPO.ELF]\n{period} = \"Saef\"\ncaps = [\n{}{}]\n\
         [task.NONE.ELF]\ncaps = [\n{}{}{}]\n",
        azos_topology::parser::CAPS_FORMAT_MINOR,
        grant("i2c.1.0x50", "w", marked), grant("i2c.1.0x54", "w", marked),
        grant("i2c.1.0x51", "w", marked), grant("i2c.1.0x40", "rw", ""),
        grant("spi.0.2", "rw", marked), grant("i2c.1.0x53", "r", marked), grant("i2c.1.0x50", "w", ""),
    );
    let mut topo = Box::new(azos_topology::Topology::empty());
    azos_topology::parse_caps(text.as_bytes(), &mut topo).expect("the rows parse");
    let mut named = Vec::new();
    crate::bus_stale::each_unknown_stop(&topo, |row, device| named.push(format!("{row} {device}")));
    assert_eq!(named, ["KNOWN.ELF i2c.1.0x54", "TYPO.ELF i2c.1.0x51", "NONE.ELF spi.0.2", "NONE.ELF i2c.1.0x50"]);
    let gate = include_str!("../../../../crates/core/devhost/src/output_gate.rs");
    let said = gate.split("pub fn say_bad_marks()").nth(1).expect("the boot's report");
    assert!(said.contains("bus_stale::each_unknown_stop(t, |row, device| {\n            azos_records::kerr!("));
}

/// A row that reads as a mark and is none is named at boot. A wheel's `safe_state` is not this file's.
/// **Mutant** `output-bad-mark-unsaid`.
#[test]
fn unusable_mark_is_named() {
    use crate::output_gate::bad_mark;
    for (name, rest) in [("gpio.50", "low"), ("gpio.1.9", "high"), ("pwm.3", "low"), ("motor.0", "brake"), ("nvme", "stop")] {
        assert_eq!(bad_mark(name, rest), None, "{name} {rest}");
    }
    for (name, rest) in [("i2c.1.0x50", "low"), ("spi.1.3", "low"), ("gpio.valve", "low"), ("pwm.3", "off"), ("gpio.50", "LOW")] {
        assert!(bad_mark(name, rest).is_some(), "{name} {rest} was taken for a mark");
    }
}
