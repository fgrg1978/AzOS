// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/drivers/bus/src/spi_ctl.rs`: the bus rules every SPI master runs
//! under, the `cs-gpios` decoding, and the GPIO pins the chip-select tests of
//! both drivers read (`pins`).

use crate::spi_ctl::{
    byte_us, decode_cs_gpios, gate_for, owned, transfer_stepped, wire_budget_us, wire_us, Bus, BusOwner, Cs, CsEntry,
    CsGpioSpec, CsGpios, Cursor, Lines, Master, Policy, Setup, SpiError, Step, Stepper, MAX_CS,
};
use azos_drvkit::Ticks;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// A timebase of 1 MHz that moves one tick each time it is read and that
/// `wait` moves further (the wire running while the caller sleeps). The
/// tests keep a handle to read it without moving it.
#[derive(Clone)]
pub struct Clock(pub Rc<Cell<u64>>);

impl Clock {
    pub fn new() -> Clock {
        Clock(Rc::new(Cell::new(0)))
    }
    pub fn peek(&self) -> u64 {
        self.0.get()
    }
    pub fn wait(&self, us: u64) {
        self.0.set(self.0.get() + us);
    }
}

impl Ticks for Clock {
    fn now(&self) -> u64 {
        let v = self.0.get();
        self.0.set(v + 1);
        v
    }
    fn freq_hz(&self) -> u64 {
        1_000_000
    }
}

/// The GPIO pins a test's chip selects drive: one level per pin and every
/// change in order, per test thread.
pub mod pins {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static LEVEL: RefCell<HashMap<u32, bool>> = RefCell::new(HashMap::new());
        static LOG: RefCell<Vec<(u32, bool)>> = const { RefCell::new(Vec::new()) };
        static BROKEN: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    }

    /// The `CsDrive` the tests hand the drivers.
    pub fn drive(pin: u32, high: bool) -> bool {
        if BROKEN.with(|b| b.borrow().contains(&pin)) {
            return false;
        }
        LEVEL.with(|l| l.borrow_mut().insert(pin, high));
        LOG.with(|l| l.borrow_mut().push((pin, high)));
        true
    }

    /// The pin's level; a pin never driven floats high (pulled up).
    pub fn high(pin: u32) -> bool {
        LEVEL.with(|l| l.borrow().get(&pin).copied().unwrap_or(true))
    }

    pub fn take_log() -> Vec<(u32, bool)> {
        LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
    }

    pub fn break_pin(pin: u32) {
        BROKEN.with(|b| b.borrow_mut().push(pin));
    }
}

/// A master that records what the bus asked of it and drives its chip
/// select through the lines, as both drivers do.
struct Fake {
    lines: Lines,
    frame: usize,
    slowest: u32,
    /// The rate is the request rounded down to a multiple of this.
    quant: u32,
    calls: Vec<(Cs, Setup, usize, bool)>,
    fail: bool,
    /// Steps a transfer takes before it is over.
    steps: u32,
    left: u32,
    ended: Vec<(bool, bool)>,
}

impl Master for Fake {
    fn lines(&self) -> &Lines {
        &self.lines
    }
    fn rate(&self, hz: u32) -> Option<u32> {
        (hz >= self.slowest).then(|| hz - hz % self.quant)
    }
    fn ticks_for_us(&self, us: u64) -> u64 {
        us
    }
    fn begin(&mut self, cs: Cs, s: Setup, tx: &[u8]) -> Result<Cursor, SpiError> {
        self.calls.push((cs, s, tx.len(), false));
        self.lines.set(cs, true);
        self.left = self.steps;
        Ok(Cursor::new(0, 1_000))
    }
    fn step(&mut self, _c: &mut Cursor, tx: &[u8], rx: &mut [u8], _hold_ticks: u64) -> Result<bool, SpiError> {
        if self.fail {
            return Err(SpiError::Timeout);
        }
        self.left = self.left.saturating_sub(1);
        if self.left == 0 {
            rx.copy_from_slice(tx);
        }
        Ok(self.left == 0)
    }
    fn end(&mut self, cs: Cs, failed: bool, keep: bool) {
        self.ended.push((failed, keep));
        if failed || !keep {
            self.lines.set(cs, false);
        }
    }
    fn xfer(&mut self, cs: Cs, s: Setup, tx: &[u8], rx: &mut [u8], keep: bool) -> Result<(), SpiError> {
        self.calls.push((cs, s, tx.len(), keep));
        self.lines.set(cs, true);
        rx.copy_from_slice(tx);
        if self.fail || !keep {
            self.lines.set(cs, false);
        }
        if self.fail { Err(SpiError::Timeout) } else { Ok(()) }
    }
    fn native_frame(&self) -> usize {
        self.frame
    }
}

fn fake(lines: Lines) -> Fake {
    Fake { lines, frame: 8, slowest: 1_000, quant: 1, calls: Vec::new(), fail: false, steps: 3, left: 0, ended: Vec::new() }
}

/// Native line 0, GPIO 7 at index 1, nothing at index 2.
fn bus() -> Bus<Fake> {
    let mut g = CsGpios { drive: Some(pins::drive), ..CsGpios::default() };
    g.entries[0] = Some(CsEntry::Native);
    g.entries[1] = Some(CsEntry::Gpio(7));
    g.entries[2] = Some(CsEntry::Unusable);
    let lines = Lines::build(3, &g);
    Bus::new(fake(lines))
}

#[test]
fn the_lines_follow_cs_gpios_index_by_index() {
    let b = bus();
    let l = b.m.lines();
    assert_eq!(l.get(0), Some(Cs::Native(0)));
    assert_eq!(l.get(1), Some(Cs::Gpio(7)), "a GPIO entry takes its index");
    assert_eq!(l.get(2), None, "a GPIO the kernel cannot drive is no chip select, not the native line");
    assert_eq!(l.get(3), None, "past the native lines and the list: none");
}

#[test]
fn cs_gpios_decodes_by_each_controllers_cell_count() {
    let be = |v: &[u32]| v.iter().flat_map(|c| c.to_be_bytes()).collect::<Vec<u8>>();
    // <&gpio 49 1>, <0>, <&gpio3 2 5 0>: two cells under phandle 1, three under 9.
    let v = be(&[1, 49, 1, 0, 9, 2, 5, 0]);
    let cells = |ph: u32| match ph {
        1 => Some(2),
        9 => Some(3),
        _ => None,
    };
    let (specs, n) = decode_cs_gpios(&v, cells).expect("parses");
    assert_eq!(n, 3);
    assert_eq!(specs[0], Some(CsGpioSpec { parent: 1, cells: [49, 1, 0], n: 2 }));
    assert_eq!(specs[1], None, "a 0 phandle is the native line of that index");
    assert_eq!(specs[2], Some(CsGpioSpec { parent: 9, cells: [2, 5, 0], n: 3 }));
    assert!(decode_cs_gpios(&be(&[4, 1, 0]), cells).is_none(), "an unknown controller");
    assert!(decode_cs_gpios(&be(&[1, 49]), cells).is_none(), "a short entry");
    assert!(decode_cs_gpios(&be(&[0; MAX_CS + 1]), cells).is_none(), "more entries than chip selects");
}

/// **Canary** `spi-hold-canary`: the bus lets another chip select clock while
/// one is held, and the third assertion goes red.
#[test]
fn a_held_chip_select_owns_the_bus_until_it_is_given_back() {
    let mut b = bus();
    let _ = pins::take_log();
    assert_eq!(b.apply(0, 0, 1_000_000, true), Err(SpiError::CannotHold), "a native line cannot be held");
    assert_eq!(b.apply(1, 0, 1_000_000, true), Ok(()));
    assert_eq!(b.apply(0, 0, 1_000_000, false), Err(SpiError::Held), "another chip select while one is held");
    let (mut rx1, mut rx2) = ([0u8; 3], [0u8; 2]);
    assert_eq!(b.transfer(1, &[1, 2, 3], &mut rx1), Ok(()));
    assert_eq!(b.transfer(1, &[4, 5], &mut rx2), Ok(()));
    assert!(!pins::high(7), "held between the transfers");
    assert_eq!(b.transfer(0, &[9], &mut [0]), Err(SpiError::Held));
    assert_eq!(b.apply(1, 0, 1_000_000, false), Ok(()));
    assert!(pins::high(7), "given back: released");
    assert_eq!(b.held(), None);
    assert_eq!(b.apply(0, 0, 1_000_000, false), Ok(()), "the bus is free again");
    assert!(b.m.calls.iter().all(|c| c.3), "both transfers kept the line");
}

#[test]
fn a_failed_transfer_ends_the_hold() {
    let mut b = bus();
    b.apply(1, 0, 1_000_000, true).unwrap();
    b.m.fail = true;
    assert_eq!(b.transfer(1, &[1], &mut [0]), Err(SpiError::Timeout));
    assert_eq!(b.held(), None, "a torn transaction does not keep the bus");
    assert!(pins::high(7));
}

#[test]
fn a_setup_is_refused_whole() {
    let mut b = bus();
    assert_eq!(b.apply(5, 0, 1_000_000, false), Err(SpiError::NoChipSelect));
    assert_eq!(b.apply(0, 4, 1_000_000, false), Err(SpiError::Mode));
    assert_eq!(b.apply(0, 0, 999, false), Err(SpiError::Clock), "below the slowest the divider makes");
    assert_eq!(b.programmed(), None, "nothing kept from a refusal");
    b.apply(0, 3, 2_000_000, false).unwrap();
    assert_eq!(b.programmed(), Some((0, Setup { mode: 3, hz: 2_000_000 })));
    assert_eq!(b.transfer(0, &[1, 2], &mut [0]), Err(SpiError::Length));
    assert_eq!(b.transfer(0, &[], &mut []), Err(SpiError::Length));
}

/// **Canary** `spi-native-frame-canary`: a native chip select is handed more
/// than one FIFO, and the first assertion goes red.
#[test]
fn a_native_chip_select_frames_one_fifo() {
    let mut b = bus();
    b.apply(0, 0, 1_000_000, false).unwrap();
    assert_eq!(b.transfer(0, &[0; 9], &mut [0; 9]), Err(SpiError::TooLong));
    assert_eq!(b.transfer(0, &[0; 8], &mut [0; 8]), Ok(()));
    b.apply(1, 0, 1_000_000, false).unwrap();
    assert_eq!(b.transfer(1, &[0; 64], &mut [0; 64]), Ok(()), "a GPIO frames any length");
}

#[test]
fn the_wait_bound_follows_the_wire_time() {
    assert_eq!(wire_budget_us(1, 8_000_000), 2 + 50);
    assert_eq!(wire_budget_us(64, 1_000_000), 2 * 512 + 50);
    assert_eq!(wire_budget_us(3, 1_000), 2 * 24_000 + 50);
}

/// What a stepped transfer cost the lock.
pub struct Held {
    pub result: Result<(), SpiError>,
    pub rx: Vec<u8>,
    /// Times the lock was taken: the open, then each step.
    pub locks: u32,
    /// The longest one hold, in timebase ticks.
    pub longest: u64,
}

/// `tx` on `cs` as the kernel runs it: the bus behind a lock (the `RefCell`)
/// taken per step, the caller waiting `pause_us` of wire (the hint when
/// `None`) between steps with the lock free.
pub fn run_stepped<M: Master>(bus: &RefCell<Bus<M>>, clock: &Clock, cs: u8, tx: &[u8], pause_us: Option<u64>) -> Held {
    let (locks, longest) = (Cell::new(0u32), Cell::new(0u64));
    let mut with = |f: &mut dyn FnMut(&mut dyn Stepper)| {
        let t0 = clock.peek();
        f(&mut *bus.borrow_mut());
        locks.set(locks.get() + 1);
        longest.set(longest.get().max(clock.peek() - t0));
    };
    let mut pause = |hint: u64| {
        assert!(bus.try_borrow_mut().is_ok(), "the lock is free while the caller waits");
        clock.wait(pause_us.unwrap_or(hint));
    };
    let mut rx = vec![0u8; tx.len()];
    let result = transfer_stepped(&mut with, &mut pause, cs, tx, &mut rx);
    Held { result, rx, locks: locks.get(), longest: longest.get() }
}

#[test]
fn no_floor_slow_setup_ok() {
    let mut b = bus();
    assert_eq!(b.apply(1, 0, 1_000, false), Ok(()));
    assert_eq!(b.programmed(), Some((1, Setup { mode: 0, hz: 1_000 })), "the slowest clock, not raised");
}

/// **Canary** `spi-floor-canary`: a setup below the floor is programmed.
#[test]
fn below_the_floor_is_refused() {
    let mut b = Bus::with_policy(fake(bus().m.lines), Policy::new(10_000, 0));
    assert_eq!(b.apply(1, 0, 9_999, false), Err(SpiError::BelowFloor));
    assert_eq!(b.apply(1, 0, 1_000, true), Err(SpiError::BelowFloor), "nor held");
    assert_eq!(b.programmed(), None, "nothing kept from a refusal, nothing raised to the floor");
    assert_eq!(b.transfer(1, &[1], &mut [0]), Err(SpiError::NoChipSelect));
    assert_eq!(b.apply(1, 0, 10_000, false), Ok(()), "the floor itself is allowed");
    assert_eq!(b.programmed(), Some((1, Setup { mode: 0, hz: 10_000 })));
}

/// **Canary** `spi-floor-achieved-canary`: the request is judged, not the
/// rate the controller makes of it.
#[test]
fn floor_judges_the_achieved_rate() {
    let mut f = fake(bus().m.lines);
    f.quant = 3_000;
    let mut b = Bus::with_policy(f, Policy::new(10_000, 0));
    assert_eq!(b.apply(1, 0, 10_500, false), Err(SpiError::BelowFloor), "asked above the floor, 9000 Hz made");
    assert_eq!(b.apply(1, 0, 12_000, false), Ok(()));
}

/// **Canary** `spi-session-canary`: another call is let in while a transfer
/// is in flight.
#[test]
fn a_session_owns_the_bus() {
    let mut b = Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10));
    b.apply(1, 0, 1_000_000, false).unwrap();
    b.apply(0, 0, 1_000_000, false).unwrap();
    b.apply(1, 0, 1_000_000, false).unwrap();
    let (tx, mut rx) = ([1u8, 2, 3], [0u8; 3]);
    let _ = pins::take_log();
    let id = b.open(1, &tx, &mut rx).unwrap();
    assert!(!pins::high(7), "asserted from the open");
    assert_eq!(b.apply(0, 0, 1_000_000, false), Err(SpiError::Busy));
    assert_eq!(b.transfer(1, &tx, &mut rx), Err(SpiError::Busy), "even the same chip select");
    assert_eq!(b.open(0, &tx, &mut rx), Err(SpiError::Busy));
    assert_eq!(b.step(id + 1, &tx, &mut rx), Err(SpiError::Busy), "a session is its holder's");
    assert!(matches!(b.step(id, &tx, &mut rx), Ok(Step::Pending { .. })));
    assert!(!pins::high(7), "asserted between the steps");
    assert!(matches!(b.step(id, &tx, &mut rx), Ok(Step::Pending { .. })));
    assert_eq!(b.step(id, &tx, &mut rx), Ok(Step::Done));
    assert!(pins::high(7), "released at the end");
    assert_eq!(rx, tx);
    assert_eq!(b.apply(0, 0, 1_000_000, false), Ok(()), "free again");
}

#[test]
fn failed_step_ends_the_session() {
    let mut b = Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10));
    b.apply(1, 0, 1_000_000, true).unwrap();
    let (tx, mut rx) = ([1u8], [0u8]);
    let id = b.open(1, &tx, &mut rx).unwrap();
    b.m.fail = true;
    assert_eq!(b.step(id, &tx, &mut rx), Err(SpiError::Timeout));
    assert!(pins::high(7), "released although it was held");
    assert_eq!(b.held(), None);
    assert_eq!(b.apply(1, 0, 1_000_000, false), Ok(()), "the bus is free");
}

/// **Canary** `spi-step-single-hold-canary`: every step runs under one hold
/// of the lock.
#[test]
fn steps_release_the_lock_between() {
    let clock = Clock::new();
    let bus = RefCell::new(Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10)));
    bus.borrow_mut().apply(1, 0, 1_000_000, false).unwrap();
    let h = run_stepped(&bus, &clock, 1, &[7, 8, 9], Some(5));
    assert_eq!(h.result, Ok(()));
    assert_eq!(h.rx, [7, 8, 9]);
    assert_eq!(h.locks, 4, "the open and three steps, each under its own hold");
    assert_eq!(clock.peek(), 10, "two waits of 5 us, with the lock free");
}

#[test]
fn byte_time_is_the_hint() {
    assert_eq!(byte_us(1_000_000), 8);
    assert_eq!(byte_us(1_000), 8_000);
    assert_eq!(byte_us(3_000_000), 3, "rounded up");
}

/// **Canary** `spi-floor-fallback-canary`: a refusal for the floor is dealt
/// with as one a controller can give (the clock it has is kept).
#[test]
fn floor_refusal_is_final() {
    use azos_devif::outcome;
    assert!(crate::spi::clock_refusal_is_final(outcome::BAD_ARGUMENT));
    assert!(!crate::spi::clock_refusal_is_final(outcome::UNSUPPORTED), "a controller that cannot keeps its clock");
    assert!(!crate::spi::clock_refusal_is_final(outcome::OK));
}

/// **Canary** `spi-floor-policy-canary`: the build's policy ignores the
/// option.
#[test]
fn policy_follows_the_option() {
    if cfg!(feature = "spi-clock-floor") {
        let p = Policy::CONFIGURED;
        let wait = if cfg!(feature = "spi-bus-wait") { azos_limits::SPI_BUS_WAIT_US as u64 } else { 0 };
        assert_eq!(p, Policy::new(azos_limits::SPI_MIN_SCLK_HZ as u32, azos_limits::SPI_MAX_HOLD_US as u64).with_wait(wait));
        assert!(p.floor_hz > 0 && p.hold_us > 0);
    } else {
        assert_eq!(Policy::CONFIGURED, Policy::OFF, "no floor, a transfer is one hold of the lock");
    }
}

// ── Waiting for a bus (Kconfig SPI_BUS_WAIT) ─────────────────────────────────
//
// The ownership a waiter sleeps on is `azos_sync::pi_owner::PiOwner` (its tests
// run against the real wait graph in sync-tests); here the bus rules around it:
// who is let wait, for how long, what each answer is, and that the bus's own
// session check no longer fires for a caller that waited.

/// A model of the ownership over a real bus: the session in flight (the
/// `foreign` id, opened by another task) ends `busy_for_us` after a waiter
/// starts waiting, as that task's own steps would run it.
struct ModelOwner<'a> {
    bus: &'a RefCell<Bus<Fake>>,
    clock: &'a Clock,
    taken: Cell<bool>,
    foreign: Cell<Option<(u32, [u8; 3])>>,
    busy_for_us: u64,
    may_sleep: bool,
    bounds: RefCell<Vec<u64>>,
    disowned: Cell<u32>,
}

impl BusOwner for ModelOwner<'_> {
    fn own(&self, bound_us: u64) -> Result<(), SpiError> {
        self.bounds.borrow_mut().push(bound_us);
        if !self.taken.get() {
            self.taken.set(true);
            return Ok(());
        }
        if bound_us == 0 || !self.may_sleep {
            return Err(SpiError::Busy);
        }
        if self.busy_for_us > bound_us {
            self.clock.wait(bound_us);
            return Err(SpiError::WaitTimeout);
        }
        self.clock.wait(self.busy_for_us);
        if let Some((id, tx)) = self.foreign.take() {
            let mut rx = [0u8; 3];
            while matches!(self.bus.borrow_mut().step(id, &tx, &mut rx), Ok(Step::Pending { .. })) {}
        }
        Ok(())
    }
    fn disown(&self) {
        self.disowned.set(self.disowned.get() + 1);
        self.taken.set(false);
    }
}

const WAITING: Policy = Policy::new(10_000, 50).with_wait(1_000);

/// A bus with the setup of chip select 1 programmed and another task's
/// transfer in flight on it.
fn busy_bus<'a>(bus: &'a RefCell<Bus<Fake>>, clock: &'a Clock, busy_for_us: u64, may_sleep: bool) -> ModelOwner<'a> {
    bus.borrow_mut().apply(1, 0, 1_000_000, false).unwrap();
    let tx = [1u8, 2, 3];
    let id = bus.borrow_mut().open(1, &tx, &mut [0u8; 3]).unwrap();
    ModelOwner {
        bus,
        clock,
        taken: Cell::new(true),
        foreign: Cell::new(Some((id, tx))),
        busy_for_us,
        may_sleep,
        bounds: RefCell::new(Vec::new()),
        disowned: Cell::new(0),
    }
}

fn transfer_on(bus: &RefCell<Bus<Fake>>, clock: &Clock, tx: &[u8]) -> Result<Vec<u8>, SpiError> {
    let mut rx = vec![0u8; tx.len()];
    let mut with = |f: &mut dyn FnMut(&mut dyn Stepper)| f(&mut *bus.borrow_mut());
    let mut pause = |us: u64| clock.wait(us);
    transfer_stepped(&mut with, &mut pause, 1, tx, &mut rx).map(|()| rx)
}

/// **Canary** `spi-wait-release-canary`: the ownership is kept when the
/// transfer fails.
#[test]
fn a_waiter_gets_the_bus_when_the_session_ends() {
    let clock = Clock::new();
    let bus = RefCell::new(Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10)));
    let gate = busy_bus(&bus, &clock, 300, true);
    let r = owned(gate_for(&WAITING, &gate), WAITING.wait_bound_us(u64::MAX), || transfer_on(&bus, &clock, &[7, 8, 9]));
    assert_eq!(r, Ok(vec![7, 8, 9]), "the transfer ran once the session in flight ended");
    assert!(clock.peek() >= 300, "after its wire time");
    assert_eq!(*gate.bounds.borrow(), [1_000], "the caller waited at most the build's bound");
    assert_eq!(gate.disowned.get(), 1, "and gave the bus back");
    let failed = owned(gate_for(&WAITING, &gate), 1_000, || transfer_on(&bus, &clock, &[]).map(|_| ()));
    assert_eq!(failed, Err(SpiError::Length));
    assert_eq!(gate.disowned.get(), 2, "also when its transfer failed");
}

/// **Canary** `spi-wait-error-canary`: a wait that ran out is answered BUSY.
#[test]
fn a_waiter_past_its_bound_gets_the_timeout() {
    use azos_devif::outcome;
    let clock = Clock::new();
    let bus = RefCell::new(Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10)));
    let gate = busy_bus(&bus, &clock, 5_000, true);
    let r = owned(gate_for(&WAITING, &gate), WAITING.wait_bound_us(u64::MAX), || transfer_on(&bus, &clock, &[7]));
    assert_eq!(r, Err(SpiError::WaitTimeout), "typed, not Busy and not dropped");
    assert_eq!(gate.disowned.get(), 0, "a caller that never owned it gives nothing back");
    assert!(gate.foreign.get().is_some(), "the session in flight is untouched");
    assert_eq!(crate::spi::failed(crate::spi::SPI_WAIT_TIMEOUT), outcome::TIMEOUT, "the interface says so too");
    assert_eq!(crate::spi::failed(crate::spi::SPI_BUSY), outcome::BUSY);
}

#[test]
fn a_zero_bound_or_an_atomic_caller_gets_busy() {
    let clock = Clock::new();
    let bus = RefCell::new(Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10)));
    let zero = busy_bus(&bus, &clock, 300, true);
    let r = owned(gate_for(&WAITING, &zero), WAITING.wait_bound_us(0), || transfer_on(&bus, &clock, &[7]));
    assert_eq!(r, Err(SpiError::Busy), "a caller that passes no time is not made to wait");
    assert_eq!(clock.peek(), 0, "and does not");
    let bus2 = RefCell::new(Bus::with_policy(fake(crate::spi_ctl_tests::bus().m.lines), Policy::new(0, 10)));
    let atomic = busy_bus(&bus2, &clock, 300, false);
    let r = owned(gate_for(&WAITING, &atomic), WAITING.wait_bound_us(u64::MAX), || transfer_on(&bus2, &clock, &[7]));
    assert_eq!(r, Err(SpiError::Busy), "a caller that cannot sleep is answered at once");
    assert_eq!(clock.peek(), 0);
}

/// **Canary** `spi-wait-caller-bound-canary`: the caller's own bound is
/// ignored.
#[test]
fn a_caller_may_pass_a_shorter_bound_never_a_longer_one() {
    assert_eq!(WAITING.wait_bound_us(200), 200);
    assert_eq!(WAITING.wait_bound_us(u64::MAX), 1_000, "no longer than the build's");
    assert_eq!(WAITING.wait_bound_us(0), 0);
    let clock = Clock::new();
    let bus = RefCell::new(Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10)));
    let gate = busy_bus(&bus, &clock, 500, true);
    let r = owned(gate_for(&WAITING, &gate), WAITING.wait_bound_us(200), || transfer_on(&bus, &clock, &[7]));
    assert_eq!(r, Err(SpiError::WaitTimeout), "a session of 500 us outlasts a bound of 200");
}

/// **Canary** `spi-wait-gate-canary`: a policy that does not wait still goes
/// through the gate.
#[test]
fn the_option_off_answers_busy_and_never_touches_the_gate() {
    let clock = Clock::new();
    let bus = RefCell::new(Bus::with_policy(fake(bus().m.lines), Policy::new(0, 10)));
    let gate = busy_bus(&bus, &clock, 300, true);
    let off = Policy::new(10_000, 50);
    assert_eq!(off.wait_us, 0);
    assert!(gate_for(&off, &gate).is_none(), "no wait bound, no gate");
    let r = owned(gate_for(&off, &gate), off.wait_bound_us(u64::MAX), || transfer_on(&bus, &clock, &[7]));
    assert_eq!(r, Err(SpiError::Busy), "the bus itself refuses a call that finds its session");
    assert!(gate.bounds.borrow().is_empty());
    assert_eq!(clock.peek(), 0);
    assert!(gate.foreign.get().is_some());
}

/// **Canary** `spi-wait-policy-canary`: the build's policy ignores the option.
#[test]
fn the_build_waits_exactly_when_the_option_is_on() {
    let p = Policy::CONFIGURED;
    if cfg!(feature = "spi-clock-floor") && cfg!(feature = "spi-bus-wait") {
        assert_eq!(p.wait_us, azos_limits::SPI_BUS_WAIT_US as u64);
        assert!(p.wait_us >= wire_us(azos_devif::spi::MAX_BYTES + 1, p.floor_hz), "it covers the longest transfer at the floor");
        assert!(gate_for(&p, &Unused).is_some());
    } else {
        assert_eq!(p.wait_us, 0, "no bound, no wait");
        assert!(gate_for(&p, &Unused).is_none());
    }
}

struct Unused;
impl BusOwner for Unused {
    fn own(&self, _: u64) -> Result<(), SpiError> {
        Ok(())
    }
    fn disown(&self) {}
}

#[test]
fn the_longest_transfer_at_the_floor_is_what_the_default_bound_covers() {
    assert_eq!(wire_us(33, 10_000), 26_400, "33 bytes at the default floor of 10 kHz");
    assert_eq!(wire_us(33, 1_000), 264_000);
    assert_eq!(wire_us(1, 0), 8_000_000, "a zero rate counts as 1 Hz, not a division by zero");
}

#[test]
fn a_port_takes_the_builds_wait_bound_unless_it_sets_its_own() {
    use crate::spi::{SpiPort, SPI_WAIT_BUILD};
    assert_eq!(SpiPort::new(0, 1).wait_us, SPI_WAIT_BUILD);
    assert_eq!(SpiPort::from_badge(1 << 8 | 2).wait_us, SPI_WAIT_BUILD, "a badge names no bound");
    assert_eq!(SpiPort::new(0, 1).waiting(500).wait_us, 500);
    assert_eq!((SpiPort::new(0, 1).waiting(0).bus, SpiPort::new(3, 1).waiting(0).bus), (0, 3));
    let p = Policy::new(10_000, 50).with_wait(60_000);
    assert_eq!(p.wait_bound_us(u64::from(SPI_WAIT_BUILD)), 60_000, "the build's bound is the longest a port may wait");
}
