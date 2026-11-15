// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the SPI master drivers share (`spi_pl022`, `spi_dw`): the chip
//! selects, the refusals, the bound of every wait, the `cs-gpios` decoding
//! and the bus rules of the `Spi` contract ([`Bus`]).
//!
//! A transfer is one assertion of its chip select: the device sees every
//! byte of it as one instruction. A controller's own chip-select output
//! ([`Cs::Native`]) follows the controller's FIFO, so a driver frames only
//! what fits the FIFO with it and refuses the rest ([`SpiError::TooLong`]); a
//! GPIO the driver drives ([`Cs::Gpio`], the node's `cs-gpios`) frames any
//! length and is the only line that can stay asserted between transfers
//! (`hold_cs`). While one chip select is held, the bus is its own: another
//! chip select is refused ([`SpiError::Held`]) until it is given back.
//!
//! # Bounded holds
//!
//! The controller is polled, and a spinlock (preemption off) guards it. A
//! transfer is therefore a sequence of bounded steps ([`Master::step`]): a
//! step moves what the FIFOs can move now, stops once `hold_us` of the
//! timebase have passed in it ([`Policy`]), and the caller takes the lock
//! again for the next ([`transfer_stepped`]). Between steps the lock is free
//! and the caller sleeps or polls with preemption on, so the time preemption
//! is off no longer depends on the SCLK. A transfer in flight owns the bus
//! (a session): every other call is refused [`SpiError::Busy`], never held
//! up, unless the build waits for the bus ([`Policy::wait_us`], below). A
//! stall (no byte moved for the wire time of one byte) times out the
//! transfer, whoever was descheduled meanwhile.
//!
//! # Waiting for a bus
//!
//! With a wait bound ([`Policy::wait_us`], Kconfig `SPI_BUS_WAIT_US`) a caller
//! that finds the bus owned sleeps until the session ends or its own bound
//! passes ([`owned`]); the session's owner runs at the waiter's priority
//! meanwhile (`azos_sync::pi_owner::PiOwner`, the wait graph's claim donation:
//! no priority inversion behind a slow transfer). Past the bound the caller is
//! answered [`SpiError::WaitTimeout`], never dropped. A caller that cannot
//! sleep (atomic context) or passes a zero bound is answered
//! [`SpiError::Busy`] as without the option, and a chip select held between
//! transfers ([`SpiError::Held`]) stays a refusal: its owner is not a session.
//! The ownership is taken before the bus is touched and given back after, so
//! the bus's own session check never fires for a caller that waited.
//!
//! With a floor ([`Policy::floor_hz`]) a setup whose rate is below it is
//! refused ([`SpiError::BelowFloor`]): the floor bounds how long one transfer
//! keeps the bus (a session) from other chip selects, not the preemption-off
//! time.
//!
//! ISA-neutral and free of MMIO: `tests/host/drivers-tests` runs it.

/// Chip selects one controller serves.
pub const MAX_CS: usize = 8;

/// Microseconds every bounded wait gets on top of twice the wire time: the
/// register reads around the bytes and a slow APB.
pub const WAIT_SLACK_US: u64 = 50;

/// One chip select of a controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cs {
    /// The controller's own output `n`.
    Native(u8),
    /// A GPIO pin, active low, driven by the driver.
    Gpio(u32),
}

/// Drive a GPIO chip select: `high` true releases it. False when the pin
/// could not be driven.
pub type CsDrive = fn(pin: u32, high: bool) -> bool;

/// Why a controller did not do what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpiError {
    /// The controller has no such chip select.
    NoChipSelect,
    /// Not a mode 0..=3.
    Mode,
    /// No divider of the input clock reaches the rate or below it.
    Clock,
    /// More bytes than a native chip select can frame (the FIFO depth).
    TooLong,
    /// A native chip select cannot stay asserted between transfers.
    CannotHold,
    /// Another chip select holds the bus.
    Held,
    /// A wait ran past its bound.
    Timeout,
    /// The controller lost data (a FIFO overflow or underflow).
    Overrun,
    /// The GPIO chip select could not be driven.
    CsFault,
    /// `tx` and `rx` differ in length, or are empty.
    Length,
    /// The rate the controller would clock is below [`Policy::floor_hz`].
    BelowFloor,
    /// A transfer in flight owns the bus, and the caller does not wait for it.
    Busy,
    /// A transfer in flight owned the bus past the caller's wait bound.
    WaitTimeout,
}

/// What bounds a transfer's hold of the bus; `0` switches a bound off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The slowest rate a setup may clock, Hz.
    pub floor_hz: u32,
    /// The longest one step holds the controller's lock, microseconds.
    pub hold_us: u64,
    /// The longest a caller waits for a bus another's session owns,
    /// microseconds; 0 answers [`SpiError::Busy`] at once.
    pub wait_us: u64,
}

impl Policy {
    /// No floor, and a transfer is one hold of the lock.
    pub const OFF: Policy = Policy { floor_hz: 0, hold_us: 0, wait_us: 0 };

    pub const fn new(floor_hz: u32, hold_us: u64) -> Policy {
        Policy { floor_hz, hold_us, wait_us: 0 }
    }

    /// The same with a wait bound for a bus another's session owns.
    pub const fn with_wait(self, wait_us: u64) -> Policy {
        Policy { wait_us, ..self }
    }

    /// What the build asks: with Kconfig `SPI_CLOCK_FLOOR` (cargo feature
    /// `spi-clock-floor`) the floor `SPI_MIN_SCLK_HZ` and the hold bound
    /// `SPI_MAX_HOLD_US`, else [`Policy::OFF`]; with `SPI_BUS_WAIT` (feature
    /// `spi-bus-wait`, which needs the steps) also the wait bound
    /// `SPI_BUS_WAIT_US`.
    pub const CONFIGURED: Policy = if cfg!(feature = "spi-clock-floor") && !cfg!(feature = "spi-floor-policy-canary") {
        let p = Policy::new(azos_limits::SPI_MIN_SCLK_HZ as u32, azos_limits::SPI_MAX_HOLD_US as u64);
        if cfg!(feature = "spi-bus-wait") && !cfg!(feature = "spi-wait-policy-canary") {
            p.with_wait(azos_limits::SPI_BUS_WAIT_US as u64)
        } else {
            p
        }
    } else {
        Policy::OFF
    };

    /// The bound of one caller's wait: the build's, or the caller's own when
    /// that is shorter (`caller_us`: how long it is willing to wait).
    pub fn wait_bound_us(&self, caller_us: u64) -> u64 {
        if cfg!(feature = "spi-wait-caller-bound-canary") { self.wait_us } else { self.wait_us.min(caller_us) }
    }
}

/// How far a transfer got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub sent: usize,
    pub got: usize,
    /// Timebase count of the last byte moved (or of the start).
    pub mark: u64,
    /// Ticks without a byte moved that fail the transfer.
    pub stall: u64,
}

impl Cursor {
    pub const fn new(now: u64, stall: u64) -> Cursor {
        Cursor { sent: 0, got: 0, mark: now, stall }
    }

    /// Canary `spi-stall-wall-clock-canary`: the stall is judged before the
    /// block is read, so a caller descheduled while the wire ran times out.
    pub fn judged_early(&self, now: u64) -> bool {
        cfg!(feature = "spi-stall-wall-clock-canary") && now.wrapping_sub(self.mark) >= self.stall
    }
}

/// The wire time of `bytes` at `hz`, microseconds, rounded up.
pub const fn wire_us(bytes: usize, hz: u32) -> u64 {
    (bytes as u64 * 8 * 1_000_000).div_ceil(if hz == 0 { 1 } else { hz as u64 })
}

/// The wait for a bus covers the longest session in flight: a register byte
/// and the longest `Spi` request at the floor (Kconfig `SPI_BUS_WAIT_US`).
const _: () = {
    let p = Policy::CONFIGURED;
    assert!(
        p.wait_us == 0 || p.wait_us >= wire_us(azos_devif::spi::MAX_BYTES + 1, p.floor_hz),
        "SPI_BUS_WAIT_US must cover one longest transfer at SPI_MIN_SCLK_HZ"
    );
};

/// The bound of a wait for `bytes` on the wire at `hz`: twice the wire time
/// plus [`WAIT_SLACK_US`].
pub fn wire_budget_us(bytes: usize, hz: u32) -> u64 {
    let bits = bytes as u64 * 8;
    (bits * 1_000_000).div_ceil(u64::from(hz.max(1))) * 2 + WAIT_SLACK_US
}

/// How a chip select is clocked: mode (`CPOL << 1 | CPHA`) and rate, Hz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub mode: u8,
    pub hz: u32,
}

impl Setup {
    pub const fn cpol(&self) -> bool {
        self.mode & 2 != 0
    }
    pub const fn cpha(&self) -> bool {
        self.mode & 1 != 0
    }
}

/// The chip selects of a controller, by index (the child node's `reg`).
#[derive(Clone, Copy, Debug)]
pub struct Lines {
    pub line: [Option<Cs>; MAX_CS],
    pub drive: Option<CsDrive>,
}

impl Lines {
    /// `native` lines of the controller's own, none driven by GPIO.
    pub fn native(native: usize) -> Lines {
        let mut line = [None; MAX_CS];
        for (i, l) in line.iter_mut().enumerate().take(native.min(MAX_CS)) {
            *l = Some(Cs::Native(i as u8));
        }
        Lines { line, drive: None }
    }

    /// The lines of a node: `native` of the controller's own, then what
    /// its `cs-gpios` says index by index ([`CsGpios`]).
    pub fn build(native: usize, g: &CsGpios) -> Lines {
        let mut l = Lines::native(native);
        for (i, e) in g.entries.iter().enumerate() {
            match e {
                Some(CsEntry::Gpio(pin)) => l.line[i] = Some(Cs::Gpio(*pin)),
                Some(CsEntry::Unusable) => l.line[i] = None,
                Some(CsEntry::Native) | None => {}
            }
        }
        l.drive = g.drive;
        l
    }

    pub fn get(&self, cs: u8) -> Option<Cs> {
        self.line.get(cs as usize).copied().flatten()
    }

    /// Release every GPIO line; false when one could not be driven.
    pub fn release_all(&self) -> bool {
        self.line.iter().flatten().all(|&c| self.set(c, false))
    }

    /// Assert (`on`) or release a line. A native line is the controller's to
    /// drive: nothing to do here.
    pub fn set(&self, cs: Cs, on: bool) -> bool {
        let on = on != cfg!(feature = "spi-cs-polarity-canary");
        match (cs, self.drive) {
            (Cs::Native(_), _) => true,
            (Cs::Gpio(pin), Some(d)) => d(pin, !on),
            (Cs::Gpio(_), None) => false,
        }
    }
}

/// One index of a node's `cs-gpios`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsEntry {
    /// No GPIO: the controller's own line of that index.
    Native,
    /// A pin of the board's GPIO controller.
    Gpio(u32),
    /// A GPIO the kernel cannot drive (another controller, a bad
    /// specifier): the chip select does not exist, rather than fall back to
    /// a native line the tree did not wire.
    Unusable,
}

/// What a node's `cs-gpios` says, resolved to pins (`None` past its end), and
/// how the pins are driven.
#[derive(Clone, Copy, Debug, Default)]
pub struct CsGpios {
    pub entries: [Option<CsEntry>; MAX_CS],
    pub drive: Option<CsDrive>,
}

/// One `cs-gpios` entry: the GPIO controller's phandle and its cells; 0 as
/// the phandle is "no GPIO for this index".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CsGpioSpec {
    pub parent: u32,
    pub cells: [u32; 3],
    pub n: usize,
}

/// The entries of a `cs-gpios` value and how many there are, each as long as
/// its controller's `#gpio-cells` (`gpio_cells`, by phandle) says; `None` in
/// the list is a 0 phandle (no GPIO for that index). `None` for a value that
/// does not parse: an unknown controller, more than three cells, a short
/// entry, more than [`MAX_CS`] entries.
pub fn decode_cs_gpios(
    v: &[u8], gpio_cells: impl Fn(u32) -> Option<usize>,
) -> Option<([Option<CsGpioSpec>; MAX_CS], usize)> {
    let cell = |i: usize| v.get(4 * i..4 * i + 4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
    let mut out = [None; MAX_CS];
    let (mut at, mut idx) = (0usize, 0usize);
    while at * 4 < v.len() {
        let ph = cell(at)?;
        if idx >= MAX_CS {
            return None;
        }
        if ph == 0 {
            at += 1;
        } else {
            let n = gpio_cells(ph)?;
            if n > 3 {
                return None;
            }
            let mut spec = CsGpioSpec { parent: ph, n, ..CsGpioSpec::default() };
            for k in 0..n {
                spec.cells[k] = cell(at + 1 + k)?;
            }
            out[idx] = Some(spec);
            at += 1 + n;
        }
        idx += 1;
    }
    Some((out, idx))
}

/// What a controller driver does for [`Bus`].
pub trait Master {
    fn lines(&self) -> &Lines;
    /// The rate the controller clocks for `hz`: the fastest it can make at
    /// or below it. `None` below its slowest.
    fn rate(&self, hz: u32) -> Option<u32>;
    /// Bytes one native chip select frames.
    fn native_frame(&self) -> usize;
    /// `us` microseconds in timebase ticks.
    fn ticks_for_us(&self, us: u64) -> u64;
    /// Program the block for `s`, assert `cs` and start `tx`. The block and
    /// the chip select are left as they were on an error.
    fn begin(&mut self, cs: Cs, s: Setup, tx: &[u8]) -> Result<Cursor, SpiError>;
    /// Move what the FIFOs can move now, on the way to `rx` filled. True when
    /// the transfer is over. With `hold_ticks` not 0 it returns false as soon
    /// as nothing moved, or when that many ticks have passed in it; with 0 it
    /// runs to the end. [`SpiError::Timeout`] after `Cursor::stall` ticks
    /// without a byte moved, judged after the block's own state is read.
    fn step(&mut self, c: &mut Cursor, tx: &[u8], rx: &mut [u8], hold_ticks: u64) -> Result<bool, SpiError>;
    /// Stop the block. The chip select stays asserted when `keep` and the
    /// transfer did not `failed`.
    fn end(&mut self, cs: Cs, failed: bool, keep: bool);
    /// One transfer on `cs` in one go: `tx` out, `rx` (as long) in.
    fn xfer(&mut self, cs: Cs, s: Setup, tx: &[u8], rx: &mut [u8], keep: bool) -> Result<(), SpiError> {
        let mut c = self.begin(cs, s, tx)?;
        let r = loop {
            match self.step(&mut c, tx, rx, 0) {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(e) => break Err(e),
            }
        };
        self.end(cs, r.is_err(), keep);
        r
    }
}

/// Who decides which caller owns a bus while it works on it: the ownership a
/// waiting caller sleeps on (`azos_sync::pi_owner::PiOwner` in the kernel).
pub trait BusOwner {
    /// Own the bus for the caller, waiting at most `bound_us` while the owner
    /// runs at the caller's priority: [`SpiError::Busy`] at once for a zero
    /// bound or a caller that cannot sleep, [`SpiError::WaitTimeout`] past
    /// the bound.
    fn own(&self, bound_us: u64) -> Result<(), SpiError>;
    /// Give the bus back and wake its waiters.
    fn disown(&self);
}

/// `gate` when the policy waits for a bus, else none: the bus then answers
/// [`SpiError::Busy`] to a caller that finds a session in flight.
pub fn gate_for<'a>(policy: &Policy, gate: &'a dyn BusOwner) -> Option<&'a dyn BusOwner> {
    if policy.wait_us > 0 || cfg!(feature = "spi-wait-gate-canary") { Some(gate) } else { None }
}

/// Run `f` (apply a setup, or a whole transfer) with the bus owned, waiting at
/// most `bound_us` for it ([`Policy::wait_bound_us`]); `f` alone without a
/// gate. The ownership is given back whatever `f` answers.
pub fn owned<R>(
    gate: Option<&dyn BusOwner>, bound_us: u64, f: impl FnOnce() -> Result<R, SpiError>,
) -> Result<R, SpiError> {
    let Some(g) = gate else { return f() };
    g.own(bound_us)?;
    let r = f();
    if r.is_ok() || !cfg!(feature = "spi-wait-release-canary") {
        g.disown();
    }
    r
}

/// A transfer in flight, in the bus that owns it.
struct Session {
    id: u32,
    line: Cs,
    s: Setup,
    cur: Cursor,
    keep: bool,
}

/// What one step of a stepped transfer left to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Done,
    /// Not over: wait about `wait_us` (a byte's wire time) with the lock
    /// released, then step again.
    Pending { wait_us: u64 },
}

/// A bus as [`transfer_stepped`] drives it, whatever its controller.
pub trait Stepper {
    /// Start `tx`/`rx` on `cs` and own the bus until the transfer ends; the
    /// session's id.
    fn open(&mut self, cs: u8, tx: &[u8], rx: &mut [u8]) -> Result<u32, SpiError>;
    /// One bounded step of session `id`; the session ends with `Done` or an
    /// error.
    fn step(&mut self, id: u32, tx: &[u8], rx: &mut [u8]) -> Result<Step, SpiError>;
}

/// The bus rules over one controller: the setup the last chip select
/// programmed, and the one chip select that holds the bus.
pub struct Bus<M: Master> {
    pub m: M,
    setups: [Option<Setup>; MAX_CS],
    last: Option<(u8, Setup)>,
    held: Option<u8>,
    policy: Policy,
    session: Option<Session>,
    next_id: u32,
}

impl<M: Master> Bus<M> {
    pub const fn new(m: M) -> Self {
        Self::with_policy(m, Policy::OFF)
    }

    pub const fn with_policy(m: M, policy: Policy) -> Self {
        Bus { m, setups: [None; MAX_CS], last: None, held: None, policy, session: None, next_id: 1 }
    }

    /// The chip select holding the bus, if one does.
    pub fn held(&self) -> Option<u8> {
        self.held
    }

    /// The setup last applied, and for which chip select.
    pub fn programmed(&self) -> Option<(u8, Setup)> {
        self.last
    }

    /// Program `cs`'s setup: its mode, rate and hold. Nothing changes on a
    /// refusal.
    pub fn apply(&mut self, cs: u8, mode: u8, hz: u32, hold: bool) -> Result<(), SpiError> {
        if self.session.is_some() && !cfg!(feature = "spi-session-canary") {
            return Err(SpiError::Busy);
        }
        let line = self.m.lines().get(cs).ok_or(SpiError::NoChipSelect)?;
        if mode > 3 {
            return Err(SpiError::Mode);
        }
        if hz < self.policy.floor_hz && !cfg!(feature = "spi-floor-canary") {
            return Err(SpiError::BelowFloor);
        }
        let rate = self.m.rate(hz).ok_or(SpiError::Clock)?;
        if rate < self.policy.floor_hz && !cfg!(feature = "spi-floor-achieved-canary") && !cfg!(feature = "spi-floor-canary") {
            return Err(SpiError::BelowFloor);
        }
        if hold && matches!(line, Cs::Native(_)) {
            return Err(SpiError::CannotHold);
        }
        match self.held {
            Some(h) if h != cs && !cfg!(feature = "spi-hold-canary") => return Err(SpiError::Held),
            Some(_) if !hold => {
                self.held = None;
                if !self.m.lines().set(line, false) {
                    return Err(SpiError::CsFault);
                }
            }
            _ => {}
        }
        if hold {
            self.held = Some(cs);
        }
        let s = Setup { mode, hz };
        self.setups[cs as usize] = Some(s);
        self.last = Some((cs, s));
        Ok(())
    }

    /// What a transfer on `cs` needs before it starts: the line, the setup it
    /// applied, whether its chip select stays asserted afterwards.
    fn ready(&self, cs: u8, tx: &[u8], rx: &[u8]) -> Result<(Cs, Setup, bool), SpiError> {
        if tx.is_empty() || tx.len() != rx.len() {
            return Err(SpiError::Length);
        }
        if self.session.is_some() && !cfg!(feature = "spi-session-canary") {
            return Err(SpiError::Busy);
        }
        let line = self.m.lines().get(cs).ok_or(SpiError::NoChipSelect)?;
        if matches!(self.held, Some(h) if h != cs) {
            return Err(SpiError::Held);
        }
        let s = self.setups[cs as usize].ok_or(SpiError::NoChipSelect)?;
        if !cfg!(feature = "spi-native-frame-canary") && matches!(line, Cs::Native(_)) && tx.len() > self.m.native_frame() {
            return Err(SpiError::TooLong);
        }
        Ok((line, s, self.held == Some(cs)))
    }

    /// One transfer on `cs` at the setup it applied, in one go: the caller's
    /// lock is held for all of it.
    pub fn transfer(&mut self, cs: u8, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let (line, s, keep) = self.ready(cs, tx, rx)?;
        let r = self.m.xfer(line, s, tx, rx, keep);
        if r.is_err() {
            self.held = None;
        }
        r
    }
}

impl<M: Master> Stepper for Bus<M> {
    fn open(&mut self, cs: u8, tx: &[u8], rx: &mut [u8]) -> Result<u32, SpiError> {
        let (line, s, keep) = self.ready(cs, tx, rx)?;
        let cur = match self.m.begin(line, s, tx) {
            Ok(c) => c,
            Err(e) => {
                self.held = None;
                return Err(e);
            }
        };
        let id = self.next_id;
        self.next_id = id.wrapping_add(1).max(1);
        self.session = Some(Session { id, line, s, cur, keep });
        Ok(id)
    }

    fn step(&mut self, id: u32, tx: &[u8], rx: &mut [u8]) -> Result<Step, SpiError> {
        let ses = self.session.as_mut().filter(|s| s.id == id).ok_or(SpiError::Busy)?;
        let hold = if cfg!(feature = "spi-step-hold-canary") { 0 } else { self.m.ticks_for_us(self.policy.hold_us) };
        match self.m.step(&mut ses.cur, tx, rx, hold) {
            Ok(true) => {
                self.m.end(ses.line, false, ses.keep);
                self.session = None;
                Ok(Step::Done)
            }
            Ok(false) => Ok(Step::Pending { wait_us: byte_us(ses.s.hz) }),
            Err(e) => {
                self.m.end(ses.line, true, ses.keep);
                self.held = None;
                self.session = None;
                Err(e)
            }
        }
    }
}

/// The wire time of one byte at `hz`, microseconds, rounded up.
pub fn byte_us(hz: u32) -> u64 {
    (8u64 * 1_000_000).div_ceil(u64::from(hz.max(1)))
}

/// One transfer on `cs` as a session of bounded steps. `with` runs its
/// argument on the bus with the caller's lock taken (and releases it after),
/// `pause` waits for the wire (lock released) before the next step.
pub fn transfer_stepped(
    with: &mut dyn FnMut(&mut dyn FnMut(&mut dyn Stepper)),
    pause: &mut dyn FnMut(u64),
    cs: u8,
    tx: &[u8],
    rx: &mut [u8],
) -> Result<(), SpiError> {
    fn at<R>(with: &mut dyn FnMut(&mut dyn FnMut(&mut dyn Stepper)), mut f: impl FnMut(&mut dyn Stepper) -> R) -> Result<R, SpiError> {
        let mut out = None;
        with(&mut |b| out = Some(f(b)));
        out.ok_or(SpiError::NoChipSelect)
    }
    let id = at(with, |b| b.open(cs, tx, rx))??;
    if cfg!(feature = "spi-step-single-hold-canary") {
        return at(with, |b| loop {
            match b.step(id, tx, rx) {
                Ok(Step::Done) => break Ok(()),
                Ok(Step::Pending { .. }) => {}
                Err(e) => break Err(e),
            }
        })?;
    }
    loop {
        match at(with, |b| b.step(id, tx, rx))?? {
            Step::Done => return Ok(()),
            Step::Pending { wait_us } => pause(wait_us),
        }
    }
}
