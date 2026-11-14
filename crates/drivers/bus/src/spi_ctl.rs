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
}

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
    /// One transfer on `cs`: `tx` out, `rx` (as long) in. The chip select
    /// stays asserted afterwards when `keep`; on an error it is released.
    fn xfer(&mut self, cs: Cs, s: Setup, tx: &[u8], rx: &mut [u8], keep: bool) -> Result<(), SpiError>;
    /// Bytes one native chip select frames.
    fn native_frame(&self) -> usize;
}

/// The bus rules over one controller: the setup the last chip select
/// programmed, and the one chip select that holds the bus.
pub struct Bus<M: Master> {
    pub m: M,
    setup: Option<(u8, Setup)>,
    held: Option<u8>,
}

impl<M: Master> Bus<M> {
    pub const fn new(m: M) -> Self {
        Bus { m, setup: None, held: None }
    }

    /// The chip select holding the bus, if one does.
    pub fn held(&self) -> Option<u8> {
        self.held
    }

    /// The setup the bus runs at, and for which chip select.
    pub fn programmed(&self) -> Option<(u8, Setup)> {
        self.setup
    }

    /// Program `cs`'s setup: its mode, rate and hold. Nothing changes on a
    /// refusal.
    pub fn apply(&mut self, cs: u8, mode: u8, hz: u32, hold: bool) -> Result<(), SpiError> {
        let line = self.m.lines().get(cs).ok_or(SpiError::NoChipSelect)?;
        if mode > 3 {
            return Err(SpiError::Mode);
        }
        self.m.rate(hz).ok_or(SpiError::Clock)?;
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
        self.setup = Some((cs, Setup { mode, hz }));
        Ok(())
    }

    /// One transfer on `cs` at the setup it applied.
    pub fn transfer(&mut self, cs: u8, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        if tx.is_empty() || tx.len() != rx.len() {
            return Err(SpiError::Length);
        }
        let line = self.m.lines().get(cs).ok_or(SpiError::NoChipSelect)?;
        if matches!(self.held, Some(h) if h != cs) {
            return Err(SpiError::Held);
        }
        let s = match self.setup {
            Some((c, s)) if c == cs => s,
            _ => return Err(SpiError::NoChipSelect),
        };
        if !cfg!(feature = "spi-native-frame-canary") && matches!(line, Cs::Native(_)) && tx.len() > self.m.native_frame() {
            return Err(SpiError::TooLong);
        }
        let keep = self.held == Some(cs);
        let r = self.m.xfer(line, s, tx, rx, keep);
        if r.is_err() {
            self.held = None;
        }
        r
    }
}
