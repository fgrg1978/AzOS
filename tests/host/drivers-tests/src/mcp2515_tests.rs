// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/drivers/bus/src/mcp2515.rs` against a register-level model of the
//! chip behind the `Spi` interface.
//!
//! The model is written from the data sheet (DS20001801) with its own
//! literals: none of its opcodes, addresses or bit positions come from the
//! driver's table, so a typo in that table shows up here. A misreading both
//! share does not; the report lists what only silicon confirms.
//!
//! What the model enforces: CNF1-3 and the filter and mask registers take
//! writes in configuration mode only; a mode request takes effect after a
//! few CANSTAT reads; READ RX BUFFER clears its RXnIF at the end of the
//! transfer; EFLG's overflow bits only clear; the chip transmits the pending
//! buffer of the highest TXP, the higher-numbered of equals; RXB0 rolls over
//! into RXB1 with BUKT; configuration mode is entered only with no
//! transmit request pending; a standard frame's filter compares the mask's EID
//! bits with data bytes 0 and 1; eight transmit errors per failed frame, TXEP
//! at 128, bus-off past 255; bus-off recovery after 128 idle sequences, in
//! normal mode only.

use crate::can;
use crate::mcp2515::{self, Binding, Clock, Error, IntLine, Mcp2515, State};
use azos_devif::can::{Frame, FLAG_EXTENDED, FLAG_RTR};
use azos_devif::gpio::GpioDirect;
use azos_devif::i2c::Bytes;
use azos_devif::spi::SpiDirect;
use azos_devif::{outcome, Gpio, Out, Spi};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

// ── The model's own reading of the data sheet ────────────────────────────────

const OP_RESET: u8 = 0xC0;
const OP_READ: u8 = 0x03;
const OP_WRITE: u8 = 0x02;
const OP_BIT_MODIFY: u8 = 0x05;
const OP_READ_STATUS: u8 = 0xA0;
const OP_RX_STATUS: u8 = 0xB0;

const R_CANSTAT: usize = 0x0E;
const R_CANCTRL: usize = 0x0F;
const R_TEC: usize = 0x1C;
const R_REC: usize = 0x1D;
const R_CNF3: usize = 0x28;
const R_CNF2: usize = 0x29;
const R_CNF1: usize = 0x2A;
const R_CANINTE: usize = 0x2B;
const R_CANINTF: usize = 0x2C;
const R_EFLG: usize = 0x2D;
const R_RXB0CTRL: usize = 0x60;
const R_RXB1CTRL: usize = 0x70;

const fn txb(n: usize) -> usize {
    0x30 + 0x10 * n
}

const CONFIG: u8 = 4;
const LISTEN: u8 = 3;
const NORMAL: u8 = 0;

/// One MCP2515 as the data sheet describes it.
struct Chip {
    regs: [u8; 0x80],
    /// A requested mode and how many CANSTAT reads until it shows.
    pending: Option<(u8, u32)>,
    mode_lag: u32,
    /// The chip never reaches a requested mode.
    stuck: bool,
    /// Writes the chip ignored because they need configuration mode.
    ignored: u32,
    /// Frames the chip put on the bus, in order.
    sent: Vec<Frame>,
    /// Transmissions still to fail with an error frame.
    failing: u32,
    /// Idle sequences counted toward bus-off recovery.
    idle: u32,
    /// The filter the frame now in RXB0/RXB1 hit (RX STATUS bits 2:0).
    hit: [u8; 2],
    /// A frame that arrives while the next READ RX BUFFER of RXB0 runs.
    during_rx0: Option<Frame>,
}

impl Chip {
    fn new() -> Self {
        let mut c = Chip {
            regs: [0; 0x80],
            pending: None,
            mode_lag: 2,
            stuck: false,
            ignored: 0,
            sent: Vec::new(),
            failing: 0,
            idle: 0,
            hit: [0; 2],
            during_rx0: None,
        };
        c.reset();
        c
    }

    fn reset(&mut self) {
        self.regs = [0; 0x80];
        self.regs[R_CANSTAT] = 0x80;
        self.regs[R_CANCTRL] = 0x87;
        self.pending = None;
    }

    fn mode(&self) -> u8 {
        self.regs[R_CANSTAT] >> 5
    }

    /// A chip a previous boot left running, with timing nobody asked for.
    fn left_running(&mut self) {
        self.regs[R_CNF1] = 0x3F;
        self.regs[R_CNF2] = 0x12;
        self.regs[R_CNF3] = 0x05;
        self.regs[R_CANSTAT] = NORMAL << 5;
        self.regs[R_CANCTRL] = NORMAL << 5 | 0x07;
    }

    fn config_only(a: usize) -> bool {
        matches!(a, 0x00..=0x0B | 0x10..=0x1B | 0x20..=0x2A)
    }

    fn store(&mut self, a: usize, v: u8) {
        if Self::config_only(a) && self.mode() != CONFIG {
            self.ignored += 1;
            return;
        }
        match a {
            R_CANSTAT | R_TEC | R_REC => {}
            R_CANCTRL => {
                self.regs[a] = v;
                let want = v >> 5;
                self.pending = (want != self.mode()).then_some((want, self.mode_lag));
            }
            R_EFLG => self.regs[a] &= !0xC0 | (v & 0xC0),
            0x30 | 0x40 | 0x50 => self.regs[a] = (self.regs[a] & !0x0B) | (v & 0x0B),
            R_RXB0CTRL => self.regs[a] = (self.regs[a] & !0x64) | (v & 0x64),
            R_RXB1CTRL => self.regs[a] = (self.regs[a] & !0x60) | (v & 0x60),
            0x61..=0x6D | 0x71..=0x7D => {}
            _ => self.regs[a] = v,
        }
    }

    fn fetch(&mut self, a: usize) -> u8 {
        if a & 0x0F == 0x0E {
            let held = |m: u8| m == CONFIG && (0..3).any(|n| self.txreq(n));
            match self.pending {
                Some((m, _)) if held(m) => {}
                Some((m, 0)) if !self.stuck => {
                    self.regs[R_CANSTAT] = m << 5;
                    self.pending = None;
                }
                Some((m, lag)) if !self.stuck => self.pending = Some((m, lag - 1)),
                _ => {}
            }
            return self.regs[R_CANSTAT];
        }
        if a & 0x0F == 0x0F {
            return self.regs[R_CANCTRL];
        }
        self.regs[a & 0x7F]
    }

    fn txreq(&self, n: usize) -> bool {
        self.regs[txb(n)] & 0x08 != 0
    }

    fn read_status(&self) -> u8 {
        let f = self.regs[R_CANINTF];
        let mut s = f & 0x03;
        for n in 0..3 {
            if self.txreq(n) {
                s |= 1 << (2 + 2 * n);
            }
            if f & (0x04 << n) != 0 {
                s |= 1 << (3 + 2 * n);
            }
        }
        s
    }

    fn rx_status(&self) -> u8 {
        let f = self.regs[R_CANINTF] & 0x03;
        if f == 0 {
            return 0;
        }
        let b = if f & 1 != 0 { 0x61 } else { 0x71 };
        let ext = self.regs[b + 1] & 0x08 != 0;
        let rtr = if ext { self.regs[b + 4] & 0x40 != 0 } else { self.regs[b + 1] & 0x10 != 0 };
        let kind = (ext as u8) << 1 | rtr as u8;
        f << 6 | kind << 3 | self.hit[if f & 1 != 0 { 0 } else { 1 }]
    }

    /// One transfer: the chip select falls, `tx` goes in, the answer comes
    /// out, the chip select rises.
    fn transfer(&mut self, tx: &[u8]) -> Vec<u8> {
        let mut rx = vec![0u8; tx.len()];
        let Some(&op) = tx.first() else { return rx };
        match op {
            OP_RESET => self.reset(),
            OP_READ if tx.len() >= 2 => {
                for i in 2..tx.len() {
                    rx[i] = self.fetch(tx[1] as usize + i - 2);
                }
            }
            OP_WRITE if tx.len() >= 2 => {
                for i in 2..tx.len() {
                    self.store(tx[1] as usize + i - 2, tx[i]);
                }
            }
            OP_BIT_MODIFY if tx.len() == 4 => {
                let a = tx[1] as usize;
                let modifiable = matches!(a, 0x0C | 0x0D | 0x0F | 0x28..=0x2D | 0x30 | 0x40 | 0x50 | 0x60 | 0x70);
                let mask = if modifiable { tx[2] } else { 0xFF };
                let old = if a == R_CANCTRL { self.regs[R_CANCTRL] } else { self.regs[a] };
                self.store(a, old & !mask | tx[3] & mask);
            }
            OP_READ_STATUS => {
                let s = self.read_status();
                for b in rx.iter_mut().skip(1) {
                    *b = s;
                }
            }
            OP_RX_STATUS => {
                let s = self.rx_status();
                for b in rx.iter_mut().skip(1) {
                    *b = s;
                }
            }
            0x90 | 0x92 | 0x94 | 0x96 => {
                let n = ((op >> 2) & 1) as usize;
                if n == 0 {
                    if let Some(f) = self.during_rx0.take() {
                        self.deliver(f);
                    }
                }
                let start = 0x61 + 0x10 * n + if op & 0x02 != 0 { 5 } else { 0 };
                for i in 1..tx.len() {
                    rx[i] = self.regs[(start + i - 1) & 0x7F];
                }
                self.regs[R_CANINTF] &= !(1 << n);
            }
            0x40..=0x45 => {
                let n = ((op >> 1) & 3) as usize;
                if !self.txreq(n) {
                    let start = txb(n) + 1 + if op & 1 != 0 { 5 } else { 0 };
                    for i in 1..tx.len() {
                        self.regs[start + i - 1] = tx[i];
                    }
                }
            }
            0x81..=0x87 => {
                for n in 0..3 {
                    if op & (1 << n) != 0 {
                        self.regs[txb(n)] |= 0x08;
                    }
                }
            }
            _ => {}
        }
        rx
    }

    fn id_of(b: &[u8]) -> (u32, bool) {
        let sid = (b[0] as u32) << 3 | (b[1] >> 5) as u32;
        if b[1] & 0x08 != 0 {
            (sid << 18 | ((b[1] & 3) as u32) << 16 | (b[2] as u32) << 8 | b[3] as u32, true)
        } else {
            (sid, false)
        }
    }

    fn buf_frame(&self, at: usize) -> Frame {
        let b = &self.regs[at..at + 13];
        let (id, ext) = Self::id_of(b);
        let rtr = b[4] & 0x40 != 0;
        let n = (b[4] & 0x0F).min(8) as usize;
        let flags = if ext { FLAG_EXTENDED } else { 0 } | if rtr { FLAG_RTR } else { 0 };
        Frame::new(id, flags, if rtr { &[] } else { &b[5..5 + n] })
    }

    fn set_tec(&mut self, tec: u32) {
        self.regs[R_TEC] = tec.min(255) as u8;
        let mut e = self.regs[R_EFLG] & 0xC0 | self.regs[R_EFLG] & 0x0A;
        if tec >= 96 {
            e |= 0x05;
        }
        if tec >= 128 {
            e |= 0x10;
        }
        if tec > 255 {
            e |= 0x20;
        }
        self.regs[R_EFLG] = e;
        self.regs[R_CANINTF] |= 0x20;
    }

    fn set_rec(&mut self, rec: u8) {
        self.regs[R_REC] = rec;
        let mut e = self.regs[R_EFLG] & !0x0A;
        if rec >= 96 {
            e |= 0x03;
        }
        if rec >= 128 {
            e |= 0x08;
        }
        self.regs[R_EFLG] = e;
        self.regs[R_CANINTF] |= 0x20;
    }

    fn bus_off(&self) -> bool {
        self.regs[R_EFLG] & 0x20 != 0
    }

    /// The bus takes one frame: the pending buffer of the highest TXP, the
    /// higher-numbered of equals. A failing one costs 8 on TEC and stays.
    fn step_tx(&mut self) -> Option<Frame> {
        if self.mode() != NORMAL || self.bus_off() {
            return None;
        }
        let n = (0..3).rev().filter(|&n| self.txreq(n)).max_by_key(|&n| (self.regs[txb(n)] & 3, n))?;
        if self.failing > 0 {
            self.failing -= 1;
            let tec = self.regs[R_TEC] as u32 + 8;
            self.set_tec(tec);
            return None;
        }
        let f = self.buf_frame(txb(n) + 1);
        self.regs[txb(n)] &= !0x08;
        self.regs[R_CANINTF] |= 0x04 << n;
        self.sent.push(f);
        Some(f)
    }

    fn drain_tx(&mut self) -> Vec<Frame> {
        let mut out = Vec::new();
        while let Some(f) = self.step_tx() {
            out.push(f);
        }
        out
    }

    /// 128 sequences of 11 recessive bits bring a bus-off chip back, in
    /// normal mode.
    fn idle_bus(&mut self, sequences: u32) {
        if !self.bus_off() || self.mode() != NORMAL {
            return;
        }
        self.idle += sequences;
        if self.idle >= 128 {
            self.idle = 0;
            self.regs[R_TEC] = 0;
            self.regs[R_REC] = 0;
            self.regs[R_EFLG] &= 0xC0;
        }
    }

    fn passes(&self, f: &Frame, mask_at: usize, filt_at: usize) -> bool {
        let m = &self.regs[mask_at..mask_at + 4];
        let flt = &self.regs[filt_at..filt_at + 4];
        let ext = f.flags & FLAG_EXTENDED != 0;
        if (flt[1] & 0x08 != 0) != ext {
            return false;
        }
        if ext {
            let mm = ((m[0] as u32) << 3 | (m[1] >> 5) as u32) << 18
                | ((m[1] & 3) as u32) << 16 | (m[2] as u32) << 8 | m[3] as u32;
            let (fid, _) = Self::id_of(flt);
            (f.id ^ fid) & mm == 0
        } else {
            let msid = (m[0] as u32) << 3 | (m[1] >> 5) as u32;
            let fsid = (flt[0] as u32) << 3 | (flt[1] >> 5) as u32;
            let meid = (m[2] as u32) << 8 | m[3] as u32;
            let feid = (flt[2] as u32) << 8 | flt[3] as u32;
            let mut d = [0u8; 8];
            f.copy_to(&mut d);
            let data = (d[0] as u32) << 8 | d[1] as u32;
            (f.id ^ fsid) & msid == 0 && (data ^ feid) & meid == 0
        }
    }

    /// The filter of buffer `n` a frame passes, if any (`Some(None)`: the
    /// buffer takes every frame).
    fn accepted_by(&self, f: &Frame, n: usize) -> Option<Option<u8>> {
        let ctrl = self.regs[if n == 0 { R_RXB0CTRL } else { R_RXB1CTRL }];
        if ctrl & 0x60 == 0x60 {
            return Some(None);
        }
        let (mask, filters): (usize, &[(u8, usize)]) = if n == 0 {
            (0x20, &[(0, 0x00), (1, 0x04)])
        } else {
            (0x24, &[(2, 0x08), (3, 0x10), (4, 0x14), (5, 0x18)])
        };
        filters.iter().find(|(_, at)| self.passes(f, mask, *at)).map(|(i, _)| Some(*i))
    }

    fn load_rx(&mut self, n: usize, f: &Frame, hit: u8) {
        let at = 0x61 + 0x10 * n;
        let ext = f.flags & FLAG_EXTENDED != 0;
        let rtr = f.flags & FLAG_RTR != 0;
        let (b0, b1, b2, b3) = if ext {
            let sid = f.id >> 18;
            let eid = f.id & 0x3FFFF;
            ((sid >> 3) as u8, ((sid & 7) as u8) << 5 | 0x08 | (eid >> 16) as u8, (eid >> 8) as u8, eid as u8)
        } else {
            ((f.id >> 3) as u8, ((f.id & 7) as u8) << 5 | if rtr { 0x10 } else { 0 }, 0, 0)
        };
        self.regs[at..at + 4].copy_from_slice(&[b0, b1, b2, b3]);
        self.regs[at + 4] = if ext && rtr { 0x40 } else { 0 } | f.len as u8;
        let mut d = [0u8; 8];
        f.copy_to(&mut d);
        self.regs[at + 5..at + 13].copy_from_slice(&d);
        self.regs[R_CANINTF] |= 1 << n;
        self.hit[n] = hit;
    }

    /// A frame arrives from the bus. `true` when the chip kept it (in normal
    /// and listen-only mode; listen-only neither acknowledges nor transmits).
    fn deliver(&mut self, f: Frame) -> bool {
        if self.mode() != NORMAL && self.mode() != LISTEN {
            return false;
        }
        if let Some(hit) = self.accepted_by(&f, 0) {
            let hit = hit.unwrap_or(0);
            if self.regs[R_CANINTF] & 1 == 0 {
                self.load_rx(0, &f, hit);
                return true;
            }
            if self.regs[R_RXB0CTRL] & 0x04 != 0 {
                if self.regs[R_CANINTF] & 2 == 0 {
                    self.load_rx(1, &f, 6 + hit);
                    return true;
                }
                self.overflow(0x80);
            } else {
                self.overflow(0x40);
            }
            return false;
        }
        if let Some(hit) = self.accepted_by(&f, 1) {
            if self.regs[R_CANINTF] & 2 == 0 {
                self.load_rx(1, &f, hit.unwrap_or(2));
                return true;
            }
            self.overflow(0x80);
        }
        false
    }

    fn overflow(&mut self, bit: u8) {
        self.regs[R_EFLG] |= bit;
        self.regs[R_CANINTF] |= 0x20;
    }

    /// INT, active low: a flag set whose interrupt is enabled.
    fn int_level(&self) -> u32 {
        (self.regs[R_CANINTF] & self.regs[R_CANINTE] == 0) as u32
    }

    /// The bit rate the CNF registers make, with the model's own reading of
    /// the fields, and the sample point per mille.
    fn programmed_rate(&self, osc: u32) -> (u32, u32) {
        let brp = (self.regs[R_CNF1] & 0x3F) as u32 + 1;
        let prop = (self.regs[R_CNF2] & 0x07) as u32 + 1;
        let ps1 = ((self.regs[R_CNF2] >> 3) & 0x07) as u32 + 1;
        let ps2 = (self.regs[R_CNF3] & 0x07) as u32 + 1;
        let q = 1 + prop + ps1 + ps2;
        (osc / (2 * brp * q), (1 + prop + ps1) * 1000 / q)
    }
}

type Shared = Rc<RefCell<Chip>>;

/// The model as the `Spi` interface of its chip select.
struct Wire(Shared);

impl Spi for Wire {
    fn transfer(&mut self, data: Bytes) -> Out<Bytes> {
        let mut tx = [0u8; azos_devif::spi::MAX_BYTES];
        let n = data.copy_to(&mut tx);
        let rx = self.0.borrow_mut().transfer(&tx[..n]);
        Out::ok(Bytes::from_slice(&rx))
    }
    fn write(&mut self, _: Bytes) -> Out<()> {
        Out::err(outcome::UNSUPPORTED)
    }
    fn read(&mut self, _: u32, _: u32) -> Out<Bytes> {
        Out::err(outcome::UNSUPPORTED)
    }
    fn set_mode(&mut self, _: u32) -> Out<()> {
        Out::ok(())
    }
    fn set_speed(&mut self, _: u32) -> Out<()> {
        Out::ok(())
    }
    fn hold_cs(&mut self, _: bool) -> Out<()> {
        Out::err(outcome::UNSUPPORTED)
    }
}

/// A bus where no MCP2515 sits: `answer` gives the byte for each one clocked.
struct Stranger(fn(u8) -> u8);

impl Spi for Stranger {
    fn transfer(&mut self, data: Bytes) -> Out<Bytes> {
        let mut tx = [0u8; azos_devif::spi::MAX_BYTES];
        let n = data.copy_to(&mut tx);
        let rx: Vec<u8> = tx[..n].iter().map(|&b| (self.0)(b)).collect();
        Out::ok(Bytes::from_slice(&rx))
    }
    fn write(&mut self, _: Bytes) -> Out<()> {
        Out::ok(())
    }
    fn read(&mut self, _: u32, _: u32) -> Out<Bytes> {
        Out::err(outcome::UNSUPPORTED)
    }
    fn set_mode(&mut self, _: u32) -> Out<()> {
        Out::ok(())
    }
    fn set_speed(&mut self, _: u32) -> Out<()> {
        Out::ok(())
    }
    fn hold_cs(&mut self, _: bool) -> Out<()> {
        Out::ok(())
    }
}

/// Time that moves 10 us per look.
struct Ticks(Rc<Cell<u64>>);

impl Clock for Ticks {
    fn now_us(&mut self) -> u64 {
        self.0.set(self.0.get() + 10);
        self.0.get()
    }
}

const OSC: u32 = 16_000_000;
const RATE: u32 = 500_000;

type Driver = Mcp2515<SpiDirect<Wire>, Ticks>;

fn chip() -> Shared {
    Rc::new(RefCell::new(Chip::new()))
}

/// The driver as the probe leaves it: listening for the bus's rate.
fn probe_listening(c: &Shared) -> Result<Driver, Error> {
    Mcp2515::probe(SpiDirect(Wire(c.clone())), Ticks(Rc::new(Cell::new(0))), OSC, RATE)
}

/// The driver on the bus (a client vouched for the rate with `recover`).
fn probe(c: &Shared) -> Result<Driver, Error> {
    let mut d = probe_listening(c)?;
    d.recover()?;
    Ok(d)
}

fn std(id: u32, data: &[u8]) -> Frame {
    Frame::new(id, 0, data)
}

fn ext(id: u32, data: &[u8]) -> Frame {
    Frame::new(id, FLAG_EXTENDED, data)
}

fn drain(d: &mut Driver) -> Vec<Frame> {
    let mut got = Vec::new();
    d.service(&mut |f| got.push(f)).expect("service");
    got
}

// ── Bring-up ────────────────────────────────────────────────────────────────

/// **Canary `mcp2515-no-reset-canary`.** A chip a previous boot left in
/// normal mode takes no CNF write; the driver must reset it first.
#[test]
fn probe_resets_the_chip_and_programs_the_bit_timing_in_config_mode() {
    let c = chip();
    c.borrow_mut().left_running();
    let d = probe_listening(&c).expect("an MCP2515 out of reset");
    let m = c.borrow();
    assert_eq!(m.ignored, 0, "no write needing configuration mode was sent outside it");
    let (rate, sample) = m.programmed_rate(OSC);
    assert_eq!(rate, RATE);
    assert!((800..=900).contains(&sample), "sample point {sample} per mille");
    assert_eq!(m.mode(), LISTEN, "listening for the rate after the probe");
    assert_eq!(m.regs[R_CANINTE], 0x23, "RX0, RX1 and error interrupts");
    assert_eq!(m.regs[R_RXB0CTRL] & 0x64, 0x64, "no filter yet, RXB0 rolls over");
    assert_eq!(d.state(), State::Active);
}

/// **Canary `mcp2515-timing-canary`.** The CNF fields hold each length
/// minus one; every rate a common oscillator can make exactly comes out
/// exact, with legal segments.
#[test]
fn the_bit_timing_makes_the_bitrate_from_common_oscillators() {
    for osc in [8_000_000, 10_000_000, 16_000_000, 20_000_000, 24_000_000, 25_000_000] {
        for rate in [10_000, 20_000, 50_000, 100_000, 125_000, 250_000, 500_000, 1_000_000] {
            let Some(t) = mcp2515::timing(osc, rate) else {
                let exact = (1..=64u32).any(|b| osc % (2 * b * rate) == 0 && (6..=25).contains(&(osc / (2 * b * rate))));
                assert!(!exact, "{osc} Hz can make {rate} bit/s exactly");
                continue;
            };
            let mut m = Chip::new();
            let [c3, c2, c1] = t.cnf();
            m.regs[R_CNF3] = c3;
            m.regs[R_CNF2] = c2;
            m.regs[R_CNF1] = c1;
            assert_eq!(m.programmed_rate(osc).0, rate, "{osc} Hz, {rate} bit/s: {t:?}");
            assert!((2..=8).contains(&t.ps2) && t.prop + t.ps1 >= t.ps2 && t.sjw < t.ps2, "{t:?}");
        }
    }
    assert!(mcp2515::timing(8_000_000, 1_000_000).is_none(), "4 quanta a bit is below the minimum");
    assert!(mcp2515::timing(16_000_000, 33_333).is_none(), "no exact divider");
    assert!(mcp2515::timing(30_000_000, 500_000).is_none(), "above the part's 25 MHz");
}

/// **Canary `mcp2515-identity-canary`.** What answers a chip select is
/// started only when it answers as an MCP2515 out of reset: the QEMU
/// simulation echoes what it is sent, a stuck bus answers one byte.
#[test]
fn what_is_not_an_mcp2515_is_not_started() {
    let clock = || Ticks(Rc::new(Cell::new(0)));
    let echo = Mcp2515::probe(SpiDirect(Stranger(|b| b)), clock(), OSC, RATE).err();
    assert_eq!(echo, Some(Error::NotPresent));
    let stuck = Mcp2515::probe(SpiDirect(Stranger(|_| 0x80)), clock(), OSC, RATE).err();
    assert_eq!(stuck, Some(Error::NotPresent));
    let c = chip();
    c.borrow_mut().stuck = true;
    assert_eq!(probe_listening(&c).err(), Some(Error::Mode), "a chip that never leaves configuration mode: a bounded wait");
    assert_eq!(c.borrow().mode(), CONFIG);
}

/// **Canary `mcp2515-osc-default-canary`.** The binding is Linux's: the
/// oscillator from `clocks` (a fixed clock) or `clock-frequency`, the SPI
/// clock capped at the part's 10 MHz, the INT line from `interrupt-parent`
/// and `interrupts` or `interrupts-extended`; no rate, no start.
#[test]
fn the_binding_reads_the_linux_properties_and_wants_an_oscillator() {
    fn cells(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|c| c.to_be_bytes()).collect()
    }
    let reg = cells(&[1]);
    let clocks = cells(&[7]);
    let hz = cells(&[20_000_000]);
    let parent = cells(&[9]);
    let irq = cells(&[25, 8]);
    let osc = |ph: u32| (ph == 7).then_some(16_000_000);
    let b = Binding::decode(
        |p| match p {
            "reg" => Some(&reg[..]),
            "clocks" => Some(&clocks[..]),
            "spi-max-frequency" => Some(&hz[..]),
            "interrupt-parent" => Some(&parent[..]),
            "interrupts" => Some(&irq[..]),
            _ => None,
        },
        osc,
    )
    .unwrap();
    assert_eq!((b.cs, b.osc_hz, b.spi_hz), (1, 16_000_000, 10_000_000));
    let i = b.int.unwrap();
    assert_eq!((i.parent, &i.cells[..i.n]), (9, &[25, 8][..]));

    let own = cells(&[8_000_000]);
    let ext = cells(&[9, 4, 2]);
    let b = Binding::decode(
        |p| match p {
            "reg" => Some(&reg[..]),
            "clock-frequency" => Some(&own[..]),
            "interrupts-extended" => Some(&ext[..]),
            _ => None,
        },
        osc,
    )
    .unwrap();
    assert_eq!((b.osc_hz, b.spi_hz), (8_000_000, 10_000_000));
    let i = b.int.unwrap();
    assert_eq!((i.parent, &i.cells[..i.n]), (9, &[4, 2][..]));

    let b = Binding::decode(|p| if p == "reg" { Some(&reg[..]) } else { None }, osc).unwrap();
    assert_eq!(b.osc_hz, 0, "no oscillator in the tree is no rate, never a guess");
    assert_eq!(b.int, None);
    assert!(Binding::decode(|_| None, osc).is_none(), "no chip select, no device");
}

/// **Canary `mcp2515-join-blind-canary`.** The chip comes up listen-only:
/// nothing goes on the bus before a frame has been received without error at
/// the configured rate; then it is in normal mode, with the filters in force,
/// and sends. A client's `set_bitrate` or `recover` joins it too.
#[test]
fn the_chip_listens_until_a_frame_proves_the_bitrate() {
    let c = chip();
    let mut d = probe_listening(&c).unwrap();
    assert!(!d.joined());
    assert_eq!(d.send(&std(0x10, &[1])), Err(Error::Listening));
    assert!(c.borrow_mut().drain_tx().is_empty() && (0..3).all(|n| !c.borrow().txreq(n)), "no TX while listening");
    d.set_filters(&[(0x700, 0x7FF)]).unwrap();
    assert_eq!(c.borrow().mode(), LISTEN, "a filter change goes back to listening");
    assert!(c.borrow_mut().deliver(std(0x123, &[])), "listening, every frame is let through");
    let got = drain(&mut d);
    assert_eq!(got[0].id, 0x123);
    assert!(d.joined());
    assert_eq!(c.borrow().mode(), NORMAL);
    assert_eq!(c.borrow().regs[R_RXB0CTRL] & 0x60, 0, "joined, the filters are in force");
    d.send(&std(0x10, &[1])).unwrap();
    assert_eq!(c.borrow_mut().drain_tx().len(), 1);

    let c = chip();
    let mut d = probe_listening(&c).unwrap();
    d.set_bitrate(250_000).unwrap();
    assert!(d.joined() && c.borrow().mode() == NORMAL, "set_bitrate vouches for the rate");
    let c = chip();
    let mut d = probe_listening(&c).unwrap();
    d.recover().unwrap();
    assert!(d.joined() && c.borrow().mode() == NORMAL, "recover joins");
}

// ── Transmit ────────────────────────────────────────────────────────────────

/// **Canary `mcp2515-tx-priority-canary`.** Frames queued together leave
/// in the bus's arbitration order: a lower identifier first.
#[test]
fn send_orders_the_transmit_buffers_by_identifier() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    for id in [0x700, 0x100, 0x400] {
        d.send(&std(id, &[id as u8])).unwrap();
    }
    let ids: Vec<u32> = c.borrow_mut().drain_tx().iter().map(|f| f.id).collect();
    assert_eq!(ids, vec![0x100, 0x400, 0x700]);
    assert_eq!(d.stats().tx, 3);
}

/// **Canary `mcp2515-tx-order-canary`.** Frames of one identifier never
/// overtake each other, and a fourth while three are pending is `Busy`.
#[test]
fn frames_of_one_identifier_keep_their_order() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    for b in 1..=3u8 {
        d.send(&ext(0x18DA_F110, &[b])).unwrap();
    }
    assert_eq!(d.send(&ext(0x18DA_F110, &[4])), Err(Error::Busy));
    let data: Vec<u64> = c.borrow_mut().drain_tx().iter().map(|f| f.data).collect();
    assert_eq!(data, vec![1, 2, 3]);
    d.send(&ext(0x18DA_F110, &[4])).unwrap();
    assert_eq!(c.borrow_mut().drain_tx()[0].data, 4);
    let sent = &c.borrow().sent;
    assert!(sent.iter().all(|f| f.flags == FLAG_EXTENDED && f.id == 0x18DA_F110));
}

/// A remote request goes out with its RTR bit and no data, a standard one
/// with SRR set where the model reads it.
#[test]
fn a_remote_request_is_sent_and_received_as_one() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    let mut rtr = Frame::new(0x321, FLAG_RTR, &[]);
    rtr.len = 2;
    d.send(&rtr).unwrap();
    let out = c.borrow_mut().drain_tx();
    assert_eq!((out[0].id, out[0].flags), (0x321, FLAG_RTR));
    assert!(c.borrow_mut().deliver(Frame::new(0x1234_5678 & 0x1FFF_FFFF, FLAG_EXTENDED | FLAG_RTR, &[])));
    let got = drain(&mut d);
    assert_eq!(got[0].flags, FLAG_EXTENDED | FLAG_RTR);
    assert_eq!(got[0].id, 0x1234_5678 & 0x1FFF_FFFF);
}

// ── Receive ─────────────────────────────────────────────────────────────────

/// **Canaries `mcp2515-std-data-canary`, `can-hw-filter-only-canary`.**
/// With filters the chip keeps a superset of what they accept (never less,
/// and a standard frame's data bytes are not compared), and the contract's
/// match drops the rest: the client sees exactly the filters' frames.
#[test]
fn receive_passes_what_the_filters_accept_and_the_chip_drops_most_of_the_rest() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    let filters = [(0x100u32, 0x7FFu32), (0x200, 0x7F0)];
    d.set_filters(&filters).unwrap();
    assert_eq!(c.borrow().ignored, 0, "the filters were written in configuration mode");
    assert_eq!(c.borrow().mode(), NORMAL);

    let mut seen = Vec::new();
    for f in [std(0x100, &[0xAA, 0xBB]), std(0x101, &[1]), std(0x20F, &[]), std(0x300, &[]), ext(0x0400_0100, &[2])] {
        let kept = c.borrow_mut().deliver(f);
        let got = drain(&mut d);
        assert_eq!(got.len(), kept as usize);
        seen.extend(got.into_iter().filter(|g| can::can_filters_pass(filters.iter().copied(), g.id)).map(|g| g.id));
        if f.id == 0x300 {
            assert!(!kept, "0x300 matches no filter under any mask: the chip drops it");
        }
        if f.id == 0x101 {
            assert!(kept, "0x101 is in the superset (the masks differ)");
        }
    }
    assert_eq!(seen, vec![0x100, 0x20F, 0x0400_0100]);

    d.set_filters(&[]).unwrap();
    assert!(c.borrow_mut().deliver(std(0x300, &[])), "no filter: every frame");
}

/// Whatever the filters, the chip never drops a frame they accept.
#[test]
fn the_hardware_filters_are_a_superset_of_the_contracts() {
    let lists: [&[(u32, u32)]; 5] = [
        &[(0x123, 0x7FF)],
        &[(0x123, 0x7FF), (0x456, 0x7FF), (0x789 & 0x7FF, 0x7FF)],
        &[(0x1, 0x1), (0x0, 0x700), (0x7FF, 0x7FF), (0x355, 0x3FF), (0x10, 0x10)],
        &[(0x18DA_F100, 0x1FFF_FF00), (0x0CF0_0400, 0x03FF_FF00), (0x10, 0xF0)],
        &[(0x8000_0000, 0x8000_0000), (0x2AA, 0x7FF)],
    ];
    let ids: Vec<u32> = (0..0x800u32).step_by(13).chain((0..0x2000_0000u32).step_by(0x0013_5791)).collect();
    for list in lists {
        let c = chip();
        let mut d = probe(&c).unwrap();
        d.set_filters(list).unwrap();
        for &id in &ids {
            for e in [false, true] {
                if !e && id > 0x7FF {
                    continue;
                }
                let f = if e { ext(id, &[0x5A, 0xA5]) } else { std(id, &[0x5A, 0xA5]) };
                let want = can::can_filters_pass(list.iter().copied(), id);
                let kept = c.borrow_mut().deliver(f);
                drain(&mut d);
                assert!(kept || !want, "{list:x?}: {id:#x} ({}) dropped by the chip", if e { "ext" } else { "std" });
            }
        }
    }
}

/// **Canary `mcp2515-overflow-canary`.** Three frames before a service:
/// RXB0, RXB1 by rollover, and the third lost; the loss is counted once and
/// the chip's flag cleared.
#[test]
fn a_full_chip_counts_its_overflow_and_clears_the_flag() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    {
        let mut m = c.borrow_mut();
        assert!(m.deliver(std(0x10, &[1])));
        assert!(m.deliver(std(0x11, &[2])));
        assert!(!m.deliver(std(0x12, &[3])));
        assert_eq!(m.int_level(), 0, "INT is low");
        assert_eq!(m.rx_status() >> 6, 0b11, "RX STATUS: both buffers full");
    }
    assert_eq!(d.rx_status().unwrap() >> 6, 0b11);
    let mut got = Vec::new();
    let s = d.service(&mut |f| got.push(f.id)).unwrap();
    assert_eq!(got, vec![0x10, 0x11], "the older frame first");
    assert_eq!((s.received, s.overflowed), (2, 1));
    assert_eq!(c.borrow().regs[R_EFLG] & 0xC0, 0, "the overflow flag is cleared");
    assert_eq!(c.borrow().int_level(), 1, "INT is released");
    let s = d.service(&mut |_| {}).unwrap();
    assert_eq!(s.overflowed, 0, "one loss is counted once");
    assert_eq!(d.stats().overflow, 1);
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// **Canary `mcp2515-error-count-canary`.** An error interrupt reads TEC
/// and REC, and error-passive on either side shows.
#[test]
fn error_counters_follow_the_chip_and_error_passive_is_seen() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    c.borrow_mut().set_tec(136);
    c.borrow_mut().set_rec(130);
    d.service(&mut |_| {}).unwrap();
    let s = d.stats();
    assert_eq!((s.tec, s.rec), (136, 130));
    assert!(s.tx_passive() && s.rx_passive());
    assert_eq!(d.state(), State::Active, "error-passive is still on the bus");
    assert_eq!(c.borrow().regs[R_CANINTF] & 0x20, 0, "ERRIF is cleared");
}

/// **Canary `mcp2515-bus-off-canary`.** Past 255 transmit errors the chip
/// is off the bus; the driver keeps it off (the chip alone would rejoin after
/// 128 idle sequences), drops what was queued, refuses to send, and only
/// `recover` brings it back.
#[test]
fn bus_off_holds_the_chip_off_the_bus_until_recover() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    d.send(&std(0x50, &[1])).unwrap();
    c.borrow_mut().failing = 40;
    for _ in 0..40 {
        c.borrow_mut().step_tx();
    }
    assert!(c.borrow().bus_off());
    c.borrow_mut().failing = 0;
    let s = d.service(&mut |_| {}).unwrap();
    assert!(s.bus_off);
    assert_eq!(d.state(), State::BusOff);
    assert_eq!(c.borrow().mode(), CONFIG, "held in configuration mode");
    assert!((0..3).all(|n| !c.borrow().txreq(n)), "the queued frame is dropped");
    assert_eq!(d.send(&std(0x51, &[])), Err(Error::BusOff));
    c.borrow_mut().idle_bus(1000);
    assert!(c.borrow().bus_off(), "no recovery while held");

    d.recover().unwrap();
    assert_eq!(c.borrow().mode(), NORMAL);
    d.service(&mut |_| {}).unwrap();
    assert_eq!(d.state(), State::Active, "recovering is not a second bus-off");
    c.borrow_mut().idle_bus(128);
    d.service(&mut |_| {}).unwrap();
    d.send(&std(0x52, &[2])).unwrap();
    let ids: Vec<u32> = c.borrow_mut().drain_tx().iter().map(|f| f.id).collect();
    assert_eq!(ids, vec![0x52], "only the frame sent after recover");
    assert_eq!(d.stats().bus_off, 1);
}

/// **Canary `mcp2515-rx-order-canary`.** A frame that rolls over into RXB1
/// while RXB0 is being read is read in the same pass, so a frame RXB0 takes
/// afterwards does not overtake it: one identifier's frames arrive in order.
#[test]
fn a_frame_rolled_over_during_a_service_is_read_in_that_pass() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    assert!(c.borrow_mut().deliver(std(0x100, &[1])));
    c.borrow_mut().during_rx0 = Some(std(0x100, &[2]));
    let mut data: Vec<u64> = drain(&mut d).iter().map(|f| f.data).collect();
    assert!(c.borrow_mut().deliver(std(0x100, &[3])));
    data.extend(drain(&mut d).iter().map(|f| f.data));
    assert_eq!(data, vec![1, 2, 3]);
}

/// **Canary `mcp2515-mode-revert-canary`.** The chip enters configuration
/// mode only with no transmission pending: a bitrate change that cannot
/// land in time is refused, changes nothing, and is taken back, so the chip
/// does not leave the bus later on its own.
#[test]
fn a_mode_change_that_cannot_land_is_taken_back() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    for id in [0x10, 0x11, 0x12] {
        d.send(&std(id, &[])).unwrap();
    }
    assert_eq!(d.set_bitrate(125_000), Err(Error::Mode));
    assert_eq!(d.bitrate(), RATE);
    assert_eq!(c.borrow().programmed_rate(OSC).0, RATE);
    assert_eq!(c.borrow_mut().drain_tx().len(), 3);
    for _ in 0..4 {
        c.borrow_mut().fetch(R_CANSTAT);
    }
    assert_eq!(c.borrow().mode(), NORMAL, "the refused request did not land afterwards");
    d.set_bitrate(125_000).unwrap();
    assert_eq!(c.borrow().programmed_rate(OSC).0, 125_000);
}

/// A bitrate change goes through configuration mode and back.
#[test]
fn a_bitrate_change_is_programmed_in_config_mode() {
    let c = chip();
    let mut d = probe(&c).unwrap();
    d.set_bitrate(125_000).unwrap();
    let m = c.borrow();
    assert_eq!(m.programmed_rate(OSC).0, 125_000);
    assert_eq!((m.ignored, m.mode()), (0, NORMAL));
    drop(m);
    assert_eq!(d.set_bitrate(33_333), Err(Error::Bitrate));
    assert_eq!(c.borrow().programmed_rate(OSC).0, 125_000, "a refused rate leaves the chip as it was");
}

// ── The INT line ────────────────────────────────────────────────────────────

struct Pin(Rc<Cell<i32>>);

impl Gpio for Pin {
    fn read(&self) -> Out<u32> {
        match self.0.get() {
            l @ (0 | 1) => Out::ok(l as u32),
            _ => Out::err(outcome::FAULT),
        }
    }
    fn write(&mut self, _: u32) -> Out<()> {
        Out::err(outcome::REFUSED)
    }
    fn set_dir(&mut self, _: u32) -> Out<()> {
        Out::err(outcome::REFUSED)
    }
}

/// **Canary `mcp2515-int-polarity-canary`.** INT is active low: a low pin
/// asks for service, a high one does not, an unreadable one is serviced.
#[test]
fn the_int_line_is_active_low_through_the_gpio_interface() {
    let c = chip();
    let level = Rc::new(Cell::new(c.borrow().int_level() as i32));
    let mut line = IntLine::new(GpioDirect(Pin(level.clone())));
    assert_eq!(line.asserted(), Some(false));
    c.borrow_mut().regs[R_CANINTE] = 0x23;
    c.borrow_mut().regs[R_CANSTAT] = 0;
    c.borrow_mut().deliver(std(0x10, &[]));
    level.set(c.borrow().int_level() as i32);
    assert_eq!(line.asserted(), Some(true));
    level.set(-1);
    assert_eq!(line.asserted(), None);
}
