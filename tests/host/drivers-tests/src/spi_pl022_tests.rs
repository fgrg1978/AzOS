// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/drivers/bus/src/spi_pl022.rs` against a register-level model of
//! the PL022, behind the bus rules of `spi_ctl`.
//!
//! The model has its own literals, read from Linux's `spi-pl022.c` and
//! u-boot's `pl022_spi.c` (the TRM is not in the tree): none of its offsets
//! or bits come from the driver's table. What it enforces: the frame format
//! and the divider take effect only while the SSP is disabled (a write to
//! CR0 or CPSR with SSE set is a violation); a byte leaves the transmit FIFO
//! one register access after it is written, while SSE is set; eight entries
//! each way, and a ninth received byte is an overrun (RIS bit 0) and is
//! lost. Not modelled: how SSPFSSOUT frames the words of a transfer.

use super::spi_ctl_tests::{pins, run_stepped, Clock};
use crate::spi_ctl::{Bus, CsEntry, CsGpios, Policy, SpiError};
use crate::spi_pl022::{divider, Config, Pl022, ProbeError};
use azos_drvkit::fake::FakeTicks;
use azos_drvkit::{Mmio, Width};
use std::cell::RefCell;
use std::collections::VecDeque;

// ── The model's own reading of the driver sources ───────────────────────────

const R_CR0: usize = 0x00;
const R_CR1: usize = 0x04;
const R_DR: usize = 0x08;
const R_SR: usize = 0x0C;
const R_CPSR: usize = 0x10;
const R_IMSC: usize = 0x14;
const R_RIS: usize = 0x18;
const R_ICR: usize = 0x20;
const R_DMACR: usize = 0x24;
const R_PID: usize = 0xFE0;

const CR1_SSE: u32 = 0b0010;
const CR1_SLAVE: u32 = 0b0100;
const DEPTH: usize = 8;

/// A byte on the wire and what the block was set to when it left.
#[derive(Clone, Copy, Debug)]
struct WireByte {
    out: u8,
    cr0: u32,
    cpsr: u32,
    cs_low: bool,
}

struct St {
    cr0: u32,
    cr1: u32,
    cpsr: u32,
    imsc: u32,
    dmacr: u32,
    ris: u32,
    tx: VecDeque<u8>,
    rx: VecDeque<u8>,
    pid: [u32; 4],
    wire: Vec<WireByte>,
    violations: Vec<String>,
    stuck: bool,
    overrun_at: Option<usize>,
    cs_pin: u32,
}

struct Model(RefCell<St>);

impl Model {
    fn new() -> Self {
        Model(RefCell::new(St {
            cr0: 0,
            cr1: 0,
            cpsr: 0,
            imsc: 0xF,
            dmacr: 0x3,
            ris: 0,
            tx: VecDeque::new(),
            rx: VecDeque::new(),
            // ARM PL022 r1: 0x22, 0x10, 0x34 (revision 3, designer nibble 4), 0x00.
            pid: [0x22, 0x10, 0x34, 0x00],
            wire: Vec::new(),
            violations: Vec::new(),
            stuck: false,
            overrun_at: None,
            cs_pin: 5,
        }))
    }

    /// The device on the wire: the complement of what it is sent.
    fn shift(s: &mut St) {
        if s.cr1 & CR1_SSE == 0 || s.stuck {
            return;
        }
        if s.cr1 & CR1_SLAVE != 0 {
            s.violations.push("enabled as a slave".into());
        }
        let Some(b) = s.tx.pop_front() else { return };
        s.wire.push(WireByte { out: b, cr0: s.cr0, cpsr: s.cpsr, cs_low: !pins::high(s.cs_pin) });
        if s.rx.len() == DEPTH || s.overrun_at == Some(s.wire.len()) {
            s.ris |= 1;
        } else {
            s.rx.push_back(!b);
        }
    }

    fn rd(&self, off: usize) -> u32 {
        let mut s = self.0.borrow_mut();
        let v = match off {
            R_CR0 => s.cr0,
            R_CR1 => s.cr1,
            R_DR => s.rx.pop_front().map_or(0, u32::from),
            R_SR => {
                let busy = !s.tx.is_empty() && s.cr1 & CR1_SSE != 0;
                (s.tx.is_empty() as u32)
                    | ((s.tx.len() < DEPTH) as u32) << 1
                    | (!s.rx.is_empty() as u32) << 2
                    | ((s.rx.len() == DEPTH) as u32) << 3
                    | (busy as u32) << 4
            }
            R_CPSR => s.cpsr,
            R_IMSC => s.imsc,
            R_RIS => s.ris,
            o if (R_PID..R_PID + 16).contains(&o) => s.pid[(o - R_PID) / 4],
            o => panic!("read of {o:#x}: no such PL022 register"),
        };
        Self::shift(&mut s);
        v
    }

    fn wr(&self, off: usize, v: u32) {
        let mut s = self.0.borrow_mut();
        let enabled = s.cr1 & CR1_SSE != 0;
        match off {
            R_CR0 | R_CPSR if enabled => s.violations.push(format!("{off:#x} written with SSE set")),
            R_CR0 => s.cr0 = v & 0xFFFF,
            R_CPSR => s.cpsr = v & 0xFE,
            R_CR1 => {
                s.cr1 = v & 0xF;
                if v & CR1_SSE == 0 {
                    s.tx.clear();
                }
            }
            R_DR => {
                if s.tx.len() < DEPTH {
                    s.tx.push_back(v as u8);
                } else {
                    s.violations.push("DR written with the transmit FIFO full".into());
                }
            }
            R_IMSC => s.imsc = v & 0xF,
            R_ICR => s.ris &= !(v & 0x3),
            R_DMACR => s.dmacr = v & 0x3,
            o => panic!("write of {o:#x}: no such writable PL022 register"),
        }
        Self::shift(&mut s);
    }

    fn st(&self) -> std::cell::Ref<'_, St> {
        self.0.borrow()
    }
}

impl Mmio for &Model {
    fn load(&self, off: usize, w: Width) -> u64 {
        assert_eq!(w, Width::W32, "the PL022's registers are read as words");
        self.rd(off) as u64
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        assert_eq!(w, Width::W32, "the PL022's registers are written as words");
        self.wr(off, v as u32)
    }
    fn base(&self) -> usize {
        0x1006_0000
    }
}

const CLK: u32 = 50_000_000;

fn ticks() -> FakeTicks {
    FakeTicks::new(1_000_000, 1)
}

fn native_cfg() -> Config {
    Config { clk_hz: CLK, periph_id: None, cs: CsGpios::default() }
}

fn gpio_cfg(pin: u32) -> Config {
    let mut cs = CsGpios { drive: Some(pins::drive), ..CsGpios::default() };
    cs.entries[0] = Some(CsEntry::Gpio(pin));
    Config { clk_hz: CLK, periph_id: None, cs }
}

/// The best `SSPCLK / (CPSDVSR * (1 + SCR))` at or below `hz` (the exact
/// rate, not the rounded one, may not exceed it), by trying every pair the
/// block takes; the rate rounded down.
fn best_rate(clk: u32, hz: u32) -> Option<u32> {
    let mut best: Option<u64> = None;
    for cps in (2..=254u64).step_by(2) {
        for scr in 0..=255u64 {
            let div = cps * (1 + scr);
            if u64::from(clk) <= u64::from(hz) * div && best.is_none_or(|b| div < b) {
                best = Some(div);
            }
        }
    }
    best.map(|d| (u64::from(clk) / d) as u32)
}

/// **Canary** `spi-pl022-divider-canary`: the divider rounds the wrong way
/// and a rate above the request goes on the wire.
#[test]
fn pl022_divider_is_the_fastest_rate_not_above_the_request() {
    for clk in [CLK, 100_000_000, 24_000_000] {
        for hz in [10_000_000, 8_000_000, 3_333_333, 1_000_000, 400_000, 100_000, 10_000, 1_000] {
            let got = divider(clk, hz).map(|d| d.2);
            assert_eq!(got, best_rate(clk, hz), "{clk} Hz in, {hz} Hz asked");
            if let Some((cps, scr, rate)) = divider(clk, hz) {
                assert!(cps % 2 == 0 && (2..=254).contains(&cps) && scr <= 255);
                assert_eq!(rate, clk / (cps * (1 + scr)));
            }
        }
    }
    assert_eq!(divider(CLK, 700), None, "below {} / (254 * 256)", CLK);
    assert_eq!(divider(CLK, 50_000_000).map(|d| d.2), Some(25_000_000), "SSPCLK / 2 at most");
}

/// **Canary** `spi-pl022-identity-canary`: a block that is not a PL022 is
/// driven, and the second assertion goes red.
#[test]
fn pl022_probe_checks_the_identity_and_wants_a_clock() {
    let m = Model::new();
    assert!(Pl022::probe(&m, ticks(), &native_cfg()).is_ok());
    {
        let s = m.st();
        assert_eq!((s.cr1, s.imsc, s.dmacr), (0, 0, 0), "left disabled, a master, no interrupts, no DMA");
    }
    let pl011 = Model::new();
    pl011.0.borrow_mut().pid = [0x11, 0x10, 0x34, 0x00];
    assert!(matches!(Pl022::probe(&pl011, ticks(), &native_cfg()), Err(ProbeError::NotPl022(0x0034_1011))));
    let cfg = Config { periph_id: Some(0x0004_1022), ..native_cfg() };
    assert!(Pl022::probe(&pl011, ticks(), &cfg).is_ok(), "the tree's arm,primecell-periphid stands for the registers");
    let cfg = Config { clk_hz: 0, ..native_cfg() };
    assert!(matches!(Pl022::probe(&m, ticks(), &cfg), Err(ProbeError::NoClock)));
}

#[test]
fn pl022_transfer_is_full_duplex_in_the_programmed_mode_and_rate() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &native_cfg()).unwrap());
    for mode in 0..4u8 {
        m.0.borrow_mut().wire.clear();
        b.apply(0, mode, 3_000_000, false).unwrap();
        let tx = [0x03, 0x2A, 0x00, 0x55];
        let mut rx = [0u8; 4];
        assert_eq!(b.transfer(0, &tx, &mut rx), Ok(()));
        assert_eq!(rx, [!0x03, !0x2A, !0x00, !0x55]);
        let s = m.st();
        assert_eq!(s.wire.iter().map(|w| w.out).collect::<Vec<_>>(), tx);
        for w in &s.wire {
            assert_eq!(w.cr0 & 0xF, 7, "8-bit words");
            assert_eq!(w.cr0 >> 4 & 3, 0, "Motorola SPI");
            assert_eq!(w.cr0 >> 6 & 1, u32::from(mode >> 1), "SPO is CPOL");
            assert_eq!(w.cr0 >> 7 & 1, u32::from(mode & 1), "SPH is CPHA");
            let rate = CLK / (w.cpsr * (1 + (w.cr0 >> 8)));
            assert_eq!(Some(rate), best_rate(CLK, 3_000_000), "the divider on the wire");
        }
        assert!(s.violations.is_empty(), "{:?}", s.violations);
        assert_eq!(s.cr1 & CR1_SSE, 0, "disabled after the transfer");
        assert!(s.rx.is_empty(), "nothing left in the receive FIFO");
    }
}

/// **Canary** `spi-pl022-inflight-canary`: nine bytes in flight overrun the
/// receive FIFO.
#[test]
fn pl022_a_long_transfer_on_a_gpio_chip_select_keeps_a_fifo_in_flight() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &gpio_cfg(5)).unwrap());
    b.apply(0, 0, 10_000_000, false).unwrap();
    let tx: Vec<u8> = (0..64).collect();
    let mut rx = [0u8; 64];
    assert_eq!(b.transfer(0, &tx, &mut rx), Ok(()));
    assert!(rx.iter().zip(&tx).all(|(r, t)| *r == !*t), "every byte back, in order");
    let s = m.st();
    assert_eq!(s.ris & 1, 0, "no overrun");
    assert_eq!(s.wire.len(), 64);
    assert!(s.violations.is_empty(), "{:?}", s.violations);
}

/// **Canary** `spi-cs-polarity-canary`: the line is driven high for the
/// transfer and low after it.
#[test]
fn pl022_a_gpio_chip_select_frames_the_transfer_and_is_held_on_request() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &gpio_cfg(5)).unwrap());
    assert!(pins::high(5), "released at probe");
    let _ = pins::take_log();
    b.apply(0, 0, 1_000_000, false).unwrap();
    b.transfer(0, &[1, 2, 3], &mut [0; 3]).unwrap();
    assert!(m.st().wire.iter().all(|w| w.cs_low), "low for every byte");
    assert!(pins::high(5), "released after the transfer");
    assert_eq!(pins::take_log(), [(5, false), (5, true)], "one assertion");
    b.apply(0, 0, 1_000_000, true).unwrap();
    b.transfer(0, &[4], &mut [0]).unwrap();
    b.transfer(0, &[5, 6], &mut [0; 2]).unwrap();
    assert!(!pins::high(5), "held between the transfers");
    b.apply(0, 0, 1_000_000, false).unwrap();
    assert!(pins::high(5));
    assert_eq!(pins::take_log().first(), Some(&(5, false)));
}

#[test]
fn pl022_a_gpio_that_cannot_be_driven_fails_the_transfer_with_the_block_off() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &gpio_cfg(9)).unwrap());
    b.apply(0, 0, 1_000_000, false).unwrap();
    pins::break_pin(9);
    assert_eq!(b.transfer(0, &[1], &mut [0]), Err(SpiError::CsFault));
    assert!(m.st().wire.is_empty(), "nothing clocked without the chip select");
    assert_eq!(m.st().cr1 & CR1_SSE, 0);
}

#[test]
fn pl022_native_chip_select_frames_one_fifo() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &native_cfg()).unwrap());
    b.apply(0, 0, 1_000_000, false).unwrap();
    assert_eq!(b.transfer(0, &[0; 9], &mut [0; 9]), Err(SpiError::TooLong));
    assert!(m.st().wire.is_empty());
    assert_eq!(b.transfer(0, &[0; 8], &mut [0; 8]), Ok(()));
    assert_eq!(b.apply(0, 0, 1_000_000, true), Err(SpiError::CannotHold));
}

/// **Canary** `spi-pl022-timeout-canary`: a controller that never shifts
/// answers success.
#[test]
fn pl022_a_stuck_controller_times_out_within_the_wire_budget() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &gpio_cfg(5)).unwrap());
    b.apply(0, 0, 1_000_000, false).unwrap();
    m.0.borrow_mut().stuck = true;
    assert_eq!(b.transfer(0, &[1, 2], &mut [0; 2]), Err(SpiError::Timeout));
    assert!(pins::high(5), "released");
    assert_eq!(m.st().cr1 & CR1_SSE, 0, "disabled");
}

/// **Canary** `spi-pl022-overrun-canary`: a lost byte is not seen.
#[test]
fn pl022_an_overrun_fails_the_transfer() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &native_cfg()).unwrap());
    b.apply(0, 0, 1_000_000, false).unwrap();
    m.0.borrow_mut().overrun_at = Some(2);
    let r = b.transfer(0, &[1, 2, 3], &mut [0; 3]);
    assert_eq!(r, Err(SpiError::Overrun));
    assert_eq!(m.st().ris & 1, 0, "the overrun is cleared");
}

#[test]
fn pl022_no_floor_keeps_setup() {
    let m = Model::new();
    let mut b = Bus::new(Pl022::probe(&m, ticks(), &gpio_cfg(5)).unwrap());
    assert_eq!(b.apply(0, 0, 1_000, false), Ok(()));
}

/// **Canary** `spi-floor-canary`: a setup below the floor is programmed.
#[test]
fn pl022_below_floor_refused() {
    let m = Model::new();
    let mut b = Bus::with_policy(Pl022::probe(&m, ticks(), &gpio_cfg(5)).unwrap(), Policy::new(10_000, 0));
    assert_eq!(b.apply(0, 0, 9_999, false), Err(SpiError::BelowFloor));
    assert_eq!(b.apply(0, 0, 10_000, false), Ok(()));
    assert_eq!(b.transfer(0, &[1], &mut [0]), Ok(()));
}

/// **Canary** `spi-step-hold-canary`: a step runs to the end of the
/// transfer, whatever the bound.
#[test]
fn pl022_step_hold_is_bounded() {
    let (m, clock) = (Model::new(), Clock::new());
    let bus = RefCell::new(Bus::with_policy(Pl022::probe(&m, clock.clone(), &gpio_cfg(5)).unwrap(), Policy::new(0, 4)));
    bus.borrow_mut().apply(0, 0, 10_000_000, false).unwrap();
    let tx: Vec<u8> = (0..200u8).collect();
    let h = run_stepped(&bus, &clock, 0, &tx, Some(1));
    assert_eq!(h.result, Ok(()));
    assert!(h.rx.iter().zip(&tx).all(|(r, t)| *r == !*t), "every byte back, in order");
    assert!(h.locks > 4, "split into steps: {}", h.locks);
    assert!(h.longest <= 4 + 4, "a step held {} ticks of a 4 tick bound", h.longest);
    assert!(m.st().violations.is_empty(), "{:?}", m.st().violations);
}

/// **Canary** `spi-stall-wall-clock-canary`: the stall is judged before the
/// block is read.
#[test]
fn pl022_descheduled_is_no_stall() {
    let (m, clock) = (Model::new(), Clock::new());
    let bus = RefCell::new(Bus::with_policy(Pl022::probe(&m, clock.clone(), &gpio_cfg(5)).unwrap(), Policy::new(0, 4)));
    bus.borrow_mut().apply(0, 0, 1_000_000, false).unwrap();
    let tx: Vec<u8> = (0..64u8).collect();
    let h = run_stepped(&bus, &clock, 0, &tx, Some(10_000_000));
    assert_eq!(h.result, Ok(()), "ten seconds between two steps, and the bytes are in the FIFO");
    assert!(h.rx.iter().zip(&tx).all(|(r, t)| *r == !*t));
}

#[test]
fn pl022_a_stall_times_out() {
    let (m, clock) = (Model::new(), Clock::new());
    let bus = RefCell::new(Bus::with_policy(Pl022::probe(&m, clock.clone(), &gpio_cfg(5)).unwrap(), Policy::new(0, 4)));
    bus.borrow_mut().apply(0, 0, 1_000_000, false).unwrap();
    m.0.borrow_mut().stuck = true;
    let h = run_stepped(&bus, &clock, 0, &[1, 2, 3], None);
    assert_eq!(h.result, Err(SpiError::Timeout));
    assert!(clock.peek() < crate::spi_ctl::wire_budget_us(3, 1_000_000) + 10, "within the budget of the whole transfer");
    assert!(pins::high(5), "released");
    assert!(bus.borrow_mut().apply(0, 0, 1_000_000, false).is_ok(), "the session ended");
}
