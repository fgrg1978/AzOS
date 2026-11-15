// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/drivers/bus/src/spi_dw.rs` against a register-level model of the
//! DesignWare APB SSI, behind the bus rules of `spi_ctl`.
//!
//! The model has its own literals, read from Linux's `spi-dw.h` and
//! `spi-dw-core.c` (the databook is not in the tree): none of its offsets or
//! bits come from the driver's table. What it enforces: CTRLR0 and BAUDR take
//! writes only while SSIENR is 0, and clearing SSIENR empties both FIFOs;
//! BAUDR's bit 0 does not exist (an odd divider runs one faster); the block
//! clocks only with a SER bit set and a byte in the transmit FIFO, and its own
//! chip select drops whenever that FIFO runs empty, so the bytes of one
//! assertion share a frame number; TXFTLR holds values below the FIFO depth,
//! SER only the bits of the lines the IP has, CTRLR0's DFS 3:0 nothing on an
//! IP built with 32-bit frames; a received byte past the FIFO is an overrun
//! (RISR.RXOI) and is lost.

use super::spi_ctl_tests::{pins, run_stepped, Clock};
use crate::spi_ctl::{Bus, CsEntry, CsGpios, Policy, SpiError};
use crate::spi_dw::{divider, Config, DwSsi, ProbeError};
use azos_drvkit::fake::FakeTicks;
use azos_drvkit::{Mmio, Width};
use std::cell::RefCell;
use std::collections::VecDeque;

// ── The model's own reading of the driver sources ───────────────────────────

const R_CTRLR0: usize = 0x00;
const R_SSIENR: usize = 0x08;
const R_SER: usize = 0x10;
const R_BAUDR: usize = 0x14;
const R_TXFTLR: usize = 0x18;
const R_TXFLR: usize = 0x20;
const R_RXFLR: usize = 0x24;
const R_SR: usize = 0x28;
const R_IMR: usize = 0x2c;
const R_RISR: usize = 0x34;
const R_ICR: usize = 0x48;
const R_DMACR: usize = 0x4c;
const R_VERSION: usize = 0x5c;
const R_DR: usize = 0x60;

const RXOI: u32 = 1 << 3;

#[derive(Clone, Copy, Debug)]
struct WireByte {
    out: u8,
    ctrlr0: u32,
    sckdv: u32,
    ser: u32,
    frame: usize,
    gpio_low: bool,
}

struct St {
    depth: usize,
    native: u32,
    dfs32: bool,
    ctrlr0: u32,
    enabled: bool,
    ser: u32,
    baudr: u32,
    txftlr: u32,
    imr: u32,
    dmacr: u32,
    risr: u32,
    tx: VecDeque<u8>,
    rx: VecDeque<u8>,
    frame: usize,
    in_frame: bool,
    wire: Vec<WireByte>,
    violations: Vec<String>,
    stuck: bool,
    overrun_at: Option<usize>,
    cs_pin: u32,
}

struct Model(RefCell<St>);

impl Model {
    fn new(depth: usize, native: u32, dfs32: bool) -> Self {
        Model(RefCell::new(St {
            depth,
            native,
            dfs32,
            ctrlr0: 0x7,
            enabled: true,
            ser: 0,
            baudr: 0,
            txftlr: 0,
            imr: 0x3F,
            dmacr: 0,
            risr: 0,
            tx: VecDeque::new(),
            rx: VecDeque::new(),
            frame: 0,
            in_frame: false,
            wire: Vec::new(),
            violations: Vec::new(),
            stuck: false,
            overrun_at: None,
            cs_pin: 3,
        }))
    }

    /// One byte out per register access; the device answers the byte plus one.
    fn shift(s: &mut St) {
        if !s.enabled || s.ser == 0 || s.stuck {
            return;
        }
        let Some(b) = s.tx.pop_front() else {
            s.in_frame = false;
            return;
        };
        if !s.in_frame {
            s.frame += 1;
            s.in_frame = true;
        }
        s.wire.push(WireByte {
            out: b,
            ctrlr0: s.ctrlr0,
            sckdv: s.baudr & 0xFFFE,
            ser: s.ser,
            frame: s.frame,
            gpio_low: !pins::high(s.cs_pin),
        });
        if s.rx.len() == s.depth || s.overrun_at == Some(s.wire.len()) {
            s.risr |= RXOI;
        } else {
            s.rx.push_back(b.wrapping_add(1));
        }
        if s.tx.is_empty() {
            s.in_frame = false;
        }
    }

    fn rd(&self, off: usize) -> u32 {
        let mut s = self.0.borrow_mut();
        let v = match off {
            R_CTRLR0 => s.ctrlr0,
            R_SSIENR => s.enabled as u32,
            R_SER => s.ser,
            R_BAUDR => s.baudr,
            R_TXFTLR => s.txftlr,
            R_TXFLR => s.tx.len() as u32,
            R_RXFLR => s.rx.len() as u32,
            R_SR => {
                let busy = s.enabled && s.ser != 0 && !s.tx.is_empty() && !s.stuck;
                (busy as u32) | ((s.tx.len() < s.depth) as u32) << 1 | (s.tx.is_empty() as u32) << 2
                    | (!s.rx.is_empty() as u32) << 3
            }
            R_IMR => s.imr,
            R_RISR => s.risr,
            R_ICR => {
                let v = s.risr;
                s.risr = 0;
                v
            }
            R_DMACR => s.dmacr,
            R_VERSION => 0x3430_312a,
            R_DR => s.rx.pop_front().map_or(0, u32::from),
            o => panic!("read of {o:#x}: no such SSI register"),
        };
        Self::shift(&mut s);
        v
    }

    fn wr(&self, off: usize, v: u32) {
        let mut s = self.0.borrow_mut();
        match off {
            R_CTRLR0 | R_BAUDR if s.enabled => s.violations.push(format!("{off:#x} written while enabled")),
            R_CTRLR0 => s.ctrlr0 = if s.dfs32 { v & !0xF } else { v & 0xFFFF },
            R_BAUDR => s.baudr = v & 0xFFFF,
            R_SSIENR => {
                s.enabled = v & 1 != 0;
                if !s.enabled {
                    s.tx.clear();
                    s.rx.clear();
                    s.in_frame = false;
                }
            }
            R_SER => s.ser = v & ((1 << s.native) - 1),
            R_TXFTLR => s.txftlr = v % s.depth as u32,
            R_IMR => s.imr = v & 0x3F,
            R_DMACR => s.dmacr = v & 0x3,
            R_DR => {
                if s.tx.len() < s.depth {
                    s.tx.push_back(v as u8);
                } else {
                    s.violations.push("DR written with the transmit FIFO full".into());
                }
            }
            o => panic!("write of {o:#x}: no such writable SSI register"),
        }
        Self::shift(&mut s);
    }

    fn st(&self) -> std::cell::Ref<'_, St> {
        self.0.borrow()
    }
}

impl Mmio for &Model {
    fn load(&self, off: usize, w: Width) -> u64 {
        assert_eq!(w, Width::W32, "the SSI's registers are words (reg-io-width 4)");
        self.rd(off) as u64
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        assert_eq!(w, Width::W32, "the SSI's registers are words (reg-io-width 4)");
        self.wr(off, v as u32)
    }
    fn base(&self) -> usize {
        0x1f_0005_0000
    }
}

const CLK: u32 = 200_000_000;

fn ticks() -> FakeTicks {
    FakeTicks::new(1_000_000, 1)
}

fn native_cfg() -> Config {
    Config { clk_hz: CLK, num_cs: None, io_width: 4, cs: CsGpios::default() }
}

fn gpio_cfg(pin: u32) -> Config {
    let mut cs = CsGpios { drive: Some(pins::drive), ..CsGpios::default() };
    cs.entries[0] = Some(CsEntry::Gpio(pin));
    Config { cs, ..native_cfg() }
}

/// The best `ssi_clk / SCKDV` at or below `hz` (the exact rate may not
/// exceed it) over every even SCKDV; the rate rounded down.
fn best_rate(clk: u32, hz: u32) -> Option<u32> {
    (2..=0xFFFEu64).step_by(2).find(|&d| u64::from(clk) <= u64::from(hz) * d).map(|d| (u64::from(clk) / d) as u32)
}

/// **Canary** `spi-dw-odd-divider-canary`: an odd SCKDV, which the block runs
/// one faster than asked.
#[test]
fn dw_divider_is_even_and_the_fastest_rate_not_above_the_request() {
    for clk in [CLK, 100_000_000, 133_333_333] {
        for hz in [50_000_000, 30_000_000, 10_000_000, 7_000_000, 1_000_000, 100_000, 5_000] {
            let d = divider(clk, hz);
            assert_eq!(d.map(|d| d.1), best_rate(clk, hz), "{clk} Hz in, {hz} Hz asked");
            if let Some((div, rate)) = d {
                assert!(div % 2 == 0 && (2..=0xFFFE).contains(&div), "SCKDV {div}");
                assert_eq!(rate, clk / div);
            }
        }
    }
    assert_eq!(divider(CLK, 3_000), None, "below {} / 65534", CLK);
}

#[test]
fn dw_probe_learns_the_fifo_the_chip_selects_and_the_frame_field() {
    let m = Model::new(16, 2, false);
    let c = DwSsi::probe(&m, ticks(), &native_cfg()).unwrap();
    let f = c.found();
    assert_eq!((f.fifo, f.native_cs, f.dfs32, f.version), (16, 2, false, 0x3430_312a));
    {
        let s = m.st();
        assert!(!s.enabled, "left disabled");
        assert_eq!((s.ser, s.imr, s.txftlr), (0, 0, 0), "no slave, interrupts masked, threshold back to 0");
    }
    let m = Model::new(64, 4, true);
    let c = DwSsi::probe(&m, ticks(), &Config { num_cs: Some(1), ..native_cfg() }).unwrap();
    assert_eq!((c.found().fifo, c.found().native_cs, c.found().dfs32), (64, 1, true), "num-cs stands for the IP");
    let m = Model::new(1, 1, false);
    assert!(matches!(DwSsi::probe(&m, ticks(), &native_cfg()), Err(ProbeError::NoFifo)));
    let m = Model::new(16, 1, false);
    assert!(matches!(DwSsi::probe(&m, ticks(), &Config { io_width: 2, ..native_cfg() }), Err(ProbeError::IoWidth(2))));
    assert!(matches!(DwSsi::probe(&m, ticks(), &Config { clk_hz: 0, ..native_cfg() }), Err(ProbeError::NoClock)));
    assert!(matches!(DwSsi::probe(&m, ticks(), &Config { num_cs: Some(0), ..native_cfg() }), Err(ProbeError::NoChipSelect)));
}

#[test]
fn dw_transfer_is_full_duplex_in_the_programmed_mode_and_rate() {
    for dfs32 in [false, true] {
        let m = Model::new(16, 2, dfs32);
        let mut b = Bus::new(DwSsi::probe(&m, ticks(), &native_cfg()).unwrap());
        for mode in 0..4u8 {
            m.0.borrow_mut().wire.clear();
            b.apply(1, mode, 7_000_000, false).unwrap();
            let tx = [0x9F, 0x00, 0x00, 0x00];
            let mut rx = [0u8; 4];
            assert_eq!(b.transfer(1, &tx, &mut rx), Ok(()));
            assert_eq!(rx, [0xA0, 1, 1, 1]);
            let s = m.st();
            assert_eq!(s.wire.iter().map(|w| w.out).collect::<Vec<_>>(), tx);
            for w in &s.wire {
                let dfs = if dfs32 { w.ctrlr0 >> 16 & 0x1F } else { w.ctrlr0 & 0xF };
                assert_eq!(dfs, 7, "8-bit frames");
                assert_eq!(w.ctrlr0 >> 4 & 3, 0, "Motorola SPI");
                assert_eq!(w.ctrlr0 >> 6 & 1, u32::from(mode & 1), "SCPHA");
                assert_eq!(w.ctrlr0 >> 7 & 1, u32::from(mode >> 1), "SCPOL");
                assert_eq!(w.ctrlr0 >> 8 & 3, 0, "transmit and receive");
                assert_eq!(w.ser, 0b10, "chip select 1's line");
                assert_eq!(Some(CLK / w.sckdv), best_rate(CLK, 7_000_000), "the divider on the wire");
            }
            assert!(s.violations.is_empty(), "{:?}", s.violations);
            assert!(!s.enabled && s.ser == 0, "disabled, no slave selected after the transfer");
        }
    }
}

/// **Canary** `spi-dw-native-cs-canary`: SER is set before the FIFO is
/// loaded, the line drops between bytes and one transfer is several frames.
#[test]
fn dw_a_native_chip_select_is_one_assertion_per_transfer() {
    let m = Model::new(8, 1, false);
    let mut b = Bus::new(DwSsi::probe(&m, ticks(), &native_cfg()).unwrap());
    b.apply(0, 0, 10_000_000, false).unwrap();
    b.transfer(0, &[1, 2, 3, 4, 5, 6, 7, 8], &mut [0; 8]).unwrap();
    b.transfer(0, &[9, 10], &mut [0; 2]).unwrap();
    let frames: Vec<usize> = m.st().wire.iter().map(|w| w.frame).collect();
    assert_eq!(frames, [1, 1, 1, 1, 1, 1, 1, 1, 2, 2], "one assertion per transfer");
    assert_eq!(b.transfer(0, &[0; 9], &mut [0; 9]), Err(SpiError::TooLong), "more than the FIFO");
}

#[test]
fn dw_a_gpio_chip_select_frames_any_length_with_a_fifo_in_flight() {
    let m = Model::new(8, 1, false);
    let mut b = Bus::new(DwSsi::probe(&m, ticks(), &gpio_cfg(3)).unwrap());
    let _ = pins::take_log();
    b.apply(0, 3, 25_000_000, false).unwrap();
    let tx: Vec<u8> = (0..65).collect();
    let mut rx = [0u8; 65];
    assert_eq!(b.transfer(0, &tx, &mut rx), Ok(()));
    assert!(rx.iter().zip(&tx).all(|(r, t)| *r == t.wrapping_add(1)));
    let s = m.st();
    assert_eq!(s.risr & RXOI, 0, "no overrun");
    assert!(s.wire.iter().all(|w| w.gpio_low && w.ser != 0), "the GPIO low and a SER bit set for every byte");
    assert!(s.violations.is_empty(), "{:?}", s.violations);
    assert_eq!(pins::take_log(), [(3, false), (3, true)]);
}

/// **Canary** `spi-dw-timeout-canary`: a controller that never shifts
/// answers success.
#[test]
fn dw_a_stuck_controller_times_out_within_the_wire_budget() {
    let m = Model::new(8, 1, false);
    let mut b = Bus::new(DwSsi::probe(&m, ticks(), &gpio_cfg(3)).unwrap());
    b.apply(0, 0, 1_000_000, false).unwrap();
    m.0.borrow_mut().stuck = true;
    assert_eq!(b.transfer(0, &[1, 2], &mut [0; 2]), Err(SpiError::Timeout));
    assert!(pins::high(3), "released");
    assert!(!m.st().enabled && m.st().ser == 0);
}

/// **Canary** `spi-dw-overrun-canary`: a lost byte is not seen.
#[test]
fn dw_an_overrun_fails_the_transfer() {
    let m = Model::new(8, 1, false);
    let mut b = Bus::new(DwSsi::probe(&m, ticks(), &native_cfg()).unwrap());
    b.apply(0, 0, 1_000_000, false).unwrap();
    m.0.borrow_mut().overrun_at = Some(2);
    assert_eq!(b.transfer(0, &[1, 2, 3], &mut [0; 3]), Err(SpiError::Overrun));
}

#[test]
fn dw_no_floor_keeps_setup() {
    let m = Model::new(8, 1, false);
    let mut b = Bus::new(DwSsi::probe(&m, ticks(), &gpio_cfg(3)).unwrap());
    assert_eq!(b.apply(0, 0, 4_000, false), Ok(()));
}

/// **Canary** `spi-floor-canary`: a setup below the floor is programmed.
#[test]
fn dw_below_floor_refused() {
    let m = Model::new(8, 1, false);
    let mut b = Bus::with_policy(DwSsi::probe(&m, ticks(), &gpio_cfg(3)).unwrap(), Policy::new(10_000, 0));
    assert_eq!(b.apply(0, 0, 9_999, false), Err(SpiError::BelowFloor));
    assert_eq!(b.apply(0, 0, 10_000, false), Ok(()));
    assert_eq!(b.transfer(0, &[1], &mut [0]), Ok(()));
}

/// **Canary** `spi-step-hold-canary`: a step runs to the end of the
/// transfer, whatever the bound.
#[test]
fn dw_step_hold_is_bounded() {
    let (m, clock) = (Model::new(8, 1, false), Clock::new());
    let bus = RefCell::new(Bus::with_policy(DwSsi::probe(&m, clock.clone(), &gpio_cfg(3)).unwrap(), Policy::new(0, 4)));
    bus.borrow_mut().apply(0, 0, 10_000_000, false).unwrap();
    let tx: Vec<u8> = (0..200u8).collect();
    let h = run_stepped(&bus, &clock, 0, &tx, Some(1));
    assert_eq!(h.result, Ok(()));
    assert!(h.rx.iter().zip(&tx).all(|(r, t)| *r == t.wrapping_add(1)), "every byte back, in order");
    assert!(h.locks > 4, "split into steps: {}", h.locks);
    assert!(h.longest <= 4 + 4, "a step held {} ticks of a 4 tick bound", h.longest);
    assert!(m.st().violations.is_empty(), "{:?}", m.st().violations);
}

/// **Canary** `spi-stall-wall-clock-canary`: the stall is judged before the
/// block is read.
#[test]
fn dw_descheduled_is_no_stall() {
    let (m, clock) = (Model::new(8, 1, false), Clock::new());
    let bus = RefCell::new(Bus::with_policy(DwSsi::probe(&m, clock.clone(), &gpio_cfg(3)).unwrap(), Policy::new(0, 4)));
    bus.borrow_mut().apply(0, 0, 1_000_000, false).unwrap();
    let tx: Vec<u8> = (0..64u8).collect();
    let h = run_stepped(&bus, &clock, 0, &tx, Some(10_000_000));
    assert_eq!(h.result, Ok(()), "ten seconds between two steps, and the bytes are in the FIFO");
    assert!(h.rx.iter().zip(&tx).all(|(r, t)| *r == t.wrapping_add(1)));
}

#[test]
fn dw_a_stall_times_out() {
    let (m, clock) = (Model::new(8, 1, false), Clock::new());
    let bus = RefCell::new(Bus::with_policy(DwSsi::probe(&m, clock.clone(), &gpio_cfg(3)).unwrap(), Policy::new(0, 4)));
    bus.borrow_mut().apply(0, 0, 1_000_000, false).unwrap();
    m.0.borrow_mut().stuck = true;
    let h = run_stepped(&bus, &clock, 0, &[1, 2, 3], None);
    assert_eq!(h.result, Err(SpiError::Timeout));
    assert!(clock.peek() < crate::spi_ctl::wire_budget_us(3, 1_000_000) + 10, "within the budget of the whole transfer");
    assert!(pins::high(3), "released");
    assert!(bus.borrow_mut().apply(0, 0, 1_000_000, false).is_ok(), "the session ended");
}
