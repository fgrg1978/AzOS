// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The JH7110 pad controllers: SYS IOMUX CFG (`starfive,jh7110-sys-pinctrl`,
//! TRM 2.8.7, base `0x1304_0000`, Table 2-4 "System IOMUX") and AON IOMUX CFG
//! (`starfive,jh7110-aon-pinctrl`, TRM 2.8.8, base `0x1702_0000`, Table 2-4
//! "AON GPIO"). One model, two register layouts.
//!
//! A pad has two independent halves.
//!
//! The mux half ties a pad to a signal (TRM 2.7.6.3.2). Output data comes
//! from GPO `dout`. Output enable comes from GPEN `doen`. A GPI reads the
//! pad when its `sig_in` slot holds the pad number plus 2. Index 0 and 1 of
//! `dout` and `doen` are the constants low and high. `doen` 0 leaves the
//! output enabled, 1 forces an input (Table 2-41). The three registers pack
//! four pads or signals per word, one byte each:
//!
//! | | SYS | AON |
//! |---|---|---|
//! | `doen` | `0x00`, 6 bits, index 0..=49 (T2-579..T2-594) | `0x00`, 3 bits, index 0..=5 (T2-753) |
//! | `dout` | `0x40`, 7 bits, index 0..=107 (T2-595..T2-610) | `0x04`, 4 bits, index 0..=9 (T2-754) |
//! | `sig_in` | `0x80`, 7 bits, GPI 0..=90 (T2-611..T2-633) | `0x08`, 3 bits, GPI 0..=3 (T2-755) |
//! | muxable pads | GPIO0..=63 (pins 0..=63) | RGPIO0..=3 (pins 1..=4) |
//!
//! The pad-configuration half is one register per pad (`pad_cfg`). The
//! registers of the SYS block start at `0x120` and those of the AON block at
//! `0x30`, one word per pin:
//!
//! ```text
//!  7  POS    power-on-start: active pull-down on loss of core power
//!  6  SMT    Schmitt trigger
//!  5  SLEW   slow (0) / fast (1)
//!  4  PD     pull-down
//!  3  PU     pull-up
//!  2:1 DS    drive strength: 2, 4, 8, 12 mA
//!  0  IE     input enable (receiver)
//! ```
//!
//! (Tables 2-651..2-745 and 2-765..2-769.) SYS pins 0..=63 are GPIO0..63,
//! 64..=74 are SD0 (clock, command, data 0..7, strobe), 75..=88 are GMAC1,
//! 89..=94 are QSPI (SCLK, CSn0, data 0..3). AON 0 is TESTEN, 1..=4 are
//! RGPIO0..3, 5 is RSTN, 7 is RTC, 9 is OSC, 10..=23 are GMAC0. GMAC pads
//! have no pad register here, only a 2-bit IO-voltage select
//! (T2-726..T2-739, T2-773..T2-786). That select is a rail, not a pad
//! property, so those pads take no mux, bias, or configuration. TESTEN has
//! only POS. RSTN has only SMT and POS. RTC and OSC have only DS (T2-765,
//! T2-770..T2-772). Requesting a property the pad lacks returns `Unsupported`.
//!
//! A third register per pad picks a special function (`func_sel`, "Function
//! 0..3" of Table 2-39), for GPIO6..63 and one GMAC pad of each block
//! (T2-746..T2-751, T2-787). The field is 2 or 3 bits at an irregular offset,
//! so the positions are a table.
//!
//! The pad controller decodes its own `pinmux` words. The framework passes
//! them through untouched:
//!
//! ```text
//!  gpiomux  31 = 0   30:24 gpi    23:16 doen   15:8 dout     7:0 pin
//!  funcsel  31 = 1                            15:8 function   7:0 pin
//! ```
//!
//! `gpi` is the GPI index, or [`GPI_NONE`] for an output-only signal. `dout`
//! is the GPO index, or [`DOUT_NONE`] for an input-only one. [`gpiomux`] and
//! [`funcsel`] pack the words. Write output data, then the input mapping,
//! then output enable. That order keeps the pad from glitching.
//!
//! Not in this driver: slew and power-on-start (the framework has no
//! property for them), the GMAC voltage selects, the DVP function selects
//! (T2-751 and T2-752 name signals, not pads), and the GPIO interrupt
//! registers (`0xdc`.. on SYS, `0x0c`.. on AON). Interrupts belong to the
//! GPIO driver. [verify] Drive-strength code `11` is 12 mA. T2-651 prints
//! the last row as `01` again. That is a typo.

use crate::pinctrl::{Bias, Conf, PinctrlOps};
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

pub const SYS_IOMUX_COMPATIBLE: &str = "starfive,jh7110-sys-pinctrl";
pub const AON_IOMUX_COMPATIBLE: &str = "starfive,jh7110-aon-pinctrl";

/// `gpi` for an output-only signal. No input mapping is written.
pub const GPI_NONE: u32 = 0x7f;
/// `dout` for an input-only signal (TRM 2.7.6.3.2, "GPO signal: none").
/// The pad's output data is left alone.
pub const DOUT_NONE: u32 = 0xff;

const FUNCSEL: u32 = 1 << 31;

/// `pinmux` word routing `pin` to output `dout`, enable `doen`, input `gpi`.
pub const fn gpiomux(pin: u32, dout: u32, doen: u32, gpi: u32) -> u32 {
    (gpi & 0x7f) << 24 | (doen & 0xff) << 16 | (dout & 0xff) << 8 | (pin & 0xff)
}

/// `pinmux` word selecting special function `func` (0..=3) of `pin`.
pub const fn funcsel(pin: u32, func: u32) -> u32 {
    FUNCSEL | (func & 0xff) << 8 | (pin & 0xff)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Block {
    Sys,
    Aon,
}

#[derive(Clone, Copy)]
struct Fld {
    shift: u32,
    width: u32,
}

impl Fld {
    const fn mask(self) -> u32 {
        ((1u32 << self.width) - 1) << self.shift
    }
}

#[derive(Clone, Copy)]
struct Pad {
    off: usize,
    ie: Option<Fld>,
    ds: Option<Fld>,
    pu: Option<Fld>,
    pd: Option<Fld>,
    smt: Option<Fld>,
}

/// GPIO, SD0, and QSPI on SYS. RGPIO on AON.
const FULL: Pad = Pad {
    off: 0,
    ie: Some(Fld { shift: 0, width: 1 }),
    ds: Some(Fld { shift: 1, width: 2 }),
    pu: Some(Fld { shift: 3, width: 1 }),
    pd: Some(Fld { shift: 4, width: 1 }),
    smt: Some(Fld { shift: 6, width: 1 }),
};
const NONE: Pad = Pad { off: 0, ie: None, ds: None, pu: None, pd: None, smt: None };

#[derive(Clone, Copy)]
struct Layout {
    doen: Fld,
    doen_max: u32,
    dout_off: usize,
    dout: Fld,
    dout_max: u32,
    sig_in_off: usize,
    sig_in: Fld,
    gpi_max: u32,
    mux_first: u32,
    mux_count: u32,
    /// Address of pin 0's pad-configuration register.
    pad_base: usize,
    /// Function selects as `(pin, offset, shift, width)`.
    func_sel: &'static [(u32, u16, u8, u8)],
}

const SYS: Layout = Layout {
    doen: Fld { shift: 0, width: 6 },
    doen_max: 49,
    dout_off: 0x40,
    dout: Fld { shift: 0, width: 7 },
    dout_max: 107,
    sig_in_off: 0x80,
    sig_in: Fld { shift: 0, width: 7 },
    gpi_max: 90,
    mux_first: 0,
    mux_count: 64,
    pad_base: 0x120,
    func_sel: SYS_FUNC_SEL,
};

const AON: Layout = Layout {
    doen: Fld { shift: 0, width: 3 },
    doen_max: 5,
    dout_off: 0x4,
    dout: Fld { shift: 0, width: 4 },
    dout_max: 9,
    sig_in_off: 0x8,
    sig_in: Fld { shift: 0, width: 3 },
    gpi_max: 3,
    mux_first: 1,
    mux_count: 4,
    pad_base: 0x30,
    func_sel: &[(17, 0x90, 0, 2)],
};

/// SYS function selects, in pin order (T2-746..T2-751).
const SYS_FUNC_SEL: &[(u32, u16, u8, u8)] = &[
    (6, 0x2b0, 0, 2),
    (7, 0x2b0, 2, 3),
    (8, 0x2b0, 5, 3),
    (9, 0x2b0, 8, 3),
    (10, 0x29c, 2, 3),
    (11, 0x29c, 5, 3),
    (12, 0x29c, 8, 3),
    (13, 0x29c, 11, 3),
    (14, 0x29c, 14, 3),
    (15, 0x29c, 17, 3),
    (16, 0x29c, 20, 3),
    (17, 0x29c, 23, 3),
    (18, 0x29c, 26, 3),
    (19, 0x29c, 29, 3),
    (20, 0x2a0, 0, 3),
    (21, 0x2a0, 3, 3),
    (22, 0x2a0, 6, 3),
    (23, 0x2a0, 9, 3),
    (24, 0x2a0, 12, 3),
    (25, 0x2a0, 15, 3),
    (26, 0x2a0, 18, 3),
    (27, 0x2a0, 21, 3),
    (28, 0x2a0, 24, 3),
    (29, 0x2a0, 27, 3),
    (30, 0x2a4, 0, 3),
    (31, 0x2a4, 3, 3),
    (32, 0x2a4, 6, 3),
    (33, 0x2a4, 9, 3),
    (34, 0x2a4, 12, 3),
    (35, 0x2a4, 15, 2),
    (36, 0x2a4, 17, 3),
    (37, 0x2a4, 20, 3),
    (38, 0x2a4, 23, 3),
    (39, 0x2a4, 26, 3),
    (40, 0x2a4, 29, 3),
    (41, 0x2a8, 0, 3),
    (42, 0x2a8, 3, 3),
    (43, 0x2a8, 6, 3),
    (44, 0x2a8, 9, 3),
    (45, 0x2a8, 12, 3),
    (46, 0x2a8, 15, 3),
    (47, 0x2a8, 18, 3),
    (48, 0x2a8, 21, 3),
    (49, 0x2a8, 24, 3),
    (50, 0x2a8, 27, 3),
    (51, 0x2a8, 30, 2),
    (52, 0x2ac, 0, 2),
    (53, 0x2ac, 2, 2),
    (54, 0x2ac, 4, 2),
    (55, 0x2ac, 6, 3),
    (56, 0x2ac, 9, 3),
    (57, 0x2ac, 12, 3),
    (58, 0x2ac, 15, 3),
    (59, 0x2ac, 18, 3),
    (60, 0x2ac, 21, 3),
    (61, 0x2ac, 24, 3),
    (62, 0x2ac, 27, 3),
    (63, 0x2ac, 30, 2),
    (82, 0x29c, 0, 2),
];

/// The other driver of the SYS block's `dout` and `doen` words, which is the GPIO driver. It owns their lock, and a stop
/// writes `dout` with no lock at all, so while it is bound a pad's entry is changed through it. Pin and selector in; `None`:
/// it does not drive this block now, the caller writes the word. `false`: refused, a stop holds the pin.
#[derive(Clone, Copy)]
pub struct PadWords {
    pub dout: fn(pin: u32, sel: u32) -> Option<bool>,
    pub doen: fn(pin: u32, sel: u32) -> Option<bool>,
}

/// Pad controller for one block, SYS or AON.
pub struct Jh7110Iomux<M> {
    win: M,
    block: Block,
    shared: Option<PadWords>,
}

impl<M: Mmio> Jh7110Iomux<M> {
    /// SYS block. Registers start at the base of `win` (`0x1304_0000`).
    pub const fn sys(win: M) -> Self {
        Jh7110Iomux { win, block: Block::Sys, shared: None }
    }

    /// AON block. Registers start at the base of `win` (`0x1702_0000`).
    pub const fn aon(win: M) -> Self {
        Jh7110Iomux { win, block: Block::Aon, shared: None }
    }

    /// The block named by `compatible`, over the window for the node's `reg`.
    pub fn from_dt(fdt: &crate::Fdt<'_>, node: crate::NodeId, open: &mut impl Open<M>) -> Option<Self> {
        if !fdt.is_available(node) {
            return None;
        }
        let make: fn(M) -> Self = if fdt.is_compatible(node, SYS_IOMUX_COMPATIBLE) {
            Self::sys
        } else if fdt.is_compatible(node, AON_IOMUX_COMPATIBLE) {
            Self::aon
        } else {
            return None;
        };
        let (base, size) = fdt.reg(node)?;
        open.open(base, size).map(make)
    }

    fn layout(&self) -> &'static Layout {
        match self.block {
            Block::Sys => &SYS,
            Block::Aon => &AON,
        }
    }

    fn rmw(&self, a: usize, f: Fld, val: u32) {
        let v = self.win.read32(a);
        self.win.write32(a, (v & !f.mask()) | ((val << f.shift) & f.mask()));
    }

    /// Byte lane of entry `i` in the bank at `off`. Four entries per word.
    fn lane(off: usize, i: u32, f: Fld) -> (usize, Fld) {
        (off + 4 * (i / 4) as usize, Fld { shift: 8 * (i % 4) + f.shift, width: f.width })
    }

    /// Config register for `pin`. A voltage-select-only pad is `Unsupported`.
    /// A number the TRM does not name is `BadSpec`.
    fn pad(&self, pin: u32) -> Result<Pad> {
        let l = self.layout();
        let at = |p: Pad| Pad { off: l.pad_base + 4 * pin as usize, ..p };
        match (self.block, pin) {
            (Block::Sys, 0..=74) | (Block::Sys, 89..=94) => Ok(at(FULL)),
            (Block::Sys, 75..=88) => Err(Error::Unsupported),
            (Block::Aon, 0) => Ok(at(NONE)),
            (Block::Aon, 1..=4) => Ok(at(FULL)),
            (Block::Aon, 5) => Ok(at(Pad { smt: Some(Fld { shift: 0, width: 1 }), ..NONE })),
            (Block::Aon, 7) | (Block::Aon, 9) => Ok(at(Pad { ds: Some(Fld { shift: 0, width: 2 }), ..NONE })),
            (Block::Aon, 10..=23) => Err(Error::Unsupported),
            _ => Err(Error::BadSpec),
        }
    }

    /// Change `dout` and `doen` entries through `w`. The AON block has no other driver.
    pub fn share(&mut self, w: PadWords) {
        if self.block == Block::Sys {
            self.shared = Some(w);
        }
    }

    /// Entry `n` of the bank at `off`, through its other driver when that one is bound.
    fn select(&self, via: Option<fn(u32, u32) -> Option<bool>>, off: usize, n: u32, f: Fld, sel: u32) -> Result<()> {
        match via.and_then(|other| other(n, sel)) {
            Some(true) => Ok(()),
            Some(false) => Err(Error::Constraint),
            None => {
                let (a, f) = Self::lane(off, n, f);
                self.rmw(a, f, sel);
                Ok(())
            }
        }
    }

    fn gpiomux(&self, word: u32) -> Result<()> {
        let l = self.layout();
        let pin = word & 0xff;
        let dout = (word >> 8) & 0xff;
        let doen = (word >> 16) & 0xff;
        let gpi = (word >> 24) & 0x7f;
        if pin < l.mux_first
            || pin >= l.mux_first + l.mux_count
            || (dout != DOUT_NONE && dout > l.dout_max)
            || doen > l.doen_max
        {
            return Err(Error::BadSpec);
        }
        if gpi != GPI_NONE && gpi > l.gpi_max {
            return Err(Error::BadSpec);
        }
        let n = pin - l.mux_first;
        if dout != DOUT_NONE {
            self.select(self.shared.map(|w| w.dout), l.dout_off, n, l.dout, dout)?;
        }
        if gpi != GPI_NONE {
            let (a, f) = Self::lane(l.sig_in_off, gpi, l.sig_in);
            self.rmw(a, f, n + 2);
        }
        self.select(self.shared.map(|w| w.doen), 0, n, l.doen, doen)
    }

    fn funcsel(&self, word: u32) -> Result<()> {
        let pin = word & 0xff;
        let func = (word >> 8) & 0xff;
        let &(_, off, shift, width) = self.layout().func_sel.iter().find(|e| e.0 == pin).ok_or(Error::BadSpec)?;
        if func > 3 {
            return Err(Error::BadSpec);
        }
        self.rmw(off as usize, Fld { shift: shift as u32, width: width as u32 }, func);
        Ok(())
    }
}

impl<M: Mmio> PinctrlOps for Jh7110Iomux<M> {
    fn pin_of(&self, word: u32) -> u32 {
        word & 0xff
    }

    fn set_mux(&mut self, word: u32) -> Result<()> {
        if word & FUNCSEL != 0 {
            self.funcsel(word)
        } else {
            self.gpiomux(word)
        }
    }

    fn set_bias(&mut self, pin: u32, bias: Bias) -> Result<()> {
        let p = self.pad(pin)?;
        let (pu, pd) = p.pu.zip(p.pd).ok_or(Error::Unsupported)?;
        let (up, down) = match bias {
            Bias::Disable => (0, 0),
            Bias::PullUp => (1, 0),
            Bias::PullDown => (0, 1),
            Bias::BusHold => return Err(Error::Unsupported),
        };
        // Both pulls go out in one write. Two writes would leave a window
        // with both on.
        let a = p.off;
        let v = self.win.read32(a);
        self.win.write32(a, (v & !(pu.mask() | pd.mask())) | up << pu.shift | down << pd.shift);
        Ok(())
    }

    fn set_conf(&mut self, pin: u32, conf: Conf) -> Result<()> {
        let p = self.pad(pin)?;
        match conf {
            Conf::DriveStrength(ma) => {
                let code = match ma {
                    2 => 0,
                    4 => 1,
                    8 => 2,
                    12 => 3,
                    _ => return Err(Error::BadSpec),
                };
                self.rmw(p.off, p.ds.ok_or(Error::Unsupported)?, code);
            }
            Conf::InputEnable(on) => self.rmw(p.off, p.ie.ok_or(Error::Unsupported)?, on as u32),
            Conf::Schmitt(on) => self.rmw(p.off, p.smt.ok_or(Error::Unsupported)?, on as u32),
        }
        Ok(())
    }
}
