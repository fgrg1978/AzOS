// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DesignWare APB I2C bring-up (`snps,designware-i2c`). Transfers are `i2c_txn`.
//!
//! `IC_COMP_TYPE` must be 0x4457_0140 or the window is refused. FIFO depths and
//! the fastest mode come from `IC_COMP_PARAM_1`; a depth below 2 means the IP
//! encodes none, and the caller's fallback is used. `ic_clk` is the firmware's.
//! Unknown clock keeps the SCL counts already programmed; zero counts are refused.
//! Rate, fall and hold are the I2C binding's, with its defaults. The count
//! formulas are the databook's ("DW default" in Linux `i2c-designware-*.c`).

use crate::i2c_txn::{ENABLE_STATUS_IC_EN, IC_CLR_INTR, IC_ENABLE, IC_ENABLE_STATUS, IC_INTR_MASK};
use azos_drvkit::Mmio;

pub const IC_CON: usize = 0x00;
pub const IC_SS_SCL_HCNT: usize = 0x14;
pub const IC_SS_SCL_LCNT: usize = 0x18;
pub const IC_FS_SCL_HCNT: usize = 0x1C;
pub const IC_FS_SCL_LCNT: usize = 0x20;
pub const IC_SDA_HOLD: usize = 0x7C;
pub const IC_COMP_PARAM_1: usize = 0xF4;
pub const IC_COMP_VERSION: usize = 0xF8;
pub const IC_COMP_TYPE: usize = 0xFC;

/// `IC_COMP_TYPE` of every DesignWare I2C, read 32 bits wide. A 16-bit or
/// byte-swapped window reads something else and is refused.
pub const COMP_TYPE_DW: u32 = 0x4457_0140;

/// First IP version with a programmable SDA hold (1.11a).
const SDA_HOLD_MIN_VERSION: u32 = 0x3131_312A;
/// `IC_SDA_HOLD` RX field (bits 23:16).
const SDA_HOLD_RX_SHIFT: u32 = 16;
const SDA_HOLD_RX_MASK: u32 = 0xFF << SDA_HOLD_RX_SHIFT;

// IC_CON bits (designware_i2c.h).
pub const CON_MASTER: u32 = 1 << 0;
pub const CON_SPEED_STD: u32 = 1 << 1;
pub const CON_SPEED_FAST: u32 = 2 << 1;
pub const CON_RESTART_EN: u32 = 1 << 5;
pub const CON_SLAVE_DISABLE: u32 = 1 << 6;

/// `IC_ENABLE_STATUS` reads [`init_master`] gives a disable. Still enabled
/// after this many means a stuck bus.
const DISABLE_POLLS: u32 = 1000;

/// SCL counts are 16-bit. These are the databook's smallest valid values.
const HCNT_MIN: u32 = 6;
const LCNT_MIN: u32 = 8;
const CNT_MAX: u32 = 0xFFFF;

/// Bus rates, at the I2C specification's minimum high and low times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// 100 kHz: tHIGH 4.0 us, tLOW 4.7 us; `IC_SS_SCL_*`.
    Standard,
    /// 400 kHz: tHIGH 0.6 us, tLOW 1.3 us; `IC_FS_SCL_*`.
    Fast,
    /// 1 MHz (fast mode plus): tHIGH 0.26 us, tLOW 0.5 us; also `IC_FS_SCL_*`.
    FastPlus,
}

impl Mode {
    /// Mode for a binding's bus rate. Only 100 kHz, 400 kHz and 1 MHz: a rate
    /// in between has no timing, and the next faster mode would overrun the
    /// slowest device. High speed is not programmed.
    pub fn from_bus_hz(hz: u32) -> Option<Mode> {
        match hz {
            100_000 => Some(Mode::Standard),
            400_000 => Some(Mode::Fast),
            1_000_000 => Some(Mode::FastPlus),
            _ => None,
        }
    }

    /// `(tHIGH, tLOW)` in nanoseconds.
    fn t_high_low_ns(self) -> (u64, u64) {
        match self {
            Mode::Standard => (4000, 4700),
            Mode::Fast => (600, 1300),
            Mode::FastPlus => (260, 500),
        }
    }

    /// `(HCNT, LCNT)` registers of this mode.
    fn count_regs(self) -> (usize, usize) {
        match self {
            Mode::Standard => (IC_SS_SCL_HCNT, IC_SS_SCL_LCNT),
            Mode::Fast | Mode::FastPlus => (IC_FS_SCL_HCNT, IC_FS_SCL_LCNT),
        }
    }

    fn con_speed(self) -> u32 {
        match self {
            Mode::Standard => CON_SPEED_STD,
            Mode::Fast | Mode::FastPlus => CON_SPEED_FAST,
        }
    }
}

/// What the firmware says about one controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// `ic_clk` in Hz. `None` when the firmware does not say.
    pub ic_clk_hz: Option<u64>,
    /// Bus rate, Hz (`clock-frequency`; [`DEFAULT_BUS_HZ`] when absent).
    pub bus_hz: u32,
    /// `i2c-scl-falling-time-ns`. Default [`DEFAULT_FALL_NS`].
    pub scl_fall_ns: Option<u32>,
    /// `i2c-sda-falling-time-ns`. Default: the SCL fall, then [`DEFAULT_FALL_NS`].
    pub sda_fall_ns: Option<u32>,
    /// `i2c-sda-hold-time-ns`. `None`: keep the hold the controller has.
    pub sda_hold_ns: Option<u32>,
}

/// Bus rate when the node names none.
pub const DEFAULT_BUS_HZ: u32 = 100_000;
/// Fall time when the firmware gives none (Linux's 300 ns, "for safety").
pub const DEFAULT_FALL_NS: u32 = 300;

impl Timing {
    /// Only the clock is known: standard mode and the defaults.
    pub const fn with_clock(ic_clk_hz: Option<u64>) -> Timing {
        Timing { ic_clk_hz, bus_hz: DEFAULT_BUS_HZ, scl_fall_ns: None, sda_fall_ns: None, sda_hold_ns: None }
    }
}

/// Where the SCL counts came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counts {
    /// Computed from `ic_clk` and written.
    Computed,
    /// `ic_clk` unknown: the counts already in the controller were kept.
    Kept,
}

/// Controller as [`init_master`] left it: disabled, master, interrupts masked.
/// `i2c_txn` enables it per transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub mode: Mode,
    pub hcnt: u32,
    pub lcnt: u32,
    pub counts: Counts,
    /// RX FIFO entries (`IC_COMP_PARAM_1`, else the fallback).
    pub rx_depth: usize,
    /// `rx_depth` came from `IC_COMP_PARAM_1`.
    pub depth_from_ip: bool,
    pub version: u32,
    /// `IC_SDA_HOLD` as written. `None`: left as it was.
    pub sda_hold: Option<u32>,
}

/// Why a controller was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// `IC_COMP_TYPE` was this, not [`COMP_TYPE_DW`].
    NotDesignWare(u32),
    /// The rate has no timing in [`Mode::from_bus_hz`].
    UnsupportedRate(u32),
    /// The IP's fastest mode is below the rate asked.
    RateAboveIp(u32),
    /// `ic_clk` unknown and the mode's counts are zero.
    CountsUnknown,
    /// The counts do not fit the 16-bit registers.
    CountsOutOfRange,
    /// Still enabled after the disable: a stuck bus.
    StillEnabled,
}

/// RX and TX depths from `IC_COMP_PARAM_1`. `None` when either is below 2.
pub fn fifo_depths(param1: u32) -> Option<(usize, usize)> {
    let rx = ((param1 >> 8) & 0xFF) as usize + 1;
    let tx = ((param1 >> 16) & 0xFF) as usize + 1;
    (rx >= 2 && tx >= 2).then_some((rx, tx))
}

/// Fastest mode in `IC_COMP_PARAM_1` bits 3:2 (1 standard, 2 fast, 3 high).
/// `None` when the field is 0: nothing is known, nothing is refused.
fn ip_max_speed(param1: u32) -> Option<u32> {
    match (param1 >> 2) & 0x3 {
        0 => None,
        s => Some(s),
    }
}

/// `round(a / b)` (`DIV_ROUND_CLOSEST`).
fn div_round(a: u64, b: u64) -> u64 {
    (a + b / 2) / b
}

/// SCL high count. `HCNT + 3 >= IC_CLK * (tHIGH + tf)` (DW default; also tHD;STA).
/// `ic_clk` is in kHz, times in ns.
pub fn scl_hcnt(ic_clk_khz: u64, t_symbol_ns: u64, tf_ns: u64) -> u64 {
    div_round(ic_clk_khz * (t_symbol_ns + tf_ns), 1_000_000).saturating_sub(3)
}

/// SCL low count. `LCNT + 1 >= IC_CLK * (tLOW + tf)`: the low period is counted
/// from the moment SCL is pulled, so the fall is part of it.
pub fn scl_lcnt(ic_clk_khz: u64, t_low_ns: u64, tf_ns: u64) -> u64 {
    div_round(ic_clk_khz * (t_low_ns + tf_ns), 1_000_000).saturating_sub(1)
}

/// `(HCNT, LCNT)` at `ic_clk_hz`. HCNT uses the SDA fall, LCNT the SCL fall,
/// each raised to the databook minimum. `None` when a count does not fit 16 bits.
pub fn counts_for(mode: Mode, ic_clk_hz: u64, t: &Timing) -> Option<(u32, u32)> {
    let khz = ic_clk_hz / 1000;
    let scl_fall = t.scl_fall_ns.unwrap_or(DEFAULT_FALL_NS) as u64;
    let sda_fall = t.sda_fall_ns.or(t.scl_fall_ns).unwrap_or(DEFAULT_FALL_NS) as u64;
    let (high, low) = mode.t_high_low_ns();
    let h = scl_hcnt(khz, high, sda_fall).max(HCNT_MIN as u64);
    let l = scl_lcnt(khz, low, scl_fall).max(LCNT_MIN as u64);
    (h <= CNT_MAX as u64 && l <= CNT_MAX as u64).then_some((h as u32, l as u32))
}

/// `IC_SDA_HOLD`: TX hold in `ic_clk` cycles. A zero RX hold is forced to 1;
/// a slave that pulls SDA too soon after SCL falls otherwise loses TX arbitration.
pub fn sda_hold_value(ic_clk_hz: u64, hold_ns: u32) -> u32 {
    let mut v = div_round(ic_clk_hz / 1000 * hold_ns as u64, 1_000_000).min(0xFFFF) as u32;
    if v & SDA_HOLD_RX_MASK == 0 {
        v |= 1 << SDA_HOLD_RX_SHIFT;
    }
    v
}

/// `Ok` when `IC_COMP_TYPE` is [`COMP_TYPE_DW`].
pub fn identify<R: Mmio + ?Sized>(r: &R) -> Result<(), InitError> {
    match r.read32(IC_COMP_TYPE) {
        COMP_TYPE_DW => Ok(()),
        other => Err(InitError::NotDesignWare(other)),
    }
}

/// Master, 7-bit, repeated start, slave disabled, at `t`. Left disabled with
/// interrupts masked: `IC_TAR` is taken only while disabled.
/// `fallback_rx_depth` is used when the IP encodes no FIFO depth.
pub fn init_master<R: Mmio + ?Sized>(r: &R, t: &Timing, fallback_rx_depth: usize) -> Result<Setup, InitError> {
    identify(r)?;
    let mode = Mode::from_bus_hz(t.bus_hz).ok_or(InitError::UnsupportedRate(t.bus_hz))?;
    let param1 = r.read32(IC_COMP_PARAM_1);
    if let Some(max) = ip_max_speed(param1) {
        // 1 is standard only. Fast and fast-plus share speed code 2.
        if max == 1 && mode != Mode::Standard {
            return Err(InitError::RateAboveIp(t.bus_hz));
        }
    }
    let (rx_depth, depth_from_ip) = match fifo_depths(param1) {
        Some((rx, _tx)) => (rx, true),
        None => (fallback_rx_depth, false),
    };
    let version = r.read32(IC_COMP_VERSION);

    r.write32(IC_ENABLE, 0);
    if !(0..DISABLE_POLLS).any(|_| r.read32(IC_ENABLE_STATUS) & ENABLE_STATUS_IC_EN == 0) {
        return Err(InitError::StillEnabled);
    }

    let (hreg, lreg) = mode.count_regs();
    let (hcnt, lcnt, counts) = match t.ic_clk_hz {
        Some(hz) => {
            let (h, l) = counts_for(mode, hz, t).ok_or(InitError::CountsOutOfRange)?;
            r.write32(hreg, h);
            r.write32(lreg, l);
            (h, l, Counts::Computed)
        }
        None => {
            let (h, l) = (r.read32(hreg) & CNT_MAX, r.read32(lreg) & CNT_MAX);
            if h == 0 || l == 0 {
                return Err(InitError::CountsUnknown);
            }
            (h, l, Counts::Kept)
        }
    };
    r.write32(IC_CON, CON_MASTER | mode.con_speed() | CON_RESTART_EN | CON_SLAVE_DISABLE);

    // Hold is cycles of `ic_clk`, so only when the clock is known.
    let sda_hold = match (t.sda_hold_ns, t.ic_clk_hz) {
        (Some(ns), Some(hz)) if version >= SDA_HOLD_MIN_VERSION => {
            let v = sda_hold_value(hz, ns);
            r.write32(IC_SDA_HOLD, v);
            Some(v)
        }
        _ => None,
    };

    r.write32(IC_INTR_MASK, 0);
    let _ = r.read32(IC_CLR_INTR);
    Ok(Setup { mode, hcnt, lcnt, counts, rx_depth, depth_from_ip, version, sda_hold })
}

// LPSS (Skylake PCH on): BAR 0 has the IP at 0x000 and private registers at
// 0x200. Reset is held until `RESETS`. `CAPS` names the type, so UART or SPI
// is refused rather than driven as I2C.

/// LPSS private registers, from BAR 0.
pub const LPSS_PRIV: usize = 0x200;
/// `RESETS`: function (bits 1:0) and iDMA (bit 2). 1 = released.
const LPSS_PRIV_RESETS: usize = LPSS_PRIV + 0x04;
const LPSS_RESETS_FUNC: u32 = 0x3;
const LPSS_RESETS_IDMA: u32 = 1 << 2;
/// `CAPS` bits 7:4: 0 I2C, 1 UART, 2 SPI.
const LPSS_PRIV_CAPS: usize = LPSS_PRIV + 0xFC;
const LPSS_CAPS_TYPE_SHIFT: u32 = 4;
const LPSS_CAPS_TYPE_MASK: u32 = 0xF << LPSS_CAPS_TYPE_SHIFT;
const LPSS_TYPE_I2C: u32 = 0;

/// Release an LPSS I2C from reset (into reset, then out) after `CAPS` says I2C.
/// `Err(type)` is another LPSS type, left untouched.
pub fn lpss_release<R: Mmio + ?Sized>(r: &R) -> Result<(), u32> {
    let ty = (r.read32(LPSS_PRIV_CAPS) & LPSS_CAPS_TYPE_MASK) >> LPSS_CAPS_TYPE_SHIFT;
    if ty != LPSS_TYPE_I2C {
        return Err(ty);
    }
    r.write32(LPSS_PRIV_RESETS, 0);
    r.write32(LPSS_PRIV_RESETS, LPSS_RESETS_FUNC | LPSS_RESETS_IDMA);
    Ok(())
}
