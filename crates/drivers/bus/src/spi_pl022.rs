// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ARM PrimeCell PL022 SSP as a SPI master (`arm,pl022`): the StarFive
//! JH7110's `spi0`..`spi6` (VisionFive 2).
//!
//! **Unverified on silicon.** Nothing here has run on a PL022. The ARM
//! PL022 TRM (DDI 0194) is not in the tree: the register map, the bits, the
//! clock formula, the FIFO depth and the identity come from Linux v6.16-rc7
//! `drivers/spi/spi-pl022.c` (cited `pl022.c:NNN`) and u-boot 2025.07
//! `drivers/spi/pl022_spi.c` (`u-boot:NNN`), read for facts; nothing copied.
//!
//! PIO only, polled, in steps (`Master::step`, bounded by `spi_ctl::Policy`);
//! a transfer that moves no byte for a byte's wire time fails. The SSP is enabled for one transfer
//! and disabled after it, so a new mode or divider is always written to a
//! disabled block, and the receive FIFO is drained before the first byte.
//! The bytes in flight (sent, not yet received) never exceed the FIFO depth,
//! the rule of `pl022.c:585-594, 625`, so the receive FIFO cannot overflow.
//!
//! Chip select: the SSP's one frame output, `SSPFSSOUT` (the JH7110 muxes it
//! to the `spi0` FSS pin; the tree has no `cs-gpios`), or the node's
//! `cs-gpios`, which Linux and u-boot drive through the GPIO layer
//! (`pl022.c:1900`, `u-boot:161-168`). How `SSPFSSOUT` behaves between the
//! words of one transfer depends on the frame format and SPH and is not in
//! the tree: native framing is limited to one FIFO of bytes and is a
//! silicon-only assumption.
//!
//! Generic over `azos_drvkit::{Mmio, Ticks}`: `tests/host/drivers-tests` runs
//! it against a model of the block.

use crate::spi_ctl::{wire_budget_us, Cs, CsGpios, Cursor, Lines, Master, Setup, SpiError};
use azos_drvkit::{Mmio, Ticks};

/// The register map and the fields: the one table every access goes through.
pub mod map {
    // Registers (pl022.c:65-89, u-boot:22-46).
    pub const CR0: usize = 0x000;
    pub const CR1: usize = 0x004;
    pub const DR: usize = 0x008;
    pub const SR: usize = 0x00C;
    pub const CPSR: usize = 0x010;
    pub const IMSC: usize = 0x014;
    pub const RIS: usize = 0x018;
    pub const ICR: usize = 0x020;
    pub const DMACR: usize = 0x024;
    /// PeriphID0..3, one byte each in the low bits of four words.
    pub const PID0: usize = 0xFE0;

    // CR0 (pl022.c:94-98): DSS 3:0 is the word size minus one, FRF 5:4 the
    // frame format (0: Motorola SPI), SPO = CPOL, SPH = CPHA, SCR 15:8.
    pub const CR0_DSS_8: u32 = 8 - 1;
    pub const CR0_FRF_MOTOROLA: u32 = 0 << 4;
    pub const CR0_SPO: u32 = 1 << 6;
    pub const CR0_SPH: u32 = 1 << 7;
    pub const CR0_SCR_SHIFT: u32 = 8;

    // CR1 (pl022.c:112-115): LBM, SSE, MS, SOD. MS set is a slave: the
    // driver keeps it clear.
    pub const CR1_SSE: u32 = 1 << 1;
    pub const CR1_MS: u32 = 1 << 2;

    // SR (pl022.c:132-136).
    pub const SR_TFE: u32 = 1 << 0;
    pub const SR_TNF: u32 = 1 << 1;
    pub const SR_RNE: u32 = 1 << 2;
    pub const SR_BSY: u32 = 1 << 4;

    // RIS / ICR (pl022.c:155, 179-181).
    pub const RIS_ROR: u32 = 1 << 0;
    pub const ICR_ROR: u32 = 1 << 0;
    pub const ICR_RT: u32 = 1 << 1;

    /// The bit rate is `SSPCLK / (CPSDVSR * (1 + SCR))` (pl022.c:1484,
    /// u-boot:237-239), CPSDVSR even in 2..=254, SCR 0..=255
    /// (pl022.c:269-272).
    pub const CPSDVSR_MIN: u32 = 2;
    pub const CPSDVSR_MAX: u32 = 254;
    pub const SCR_MAX: u32 = 255;

    /// Native chip selects: the one frame output, `SSPFSSOUT`.
    pub const NATIVE_CS: usize = 1;

    /// FIFO entries each way, ARM's own PL022 (`vendor_arm`, pl022.c:2084-2086).
    pub const FIFO_DEPTH: usize = 8;

    /// ARM's PL022 as the AMBA bus matches it: id and mask
    /// (pl022.c:2130-2131; the bytes u-boot:93-96 checks).
    pub const PERIPH_ID: u32 = 0x0004_1022;
    pub const PERIPH_ID_MASK: u32 = 0x000F_FFFF;
}

use map::*;

/// The compatibles the driver takes (`spi-pl022.yaml`).
pub const COMPATIBLES: [&str; 1] = ["arm,pl022"];

/// What the tree says of a PL022 node.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// `SSPCLK` (the `sspclk` clock), Hz.
    pub clk_hz: u32,
    /// `arm,primecell-periphid`, which the AMBA bus uses instead of the ID
    /// registers (Linux `drivers/of/platform.c:238`).
    pub periph_id: Option<u32>,
    /// `cs-gpios`; past its end, the one native line (index 0).
    pub cs: CsGpios,
}

/// Why a node is not driven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// The tree gives no rate for `sspclk`.
    NoClock,
    /// The block's identity is not ARM's PL022.
    NotPl022(u32),
    /// No chip select at all.
    NoChipSelect,
    /// A GPIO chip select could not be released.
    CsFault,
}

/// `(CPSDVSR, SCR, rate)` for the fastest rate at or below `hz` from
/// `clk_hz`; `None` below the slowest.
pub fn divider(clk_hz: u32, hz: u32) -> Option<(u32, u32, u32)> {
    if clk_hz == 0 || hz == 0 {
        return None;
    }
    let (clk, want) = (u64::from(clk_hz), u64::from(hz));
    let mut best: Option<(u32, u32, u64)> = None;
    for cps in (CPSDVSR_MIN..=CPSDVSR_MAX).step_by(2) {
        let per = u64::from(cps) * want;
        let scr = if cfg!(feature = "spi-pl022-divider-canary") { clk / per } else { clk.div_ceil(per) }.saturating_sub(1);
        if scr > u64::from(SCR_MAX) {
            continue;
        }
        let div = u64::from(cps) * (1 + scr);
        if best.is_none_or(|b| div < b.2) {
            best = Some((cps, scr as u32, div));
        }
        if div * want == clk {
            break;
        }
    }
    best.map(|(cps, scr, div)| (cps, scr, (clk / div) as u32))
}

/// One PL022.
pub struct Pl022<M: Mmio, T: Ticks> {
    regs: M,
    ticks: T,
    clk_hz: u32,
    lines: Lines,
}

impl<M: Mmio, T: Ticks> Pl022<M, T> {
    /// Check the block is a PL022 and leave it disabled, a master, its
    /// interrupts and DMA off and every GPIO chip select released.
    pub fn probe(regs: M, ticks: T, cfg: &Config) -> Result<Self, ProbeError> {
        if cfg.clk_hz == 0 {
            return Err(ProbeError::NoClock);
        }
        let id = cfg.periph_id.unwrap_or_else(|| {
            (0..4).fold(0u32, |v, i| v | (regs.read32(PID0 + 4 * i) & 0xFF) << (8 * i))
        });
        if !cfg!(feature = "spi-pl022-identity-canary") && id & PERIPH_ID_MASK != PERIPH_ID {
            return Err(ProbeError::NotPl022(id));
        }
        let lines = Lines::build(NATIVE_CS, &cfg.cs);
        if lines.line.iter().all(Option::is_none) {
            return Err(ProbeError::NoChipSelect);
        }
        regs.write32(CR1, 0);
        regs.write32(IMSC, 0);
        regs.write32(DMACR, 0);
        regs.write32(ICR, ICR_ROR | ICR_RT);
        if !lines.release_all() {
            return Err(ProbeError::CsFault);
        }
        Ok(Pl022 { regs, ticks, clk_hz: cfg.clk_hz, lines })
    }

    pub fn clk_hz(&self) -> u32 {
        self.clk_hz
    }

    fn sr(&self) -> u32 {
        self.regs.read32(SR)
    }

    fn stop(&self, cs: Cs, release: bool) {
        if release {
            let _ = self.lines.set(cs, false);
        }
        self.regs.write32(CR1, 0);
    }
}

impl<M: Mmio, T: Ticks> Master for Pl022<M, T> {
    fn lines(&self) -> &Lines {
        &self.lines
    }

    fn rate(&self, hz: u32) -> Option<u32> {
        divider(self.clk_hz, hz).map(|d| d.2)
    }

    fn native_frame(&self) -> usize {
        FIFO_DEPTH
    }

    fn ticks_for_us(&self, us: u64) -> u64 {
        self.ticks.ticks_for_us(us)
    }

    fn begin(&mut self, cs: Cs, s: Setup, _tx: &[u8]) -> Result<Cursor, SpiError> {
        let (cps, scr, _) = divider(self.clk_hz, s.hz).ok_or(SpiError::Clock)?;
        let mut cr0 = CR0_DSS_8 | CR0_FRF_MOTOROLA | scr << CR0_SCR_SHIFT;
        if s.cpol() {
            cr0 |= CR0_SPO;
        }
        if s.cpha() {
            cr0 |= CR0_SPH;
        }
        self.regs.write32(CR1, 0);
        self.regs.write32(CR0, cr0);
        self.regs.write32(CPSR, cps);
        self.regs.write32(ICR, ICR_ROR | ICR_RT);
        self.regs.write32(CR1, CR1_SSE);
        for _ in 0..=FIFO_DEPTH {
            if self.sr() & SR_RNE == 0 {
                break;
            }
            let _ = self.regs.read32(DR);
        }
        if !self.lines.set(cs, true) {
            self.stop(cs, true);
            return Err(SpiError::CsFault);
        }
        Ok(Cursor::new(self.ticks.now(), self.ticks.ticks_for_us(wire_budget_us(1, s.hz))))
    }

    fn step(&mut self, c: &mut Cursor, tx: &[u8], rx: &mut [u8], hold_ticks: u64) -> Result<bool, SpiError> {
        let began = self.ticks.now();
        if c.judged_early(began) {
            return Err(SpiError::Timeout);
        }
        loop {
            let moved = (c.sent, c.got);
            if c.got < rx.len() {
                let room = if cfg!(feature = "spi-pl022-inflight-canary") { FIFO_DEPTH + 1 } else { FIFO_DEPTH };
                while c.sent < tx.len() && c.sent - c.got < room && self.sr() & SR_TNF != 0 {
                    self.regs.write32(DR, u32::from(tx[c.sent]));
                    c.sent += 1;
                }
                while c.got < c.sent && self.sr() & SR_RNE != 0 {
                    rx[c.got] = self.regs.read32(DR) as u8;
                    c.got += 1;
                }
                if !cfg!(feature = "spi-pl022-overrun-canary") && self.regs.read32(RIS) & RIS_ROR != 0 {
                    self.regs.write32(ICR, ICR_ROR);
                    return Err(SpiError::Overrun);
                }
            } else if self.sr() & (SR_BSY | SR_TFE) == SR_TFE {
                return Ok(true);
            }
            let now = self.ticks.now();
            let progressed = moved != (c.sent, c.got);
            if progressed {
                c.mark = now;
            } else if now.wrapping_sub(c.mark) >= c.stall {
                return if c.got < rx.len() && cfg!(feature = "spi-pl022-timeout-canary") { Ok(true) } else { Err(SpiError::Timeout) };
            }
            if hold_ticks != 0 && (!progressed || now.wrapping_sub(began) >= hold_ticks) {
                return Ok(false);
            }
        }
    }

    fn end(&mut self, cs: Cs, failed: bool, keep: bool) {
        self.stop(cs, failed || !keep);
    }
}
