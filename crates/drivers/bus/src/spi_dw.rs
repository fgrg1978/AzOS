// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Synopsys DesignWare APB SSI as a SPI master (`snps,dw-apb-ssi`): the
//! controller of the Raspberry Pi 5's RP1 SPI blocks.
//!
//! **Unverified on silicon.** Nothing here has run on a DesignWare SSI. The
//! DW_apb_ssi databook is not in the tree, and neither is the RP1 peripheral
//! document nor any tree that places the RP1's SPI blocks (Linux v7.2.9
//! `rp1-common.dtsi` has none): the driver binds whatever node of this
//! compatible the firmware's tree gives. The register map, the bits, the
//! divider rule and the probes of the FIFO depth, the chip-select count and
//! the frame-size field come from Linux v6.16-rc7 `drivers/spi/spi-dw.h`
//! (`dw.h:NNN`), `spi-dw-core.c` (`dw-core.c:NNN`) and `spi-dw-mmio.c`
//! (`dw-mmio.c:NNN`), read for facts; nothing copied.
//!
//! PIO only, polled, in steps (`Master::step`, bounded by `spi_ctl::Policy`);
//! a transfer that moves no byte for a byte's wire time fails. The block is disabled (`SSIENR` 0)
//! whenever the frame format or the divider is written, which also empties
//! both FIFOs (`dw.h:267-279`).
//!
//! Chip select: the controller asserts its own line (`SER` bit) while its
//! transmit FIFO has data and drops it when the FIFO empties (`dw-core.c:
//! 383-385`). A native-select transfer is therefore loaded into the FIFO
//! whole before `SER` is set, the order of `dw-core.c:556-573`, which bounds
//! it to one FIFO of bytes. With `cs-gpios` the driver drives the line and a
//! `SER` bit is still set, which the controller needs to clock at all
//! (`dw-core.c:96-101`).
//!
//! Generic over `azos_drvkit::{Mmio, Ticks}`: `tests/host/drivers-tests` runs
//! it against a model of the block.

use crate::spi_ctl::{wire_budget_us, Cs, CsGpios, Cursor, Lines, Master, Setup, SpiError};
use azos_drvkit::{Mmio, Ticks};

/// The register map and the fields: the one table every access goes through.
pub mod map {
    // Registers (dw.h:37-61).
    pub const CTRLR0: usize = 0x00;
    pub const SSIENR: usize = 0x08;
    pub const SER: usize = 0x10;
    pub const BAUDR: usize = 0x14;
    pub const TXFTLR: usize = 0x18;
    pub const RXFLR: usize = 0x24;
    pub const SR: usize = 0x28;
    pub const IMR: usize = 0x2c;
    pub const RISR: usize = 0x34;
    pub const ICR: usize = 0x48;
    pub const DMACR: usize = 0x4c;
    pub const VERSION: usize = 0x5c;
    pub const DR: usize = 0x60;

    // CTRLR0 of the APB SSI (dw.h:66-87): DFS 3:0 (word size minus one), or
    // DFS_32 20:16 on an IP built with 32-bit frames; FRF 5:4 (0: Motorola
    // SPI), SCPHA, SCPOL, TMOD 9:8 (0: transmit and receive).
    pub const CTRLR0_DFS_MASK: u32 = 0xF;
    pub const CTRLR0_DFS_SHIFT: u32 = 0;
    pub const CTRLR0_DFS32_SHIFT: u32 = 16;
    pub const CTRLR0_FRF_MOTOROLA: u32 = 0 << 4;
    pub const CTRLR0_SCPHA: u32 = 1 << 6;
    pub const CTRLR0_SCPOL: u32 = 1 << 7;
    pub const CTRLR0_TMOD_TR: u32 = 0 << 8;

    // SR (dw.h:103-109).
    pub const SR_BUSY: u32 = 1 << 0;
    pub const SR_TFE: u32 = 1 << 2;

    // RISR (dw.h:113-118): the overflow and underflow events.
    pub const INT_TXOI: u32 = 1 << 1;
    pub const INT_RXUI: u32 = 1 << 2;
    pub const INT_RXOI: u32 = 1 << 3;

    /// `SCKDV`: the bit rate is `ssi_clk / SCKDV`, SCKDV even, 2..=65534;
    /// 0 stops the clock (dw.h:244-247, dw-core.c:339-341).
    pub const SCKDV_MIN: u32 = 2;
    pub const SCKDV_MAX: u32 = 0xFFFE;

    /// Native chip selects the IP can have (dw-core.c:837-849) and FIFO
    /// depths (dw-core.c:851-866).
    pub const NATIVE_CS_MAX: u32 = 16;
    pub const FIFO_PROBE_MAX: u32 = 256;
}

use map::*;

/// The compatible the driver takes (`dw-mmio.c:408`). The other entries of
/// that table are vendor variants with their own glue, and `snps,dwc-ssi`
/// has another CTRLR0 layout (dw.h:90-96): not driven.
pub const COMPATIBLES: [&str; 1] = ["snps,dw-apb-ssi"];

/// What the tree says of a node.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// `ssi_clk` (the node's first clock, dw-mmio.c:347, 365), Hz.
    pub clk_hz: u32,
    /// `num-cs` (dw-mmio.c:372); `None` asks the IP.
    pub num_cs: Option<u32>,
    /// `reg-io-width` (dw-mmio.c:367); only 4 is driven.
    pub io_width: u32,
    /// `cs-gpios`; past its end, the native lines.
    pub cs: CsGpios,
}

/// Why a node is not driven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    NoClock,
    /// `reg-io-width` other than 4.
    IoWidth(u32),
    /// The IP has no FIFO (TXFTLR holds nothing).
    NoFifo,
    /// No chip select at all.
    NoChipSelect,
    /// A GPIO chip select could not be released.
    CsFault,
}

/// What the probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub version: u32,
    pub fifo: usize,
    pub native_cs: usize,
    pub dfs32: bool,
}

/// `(SCKDV, rate)` for the fastest rate at or below `hz`; `None` below the
/// slowest.
pub fn divider(clk_hz: u32, hz: u32) -> Option<(u32, u32)> {
    if clk_hz == 0 || hz == 0 {
        return None;
    }
    let div = clk_hz.div_ceil(hz);
    let div = if cfg!(feature = "spi-dw-odd-divider-canary") { div } else { div.next_multiple_of(2) }.max(SCKDV_MIN);
    (div <= SCKDV_MAX).then(|| (div, clk_hz / div))
}

/// One DesignWare APB SSI.
pub struct DwSsi<M: Mmio, T: Ticks> {
    regs: M,
    ticks: T,
    clk_hz: u32,
    lines: Lines,
    found: Found,
}

impl<M: Mmio, T: Ticks> DwSsi<M, T> {
    /// Reset the block (disabled, interrupts masked and cleared, no slave
    /// selected), learn its FIFO depth, its native chip selects and its
    /// frame-size field (dw-core.c:819-890), and release every GPIO chip
    /// select. Left disabled.
    pub fn probe(regs: M, ticks: T, cfg: &Config) -> Result<Self, ProbeError> {
        if cfg.clk_hz == 0 {
            return Err(ProbeError::NoClock);
        }
        if cfg.io_width != 4 {
            return Err(ProbeError::IoWidth(cfg.io_width));
        }
        regs.write32(SSIENR, 0);
        regs.write32(IMR, 0);
        regs.write32(DMACR, 0);
        let _ = regs.read32(ICR);
        regs.write32(SER, 0);
        let version = regs.read32(VERSION);
        let native_cs = match cfg.num_cs {
            Some(n) => n.min(NATIVE_CS_MAX),
            None => {
                regs.write32(SER, 0xFFFF);
                let n = (regs.read32(SER) & 0xFFFF).count_ones();
                regs.write32(SER, 0);
                n
            }
        } as usize;
        let mut depth = 1;
        while depth < FIFO_PROBE_MAX {
            regs.write32(TXFTLR, depth);
            if regs.read32(TXFTLR) != depth {
                break;
            }
            depth += 1;
        }
        regs.write32(TXFTLR, 0);
        if depth == 1 {
            return Err(ProbeError::NoFifo);
        }
        let saved = regs.read32(CTRLR0);
        regs.write32(CTRLR0, 0xFFFF_FFFF);
        let dfs32 = regs.read32(CTRLR0) & CTRLR0_DFS_MASK == 0;
        regs.write32(CTRLR0, saved);
        let lines = Lines::build(native_cs, &cfg.cs);
        if lines.line.iter().all(Option::is_none) {
            return Err(ProbeError::NoChipSelect);
        }
        if !lines.release_all() {
            return Err(ProbeError::CsFault);
        }
        let found = Found { version, fifo: depth as usize, native_cs, dfs32 };
        Ok(DwSsi { regs, ticks, clk_hz: cfg.clk_hz, lines, found })
    }

    pub fn found(&self) -> Found {
        self.found
    }

    pub fn clk_hz(&self) -> u32 {
        self.clk_hz
    }

    fn stop(&self, cs: Cs, release: bool) {
        self.regs.write32(SER, 0);
        if release {
            let _ = self.lines.set(cs, false);
        }
        self.regs.write32(SSIENR, 0);
    }

    fn errors(&self) -> Result<(), SpiError> {
        if !cfg!(feature = "spi-dw-overrun-canary") && self.regs.read32(RISR) & (INT_RXOI | INT_RXUI | INT_TXOI) != 0 {
            let _ = self.regs.read32(ICR);
            return Err(SpiError::Overrun);
        }
        Ok(())
    }
}

impl<M: Mmio, T: Ticks> Master for DwSsi<M, T> {
    fn lines(&self) -> &Lines {
        &self.lines
    }

    fn rate(&self, hz: u32) -> Option<u32> {
        divider(self.clk_hz, hz).map(|d| d.1)
    }

    fn native_frame(&self) -> usize {
        self.found.fifo
    }

    fn ticks_for_us(&self, us: u64) -> u64 {
        self.ticks.ticks_for_us(us)
    }

    fn begin(&mut self, cs: Cs, s: Setup, tx: &[u8]) -> Result<Cursor, SpiError> {
        let (div, _) = divider(self.clk_hz, s.hz).ok_or(SpiError::Clock)?;
        let dfs_shift = if self.found.dfs32 { CTRLR0_DFS32_SHIFT } else { CTRLR0_DFS_SHIFT };
        let mut cr0 = (8 - 1) << dfs_shift | CTRLR0_FRF_MOTOROLA | CTRLR0_TMOD_TR;
        if s.cpha() {
            cr0 |= CTRLR0_SCPHA;
        }
        if s.cpol() {
            cr0 |= CTRLR0_SCPOL;
        }
        let (ser, native) = match cs {
            Cs::Native(n) => (1u32 << n, true),
            Cs::Gpio(_) => (1, false),
        };
        self.regs.write32(SSIENR, 0);
        self.regs.write32(CTRLR0, cr0);
        self.regs.write32(BAUDR, div);
        self.regs.write32(SER, 0);
        let _ = self.regs.read32(ICR);
        self.regs.write32(SSIENR, 1);
        if !self.lines.set(cs, true) {
            self.stop(cs, true);
            return Err(SpiError::CsFault);
        }
        let mut c = Cursor::new(self.ticks.now(), self.ticks.ticks_for_us(wire_budget_us(1, s.hz)));
        if native && !cfg!(feature = "spi-dw-native-cs-canary") {
            for &b in tx {
                self.regs.write32(DR, u32::from(b));
            }
            c.sent = tx.len();
        }
        self.regs.write32(SER, ser);
        Ok(c)
    }

    fn step(&mut self, c: &mut Cursor, tx: &[u8], rx: &mut [u8], hold_ticks: u64) -> Result<bool, SpiError> {
        let fifo = self.found.fifo;
        let began = self.ticks.now();
        if c.judged_early(began) {
            return Err(SpiError::Timeout);
        }
        loop {
            let moved = (c.sent, c.got);
            if c.got < rx.len() {
                while c.sent < tx.len() && c.sent - c.got < fifo {
                    self.regs.write32(DR, u32::from(tx[c.sent]));
                    c.sent += 1;
                }
                let ready = (self.regs.read32(RXFLR) as usize).min(c.sent - c.got);
                for _ in 0..ready {
                    rx[c.got] = self.regs.read32(DR) as u8;
                    c.got += 1;
                }
                self.errors()?;
            } else if self.regs.read32(SR) & (SR_BUSY | SR_TFE) == SR_TFE {
                return Ok(true);
            }
            let now = self.ticks.now();
            let progressed = moved != (c.sent, c.got);
            if progressed {
                c.mark = now;
            } else if now.wrapping_sub(c.mark) >= c.stall {
                return if c.got < rx.len() && cfg!(feature = "spi-dw-timeout-canary") { Ok(true) } else { Err(SpiError::Timeout) };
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
