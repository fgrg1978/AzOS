// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SoC PCIe host bring-up for boards whose firmware leaves the controller
//! unprogrammed, so [`crate::enumerate_tree`] has a link to walk.
//! [`plda`] is the StarFive JH7110 (PLDA XpressRICH, VisionFive 2).
//! [`brcmstb`] is the BCM2712 root complex in front of the RP1 (Raspberry Pi 5).
//!
//! A refusal touches no register. PERST# stays asserted while the windows are
//! programmed. Clocks, resets, the PHY and regulators belong to platform glue
//! and are already done. Sequences follow Linux `pcie-brcmstb.c` and
//! `plda/pcie-plda*` / `plda/pcie-starfive.c`. Gaps those sources leave open
//! are marked `[verify]`.

use core::cell::Cell;

use crate::{ecam_function_offset, Bdf, ConfigSpace, FirmwareWindows, HostWindow};

pub mod brcmstb;
pub mod dt;
pub mod plda;

/// MMIO block a [`Bus`] access names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Region {
    /// Controller registers. DT `reg` name `"apb"`; the whole brcmstb block.
    Apb,
    /// ECAM window, DT `reg` name `"cfg"`. PLDA only.
    Cfg,
    /// JH7110 STG syscon, where mode and link status live. PLDA only.
    Stg,
}

/// MMIO and delays, supplied by the kernel. Host tests check the sequence
/// against a trace of reads, writes and delays. Methods take `&self`: volatile
/// MMIO needs no exclusive borrow, and [`ConfigSpace::read32`] is shaped the
/// same way, so [`ConfigPort`] can implement that trait.
pub trait Bus {
    fn read32(&self, region: Region, off: u32) -> u32;
    fn write32(&self, region: Region, off: u32, val: u32);
    fn delay_us(&self, us: u32);
}

/// GPIO PERST# for boards that do not drive it from a controller bit
/// (VisionFive 2). `true` holds the endpoint in reset.
pub trait Perst {
    fn set_perst(&self, asserted: bool);
}

/// Memory space of one outbound `ranges` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemSpace {
    /// DT space code `10`.
    Mem32,
    /// DT space code `11`.
    Mem64,
}

/// One outbound window, from a DT `ranges` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundWindow {
    pub space: MemSpace,
    pub window: HostWindow,
}

/// One inbound window, from a DT `dma-ranges` entry. A PCI address in
/// `[bus_base, bus_base + size)` lands in CPU memory at `cpu_base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundWindow {
    pub bus_base: u64,
    pub cpu_base: u64,
    pub size: u64,
}

/// Why `init` refused to bring the controller up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// Outbound window `n` has a bad size, alignment, or reach.
    BadOutbound(usize),
    /// Inbound window `n` cannot be programmed.
    BadInbound(usize),
    /// More outbound windows than the controller has translation entries.
    TooManyOutbound,
    /// More inbound windows than the controller has.
    TooManyInbound,
    /// PLDA `cfg` is not a power of two the translation entry can express.
    BadConfigWindow,
    /// MSI doorbell does not fit in `IMSI_ADDR`: above 4 GiB, or not dword-aligned.
    BadMsiDoorbell,
    /// brcmstb status port bit is clear, so the block is in endpoint mode.
    NotRootComplex,
    /// A PHY MDIO write was not acknowledged.
    MdioTimeout,
    /// Link stayed down. PERST# is asserted again; do not enumerate behind
    /// this controller.
    LinkDown { waited_us: u32 },
}

/// How config space is reached once `init` has succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigAccess {
    /// [`Region::Cfg`] laid out as ECAM. Register `off` of `bdf` sits at
    /// `ecam_function_offset(bdf) + off`. `size` is the mapped length. A
    /// register past that bound (a bus the window does not cover) is
    /// unreachable, and the access stays inside the mapping.
    Ecam { size: u64 },
    /// brcmstb index/data path. Bus 0 is the root complex, read in
    /// [`Region::Apb`] at device 0 function 0 only. Any other bus: write
    /// `ecam_function_offset(bdf)` to `index_off`, then touch `data_off + off`.
    /// The link is point to point, so the bus just behind the root complex
    /// answers for device 0 only.
    Indirect { index_off: u32, data_off: u32 },
}

/// Where MSIs land, for the interrupt layer. The host only decodes the
/// doorbell. Vector allocation, masking and the summary interrupt belong
/// to the irqchip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiHookup {
    /// PCI bus address an endpoint writes.
    pub doorbell: u64,
    /// Data written for vector 0. Vector `n` writes `data_base + n`.
    pub data_base: u32,
    pub vectors: u32,
    /// [`Region::Apb`] offset of the pending-vector register.
    pub status_off: u32,
    /// Where pending bits are cleared. Write 1 to clear.
    pub ack_off: u32,
    /// Summary bit to clear before reading `status_off`: `(offset, mask)`.
    /// `None` when the MSI block has its own interrupt line.
    pub summary: Option<(u32, u32)>,
}

/// What a successful `init` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostReport {
    pub config: ConfigAccess,
    /// Memory windows, in the shape [`crate::resolve_bar_window`] takes.
    pub windows: FirmwareWindows,
    pub msi: Option<MsiHookup>,
    /// Time spent polling the link, after the fixed settle delay.
    pub link_wait_us: u32,
}

/// First window of each space, which is the pair the BAR allocator uses.
pub fn firmware_windows(outbound: &[OutboundWindow]) -> FirmwareWindows {
    let first = |s| outbound.iter().find(|w| w.space == s).map(|w| w.window);
    FirmwareWindows { mem32: first(MemSpace::Mem32), mem64: first(MemSpace::Mem64) }
}

/// [`ConfigSpace`] view of a controller `init` has already brought up.
pub struct ConfigPort<'a, B: Bus> {
    bus: &'a B,
    access: ConfigAccess,
}

impl<'a, B: Bus> ConfigPort<'a, B> {
    pub fn new(bus: &'a B, access: ConfigAccess) -> Self {
        ConfigPort { bus, access }
    }

    fn reachable(&self, bdf: Bdf, offset: u16) -> bool {
        if offset >= 4096 {
            return false;
        }
        match self.access {
            ConfigAccess::Ecam { size } => ecam_function_offset(bdf) as u64 + offset as u64 + 4 <= size,
            ConfigAccess::Indirect { .. } => match bdf.bus {
                0 => bdf.device == 0 && bdf.function == 0,
                1 => bdf.device == 0,
                _ => true,
            },
        }
    }
}

impl<B: Bus> ConfigSpace for ConfigPort<'_, B> {
    fn read32(&self, bdf: Bdf, offset: u16) -> u32 {
        if !self.reachable(bdf, offset) {
            return 0xffff_ffff;
        }
        match self.access {
            ConfigAccess::Ecam { .. } => self.bus.read32(Region::Cfg, ecam_function_offset(bdf) as u32 + offset as u32),
            ConfigAccess::Indirect { index_off, data_off } => {
                if bdf.bus == 0 {
                    return self.bus.read32(Region::Apb, offset as u32);
                }
                self.bus.write32(Region::Apb, index_off, ecam_function_offset(bdf) as u32);
                self.bus.read32(Region::Apb, data_off + offset as u32)
            }
        }
    }

    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32) {
        if !self.reachable(bdf, offset) {
            return;
        }
        match self.access {
            ConfigAccess::Ecam { .. } => self.bus.write32(Region::Cfg, ecam_function_offset(bdf) as u32 + offset as u32, val),
            ConfigAccess::Indirect { index_off, data_off } => {
                if bdf.bus == 0 {
                    return self.bus.write32(Region::Apb, offset as u32, val);
                }
                self.bus.write32(Region::Apb, index_off, ecam_function_offset(bdf) as u32);
                self.bus.write32(Region::Apb, data_off + offset as u32, val);
            }
        }
    }
}

/// Read-modify-write. Bits set in `mask` take the value of `val & mask`.
pub(crate) fn update_bits<B: Bus>(bus: &B, region: Region, off: u32, mask: u32, val: u32) {
    let cur = bus.read32(region, off);
    bus.write32(region, off, (cur & !mask) | (val & mask));
}

/// `log2(x)` for a power of two. Any other `x` yields `None`.
pub(crate) fn log2_exact(x: u64) -> Option<u32> {
    (x != 0 && x & (x - 1) == 0).then(|| x.trailing_zeros())
}

/// Poll `up`, delay `step_us`, and repeat that `checks` times, then poll once
/// more. Same shape as the Linux link loops. `Ok` is the time waited before
/// the link was up.
pub(crate) fn wait_link<B: Bus>(bus: &B, checks: u32, step_us: u32, up: impl Fn() -> bool) -> Result<u32, u32> {
    let waited = Cell::new(0u32);
    for _ in 0..checks {
        if up() {
            return Ok(waited.get());
        }
        bus.delay_us(step_us);
        waited.set(waited.get().saturating_add(step_us));
    }
    if up() {
        Ok(waited.get())
    } else {
        Err(waited.get())
    }
}

/// How many `step_us` polls cover `timeout_us`, rounded up.
pub(crate) fn checks_for(timeout_us: u32, step_us: u32) -> u32 {
    timeout_us.div_ceil(step_us)
}

/// Minimum PERST# assertion after power is stable.
/// PCIe `PCIE_T_PVPERL_MS`, from Linux `drivers/pci/pci.h`.
pub(crate) const PERST_HOLD_US: u32 = 100_000;
/// Wait after PERST# release before the first config access.
/// Linux `PCIE_RESET_CONFIG_WAIT_MS`.
pub(crate) const RESET_CONFIG_WAIT_US: u32 = 100_000;
