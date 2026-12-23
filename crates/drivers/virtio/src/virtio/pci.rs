// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VirtIO PCI queue setup takes an MSI-X table index. The interrupt route supplies the address and data for that entry.
//! Outside [`msix_selftest`] this file depends only on `azos_pci`, `azos_drvkit` (`Mmio`, `Ticks`), `azos_dma` and the wire constants, so host tests can `#[path]`-include it.

use azos_drvkit::Ticks;
use azos_pci::{Bdf, Capability, ConfigSpace, CAP_ID_VENDOR};

/// One PCI BAR window: the kernel's mapped BAR ([`msix_selftest::KernelBar`]), or the host tests' model of one.
/// Each access is one access of its width. Common-cfg registers must not be split into bytes, and 64-bit fields are two 32-bit halves.
pub use azos_drvkit::Mmio;

pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
/// Virtio 1.x cfg_type for PCI config access. This driver does not look for it.
#[cfg_attr(test, allow(dead_code, reason = "the PCI test imports this module privately while the driver exports the capability ID"))]
pub const VIRTIO_PCI_CAP_PCI_CFG: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioPciCap {
    pub cfg_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    /// Only for `VIRTIO_PCI_CAP_NOTIFY_CFG`: the field the spec appends after `virtio_pci_cap`.
    pub notify_off_multiplier: Option<u32>,
}

/// Bytes of `virtio_pci_common_cfg` (virtio 1.x spec §4.1.4.3).
const COMMON_CFG_LEN: u32 = 56;

/// Size of BAR `index`. 0 when `info` has none, which no capability fits.
pub fn bar_size(info: &azos_pci::FunctionInfo, index: u8) -> u64 {
    info.bars[..info.bar_count].iter().flatten().find(|b| b.index == index).map_or(0, |b| b.size)
}

/// Capability layout follows Virtio 1.x §4.1.4.
pub fn parse_virtio_cap<C: ConfigSpace>(cfg: &C, bdf: Bdf, cap: Capability) -> VirtioPciCap {
    debug_assert_eq!(cap.id, CAP_ID_VENDOR);
    let cap_len = cfg.read8(bdf, cap.offset + 2);
    let cfg_type = cfg.read8(bdf, cap.offset + 3);
    let bar = cfg.read8(bdf, cap.offset + 4);
    let offset = cfg.read32(bdf, cap.offset + 8);
    let length = cfg.read32(bdf, cap.offset + 12);
    let notify_off_multiplier = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG && cap_len >= 20 {
        Some(cfg.read32(bdf, cap.offset + 16))
    } else {
        None
    };
    VirtioPciCap { cfg_type, bar, offset, length, notify_off_multiplier }
}

/// Vendor capabilities from one function. `PCI_CFG` is optional and this crate does not use it.
pub const MAX_VIRTIO_CAPS: usize = 8;

pub fn find_virtio_caps<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> ([Option<VirtioPciCap>; MAX_VIRTIO_CAPS], usize) {
    let mut out: [Option<VirtioPciCap>; MAX_VIRTIO_CAPS] = [None; MAX_VIRTIO_CAPS];
    let mut n = 0usize;
    let caps = azos_pci::walk_capabilities(cfg, bdf);
    for cap in caps.iter() {
        if cap.id == CAP_ID_VENDOR && n < MAX_VIRTIO_CAPS {
            out[n] = Some(parse_virtio_cap(cfg, bdf, *cap));
            n += 1;
        }
    }
    (out, n)
}

fn find_cfg_type(caps: &[Option<VirtioPciCap>], n: usize, cfg_type: u8) -> Option<VirtioPciCap> {
    caps[..n].iter().flatten().find(|c| c.cfg_type == cfg_type).copied()
}

mod common_off {
    pub const DEVICE_FEATURE_SELECT: usize = 0x00;
    pub const DEVICE_FEATURE: usize = 0x04;
    pub const DRIVER_FEATURE_SELECT: usize = 0x08;
    pub const DRIVER_FEATURE: usize = 0x0c;
    pub const MSIX_CONFIG: usize = 0x10;
    pub const NUM_QUEUES: usize = 0x12;
    pub const DEVICE_STATUS: usize = 0x14;
    pub const CONFIG_GENERATION: usize = 0x15;
    pub const QUEUE_SELECT: usize = 0x16;
    pub const QUEUE_SIZE: usize = 0x18;
    pub const QUEUE_MSIX_VECTOR: usize = 0x1a;
    pub const QUEUE_ENABLE: usize = 0x1c;
    pub const QUEUE_NOTIFY_OFF: usize = 0x1e;
    pub const QUEUE_DESC: usize = 0x20;
    pub const QUEUE_DRIVER: usize = 0x28; // aka "avail"
    pub const QUEUE_DEVICE: usize = 0x30; // aka "used"
}

pub const VIRTIO_PCI_NO_VECTOR: u16 = 0xffff;

pub const STATUS_ACKNOWLEDGE: u8 = azos_virtio_proto::VIRTIO_STATUS_ACK as u8;
pub const STATUS_DRIVER: u8 = azos_virtio_proto::VIRTIO_STATUS_DRIVER as u8;
pub const STATUS_DRIVER_OK: u8 = azos_virtio_proto::VIRTIO_STATUS_DRIVER_OK as u8;
pub const STATUS_FEATURES_OK: u8 = azos_virtio_proto::VIRTIO_STATUS_FEATURES_OK as u8;
pub const STATUS_FAILED: u8 = azos_virtio_proto::VIRTIO_STATUS_FAILED as u8;

/// Modern PCI requires `VIRTIO_F_VERSION_1` in feature word 1.
const VIRTIO_F_VERSION_1_HI_BIT: u32 = azos_virtio_proto::feature::word(azos_virtio_proto::feature::VERSION_1, 1);

/// Request platform DMA when offered so the device uses the DMA domain's bus addresses.
/// QEMU devices behind an IOMMU reject FEATURES_OK without this bit.
pub const VIRTIO_F_ACCESS_PLATFORM_HI_BIT: u32 =
    azos_virtio_proto::feature::word(azos_virtio_proto::feature::ACCESS_PLATFORM, 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiateError {
    /// The device did not offer `VIRTIO_F_VERSION_1`. No silent fallback to legacy.
    NotModern,
    /// The device cleared `FEATURES_OK` after it was set: a feature set it refused, or a failure for some other reason.
    FeaturesRejected,
    /// Status did not read back 0 after the reset: the device may still use the rings it had.
    ResetTimeout,
}

/// One virtio-pci device through a single BAR's [`Mmio`].
/// Common, notify, ISR and device config are assumed to share that BAR, as on QEMU's `virtio-*-pci` devices. A split across BARs is not handled.
pub struct VirtioPciDevice<M: Mmio> {
    mmio: M,
    common: usize,
    notify: usize,
    notify_off_multiplier: u32,
    notify_len: u32,
    isr: usize,
    pub device_cfg: usize,
    device_cfg_len: u32,
}

impl<M: Mmio> VirtioPciDevice<M> {
    /// Fails if common, notify or ISR config is missing or not in `expected_bar`, or a window runs past `bar_size`.
    /// Device config is optional.
    pub fn new(mmio: M, caps: &[Option<VirtioPciCap>], n: usize, expected_bar: u8, bar_size: u64) -> Option<Self> {
        let common = find_cfg_type(caps, n, VIRTIO_PCI_CAP_COMMON_CFG).filter(|c| c.bar == expected_bar)?;
        let notify = find_cfg_type(caps, n, VIRTIO_PCI_CAP_NOTIFY_CFG).filter(|c| c.bar == expected_bar)?;
        let isr = find_cfg_type(caps, n, VIRTIO_PCI_CAP_ISR_CFG).filter(|c| c.bar == expected_bar)?;
        let device_cfg = find_cfg_type(caps, n, VIRTIO_PCI_CAP_DEVICE_CFG).filter(|c| c.bar == expected_bar);
        let fits = |c: &VirtioPciCap, least: u32| {
            cfg!(feature = "virtio-cap-bounds-canary")
                || (c.length >= least && c.offset as u64 + c.length as u64 <= bar_size)
        };
        if !fits(&common, COMMON_CFG_LEN) || !fits(&notify, 2) || !fits(&isr, 1) || !device_cfg.as_ref().is_none_or(|c| fits(c, 0)) {
            return None;
        }

        Some(VirtioPciDevice {
            mmio,
            common: common.offset as usize,
            notify: notify.offset as usize,
            notify_off_multiplier: notify.notify_off_multiplier.unwrap_or(0),
            notify_len: notify.length,
            isr: isr.offset as usize,
            device_cfg: device_cfg.as_ref().map(|c| c.offset as usize).unwrap_or(0),
            device_cfg_len: device_cfg.as_ref().map_or(0, |c| c.length),
        })
    }

    pub fn device_cfg_holds(&self, n: usize) -> bool {
        n as u64 <= self.device_cfg_len as u64
    }

    pub fn status_offset(&self) -> usize {
        self.c(common_off::DEVICE_STATUS)
    }

    fn c(&self, off: usize) -> usize {
        self.common + off
    }

    /// `wanted_low` is bits 0..32. `VIRTIO_F_VERSION_1` (bit 32) is always requested, whatever `wanted_high` says.
    pub fn negotiate_features(&mut self, wanted_low: u32, wanted_high: u32) -> Result<(), NegotiateError> {
        self.mmio.write32(self.c(common_off::DEVICE_FEATURE_SELECT), 0);
        let device_low = self.mmio.read32(self.c(common_off::DEVICE_FEATURE));
        self.mmio.write32(self.c(common_off::DEVICE_FEATURE_SELECT), 1);
        let device_high = self.mmio.read32(self.c(common_off::DEVICE_FEATURE));

        if device_high & VIRTIO_F_VERSION_1_HI_BIT == 0 {
            return Err(NegotiateError::NotModern);
        }

        self.mmio.write32(self.c(common_off::DRIVER_FEATURE_SELECT), 0);
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE), wanted_low & device_low);
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE_SELECT), 1);
        self.mmio.write32(
            self.c(common_off::DRIVER_FEATURE),
            (wanted_high & device_high) | VIRTIO_F_VERSION_1_HI_BIT,
        );

        let status = self.mmio.read8(self.c(common_off::DEVICE_STATUS));
        self.mmio.write8(self.c(common_off::DEVICE_STATUS), status | STATUS_FEATURES_OK);

        let status = self.mmio.read8(self.c(common_off::DEVICE_STATUS));
        if status & STATUS_FEATURES_OK == 0 {
            self.mmio.write8(self.c(common_off::DEVICE_STATUS), STATUS_FAILED);
            return Err(NegotiateError::FeaturesRejected);
        }
        Ok(())
    }

    /// Bits 0..31 written by [`negotiate_features`], once `FEATURES_OK` has stuck.
    pub fn driver_features_low(&mut self) -> u32 {
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE_SELECT), 0);
        self.mmio.read32(self.c(common_off::DRIVER_FEATURE))
    }

    /// For devices without queues. For queued devices, call [`Self::begin`], install the queues, then call [`Self::set_driver_ok`].
    pub fn init(&mut self, clock: &impl Ticks, wanted_low: u32, wanted_high: u32) -> Result<(), NegotiateError> {
        self.begin(clock, wanted_low, wanted_high)?;
        self.set_driver_ok();
        Ok(())
    }

    /// Returns after FEATURES_OK so the caller can install queues before DRIVER_OK.
    pub fn begin(&mut self, clock: &impl Ticks, wanted_low: u32, wanted_high: u32) -> Result<(), NegotiateError> {
        if !self.reset(clock) {
            return Err(NegotiateError::ResetTimeout);
        }
        self.mmio.write8(self.c(common_off::DEVICE_STATUS), STATUS_ACKNOWLEDGE);
        let s = self.mmio.read8(self.c(common_off::DEVICE_STATUS));
        self.mmio.write8(self.c(common_off::DEVICE_STATUS), s | STATUS_DRIVER);
        self.negotiate_features(wanted_low, wanted_high)
    }

    pub fn set_driver_ok(&mut self) {
        let s = self.mmio.read8(self.c(common_off::DEVICE_STATUS));
        self.mmio.write8(self.c(common_off::DEVICE_STATUS), s | STATUS_DRIVER_OK);
    }

    /// Device status 0, then wait up to `RESET_WAIT_US` for it to read back 0 (virtio 1.2 section 4.1.4.3.2): only
    /// then has the device stopped its DMA and forgotten its queues. `false`: it never did.
    #[must_use]
    pub fn reset(&mut self, clock: &impl Ticks) -> bool {
        self.abandon();
        clock.wait_us(azos_virtio_proto::RESET_WAIT_US, || cfg!(feature = "virtio-reset-nowait-canary") || self.status() == 0)
    }

    /// Ask for a reset without waiting for it, for a device given up on whose rings stay allocated.
    pub fn abandon(&mut self) {
        self.mmio.write8(self.c(common_off::DEVICE_STATUS), 0);
    }

    /// Give the function up for good: Bus Master Enable off first, then a reset that is waited for. `false`: the device never
    /// confirmed it, so whatever rings it was given must stay allocated.
    pub fn give_up<C: ConfigSpace>(&mut self, cfg: &mut C, info: &azos_pci::FunctionInfo, clock: &impl Ticks) -> bool {
        azos_pci::stop_master(cfg, info);
        self.reset(clock)
    }

    pub fn status(&self) -> u8 {
        self.mmio.read8(self.c(common_off::DEVICE_STATUS))
    }

    /// Ring addresses are already bus addresses. [`VIRTIO_PCI_NO_VECTOR`] means no interrupt for this queue.
    /// The device can index the entire queue, so cap its size at the allocated capacity. Returns the entry count the caller can use.
    pub fn setup_queue(&mut self, queue_idx: u16, requested: u16, desc: u64, driver_avail: u64, device_used: u64, msix_vector: u16) -> u16 {
        self.mmio.write16(self.c(common_off::QUEUE_SELECT), queue_idx);
        let max_size = self.mmio.read16(self.c(common_off::QUEUE_SIZE));
        let size = max_size.min(requested);
        self.mmio.write16(self.c(common_off::QUEUE_SIZE), size);

        for (reg, addr) in [(common_off::QUEUE_DESC, desc), (common_off::QUEUE_DRIVER, driver_avail), (common_off::QUEUE_DEVICE, device_used)] {
            if cfg!(feature = "virtio-64-whole-canary") {
                self.mmio.write64(self.c(reg), addr);
            } else {
                self.mmio.write64_lo_hi(self.c(reg), addr);
            }
        }
        self.mmio.write16(self.c(common_off::QUEUE_MSIX_VECTOR), msix_vector);
        self.mmio.write16(self.c(common_off::QUEUE_ENABLE), 1);

        size
    }

    /// Byte offset in the BAR at which to write `queue_idx` (virtio 1.x spec §4.1.4.4).
    /// `None` when `queue_notify_off` lands outside the notify window.
    pub fn queue_notify_offset(&self, queue_notify_off: u16) -> Option<usize> {
        let at = queue_notify_off as u64 * self.notify_off_multiplier as u64;
        (cfg!(feature = "virtio-cap-bounds-canary") || at + 2 <= self.notify_len as u64).then_some(self.notify + at as usize)
    }

    /// `false`: the queue's notify offset is outside the window, nothing written.
    pub fn notify_queue(&mut self, queue_idx: u16, queue_notify_off: u16) -> bool {
        let Some(off) = self.queue_notify_offset(queue_notify_off) else { return false };
        // The ring writes before the doorbell (`virtq_notify_pci`).
        azos_dma::order::io_wmb();
        self.mmio.write16(off, queue_idx);
        true
    }

    /// Read-and-clear the ISR status byte. Bit 0: a queue interrupt is pending. Bit 1: device configuration changed.
    /// Meaningful only without MSI-X. With MSI-X enabled the device does not set it.
    pub fn read_and_clear_isr(&mut self) -> u8 {
        self.mmio.read8(self.isr)
    }

    pub fn queue_notify_off_of(&mut self, queue_idx: u16) -> u16 {
        self.mmio.write16(self.c(common_off::QUEUE_SELECT), queue_idx);
        self.mmio.read16(self.c(common_off::QUEUE_NOTIFY_OFF))
    }

    /// `num_queues` (read-only). Size a queue array from this, not from a per-device-type constant.
    pub fn num_queues(&self) -> u16 {
        self.mmio.read16(self.c(common_off::NUM_QUEUES))
    }

    /// Bumped when config space changes. Re-read `device_cfg` and compare generations before trusting a multi-field read as atomic (virtio 1.x spec §2.4.2).
    pub fn config_generation(&self) -> u8 {
        self.mmio.read8(self.c(common_off::CONFIG_GENERATION))
    }

    pub fn set_msix_config_vector(&mut self, vector: u16) {
        self.mmio.write16(self.c(common_off::MSIX_CONFIG), vector);
    }

    /// A device that could not map the vector reads back [`VIRTIO_PCI_NO_VECTOR`] (virtio 1.x spec §4.1.5.1.2).
    pub fn queue_msix_vector(&mut self, queue_idx: u16) -> u16 {
        self.mmio.write16(self.c(common_off::QUEUE_SELECT), queue_idx);
        self.mmio.read16(self.c(common_off::QUEUE_MSIX_VECTOR))
    }
}

/// BAR index of the common configuration structure, the one to map and pass to [`VirtioPciDevice::new`].
pub fn common_cfg_bar(caps: &[Option<VirtioPciCap>], n: usize) -> Option<u8> {
    find_cfg_type(caps, n, VIRTIO_PCI_CAP_COMMON_CFG).map(|c| c.bar)
}

#[cfg(test)]
impl<M: Mmio> VirtioPciDevice<M> {
    pub fn mmio_window(&self) -> &M {
        &self.mmio
    }
    pub fn mmio_poke_device_features(&mut self, select: u32, val: u32) {
        self.mmio.write32(self.c(common_off::DEVICE_FEATURE_SELECT), select);
        self.mmio.write32(self.c(common_off::DEVICE_FEATURE), val);
    }
    pub fn mmio_read_driver_features(&mut self, select: u32) -> u32 {
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE_SELECT), select);
        self.mmio.read32(self.c(common_off::DRIVER_FEATURE))
    }
    pub fn mmio_read_queue_desc(&self) -> u64 {
        self.mmio.read64_lo_hi(self.c(common_off::QUEUE_DESC))
    }
    pub fn mmio_read_queue_driver(&self) -> u64 {
        self.mmio.read64_lo_hi(self.c(common_off::QUEUE_DRIVER))
    }
    pub fn mmio_read_queue_device(&self) -> u64 {
        self.mmio.read64_lo_hi(self.c(common_off::QUEUE_DEVICE))
    }
    pub fn mmio_read_queue_msix_vector(&self) -> u16 {
        self.mmio.read16(self.c(common_off::QUEUE_MSIX_VECTOR))
    }
    pub fn mmio_read_queue_enable(&self) -> u16 {
        self.mmio.read16(self.c(common_off::QUEUE_ENABLE))
    }
    pub fn mmio_poke_isr(&mut self, val: u8) {
        self.mmio.write8(self.isr, val);
    }
    pub fn mmio_read_at(&self, offset: usize) -> u16 {
        self.mmio.read16(offset)
    }
    pub fn mmio_read_status(&self) -> u8 {
        self.mmio.read8(self.c(common_off::DEVICE_STATUS))
    }
    pub fn mmio_poke_num_queues(&mut self, val: u16) {
        self.mmio.write16(self.c(common_off::NUM_QUEUES), val);
    }
    pub fn mmio_poke_config_generation(&mut self, val: u8) {
        self.mmio.write8(self.c(common_off::CONFIG_GENERATION), val);
    }
    pub fn mmio_read_msix_config_vector(&self) -> u16 {
        self.mmio.read16(self.c(common_off::MSIX_CONFIG))
    }
    /// Real hardware ties `queue_notify_off` to `QUEUE_SELECT`, so this selects `queue_idx` and then writes `val`.
    pub fn mmio_poke_queue_notify_off(&mut self, queue_idx: u16, val: u16) {
        self.mmio.write16(self.c(common_off::QUEUE_SELECT), queue_idx);
        self.mmio.write16(self.c(common_off::QUEUE_NOTIFY_OFF), val);
    }
    /// The register's reset value: the device's maximum queue size, before any driver write.
    pub fn mmio_poke_queue_size(&mut self, val: u16) {
        self.mmio.write16(self.c(common_off::QUEUE_SIZE), val);
    }
    pub fn mmio_read_queue_size(&self) -> u16 {
        self.mmio.read16(self.c(common_off::QUEUE_SIZE))
    }
}

/// One virtio-net-pci TX completion through an [`MsiRoute`], counted on that route (IMSIC identity on riscv64, ITS EventID to LPI on aarch64).
/// With MSI-X Enable clear (`azos_pci/msix-enable-canary`) the device signals INTx instead, which no APLIC source is wired for: `used` still moves, the count stays 0.
#[cfg(target_os = "none")]
pub mod msix_selftest {
    use super::*;
    use azos_dma::Direction;
    use azos_pci::{BarKind, BarWindow, FunctionInfo, BAR_COUNT};
    use crate::virtio::pci_rings::Rings;

    /// Where MSI-X vectors are delivered. riscv64 AIA: an IMSIC file address and an interrupt identity per vector ([`AiaRoute`]).
    /// aarch64 GICv3: `GITS_TRANSLATER` and an ITS EventID per vector, translated to an LPI.
    pub trait MsiRoute {
        /// Make vectors `0..n` deliverable. `false` = no route on this machine.
        fn prepare(&mut self, n: u16) -> bool;
        /// The source has confirmed reset and MSI-X is disabled.
        fn release_quiesced(&mut self) {}
        /// The (address, data) pair to program into MSI-X table entry `vec`.
        fn target(&self, vec: u16) -> (u64, u32);
        /// Deliveries counted so far for vector `vec`.
        fn delivered(&self, vec: u16) -> u64;
        /// The number the kernel interrupt path sees for vector `vec` (`virtio::net::msi_irq`). riscv64 AIA: the IMSIC identity, the MSI data word.
        /// aarch64 ITS: `intid - LPI_INTID_BASE`, which differs from the EventID when the route maps EventID N to an LPI other than `LPI_INTID_BASE + N`.
        fn isr_token(&self, vec: u16) -> u32 {
            self.target(vec).1
        }
    }

    pub use azos_irq::lease::Lease;

    /// Turn the function's MSI and MSI-X off and read them back. `true` only when it can no longer send a message.
    pub fn messages_off<C: azos_pci::ConfigSpace>(cfg: &mut C, info: &FunctionInfo) -> bool {
        let mut off = true;
        if let Some(m) = info.msix {
            azos_pci::msix_set_enable(cfg, info.bdf, &m, false);
            off &= !azos_pci::msix_is_enabled(cfg, info.bdf, &m);
        }
        if let Some(m) = info.msi {
            azos_pci::msi_disable(cfg, info.bdf, &m);
            off &= !azos_pci::msi_is_enabled(cfg, info.bdf, &m);
        }
        off
    }

    /// End of a driver's bring-up: a driver that failed, or that took no interrupt from the route, has its messages turned off and
    /// its [`azos_irq::lease::Lease`] told the source is quiet, so the route goes back when the lease drops. A driver that runs
    /// on the route keeps it.
    pub fn settle<C: azos_pci::ConfigSpace, R>(lease: &mut azos_irq::lease::Lease<'_, R>, cfg: &mut C, info: &FunctionInfo, ok: bool) {
        if ok && lease.is_running() {
            return;
        }
        if messages_off(cfg, info) {
            lease.quiet();
        } else {
            azos_records::kwarn!("[PCI] {}: MSI still enabled: its vectors are kept", info.bdf);
        }
    }

    /// riscv64 AIA route: identities allocated on `hart`'s IMSIC file.
    // arch-only: the riscv64 AIA route; x86_64 and aarch64 routes are the kernel's (entry/<isa>/ext).
    #[cfg(target_arch = "riscv64")]
    pub struct AiaRoute {
        hart: u32,
        first: u32,
        count: u32,
    }

    #[cfg(target_arch = "riscv64")]
    impl AiaRoute {
        pub fn new(hart: u32) -> Self {
            AiaRoute { hart, first: 0, count: 0 }
        }
    }

    #[cfg(target_arch = "riscv64")]
    impl MsiRoute for AiaRoute {
        fn prepare(&mut self, n: u16) -> bool {
            if azos_irq::irqchip::msi_target_addr(self.hart).is_none() {
                return false;
            }
            let Some(first) = azos_irq::irqchip::alloc_msi_ids(n as u32) else { return false };
            self.first = first;
            self.count = n as u32;
            // `false` from `enable_irq`: `hart` has already brought its IMSIC file up, so the identity is never enabled and its MSI is never taken.
            // No message was handed out yet, so the block goes back at once.
            if (0..n as u32).all(|i| azos_irq::irqchip::enable_irq(self.hart, first + i)) {
                return true;
            }
            self.release_quiesced();
            false
        }
        fn release_quiesced(&mut self) {
            for id in self.first..self.first + self.count {
                let end = azos_time::now().saturating_add(azos_irq::desc::leave_ticks(azos_time::TIMER_FREQ));
                if !azos_irq::desc::retire(id, || azos_time::now() >= end) {
                    azos_records::kwarn!("[IRQ] MSI identity {}: a call of its handler is still running: not reused until it leaves", id);
                }
            }
            if self.count != 0 && !azos_irq::irqchip::free_msi_ids(self.first, self.count, self.hart) {
                azos_records::kwarn!("[IRQ] MSI identities {}..+{} were not given back", self.first, self.count);
            }
            self.count = 0;
        }
        fn target(&self, vec: u16) -> (u64, u32) {
            (azos_irq::irqchip::msi_target_addr(self.hart).unwrap_or(0), self.first + vec as u32)
        }
        fn delivered(&self, vec: u16) -> u64 {
            azos_irq::irqchip::delivered(self.first + vec as u32) as u64
        }
    }

    pub type KernelBar = azos_drvkit::Window;

    /// Window of a BAR [`map_bars`] (or equivalent) mapped at `base`. Every offset comes from the device's own virtio caps or MSI-X capability, inside the BAR.
    pub const fn kernel_bar(base: usize) -> KernelBar {
        // SAFETY: `base` is a `map_bars` result, and the offsets used are the device's own, inside the BAR.
        unsafe { azos_drvkit::Window::new(base) }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SelftestError {
        NoMsix,
        TooFewVectors,
        BarAssign,
        BarMap,
        NotAia,
        NoIdentities,
        NoVirtioCaps,
        Negotiate(NegotiateError),
        VectorRefused,
        NoMemory,
        Dma,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Report {
        pub msix_enabled: bool,
        pub table_size: u16,
        /// MSI address programmed for vector 1 (TX queue).
        pub target: u64,
        /// MSI data of vector 0 (config) and vector 1 (TX queue): an IMSIC identity on riscv64, an ITS EventID on aarch64.
        pub ids: [u32; 2],
        /// The route's delivery count for each vector after the wait.
        pub counts: [u32; 2],
        /// TX used-ring index after the wait: 1 = the device completed the frame.
        pub used: u16,
    }

    const TX_QUEUE: u16 = 1;
    const QUEUE_SIZE: u16 = 16;
    /// virtio-net header with `VIRTIO_F_VERSION_1` (12 bytes) plus a minimum Ethernet frame (60 bytes, broadcast, EtherType 0x88b5, local experimental, so nothing on the host acts on it).
    const FRAME_LEN: usize = 12 + 60;

    /// Assign and map every memory BAR. CPU address by index (0 = not a memory BAR). Decode goes off first: [`azos_pci::assign_bar`] needs it off, and an earlier user (the TX self-test, before the NIC driver) may have left it on.
    /// BAR addresses are 0 after reset. Nothing ahead of this kernel assigns them on QEMU `virt`.
    pub fn map_bars<C: ConfigSpace>(
        cfg: &mut C,
        info: &FunctionInfo,
        window: &mut BarWindow,
    ) -> Result<[usize; BAR_COUNT], SelftestError> {
        azos_pci::clear_command_bits(
            cfg, info.bdf, azos_pci::CMD_MEM_SPACE | azos_pci::CMD_BUS_MASTER);
        let mut bar_base = [0usize; BAR_COUNT];
        for bar in info.bars[..info.bar_count].iter().flatten() {
            if bar.kind == BarKind::Io {
                continue;
            }
            let addr = window.alloc_bar(info.bdf, bar).ok_or(SelftestError::BarAssign)?;
            azos_pci::assign_bar(cfg, info.bdf, bar, addr).ok_or(SelftestError::BarAssign)?;
            // The BAR holds the bus address. The CPU maps what the host bridge translates it to.
            let cpu = window.bar_cpu_addr(addr, bar.size).ok_or(SelftestError::BarAssign)? as usize;
            let map_len = (bar.size as usize).max(0x1000);
            azos_mm::vmm::map_mmio_region(cpu, map_len)
                .map_err(|_| SelftestError::BarMap)?;
            bar_base[bar.index as usize] = cpu;
        }
        azos_pci::set_command_bits(
            cfg, info.bdf, azos_pci::CMD_MEM_SPACE | azos_pci::CMD_BUS_MASTER);
        Ok(bar_base)
    }

    fn next_page(pages: &mut Rings) -> Result<usize, SelftestError> {
        pages.take().map(|(va, _)| va).map_err(|_| SelftestError::NoMemory)
    }

    /// Queue one frame on the TX queue of `dev` and wait for its completion: the used index, 1 when the device took it.
    fn tx_frame<R: MsiRoute, M: azos_drvkit::Mmio>(
        route: &mut R,
        dma: &crate::virtio::Dma,
        dev: &mut VirtioPciDevice<M>,
        pages: &mut Rings,
    ) -> Result<u16, SelftestError> {
        let (desc, avail, used, buf) = (next_page(pages)?, next_page(pages)?, next_page(pages)?, next_page(pages)?);
        let desc_bus = pages.map(dma, 0, Direction::ToDevice).map_err(|_| SelftestError::Dma)?;
        let avail_bus = pages.map(dma, 1, Direction::ToDevice).map_err(|_| SelftestError::Dma)?;
        let used_bus = pages.map(dma, 2, Direction::Bidirectional).map_err(|_| SelftestError::Dma)?;
        let buf_bus = pages.map(dma, 3, Direction::ToDevice).map_err(|_| SelftestError::Dma)?;
        dma.enable().map_err(|_| SelftestError::Dma)?;
        dev.setup_queue(TX_QUEUE, QUEUE_SIZE, desc_bus, avail_bus, used_bus, 1);
        if dev.queue_msix_vector(TX_QUEUE) != 1 {
            return Err(SelftestError::VectorRefused);
        }
        let notify_off = dev.queue_notify_off_of(TX_QUEUE);
        dev.set_driver_ok();

        // SAFETY: `desc`, `avail` and `buf` are freshly allocated, zeroed, kernel-mapped pages owned by this function. The device reads them only after the notify below.
        unsafe {
            let frame = buf as *mut u8;
            for i in 0..6 {
                frame.add(12 + i).write_volatile(0xff); // destination: broadcast
            }
            frame.add(12 + 6).write_volatile(0x52);
            frame.add(12 + 7).write_volatile(0x54); // source 52:54:00:...
            frame.add(12 + 12).write_volatile(0x88);
            frame.add(12 + 13).write_volatile(0xb5);
            // Descriptor 0: {addr u64, len u32, flags u16, next u16}.
            (desc as *mut u64).write_volatile(buf_bus);
            ((desc + 8) as *mut u32).write_volatile(FRAME_LEN as u32);
            // Avail ring: flags u16 = 0 (interrupts wanted), idx u16, ring[].
            ((avail + 4) as *mut u16).write_volatile(0);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            ((avail + 2) as *mut u16).write_volatile(1);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }
        if !dev.notify_queue(TX_QUEUE, notify_off) {
            return Err(SelftestError::NoVirtioCaps);
        }

        // Wait for the completion, then give its MSI time to be claimed.
        let hz = azos_time::TIMER_FREQ;
        let start = azos_time::now();
        let mut done_at = 0u64;
        let used_idx = loop {
            let now = azos_time::now();
            // SAFETY: `used` is this function's page; the device writes it.
            let used_idx = unsafe { ((used + 2) as *const u16).read_volatile() };
            if used_idx != 0 && done_at == 0 {
                done_at = now;
            }
            if (route.delivered(1) > 0 && used_idx != 0)
                || (done_at != 0 && now - done_at > hz / 10)
                || now - start > hz
            {
                break used_idx;
            }
            core::hint::spin_loop();
        };

        Ok(used_idx)
    }

    pub fn tx_selftest<C: ConfigSpace, R: MsiRoute>(
        cfg: &mut C,
        info: &FunctionInfo,
        window: &mut BarWindow,
        route: &mut R,
        dma: &crate::virtio::Dma,
    ) -> Result<Report, SelftestError> {
        let msix = info.msix.ok_or(SelftestError::NoMsix)?;
        if msix.table_size < 2 {
            return Err(SelftestError::TooFewVectors);
        }
        if !route.prepare(2) {
            return Err(SelftestError::NotAia);
        }

        let bar_base = map_bars(cfg, info, window)?;
        let table_base = bar_base.get(msix.table_bar as usize).copied().unwrap_or(0);
        if table_base == 0 {
            return Err(SelftestError::BarAssign);
        }

        // Vector 0 (config change) and vector 1 (TX queue), routed by `route`.
        let mut ids = [0u32; 2];
        let mut target = 0u64;
        let table = kernel_bar(table_base);
        for vec in 0..2u16 {
            let (addr, data) = route.target(vec);
            dma.allow_msi(addr).map_err(|_| SelftestError::Dma)?;
            azos_pci::program_msix_entry(&table, &msix, vec, addr, data, false);
            ids[vec as usize] = data;
            target = addr;
        }
        azos_pci::msix_set_enable(cfg, info.bdf, &msix, true);
        let msix_enabled = azos_pci::msix_is_enabled(cfg, info.bdf, &msix);

        let (caps, n) = find_virtio_caps(cfg, info.bdf);
        let common_bar = common_cfg_bar(&caps, n).ok_or(SelftestError::NoVirtioCaps)?;
        let dev_base = bar_base.get(common_bar as usize).copied().unwrap_or(0);
        if dev_base == 0 {
            return Err(SelftestError::NoVirtioCaps);
        }
        let mut dev = VirtioPciDevice::new(kernel_bar(dev_base), &caps, n, common_bar, bar_size(info, common_bar))
            .ok_or(SelftestError::NoVirtioCaps)?;
        dev.begin(&azos_time::Timebase, 0, VIRTIO_F_ACCESS_PLATFORM_HI_BIT).map_err(SelftestError::Negotiate)?;
        dev.set_msix_config_vector(0);

        let mut pages = Rings::default();
        let run = tx_frame(route, dma, &mut dev, &mut pages);
        // Stop the device before its rings go away, whether the frame went or a step before it failed.
        let stopped = if run.is_ok() { dev.reset(&azos_time::Timebase) } else { dev.give_up(cfg, info, &azos_time::Timebase) };
        azos_pci::msix_set_enable(cfg, info.bdf, &msix, false);
        if stopped {
            route.release_quiesced();
            pages.release(dma);
        } else {
            azos_records::kerr!("[PCI] msix {}: the device did not confirm its reset: its ring pages are kept", info.bdf);
        }
        let used_idx = run?;

        Ok(Report {
            msix_enabled,
            table_size: msix.table_size,
            target,
            ids,
            counts: [route.delivered(0) as u32, route.delivered(1) as u32],
            used: used_idx,
        })
    }
}
