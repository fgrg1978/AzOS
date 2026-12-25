// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VirtIO over PCI (virtio 1.x §4.1): the capabilities that say where the registers are, and one device through them.
//! Queue setup takes an MSI-X table index; the interrupt route supplies the address and data for that entry.

use azos_drvkit::Ticks;
use azos_pci::{Bdf, Capability, ConfigSpace, CAP_ID_VENDOR};

/// One PCI BAR window: the kernel's mapping, a ring-3 driver's, or the host tests' model of one.
/// Each access is one access of its width. Common-cfg registers must not be split into bytes, and 64-bit fields are two 32-bit halves.
pub use azos_drvkit::Mmio;

pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
/// Virtio 1.x cfg_type for PCI config access. This driver does not look for it.
#[cfg_attr(test, allow(dead_code, reason = "the PCI test imports this module privately while the crate exports the capability ID"))]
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

/// The first `len` bytes of one function's configuration space, read through memory: what `DEVICE_MMIO_MAP` shows of it. Every
/// function reads as that one, past `len` as all ones, and a write goes nowhere.
pub struct ConfigPage<M: Mmio> {
    page: M,
    len: usize,
}

impl<M: Mmio> ConfigPage<M> {
    pub fn new(page: M, len: usize) -> Self {
        ConfigPage { page, len }
    }
}

impl<M: Mmio> ConfigSpace for ConfigPage<M> {
    fn read32(&self, _: Bdf, offset: u16) -> u32 {
        let at = offset as usize & !3;
        if at + 4 <= self.len { self.page.read32(at) } else { u32::MAX }
    }
    fn write32(&mut self, _: Bdf, _: u16, _: u32) {}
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

/// Request platform DMA when offered so the device uses the DMA domain's bus addresses.
/// QEMU devices behind an IOMMU reject FEATURES_OK without this bit.
pub const VIRTIO_F_ACCESS_PLATFORM_HI_BIT: u32 =
    azos_virtio_proto::feature::word(azos_virtio_proto::feature::ACCESS_PLATFORM, 1);

pub use azos_virtio_proto::transport::{Features, Refused as NegotiateError, Transport};

/// Queues whose doorbell [`VirtioPciDevice::keep_doorbells`] can keep.
pub const MAX_DOORBELLS: usize = 4;
const NO_DOORBELL: u32 = u32::MAX;

/// One virtio-pci device through a single BAR's [`Mmio`].
/// Common, notify, ISR and device config are assumed to share that BAR, as on QEMU's `virtio-*-pci` devices. A split across BARs is not handled.
#[derive(Clone, Copy)]
pub struct VirtioPciDevice<M: Mmio> {
    mmio: M,
    common: usize,
    notify: usize,
    notify_off_multiplier: u32,
    notify_len: u32,
    isr: usize,
    pub device_cfg: usize,
    device_cfg_len: u32,
    /// Where to ring each queue, once kept: `queue_notify_off` is read through the shared queue select.
    doorbells: [u32; MAX_DOORBELLS],
    /// The MSI-X vector [`Transport::start_queue`] gives every queue.
    pub queue_vector: u16,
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
            doorbells: [NO_DOORBELL; MAX_DOORBELLS],
            queue_vector: VIRTIO_PCI_NO_VECTOR,
        })
    }

    /// The BAR's address.
    pub fn window(&self) -> usize {
        self.mmio.base()
    }

    pub fn device_cfg_holds(&self, n: usize) -> bool {
        n as u64 <= self.device_cfg_len as u64
    }

    /// Write the byte at `off` of the device's configuration. `false`: it has none there.
    pub fn config_write8(&self, off: u32, v: u8) -> bool {
        let there = self.device_cfg_holds(off as usize + 1);
        if there {
            self.mmio.write8(self.device_cfg + off as usize, v);
        }
        there
    }

    pub fn status_offset(&self) -> usize {
        self.c(common_off::DEVICE_STATUS)
    }

    fn c(&self, off: usize) -> usize {
        self.common + off
    }

    /// `wanted_low` is bits 0..32. `VIRTIO_F_VERSION_1` (bit 32) is always requested, whatever `wanted_high` says.
    pub fn negotiate_features(&mut self, wanted_low: u32, wanted_high: u32) -> Result<(), NegotiateError> {
        self.negotiate(u64::from(wanted_low) | u64::from(wanted_high) << 32, false).map(|_| ())
    }

    /// Bits 0..31 written by [`negotiate_features`], once `FEATURES_OK` has stuck.
    pub fn driver_features_low(&mut self) -> u32 {
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE_SELECT), 0);
        self.mmio.read32(self.c(common_off::DRIVER_FEATURE))
    }

    /// For devices without queues. For queued devices, call [`Self::begin`], install the queues, then call [`Self::set_driver_ok`].
    pub fn init(&mut self, clock: &impl Ticks, want: u64) -> Result<(), NegotiateError> {
        self.begin(clock, want, false)?;
        self.set_driver_ok();
        Ok(())
    }

    /// Returns after FEATURES_OK so the caller can install queues before DRIVER_OK. `translated`: as [`Transport::handshake`].
    pub fn begin(&mut self, clock: &impl Ticks, want: u64, translated: bool) -> Result<Features, NegotiateError> {
        let stopped = self.reset(clock);
        self.handshake(stopped, want, translated)
    }

    pub fn set_driver_ok(&mut self) {
        self.driver_ok();
    }

    /// Device status 0, then wait up to `RESET_WAIT_US` for it to read back 0 (virtio 1.2 section 4.1.4.3.2): only
    /// then has the device stopped its DMA and forgotten its queues. `false`: it never did.
    #[must_use]
    pub fn reset(&mut self, clock: &impl Ticks) -> bool {
        self.stop(|us, done| clock.wait_us(us, || cfg!(feature = "virtio-reset-nowait-canary") || done()))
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
    pub fn setup_queue(&self, queue_idx: u16, requested: u16, desc: u64, driver_avail: u64, device_used: u64, msix_vector: u16) -> u16 {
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
    pub fn queue_msix_vector(&self, queue_idx: u16) -> u16 {
        self.mmio.write16(self.c(common_off::QUEUE_SELECT), queue_idx);
        self.mmio.read16(self.c(common_off::QUEUE_MSIX_VECTOR))
    }
}

impl<M: Mmio> VirtioPciDevice<M> {
    /// Keep the doorbell of queues `0..queues`, so ringing one selects nothing. `false`: one lies outside the notify window, or
    /// there are more than [`MAX_DOORBELLS`].
    pub fn keep_doorbells(&mut self, queues: u16) -> bool {
        (0..queues).all(|q| {
            let off = self.queue_notify_off_of(q);
            match (self.queue_notify_offset(off), self.doorbells.get_mut(q as usize)) {
                (Some(at), Some(slot)) => {
                    *slot = at as u32;
                    true
                }
                _ => false,
            }
        })
    }
}

impl<M: Mmio> Transport for VirtioPciDevice<M> {
    fn read_status(&self) -> u32 {
        u32::from(self.status())
    }

    fn write_status(&self, v: u32) {
        self.mmio.write8(self.c(common_off::DEVICE_STATUS), v as u8);
    }

    fn device_features(&self, word: u32) -> u32 {
        self.mmio.write32(self.c(common_off::DEVICE_FEATURE_SELECT), word);
        self.mmio.read32(self.c(common_off::DEVICE_FEATURE))
    }

    fn set_driver_features(&self, word: u32, bits: u32) {
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE_SELECT), word);
        self.mmio.write32(self.c(common_off::DRIVER_FEATURE), bits);
    }

    fn generation(&self) -> u32 {
        u32::from(self.config_generation())
    }

    fn config32(&self, off: u32) -> u32 {
        if self.device_cfg_holds(off as usize + 4) { self.mmio.read32(self.device_cfg + off as usize) } else { 0 }
    }

    fn queue_max(&self, queue: u32) -> u32 {
        if queue >= u32::from(self.num_queues()) {
            return 0;
        }
        self.mmio.write16(self.c(common_off::QUEUE_SELECT), queue as u16);
        u32::from(self.mmio.read16(self.c(common_off::QUEUE_SIZE)))
    }

    fn start_queue(&self, queue: u32, num: u16, bus: [u64; 3]) -> bool {
        let (q, v) = (queue as u16, self.queue_vector);
        self.setup_queue(q, num, bus[0], bus[1], bus[2], v) == num && (v == VIRTIO_PCI_NO_VECTOR || self.queue_msix_vector(q) == v)
    }

    fn notify(&self, queue: u32) {
        if let Some(&at) = self.doorbells.get(queue as usize).filter(|&&at| at != NO_DOORBELL) {
            azos_dma::order::io_wmb();
            self.mmio.write16(at as usize, queue as u16);
        }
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
