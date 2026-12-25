// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio-mmio, legacy and modern.

use azos_drvkit::Mmio;
use azos_virtio_proto::{
    feature, VIRTIO_DEV_RNG, VIRTIO_MAGIC, VIRTIO_MMIO_DEVICE_FEATURES, VIRTIO_MMIO_DEVICE_FEATURES_SEL,
    VIRTIO_MMIO_DEVICE_ID, VIRTIO_MMIO_DRIVER_FEATURES, VIRTIO_MMIO_DRIVER_FEATURES_SEL, VIRTIO_MMIO_GUEST_PAGE_SIZE,
    VIRTIO_MMIO_INTERRUPT_ACK, VIRTIO_MMIO_INTERRUPT_STATUS, VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_QUEUE_ALIGN,
    VIRTIO_MMIO_QUEUE_AVAIL_HIGH, VIRTIO_MMIO_QUEUE_AVAIL_LOW, VIRTIO_MMIO_QUEUE_DESC_HIGH, VIRTIO_MMIO_QUEUE_DESC_LOW,
    VIRTIO_MMIO_QUEUE_NOTIFY, VIRTIO_MMIO_QUEUE_NUM, VIRTIO_MMIO_QUEUE_NUM_MAX, VIRTIO_MMIO_QUEUE_PFN,
    VIRTIO_MMIO_QUEUE_READY, VIRTIO_MMIO_QUEUE_SEL, VIRTIO_MMIO_QUEUE_USED_HIGH, VIRTIO_MMIO_QUEUE_USED_LOW,
    VIRTIO_MMIO_STATUS, VIRTIO_MMIO_VERSION, VIRTIO_STATUS_ACK, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

use crate::{Error, Layout, Transport};

/// Polls of the status register a reset is given to read back 0.
const RESET_POLLS: u32 = 1 << 16;

#[derive(Clone, Copy)]
pub struct MmioTransport<R: Mmio> {
    regs: R,
    legacy: bool,
}

impl<R: Mmio> MmioTransport<R> {
    pub fn new(regs: R) -> Self {
        MmioTransport { regs, legacy: false }
    }

    fn read(&self, reg: u32) -> u32 {
        self.regs.read32(reg as usize)
    }

    fn write(&self, reg: u32, v: u32) {
        self.regs.write32(reg as usize, v)
    }
}

impl<R: Mmio> Transport for MmioTransport<R> {
    fn begin(&mut self) -> Result<(), Error> {
        let version = self.read(VIRTIO_MMIO_VERSION);
        if self.read(VIRTIO_MMIO_MAGIC) != VIRTIO_MAGIC || !matches!(version, 1 | 2) {
            return Err(Error::NotVirtio);
        }
        self.legacy = version == 1;
        if self.read(VIRTIO_MMIO_DEVICE_ID) != VIRTIO_DEV_RNG {
            return Err(Error::NotEntropy);
        }
        if !self.reset() {
            return Err(Error::ResetTimeout);
        }
        self.write(VIRTIO_MMIO_STATUS, VIRTIO_STATUS_ACK);
        let known = VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER;
        self.write(VIRTIO_MMIO_STATUS, known);
        if self.legacy {
            self.write(VIRTIO_MMIO_DRIVER_FEATURES_SEL, 0);
            self.write(VIRTIO_MMIO_DRIVER_FEATURES, 0);
            return Ok(());
        }
        // VERSION_1, and the device's own addresses where it sits behind an IOMMU. It needs nothing else.
        let mut offered = 0u64;
        for sel in 0..2u32 {
            self.write(VIRTIO_MMIO_DEVICE_FEATURES_SEL, sel);
            offered |= (self.read(VIRTIO_MMIO_DEVICE_FEATURES) as u64) << (32 * sel);
        }
        let take = offered & (feature::VERSION_1 | feature::ACCESS_PLATFORM);
        for sel in 0..2u32 {
            self.write(VIRTIO_MMIO_DRIVER_FEATURES_SEL, sel);
            self.write(VIRTIO_MMIO_DRIVER_FEATURES, feature::word(take, sel));
        }
        self.write(VIRTIO_MMIO_STATUS, known | VIRTIO_STATUS_FEATURES_OK);
        if self.read(VIRTIO_MMIO_STATUS) & VIRTIO_STATUS_FEATURES_OK == 0 {
            return Err(Error::Features);
        }
        Ok(())
    }

    fn queue_max(&mut self) -> u16 {
        self.write(VIRTIO_MMIO_QUEUE_SEL, 0);
        self.read(VIRTIO_MMIO_QUEUE_NUM_MAX).min(u16::MAX as u32) as u16
    }

    fn start(&mut self, layout: &Layout, bus: u64, page: u64) -> Result<(), Error> {
        if self.legacy {
            let pfn = u32::try_from(bus / page).ok().filter(|_| bus % page == 0).ok_or(Error::Region)?;
            self.write(VIRTIO_MMIO_QUEUE_NUM, layout.n as u32);
            self.write(VIRTIO_MMIO_GUEST_PAGE_SIZE, page as u32);
            self.write(VIRTIO_MMIO_QUEUE_ALIGN, page as u32);
            self.write(VIRTIO_MMIO_QUEUE_PFN, pfn);
        } else {
            self.write(VIRTIO_MMIO_QUEUE_NUM, layout.n as u32);
            for (lo, hi, at) in [
                (VIRTIO_MMIO_QUEUE_DESC_LOW, VIRTIO_MMIO_QUEUE_DESC_HIGH, bus),
                (VIRTIO_MMIO_QUEUE_AVAIL_LOW, VIRTIO_MMIO_QUEUE_AVAIL_HIGH, bus + layout.avail),
                (VIRTIO_MMIO_QUEUE_USED_LOW, VIRTIO_MMIO_QUEUE_USED_HIGH, bus + layout.used),
            ] {
                self.write(lo, at as u32);
                self.write(hi, (at >> 32) as u32);
            }
            self.write(VIRTIO_MMIO_QUEUE_READY, 1);
        }
        let agreed = if self.legacy { 0 } else { VIRTIO_STATUS_FEATURES_OK };
        self.write(VIRTIO_MMIO_STATUS, VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | agreed | VIRTIO_STATUS_DRIVER_OK);
        Ok(())
    }

    fn notify(&mut self) {
        azos_dma::order::io_wmb();
        self.write(VIRTIO_MMIO_QUEUE_NOTIFY, 0);
    }

    fn ack_interrupt(&mut self) -> u32 {
        let s = self.read(VIRTIO_MMIO_INTERRUPT_STATUS);
        if s != 0 {
            self.write(VIRTIO_MMIO_INTERRUPT_ACK, s);
            azos_dma::order::ack_mb();
        }
        s
    }

    fn reset(&mut self) -> bool {
        self.write(VIRTIO_MMIO_STATUS, 0);
        (0..RESET_POLLS).any(|_| self.read(VIRTIO_MMIO_STATUS) == 0)
    }
}
