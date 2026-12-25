// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio-pci, modern: the function's identity says it is an entropy device, its capabilities where the registers are.

use azos_drvkit::{Mmio, Ticks};
use azos_virtio_pci::{NegotiateError, Transport as _, VirtioPciDevice, VIRTIO_PCI_NO_VECTOR};

use crate::{Error, Layout, Transport};

#[derive(Clone, Copy)]
pub struct PciTransport<M: Mmio, C: Ticks> {
    dev: VirtioPciDevice<M>,
    clock: C,
    doorbell: u16,
    vector: u16,
}

impl<M: Mmio, C: Ticks> PciTransport<M, C> {
    pub fn new(dev: VirtioPciDevice<M>, clock: C) -> Self {
        PciTransport { dev, clock, doorbell: 0, vector: VIRTIO_PCI_NO_VECTOR }
    }

    /// The queue interrupts with MSI-X vector `vector`, whose message is the kernel's. Without it the device sends none.
    pub fn with_vector(mut self, vector: u16) -> Self {
        self.vector = vector;
        self
    }
}

impl<M: Mmio, C: Ticks> Transport for PciTransport<M, C> {
    fn begin(&mut self) -> Result<(), Error> {
        // Whether its addresses go through an IOMMU, ring 3 is not told: it takes what the device offers.
        self.dev.begin(&self.clock, 0, false).map(|_| ()).map_err(|e| match e {
            NegotiateError::NotModern => Error::NotVirtio,
            NegotiateError::FeaturesRejected | NegotiateError::NoPlatformAccess => Error::Features,
            NegotiateError::ResetTimeout => Error::ResetTimeout,
        })
    }

    fn queue_max(&mut self) -> u16 {
        self.dev.queue_max(0).min(u16::MAX as u32) as u16
    }

    fn start(&mut self, layout: &Layout, bus: u64, _page: u64) -> Result<(), Error> {
        let n = self.dev.setup_queue(0, layout.n, bus, bus + layout.avail, bus + layout.used, self.vector);
        self.doorbell = self.dev.queue_notify_off_of(0);
        if n != layout.n || self.dev.queue_notify_offset(self.doorbell).is_none() {
            return Err(Error::NoQueue);
        }
        if self.dev.queue_msix_vector(0) != self.vector {
            return Err(Error::NoVector);
        }
        self.dev.set_driver_ok();
        Ok(())
    }

    fn notify(&mut self) {
        let _ = self.dev.notify_queue(0, self.doorbell);
    }

    fn ack_interrupt(&mut self) -> u32 {
        let s = self.dev.read_and_clear_isr();
        if s != 0 {
            azos_dma::order::ack_mb();
        }
        s as u32
    }

    fn reset(&mut self) -> bool {
        self.dev.reset(&self.clock)
    }
}
