// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One PCI function's MSI vectors as ITS EventIDs. `prepare` issues a fresh MAPD.

pub(crate) struct ItsRoute {
    dev: u32,
    lpi_offset: u32,
}
impl ItsRoute {
    pub(crate) fn new(bdf: azos_pci::Bdf, lpi_offset: u32) -> Self {
        Self { dev: azos_arch::irq::its::device_id(bdf.bus, bdf.device, bdf.function), lpi_offset }
    }
}
impl azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute for ItsRoute {
    fn prepare(&mut self, n: u16) -> bool {
        if !crate::boot_hooks::its_ready() {
            return false;
        }
        let off = self.lpi_offset;
        crate::boot_hooks::with_its(|its| {
            let Ok(slot) = its.map_device(self.dev) else { return false };
            (0..n as u32).all(|ev| its
                .map_vector(slot, ev, azos_arch::irq::gic::LPI_INTID_BASE + off + ev)
                .is_ok())
        }).unwrap_or(false)
    }
    fn target(&self, vec: u16) -> (u64, u32) {
        azos_arch::irq::its::msi_target(azos_arch::irq::its::ITS_BASE, vec as u32)
    }
    fn delivered(&self, vec: u16) -> u64 {
        crate::entry::aarch64::LPI_VECTOR_COUNT
            .get((self.lpi_offset + vec as u32) as usize)
            .map_or(0, |c| c.load(core::sync::atomic::Ordering::Acquire))
    }
    fn isr_token(&self, vec: u16) -> u32 {
        self.lpi_offset + vec as u32
    }
}
// Admin and I/O queues share collection 0, the boot CPU, so their interrupts do not follow the queue.
#[cfg(feature = "nvme")]
impl azos_drv_block::nvme::QueueRoute for ItsRoute {
    fn prepare(&mut self, queues: u16) -> u16 {
        use azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute;
        let queues = queues.min(azos_arch::irq::its::MAX_EVENTS_PER_DEVICE as u16 - 1);
        if MsiRoute::prepare(self, queues + 1) { queues } else { 0 }
    }
    fn target(&self, vec: u16) -> (u64, u32) {
        azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute::target(self, vec)
    }
    fn isr_token(&self, vec: u16) -> u32 {
        azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute::isr_token(self, vec)
    }
    fn per_cpu(&self) -> bool {
        false
    }
}
