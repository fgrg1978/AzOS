// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One PCI function's MSI vectors as ITS EventIDs. `prepare` takes a block of LPIs from `LPI_DOMAIN` and issues a fresh MAPD.

#[cfg(not(feature = "hyp-monitor"))]
use azos_arch::irq::gic::MAX_ITS;
use azos_irq::{MsiDomain, MsiRange};

use crate::boot::line_handlers;

#[cfg(not(feature = "hyp-monitor"))]
struct FirmwareMap {
    rows: alloc::vec::Vec<u8>,
    mask: u32,
    /// Of each ITS, by its place in the tree; 0: none, so no row can name it.
    phandles: [u32; MAX_ITS],
}

#[cfg(not(feature = "hyp-monitor"))]
static FIRMWARE_MAP: azos_sync::SpinLock<Option<FirmwareMap>> = azos_sync::SpinLock::new(None);

/// Resolve the PCI host selected by boot and the ITSes the boot brings up.
#[cfg(all(feature = "fw-device-tree", not(feature = "hyp-monitor")))]
pub(crate) fn note_firmware(dtb_pa: usize) {
    if dtb_pa == 0 { return; }
    let blob = azos_mm::addr::phys_to_virt(dtb_pa) as *const u8;
    // SAFETY: this is the firmware DTB already validated during early boot.
    let map = unsafe {
        let Some(host) = azos_dtb::dtb_pci_host(blob) else { return };
        let (mut bridge, mut its) = (None, [None; MAX_ITS]);
        let mut ambiguous = false;
        if azos_dtb::dtb_devices(blob, &mut |d| {
            if d.pci_host && d.base == host.ecam_base {
                ambiguous |= bridge.replace(d.dt_node).is_some();
            }
            if d.compatible.split(|&b| b == 0).any(|s| s == b"arm,gic-v3-its") {
                if let Some(i) = (0..MAX_ITS).find(|&i| its_base(i).is_some_and(|b| d.base == b as u64)) {
                    ambiguous |= its[i].replace(d.dt_node).is_some();
                }
            }
        }).is_none() || ambiguous { return; }
        let Some(bridge) = bridge else { return };
        let phandles = its.map(|node| {
            let node = node?;
            azos_dtb::dtb_node_u32(blob, node, b"phandle").or_else(|| azos_dtb::dtb_node_u32(blob, node, b"linux,phandle"))
        }).map(|p| p.unwrap_or(0));
        // Two nodes of one phandle would share a row.
        if phandles.iter().enumerate().any(|(i, &p)| p != 0 && phandles[..i].contains(&p)) { return; }
        let Some(rows) = azos_dtb::dtb_node_prop(blob, bridge, b"msi-map") else { return };
        let mask = match azos_dtb::dtb_node_prop(blob, bridge, b"msi-map-mask") {
            Some(v) => match v.try_into() { Ok(v) => u32::from_be_bytes(v), Err(_) => return },
            None => u32::MAX,
        };
        let mut copy = alloc::vec::Vec::new();
        if copy.try_reserve_exact(rows.len()).is_err() { return; }
        copy.extend_from_slice(rows);
        FirmwareMap { rows: copy, mask, phandles }
    };
    *FIRMWARE_MAP.lock() = Some(map);
}

fn its_base(i: usize) -> Option<usize> {
    azos_arch::irq::gic::its_window(i).map(|w| w.0)
}

/// LPIs by their distance from `LPI_INTID_BASE`: a block is a function's consecutive EventIDs. One pool for every ITS: they all
/// raise their LPIs on the boot CPU's redistributor. An ITS has one translation frame for every CPU, so the message address
/// depends on the ITS, not on the CPU.
pub(crate) static LPI_DOMAIN: azos_irq::msi_domain::PoolDomain<{ azos_limits::IRQ_MSI_IDS_MAX.div_ceil(64) }> =
    azos_irq::msi_domain::PoolDomain::new(azos_irq::desc::LPI_INTID_FIRST, lpi_target, lpi_quiet);

/// `None` with several ITSes: the address is the function's ([`ItsRoute`]), and no one address serves the pool.
fn lpi_target(_cpu: u32) -> Option<u64> {
    if its_base(1).is_some() {
        return None;
    }
    its_base(0).map(|b| azos_arch::irq::its::msi_target(b, 0).0)
}

fn lpi_quiet(offset: u32) -> bool {
    !azos_arch::irq::its::ItsDriver::lpi_pending(azos_arch::irq::gic::LPI_INTID_BASE + offset)
}

/// Once the ITS is up: the LPIs the redistributor's table covers, cut to what the pool and the counters hold.
pub(crate) fn open_lpi_pool() {
    LPI_DOMAIN.pool.open(0, azos_arch::irq::gic::LPI_COUNT.min(crate::entry::aarch64::LPI_POOL_MAX as u32));
}

pub(crate) struct ItsRoute {
    /// The function's ITS and its DeviceID there.
    dev: Option<(usize, u32)>,
    /// The block's first LPI offset, kept after the block goes back so `delivered` still reads its counters.
    first: u32,
    count: u32,
    slot: Option<usize>,
    held: bool,
}
impl ItsRoute {
    pub(crate) fn new(bdf: azos_pci::Bdf) -> Self {
        #[cfg(feature = "hyp-monitor")]
        let dev = Some((0, bdf.requester_id()));
        #[cfg(not(feature = "hyp-monitor"))]
        let dev = FIRMWARE_MAP.lock().as_ref().and_then(|m| {
            azos_arch::irq::its::msi_map_device(&m.rows, m.mask, &m.phandles, bdf.requester_id())
        });
        Self { dev, first: 0, count: 0, slot: None, held: false }
    }

    /// The function's ITS, in the high half, and the slot it is mapped in there, while it is.
    #[cfg(feature = "nvme")]
    pub(crate) fn its_slot(&self) -> Option<u32> {
        let (which, _) = self.dev?;
        self.slot.map(|s| (which as u32) << 16 | s as u32)
    }

    /// Give the vectors back: the device is unmapped, and the pool holds each LPI until it is not pending and no call of its handler is
    /// inside. A refusal keeps the block taken, so no other function is handed an LPI that may still be raised.
    fn give_back(&mut self, disarm: &dyn Fn(u32)) {
        let (Some(slot), Some((which, _))) = (self.slot.take(), self.dev) else { return };
        (0..self.count).for_each(|i| disarm(self.first + i));
        (0..self.count).for_each(|i| line_handlers::unbind(line_handlers::vector_hwirq(self.first + i)));
        if let Some(Err(e)) = crate::boot_hooks::with_its(which, |its| its.unmap_device(slot)) {
            azos_records::kwarn!("[ITS] teardown refused: {:?}: its LPIs are kept", e);
            self.slot = Some(slot);
            return;
        }
        if self.held && LPI_DOMAIN.free(MsiRange { first: self.first, count: self.count }) {
            self.held = false;
        }
    }
}
impl azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute for ItsRoute {
    fn prepare(&mut self, n: u16) -> bool {
        if !crate::boot_hooks::its_ready() {
            return false;
        }
        let Some((which, dev)) = self.dev else {
            azos_records::kwarn!("[ITS] PCI requester has no firmware MSI route");
            return false;
        };
        let Some(block) = LPI_DOMAIN.alloc(n as u32, dev) else {
            azos_records::kwarn!("[ITS] no run of {} LPIs is free", n);
            return false;
        };
        (self.first, self.count, self.held) = (block.first, block.count, true);
        let off = block.first;
        let made = crate::boot_hooks::with_its(which, |its| {
            its.map_events(dev, n as usize, azos_arch::irq::gic::LPI_INTID_BASE + off)
        });
        match made {
            Some(Ok(slot)) => {
                self.slot = Some(slot);
                true
            }
            Some(Err(failed)) => {
                azos_records::kwarn!("[ITS] mapping refused: {:?}", failed.error);
                match failed.left {
                    Some(slot) => {
                        azos_records::kwarn!("[ITS] the partial mapping was not taken out: its LPIs are kept");
                        self.slot = Some(slot);
                    }
                    None => {
                        LPI_DOMAIN.free(block);
                        self.held = false;
                    }
                }
                false
            }
            None => {
                LPI_DOMAIN.free(block);
                self.held = false;
                false
            }
        }
    }
    fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
        self.give_back(disarm);
    }
    fn target(&self, vec: u16) -> (u64, u32) {
        // A route exists only once its ITS is up, so there is a base.
        azos_arch::irq::its::msi_target(self.dev.and_then(|d| its_base(d.0)).unwrap_or(0), vec as u32)
    }
    fn delivered(&self, vec: u16) -> u64 {
        crate::entry::aarch64::LPI_VECTOR_COUNT
            .get((self.first + vec as u32) as usize)
            .map_or(0, |c| c.load(core::sync::atomic::Ordering::Acquire))
    }
    fn isr_token(&self, vec: u16) -> u32 {
        self.first + vec as u32
    }
}
/// The messages of the functions ring 3 drives (`MsiHooks`): one LPI a vector, raised by the function the kernel names and no
/// other. The ITS takes the DeviceID from the bus, so a function that writes another's EventID raises its own or nothing.
#[cfg(not(feature = "hyp-monitor"))]
pub(crate) mod ring3 {
    use super::*;
    use azos_arch::irq::gic::LPI_INTID_BASE;

    pub(crate) fn supported() -> bool {
        crate::boot_hooks::its_ready() && FIRMWARE_MAP.lock().is_some()
    }

    pub(crate) fn alloc() -> Option<u32> {
        LPI_DOMAIN.alloc(1, 0).map(|r| r.first)
    }

    /// An LPI some function may still raise is kept.
    pub(crate) fn free(vector: u32) {
        for i in 0..MAX_ITS {
            if let Some(Err(e)) = crate::boot_hooks::with_its(i, |its| its.unroute(LPI_INTID_BASE + vector)) {
                azos_records::kwarn!("[ITS] vector {} stays with its function: {:?}", vector, e);
                return;
            }
        }
        LPI_DOMAIN.free(MsiRange { first: vector, count: 1 });
    }

    /// The ITS of function `rid` and the DeviceID it knows it by.
    fn place(rid: u32) -> Option<(usize, u32)> {
        let map = FIRMWARE_MAP.lock();
        let m = map.as_ref()?;
        azos_arch::irq::its::msi_map_device(&m.rows, m.mask, &m.phandles, rid)
    }

    /// The page `rid` writes its messages to.
    #[cfg(feature = "iommu-smmuv3")]
    pub(crate) fn doorbell(rid: u32) -> Option<(u64, usize)> {
        if !crate::boot_hooks::its_ready() {
            return None;
        }
        let (address, _) = azos_arch::irq::its::msi_target(its_base(place(rid)?.0)?, 0);
        Some((address & !0xfff, 0x1000))
    }

    /// Every LPI goes to the boot CPU, whatever CPU the driver runs on. `None` for a caller that names no function.
    pub(crate) fn message(vector: u32, _cpu: u32, rid: u32) -> Option<(u64, u32)> {
        if rid == azos_arch_api::MSI_RID_NONE {
            return None;
        }
        let (which, dev) = place(rid)?;
        let event = crate::boot_hooks::with_its(which, |its| its.route(dev, LPI_INTID_BASE + vector))?.ok()?;
        its_base(which).map(|b| azos_arch::irq::its::msi_target(b, event))
    }
}

/// The gate attaches six as-yet unprogrammed MSI-X functions. Keep all six
/// mappings live together, then remove them while their message sources are disabled.
#[cfg(all(feature = "boot-selftests", feature = "its-six-device-probe", not(feature = "hyp-monitor")))]
pub(crate) fn probe_six(cfg: &mut impl azos_pci::ConfigSpace, funcs: &[Option<azos_pci::FunctionInfo>]) {
    use azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute;
    let mut routes: [Option<ItsRoute>; 6] = core::array::from_fn(|_| None);
    let mut count = 0;
    for f in funcs.iter().flatten() {
        let Some(msix) = f.msix else { continue };
        if azos_pci::msix_is_enabled(cfg, f.bdf, &msix)
            || f.msi.as_ref().is_some_and(|msi| azos_pci::msi_is_enabled(cfg, f.bdf, msi)) {
            continue;
        }
        let mut route = ItsRoute::new(f.bdf);
        if !route.prepare(1) { break; }
        routes[count] = Some(route);
        count += 1;
        if count == routes.len() { break; }
    }
    let mut unmapped = 0;
    for route in routes.iter_mut().flatten() {
        route.release_quiesced(&|_| ());
        if !route.held {
            unmapped += 1;
        }
    }
    kprintln!("[ITS] simultaneous PCI mappings={} unmapped={}", count, unmapped);
}

// Every vector starts in collection 0, the boot CPU's; `managed` moves each I/O queue's to its CPU.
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
    fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
        azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute::release_quiesced(self, disarm)
    }
}
