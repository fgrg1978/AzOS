// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's side of virtio-pci: the shared transport (`crates/drivers/virtio-pci`) and the MSI-X self-test over it.

pub use azos_virtio_pci::*;

/// One virtio-net-pci TX completion through an [`MsiRoute`], counted on that route (IMSIC identity on riscv64, ITS EventID to LPI on aarch64).
/// With MSI-X Enable clear (`azos_pci/msix-enable-canary`) the device signals INTx instead, which no APLIC source is wired for: `used` still moves, the count stays 0.
#[cfg(target_os = "none")]
pub mod msix_selftest {
    use super::*;
    use azos_dma::Direction;
    use azos_pci::{BarKind, BarWindow, ConfigSpace, FunctionInfo, BAR_COUNT};
    use crate::virtio::pci_rings::Rings;

    pub use azos_drv_base::kit_irq::MsiRoute;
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
        rid: u32,
        hart: u32,
        first: u32,
        count: u32,
        /// No device raises the identity through the IOMMU any more. `false`: one still may, and it is not given back.
        unrouted: fn(u32, u32) -> bool,
    }

    #[cfg(target_arch = "riscv64")]
    impl AiaRoute {
        pub fn new(hart: u32, rid: u32, unrouted: fn(u32, u32) -> bool) -> Self {
            AiaRoute { hart, rid, first: 0, count: 0, unrouted }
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
            self.release_quiesced(&|_| ());
            false
        }
        fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
            (self.first..self.first + self.count).for_each(disarm);
            // No message can come any more before its handler is retired, and only then may the identity be another's.
            let unrouted = (self.first..self.first + self.count).fold(true, |all, id| (self.unrouted)(self.rid, id) && all);
            for id in self.first..self.first + self.count {
                let end = azos_time::now().saturating_add(azos_irq::desc::leave_ticks(azos_time::TIMER_FREQ));
                if !azos_irq::desc::retire(id, || azos_time::now() >= end) {
                    azos_records::kwarn!("[IRQ] MSI identity {}: a call of its handler is still running: not reused until it leaves", id);
                }
            }
            if self.count != 0 && !(unrouted && azos_irq::irqchip::free_msi_ids(self.first, self.count, self.hart)) {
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
        let bar_base = map_bars_no_dma(cfg, info, window)?;
        azos_pci::set_command_bits(cfg, info.bdf, azos_pci::CMD_BUS_MASTER);
        Ok(bar_base)
    }

    /// [`map_bars`] with bus mastering left off: a device the firmware left running writes memory as soon as it is on, so the driver
    /// sets it after its reset.
    pub fn map_bars_no_dma<C: ConfigSpace>(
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
        azos_pci::set_command_bits(cfg, info.bdf, azos_pci::CMD_MEM_SPACE);
        Ok(bar_base)
    }

    /// A function's BARs, mapped, and its virtio structures.
    pub struct Opened {
        pub dev: VirtioPciDevice<KernelBar>,
        pub bars: [usize; BAR_COUNT],
    }

    /// What a virtio-pci driver starts with. The device masters the bus only once it is reset: the firmware may have booted from it.
    pub fn open<C: ConfigSpace>(cfg: &mut C, info: &FunctionInfo, window: &mut BarWindow) -> Result<Opened, SelftestError> {
        let bars = map_bars_no_dma(cfg, info, window)?;
        let (caps, n) = find_virtio_caps(cfg, info.bdf);
        let mut dev = common_cfg_bar(&caps, n).and_then(|bar| {
            let base = bars.get(bar as usize).copied().filter(|&b| b != 0)?;
            VirtioPciDevice::new(kernel_bar(base), &caps, n, bar, info.bar_len(bar))
        }).ok_or(SelftestError::NoVirtioCaps)?;
        if !dev.reset(&azos_time::Timebase) {
            return Err(SelftestError::Negotiate(NegotiateError::ResetTimeout));
        }
        azos_pci::set_command_bits(cfg, info.bdf, azos_pci::CMD_BUS_MASTER);
        Ok(Opened { dev, bars })
    }

    /// Vector 0 routed and MSI-X on: the token the driver's handler sees ([`MsiRoute::isr_token`]). `None`, and the driver polls: no
    /// MSI-X, no route on this machine, or a message the function's DMA domain refuses.
    pub fn route_one<C: ConfigSpace, R: MsiRoute>(
        cfg: &mut C,
        info: &FunctionInfo,
        bars: &[usize; BAR_COUNT],
        route: &mut R,
        dma: &crate::virtio::Dma,
    ) -> Result<Option<u32>, SelftestError> {
        let Some(m) = info.msix else { return Ok(None) };
        let table = bars.get(m.table_bar as usize).copied().unwrap_or(0);
        if table == 0 || !route.prepare(1) {
            return Ok(None);
        }
        if !azos_pci::program_msix_entries(&kernel_bar(table), &m, 1, |vec| dma.message(route.target(vec)).ok()) {
            return Ok(None);
        }
        azos_pci::msix_set_enable(cfg, info.bdf, &m, true);
        Ok(azos_pci::msix_is_enabled(cfg, info.bdf, &m).then(|| route.isr_token(0)))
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

    /// One frame out and its interrupt back. A function that fails at any step is left off the bus, with no vector armed.
    pub fn tx_selftest<C: ConfigSpace, R: MsiRoute>(
        cfg: &mut C,
        info: &FunctionInfo,
        window: &mut BarWindow,
        route: &mut R,
        dma: &crate::virtio::Dma,
    ) -> Result<Report, SelftestError> {
        let r = selftest(cfg, info, window, route, dma);
        if r.is_err() {
            leave(cfg, info);
        }
        r
    }

    /// Bus Master Enable off, then MSI-X.
    fn leave<C: ConfigSpace>(cfg: &mut C, info: &FunctionInfo) {
        azos_pci::stop_master(cfg, info);
        if let Some(m) = info.msix {
            azos_pci::msix_set_enable(cfg, info.bdf, &m, false);
        }
    }

    fn selftest<C: ConfigSpace, R: MsiRoute>(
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
            let (addr, data) = dma.message(route.target(vec)).map_err(|_| SelftestError::Dma)?;
            azos_pci::program_msix_entry(&table, &msix, vec, addr, data, false);
            ids[vec as usize] = route.target(vec).1;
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
        let mut dev = VirtioPciDevice::new(kernel_bar(dev_base), &caps, n, common_bar, info.bar_len(common_bar))
            .ok_or(SelftestError::NoVirtioCaps)?;
        dev.begin(&azos_time::Timebase, 0, dma.translated()).map_err(SelftestError::Negotiate)?;
        dev.set_msix_config_vector(0);

        let mut pages = Rings::default();
        let run = tx_frame(route, dma, &mut dev, &mut pages);
        // Stop the device before its rings go away, whether the frame went or a step before it failed.
        let stopped = if run.is_ok() { dev.reset(&azos_time::Timebase) } else { dev.give_up(cfg, info, &azos_time::Timebase) };
        azos_pci::msix_set_enable(cfg, info.bdf, &msix, false);
        if stopped {
            route.release_quiesced(&|_| ());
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
