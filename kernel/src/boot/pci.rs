// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot PCI enumeration skips bridges with a down link and preserves U-Boot's JH7110 PHY setup.

use azos_pci::{ecam_address, ecam_function_offset, Bdf, ConfigSpace};
use crate::*;

/// Bytes of ECAM one bus occupies.
const BUS_SLICE: usize = 0x10_0000;

/// How a bus the enumerator found behind a bridge is made reachable.
#[derive(Clone, Copy)]
pub(crate) enum BusMapper {
    /// Port I/O (x86_64 without an ECAM) or an indirect window: nothing to map.
    Free,
    /// ECAM at `base`: bus `n` is `[base + n MiB, +1 MiB)`.
    Slices { base: usize, size: usize },
    None,
}

impl BusMapper {
    /// Make bus `bus` reachable. `false` when it lies outside the window or the mapping was refused.
    pub(crate) fn map(self, bus: u8) -> bool {
        match self {
            BusMapper::Free => true,
            BusMapper::Slices { base, size } => {
                let off = bus as usize * BUS_SLICE;
                off < size && crate::boot::map_mmio_region(base + off, BUS_SLICE.min(size - off))
            }
            BusMapper::None => false,
        }
    }
}

enum Access {
    /// ECAM at this address; 0 is the x86_64 port pair.
    Ecam(usize),
    #[cfg(feature = "pci-soc-host")]
    Host(soc::HostPort),
    Absent,
}

pub(crate) struct KernelConfigSpace {
    access: Access,
}

impl KernelConfigSpace {
    /// ECAM at `base`, already mapped for bus 0. `base == 0` on x86_64 is the legacy port pair.
    pub(crate) const fn ecam(base: usize) -> Self {
        KernelConfigSpace { access: Access::Ecam(base) }
    }

    /// No configuration space: every read is "no device" and every write is dropped.
    pub(crate) const fn absent() -> Self {
        KernelConfigSpace { access: Access::Absent }
    }

    /// Where the page of `bdf`'s configuration space is mapped, for a driver that must reach it at a width the trait does not offer. `None` through the legacy ports or a SoC host bridge.
    #[cfg(feature = "wdt-i6300esb")]
    pub(crate) fn ecam_function(&self, bdf: Bdf) -> Option<usize> {
        match &self.access {
            Access::Ecam(base) if *base != 0 => Some(ecam_address(*base, bdf, 0)),
            _ => None,
        }
    }

    pub(crate) fn bus_mapper(&self) -> BusMapper {
        match &self.access {
            Access::Ecam(0) => BusMapper::Free,
            Access::Ecam(base) => BusMapper::Slices { base: *base, size: usize::MAX },
            #[cfg(feature = "pci-soc-host")]
            Access::Host(p) => p.mapper(),
            Access::Absent => BusMapper::None,
        }
    }
}

/// Writers of the Command register: threads (a driver giving a function up, the BAR assignment) and the interrupt handler of a shared
/// legacy line (Interrupt Disable). Held with interrupts off, so a handler never waits on a thread of its own CPU.
static COMMAND_WRITERS: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());

impl ConfigSpace for KernelConfigSpace {
    fn update_command(&mut self, bdf: Bdf, set: u16, clear: u16) {
        let _writers = COMMAND_WRITERS.lock_irqsave();
        azos_pci::rmw_command(self, bdf, set, clear);
    }

    fn read32(&self, bdf: Bdf, offset: u16) -> u32 {
        match &self.access {
            Access::Ecam(ecam) => {
                if *ecam == 0 {
                    return crate::boot_hooks::pci_port_read32(bdf.bus, bdf.device, bdf.function, offset);
                }
                let addr = ecam_address(*ecam, bdf, offset);
                // SAFETY: `addr` is within a bus slice the caller mapped as device memory (`BusMapper::map`, bus 0 before the first access), `offset < 4096` per `ConfigSpace`'s contract, and the read is naturally aligned (`read16`/`read8` round down before calling `read32`).
                unsafe { azos_arch_api::mmio::read32(addr) }
            }
            #[cfg(feature = "pci-soc-host")]
            Access::Host(p) => p.read32(bdf, offset),
            Access::Absent => u32::MAX,
        }
    }

    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32) {
        match &mut self.access {
            Access::Ecam(ecam) => {
                if *ecam == 0 {
                    return crate::boot_hooks::pci_port_write32(bdf.bus, bdf.device, bdf.function, offset, val);
                }
                let addr = ecam_address(*ecam, bdf, offset);
                // SAFETY: as `read32`.
                unsafe { azos_arch_api::mmio::write32(addr, val) }
            }
            #[cfg(feature = "pci-soc-host")]
            Access::Host(p) => p.write32(bdf, offset, val),
            Access::Absent => {}
        }
    }
}

/// Configuration space once the bring-up is over: "no device" before.
static CONFIG: azos_sync::SpinLock<KernelConfigSpace> = azos_sync::SpinLock::new(KernelConfigSpace::absent());

/// [`CONFIG`], locked for one access at a time: a stop waits between its own.
pub(crate) struct RunningConfig;

impl ConfigSpace for RunningConfig {
    /// By the space inside, which excludes the interrupt handler of a shared line ([`COMMAND_WRITERS`]).
    fn update_command(&mut self, bdf: Bdf, set: u16, clear: u16) {
        CONFIG.lock().update_command(bdf, set, clear)
    }
    fn read32(&self, bdf: Bdf, offset: u16) -> u32 {
        CONFIG.lock().read32(bdf, offset)
    }
    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32) {
        CONFIG.lock().write32(bdf, offset, val)
    }
}

/// One stop at a time: two resets of a function would each save what the other cleared.
static STOPPING: azos_sync::kmutex::Mutex<()> = azos_sync::kmutex::Mutex::new(());

/// Does the function `bdf` still answer?
pub(super) fn present(bdf: Bdf) -> bool {
    azos_pci::function_exists(&RunningConfig, bdf)
}

/// Let the registers of `bdf` answer: a driver of ring 3 maps them. `false`: it was pulled out.
pub(super) fn decode_on(bdf: Bdf) -> bool {
    azos_pci::set_command_bits(&mut RunningConfig, bdf, azos_pci::CMD_MEM_SPACE);
    present(bdf)
}

/// Let `bdf` master the bus for its ring-3 driver. Its INTx goes off: no line of a function is ring 3's, and nobody would quiet it.
pub(crate) fn master_on(bdf: Bdf) {
    azos_pci::set_command_bits(&mut RunningConfig, bdf, azos_pci::CMD_BUS_MASTER | azos_pci::CMD_INTX_DISABLE);
}

/// Stop `bdf`: `true` once it is reset and shown to issue no more DMA, which only a caller that may block waits for (100 ms).
pub(crate) fn stop(bdf: Bdf) -> bool {
    use azos_drvkit::Ticks;
    if !azos_sync::preempt::may_block() {
        azos_pci::clear_command_bits(&mut RunningConfig, bdf, azos_pci::CMD_BUS_MASTER);
        return false;
    }
    let _one = STOPPING.lock();
    let wait = |us: u32, done: &mut dyn FnMut() -> bool| azos_time::Timebase.wait_us(us as u64, done);
    let pending_us = azos_limits::PCI_STOP_WAIT_MS as u32 * 1000;
    let stopped = azos_pci::stop_function(&mut RunningConfig, bdf, pending_us, true, &wait) == azos_pci::Stop::Confirmed;
    // The reset turned MSI-X off and forgot the table.
    azos_ipc::msi_bind::function_reset(&azos_irq::CHIP, bdf.requester_id() as u16);
    stopped
}

const _: () = assert!(ecam_function_offset(Bdf::new(1, 0, 0)) == BUS_SLICE);

pub(crate) struct SocHost {
    /// Configuration space. [`KernelConfigSpace::absent`] when it did not come up, so nothing behind it is enumerated.
    pub(crate) cfg: KernelConfigSpace,
    /// The memory windows to place BARs from.
    pub(crate) windows: azos_pci::FirmwareWindows,
    pub(crate) dma_mask: u64,
}

/// Bring up the SoC host bridge. `None` when the tree has none (or the image has no SoC controllers), and the ECAM path applies.
pub(crate) fn soc_host() -> Option<SocHost> {
    #[cfg(feature = "pci-soc-host")]
    {
        soc::soc_host()
    }
    #[cfg(not(feature = "pci-soc-host"))]
    {
        None
    }
}

/// `Err` when BAR 1 is not a memory window or the word at its start is not the RP1's chip id.
#[cfg(feature = "pci-soc-host")]
pub(crate) fn attach_rp1<C: azos_pci::ConfigSpace>(
    cfg: &mut C,
    f: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
) -> Result<(), ()> {
    use azos_pci::rp1;
    let bars = azos_drv_virtio::virtio::pci::msix_selftest::map_bars(cfg, f, window).map_err(|e| {
        azos_records::kwarn!("[RP1] {}: BARs not mapped: {:?}", f.bdf, e);
    })?;
    let base = bars[rp1::PERIPHERAL_BAR];
    let len = f.bar_len(rp1::PERIPHERAL_BAR as u8) as usize;
    if base == 0 || len < 4 {
        azos_records::kwarn!("[RP1] {}: BAR {} is not a memory window", f.bdf, rp1::PERIPHERAL_BAR);
        return Err(());
    }
    // SAFETY: BAR 1 was just assigned and mapped as device memory (`map_bars`), and the word is inside it.
    let id = unsafe { azos_arch_api::mmio::read32(base + rp1::SYSINFO_CHIP_ID) };
    if id != rp1::CHIP_ID {
        azos_records::kwarn!("[RP1] {}: chip id {:#x}, not the RP1's {:#x}: not used", f.bdf, id, rp1::CHIP_ID);
        return Err(());
    }
    crate::kprintln!("[RP1] {}: chip id {:#x}, peripherals at {:#x} (+{:#x})", f.bdf, id, base, len);
    for b in &rp1::BLOCKS {
        match rp1::block_at(base, len, b) {
            Some(at) => crate::kprintln!("[RP1]   {} at {:#x} (+{:#x}), no driver yet", b.name, at, b.size),
            None => azos_records::kwarn!("[RP1]   {} past the end of BAR {}", b.name, rp1::PERIPHERAL_BAR),
        }
    }
    Ok(())
}

#[cfg(feature = "pci-soc-host")]
mod soc {
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    use azos_pci::host::dt::{self, Controller};
    use azos_pci::host::{brcmstb, plda, Bus, ConfigAccess, ConfigPort, HostError, HostReport, InboundWindow, MemSpace, OutboundWindow, Perst, Region};
    use azos_pci::{FirmwareWindows, HostWindow};
    use azos_soc::fdt::cell;
    use azos_soc::{Fdt, NodeId};

    use super::{Access, BusMapper, KernelConfigSpace, SocHost, BUS_SLICE};
    use crate::boot::soc as socfw;
    use crate::kprintln;

    /// `perst-gpios` of the JH7110 names a pin of the SYS pad controller.
    const SYS_GPIO: &str = azos_soc::jh7110::iomux::SYS_IOMUX_COMPATIBLE;

    /// PLDA has eight entries per table. brcmstb has four outbound and ten inbound.
    const MAX_OUT: usize = 8;
    const MAX_IN: usize = 10;

    /// Static because the configuration port borrows the bus for its lifetime.
    pub(crate) struct KernelBus {
        apb: AtomicUsize,
        cfg: AtomicUsize,
        stg: AtomicUsize,
        /// PERST# GPIO pin, `u32::MAX` for none.
        perst_pin: AtomicU32,
        /// Level that asserts PERST# (0 for `GPIO_ACTIVE_LOW`).
        perst_assert_level: AtomicU32,
    }

    static BUS: KernelBus = KernelBus {
        apb: AtomicUsize::new(0),
        cfg: AtomicUsize::new(0),
        stg: AtomicUsize::new(0),
        perst_pin: AtomicU32::new(u32::MAX),
        perst_assert_level: AtomicU32::new(0),
    };

    impl KernelBus {
        fn base(&self, region: Region) -> usize {
            match region {
                Region::Apb => self.apb.load(Ordering::Acquire),
                Region::Cfg => self.cfg.load(Ordering::Acquire),
                Region::Stg => self.stg.load(Ordering::Acquire),
            }
        }
    }

    impl Bus for KernelBus {
        fn read32(&self, region: Region, off: u32) -> u32 {
            let base = self.base(region);
            if base == 0 {
                // A block that was never mapped reads as "no device".
                return u32::MAX;
            }
            // SAFETY: `bring_up` mapped the block as device memory before it stored the base, and every offset the flows use lies inside it.
            unsafe { azos_arch_api::mmio::read32(base + off as usize) }
        }

        fn write32(&self, region: Region, off: u32, val: u32) {
            let base = self.base(region);
            if base != 0 {
                // SAFETY: as `read32`.
                unsafe { azos_arch_api::mmio::write32(base + off as usize, val) }
            }
        }

        fn delay_us(&self, us: u32) {
            // The bring-up runs before the scheduler, so this is a busy wait on the timebase.
            let ticks = azos_time::TIMER_FREQ.saturating_mul(us as u64) / 1_000_000;
            let end = azos_time::now().saturating_add(ticks);
            while azos_time::now() < end {
                core::hint::spin_loop();
            }
        }
    }

    impl Perst for KernelBus {
        fn set_perst(&self, asserted: bool) {
            let pin = self.perst_pin.load(Ordering::Acquire);
            if pin == u32::MAX {
                return;
            }
            let level = self.perst_assert_level.load(Ordering::Acquire) ^ u32::from(!asserted);
            // `claim_perst` refuses elsewhere, so only the VisionFive 2 gets here.
            #[cfg(feature = "starfive")]
            let _ = azos_drv_gpio::gpio::gpio_write(pin, level);
            #[cfg(not(feature = "starfive"))]
            let _ = level;
        }
    }

    /// Drive `pin` as PERST#, held asserted from the first instant. It is an input until now, because `bind_safety` already bound the controller.
    /// `false`: this board has no driver for it.
    #[cfg(feature = "starfive")]
    fn claim_perst(pin: u32, assert_level: u32) -> bool {
        use azos_drv_gpio::gpio::{gpio_set_direction, gpio_write, GpioDir};
        // The level is latched before the pin becomes an output, so PERST# never glitches to the released level.
        gpio_write(pin, assert_level) == 0 && gpio_set_direction(pin, GpioDir::Output) == 0
    }

    #[cfg(not(feature = "starfive"))]
    fn claim_perst(_pin: u32, _assert_level: u32) -> bool {
        false
    }

    struct Dt {
        controller: Controller,
        node: u32,
        apb: (u64, u64),
        /// The configuration window (PLDA only).
        cfg: (u64, u64),
        /// Base of the STG syscon block (PLDA only).
        stg_syscon: u64,
        stg_block: u32,
        /// `(pin, active_low)` of `perst-gpios` (PLDA only).
        perst: Option<(u32, bool)>,
        outbound: [OutboundWindow; MAX_OUT],
        n_out: usize,
        inbound: [InboundWindow; MAX_IN],
        n_in: usize,
    }

    const NO_OUT: OutboundWindow = OutboundWindow { space: MemSpace::Mem32, window: HostWindow { cpu_base: 0, bus_base: 0, size: 0 } };
    const NO_IN: InboundWindow = InboundWindow { bus_base: 0, cpu_base: 0, size: 0 };

    /// Errors appear verbatim in the boot log.
    fn read_dt(fdt: &Fdt<'_>, controller: Controller, node: u32) -> Result<Dt, &'static str> {
        let n = NodeId(node);
        let anc = fdt.ancestors(n).ok_or("the node is not in the tree")?;
        let parent = anc.parent().ok_or("the node has no parent")?;
        let ac = fdt.u32_prop(parent, "#address-cells").unwrap_or(2) as usize;
        let sc = fdt.u32_prop(parent, "#size-cells").unwrap_or(1) as usize;
        let own_sc = fdt.u32_prop(n, "#size-cells").unwrap_or(1) as usize;
        let reg = fdt.prop(n, "reg").ok_or("no reg")?;
        let names = fdt.prop(n, "reg-names");
        let block = |name: &str| dt::reg_named(reg, names, name, ac, sc);
        let (apb, cfg) = match controller {
            Controller::Plda => (
                block("apb").ok_or("no apb range in reg")?,
                block("cfg").ok_or("no cfg range in reg")?,
            ),
            Controller::Brcmstb => (block("apb").ok_or("no register range in reg")?, (0, 0)),
        };

        let mut d = Dt {
            controller,
            node,
            apb,
            cfg,
            stg_syscon: 0,
            stg_block: 0,
            perst: None,
            outbound: [NO_OUT; MAX_OUT],
            n_out: 0,
            inbound: [NO_IN; MAX_IN],
            n_in: 0,
        };
        let ranges = fdt.prop(n, "ranges").ok_or("no ranges")?;
        d.n_out = dt::parse_ranges(ranges, ac, own_sc, &mut d.outbound).map_err(|_| "ranges unreadable or too many")?;
        if let Some(r) = fdt.prop(n, "dma-ranges") {
            d.n_in = dt::parse_dma_ranges(r, ac, own_sc, &mut d.inbound).map_err(|_| "dma-ranges unreadable or too many")?;
        }

        if controller == Controller::Plda {
            let domain = fdt.u32_prop(n, "linux,pci-domain").ok_or("no linux,pci-domain")?;
            d.stg_block = dt::plda_stg_base(domain).ok_or("PCI domain without STG offsets")?;
            let syscon = fdt.prop(n, "starfive,stg-syscon").and_then(|v| cell(v, 0)).ok_or("no starfive,stg-syscon")?;
            let sn = fdt.by_phandle(syscon).ok_or("the STG syscon is not in the tree")?;
            d.stg_syscon = fdt.reg(sn).ok_or("the STG syscon has no register range")?.0;

            // `perst-gpios = <&sysgpio pin flags>`.
            let g = fdt.prop(n, "perst-gpios").ok_or("no perst-gpios")?;
            let ctl = cell(g, 0).and_then(|ph| fdt.by_phandle(ph)).ok_or("perst-gpios names no controller")?;
            if !fdt.is_compatible(ctl, SYS_GPIO) {
                return Err("perst-gpios is not a pin of the SYS pad controller");
            }
            let cells = fdt.u32_prop(ctl, "#gpio-cells").unwrap_or(2) as usize;
            let pin = cell(g, 1).ok_or("perst-gpios without a pin")?;
            let flags = if cells >= 2 { cell(g, 2).unwrap_or(0) } else { 0 };
            d.perst = Some((pin, flags & 1 != 0));
        }
        Ok(d)
    }

    /// The BCM2712 has three host bridges: its external connector, the RP1's, and an unused one.
    const MAX_BRIDGES: usize = 4;

    /// Try bridges with children first to prefer the Pi 5's onboard RP1 over the external connector.
    /// Within each group, try bridges in tree order until a link comes up.
    pub(super) fn soc_host() -> Option<SocHost> {
        let mut found = [None; MAX_BRIDGES];
        let mut n = 0;
        azos_drv_bus::hwbus::with(|bus| {
            for (_, s) in bus.iter() {
                let Some(c) = s.dev.compatible().find_map(Controller::from_compatible) else { continue };
                let Some(node) = s.dev.dt_node else { continue };
                if n < MAX_BRIDGES {
                    found[n] = Some((c, node));
                    n += 1;
                }
            }
        });
        if n == 0 {
            return None;
        }
        let mut described = [false; MAX_BRIDGES];
        for (d, f) in described.iter_mut().zip(found[..n].iter().flatten()) {
            *d = socfw::with(|fdt, _soc, _fx| fdt.children(NodeId(f.1)).next().is_some()) == Some(true);
        }
        let (order, k) = dt::bring_up_order(&described, n);
        for &i in &order[..k] {
            if let Some((controller, node)) = found[i] {
                if let Some(h) = try_bridge(controller, node) {
                    return Some(h);
                }
            }
        }
        Some(down())
    }

    /// `None`, and its line, when the bridge at `node` did not come up. Its resources are released.
    fn try_bridge(controller: Controller, node: u32) -> Option<SocHost> {
        let name = controller.name();
        let read = socfw::with(|fdt, _soc, _fx| read_dt(fdt, controller, node));
        let d = match read {
            Some(Ok(d)) => d,
            Some(Err(why)) => {
                azos_records::kwarn!("[PCI] {}: {}: no enumeration", name, why);
                return None;
            }
            None => {
                azos_records::kwarn!("[PCI] {}: the SoC frameworks have no device tree: no enumeration", name);
                return None;
            }
        };

        match socfw::bind(d.node) {
            Ok(a) => kprintln!(
                "[PCI] {} at {:#x}: soc bind domains={} clocks={} resets={} pins={} unmodelled={} (left as the firmware set them)",
                name, d.apb.0, a.domains, a.clocks, a.resets, a.pins, a.unmodelled),
            Err(e) => {
                azos_records::kwarn!("[PCI] {} at {:#x}: resources refused: {:?}: no enumeration", name, d.apb.0, e);
                return None;
            }
        }

        match bring_up(&d) {
            Ok(h) => Some(h),
            Err(why) => {
                azos_records::kwarn!("[PCI] {} at {:#x}: {}: no enumeration", name, d.apb.0, why);
                let _ = socfw::unbind(d.node);
                None
            }
        }
    }

    fn down() -> SocHost {
        SocHost { cfg: KernelConfigSpace::absent(), windows: FirmwareWindows::default(), dma_mask: u64::MAX }
    }

    fn map(base: u64, size: u64) -> bool {
        crate::boot::map_mmio_region(base as usize, size as usize)
    }

    fn bring_up(d: &Dt) -> Result<SocHost, &'static str> {
        let name = d.controller.name();
        let outbound = &d.outbound[..d.n_out];
        let inbound = &d.inbound[..d.n_in];

        if !map(d.apb.0, d.apb.1) {
            return Err("the register window did not map");
        }
        BUS.apb.store(d.apb.0 as usize, Ordering::Release);

        let report: Result<HostReport, HostError> = match d.controller {
            Controller::Plda => {
                if !map(d.stg_syscon & !0xfff, 0x1000) {
                    return Err("the STG syscon window did not map");
                }
                BUS.stg.store(d.stg_syscon as usize, Ordering::Release);
                // Bus 0 of the configuration window now. The rest are mapped as their bridges are found.
                let first = BUS_SLICE.min(d.cfg.1 as usize);
                if !map(d.cfg.0, first as u64) {
                    return Err("the configuration window did not map");
                }
                BUS.cfg.store(d.cfg.0 as usize, Ordering::Release);

                let (pin, active_low) = d.perst.ok_or("no PERST# pin")?;
                let assert_level = u32::from(!active_low);
                if !claim_perst(pin, assert_level) {
                    return Err("this board has no PERST# GPIO driver");
                }
                BUS.perst_assert_level.store(assert_level, Ordering::Release);
                BUS.perst_pin.store(pin, Ordering::Release);

                plda::init(
                    &BUS,
                    &plda::PldaConfig {
                        stg_base: d.stg_block,
                        cfg_base: d.cfg.0,
                        cfg_size: d.cfg.1,
                        outbound,
                        inbound,
                        // With no inbound window the reset translation maps the first 4 GiB 1:1, so the doorbell is the APB block's CPU address.
                        msi_doorbell: d.apb.0,
                        link_timeout_us: plda::DEFAULT_LINK_TIMEOUT_US,
                    },
                )
            }
            Controller::Brcmstb => brcmstb::init(
                &BUS,
                &brcmstb::BrcmConfig { outbound, inbound, link_timeout_us: brcmstb::DEFAULT_LINK_TIMEOUT_US },
            ),
        };

        let report = match report {
            Ok(r) => r,
            Err(HostError::LinkDown { waited_us }) => {
                kprintln!("[PCI] {} at {:#x}: link down after {} us (nothing in the slot?)", name, d.apb.0, waited_us);
                return Err("link down");
            }
            Err(e) => {
                azos_records::kwarn!("[PCI] {} at {:#x}: init refused: {:?}", name, d.apb.0, e);
                return Err("controller init refused");
            }
        };

        let mapper = match report.config {
            ConfigAccess::Ecam { size } => BusMapper::Slices { base: d.cfg.0 as usize, size: size as usize },
            ConfigAccess::Indirect { .. } => BusMapper::Free,
        };
        kprintln!("[PCI] {} at {:#x}: link up after {} us, config {}, MSI {}",
            name, d.apb.0,
            report.link_wait_us,
            match report.config {
                ConfigAccess::Ecam { size } => alloc::format!("ECAM {:#x}+{:#x}", d.cfg.0, size),
                ConfigAccess::Indirect { .. } => alloc::string::String::from("indirect"),
            },
            match report.msi {
                Some(m) => alloc::format!("doorbell {:#x}, {} vectors (no interrupt route yet)", m.doorbell, m.vectors),
                None => alloc::string::String::from("not offered"),
            });
        Ok(SocHost {
            cfg: KernelConfigSpace { access: Access::Host(HostPort { port: ConfigPort::new(&BUS, report.config), mapper }) },
            windows: report.windows,
            dma_mask: dt::dma_mask(inbound),
        })
    }

    pub(crate) struct HostPort {
        port: ConfigPort<'static, KernelBus>,
        mapper: BusMapper,
    }

    impl HostPort {
        pub(super) fn mapper(&self) -> BusMapper {
            self.mapper
        }
        pub(super) fn read32(&self, bdf: azos_pci::Bdf, offset: u16) -> u32 {
            azos_pci::ConfigSpace::read32(&self.port, bdf, offset)
        }
        pub(super) fn write32(&mut self, bdf: azos_pci::Bdf, offset: u16, val: u32) {
            azos_pci::ConfigSpace::write32(&mut self.port, bdf, offset, val)
        }
    }
}

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("boot::pci::bring_up: no MSI route for this target_arch");

/// PCI storage probes must run before block device initialization.
#[inline(always)]
#[cfg_attr(not(feature = "nvme"), expect(unused_variables, reason = "only NVMe discovery uses the CPU count to size its queues"))]
pub(crate) fn bring_up(early: &EarlyBoot, num_cpus: usize, counts: &mut azos_crypto::measure::DmaCounts) {
    use crate::boot::pci::KernelConfigSpace;

    // Map bus 0 first. Mapping all 256 buses would cost 65,536 page mappings on QEMU `virt`.
    #[cfg(not(target_arch = "x86_64"))]
    const PCI_ECAM_BUS0_SIZE: usize = 0x10_0000;

    // QEMU `virt` fallback addresses assume `highmem-ecam` on aarch64.
    #[cfg(target_arch = "riscv64")]
    const PCI_ECAM_DEFAULT: usize = 0x3000_0000;
    #[cfg(target_arch = "aarch64")]
    const PCI_ECAM_DEFAULT: usize = 0x40_1000_0000;
    #[cfg(target_arch = "riscv64")]
    const PCI_MEM32_DEFAULT: (u64, u64) = (0x4000_0000, 0x4000_0000);
    #[cfg(target_arch = "aarch64")]
    const PCI_MEM32_DEFAULT: (u64, u64) = (0x1000_0000, 0x2eff_0000);
    // x86_64 has no DTB. ECAM comes from the ACPI MCFG or Kconfig, else ports 0xCF8/0xCFC (`pci_ecam_base` 0).
    // The MCFG names no windows and nothing parses the `_CRS` that does, so there is no 64-bit window.
    #[cfg(target_arch = "x86_64")]
    const PCI_MEM32_DEFAULT: (u64, u64) =
        (azos_limits::X86_PCI_MEM32_BASE as u64, azos_limits::X86_PCI_MEM32_SIZE as u64);
    let pci_reach = <azos_arch::ArchImpl as azos_arch::ArchPlatform>::DEVICE_REACH as u64;
    let pci_host = early.pci_host;
    // QEMU's fallback addresses can belong to other hardware on boards with a SoC bridge.
    let mut soc_host = boot::pci::soc_host();
    #[cfg(not(target_arch = "x86_64"))]
    let (pci_ecam_base, ecam_src, default_mem32) = match pci_host {
        _ if soc_host.is_some() => (0, "SoC host bridge", (0, 0)),
        Some(h) if h.ecam_size >= PCI_ECAM_BUS0_SIZE as u64 => (h.ecam_base as usize, "dtb", (0, 0)),
        // A tree that names no bridge is believed.
        _ if cfg!(feature = "qemu") && crate::boot::dt_tree::tree().is_none() => (PCI_ECAM_DEFAULT, "built-in", PCI_MEM32_DEFAULT),
        _ => (0, "none: no host bridge in the tree", (0, 0)),
    };
    #[cfg(target_arch = "x86_64")]
    let (pci_ecam_base, ecam_src, default_mem32) = match crate::boot_hooks::pci_ecam_bus0() {
        Some((base, src)) => (base, src, PCI_MEM32_DEFAULT),
        None => (0, "no MCFG: port i/o 0xcf8", PCI_MEM32_DEFAULT),
    };
    let (mut window, window_report) = {
        let host_window = |w: azos_dtb::PciWindow| azos_pci::HostWindow {
            cpu_base: w.cpu_base,
            bus_base: w.bus_base,
            size: w.size,
        };
        let fw = match &soc_host {
            Some(h) => Some(h.windows),
            None => pci_host.map(|h| azos_pci::FirmwareWindows {
                mem32: h.mem32.map(host_window),
                mem64: h.mem64.map(host_window),
            }),
        };
        azos_pci::resolve_bar_window(fw, if soc_host.is_some() { "host bridge" } else { "dtb" }, default_mem32, None, pci_reach)
    };
    kprintln!("[PCI] host bridge: ECAM {:#x} ({}), {}", pci_ecam_base, ecam_src, window_report);
    // x86_64 mapped the ECAM with its other late windows (`arch_map_late_mmio`).
    #[cfg(not(target_arch = "x86_64"))]
    let pci_ecam_base = if pci_ecam_base == 0 || crate::boot::map_mmio_region(pci_ecam_base, PCI_ECAM_BUS0_SIZE) {
        pci_ecam_base
    } else {
        azos_records::kwarn!("[PCI] ECAM {:#x} is not reachable: no enumeration", pci_ecam_base);
        0
    };

    // Boot diagnostics must work before heap allocation.
    struct LineBuf {
        buf: [u8; 160],
        len: usize,
    }
    impl core::fmt::Write for LineBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let space = self.buf.len().saturating_sub(self.len);
            let take = bytes.len().min(space);
            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            Ok(())
        }
    }

    let mut cfg = match soc_host {
        Some(ref mut h) => core::mem::replace(&mut h.cfg, KernelConfigSpace::absent()),
        None if cfg!(target_arch = "x86_64") || pci_ecam_base != 0 => KernelConfigSpace::ecam(pci_ecam_base),
        None => KernelConfigSpace::absent(),
    };
    let buses = cfg.bus_mapper();
    let started = azos_time::now();
    let azos_pci::Found { funcs, n: pci_n, dropped } = azos_pci::enumerate_tree::<
        KernelConfigSpace,
        { azos_limits::PCI_MAX_FUNCTIONS },
    >(&mut cfg, &mut |bus| buses.map(bus));
    let took_ns = azos_abi::time::ticks_to_ns(azos_time::now().saturating_sub(started), azos_time::TIMER_FREQ);
    kprintln!("[PCI] bus 0 enumeration: {} function(s) found", pci_n);
    kprintln!("[PCI] bus 0 enumeration took {} us{}", took_ns / 1000,
              if azos_time::calibrated() { "" } else { " (the clock is not calibrated yet)" });
    crate::boot::intx_pci::install(pci_ecam_base);
    if dropped != 0 {
        counts.incomplete = true;
        azos_records::kwarn!("[PCI] dropped {} function(s) past PCI_MAX_FUNCTIONS ({}): no driver sees them",
                             dropped, azos_limits::PCI_MAX_FUNCTIONS);
    }
    let behind = funcs[..pci_n].iter().flatten().filter(|f| f.bdf.bus != 0).count();
    if behind != 0 {
        kprintln!("[PCI] {} of them behind bridges", behind);
    }
    let dma_mask = soc_host.as_ref().map_or_else(|| pci_host.map_or(u64::MAX, |h| h.dma_mask), |h| h.dma_mask);
    boot::hwbus::add_pci(&funcs[..pci_n], &window, dma_mask);
    for info in funcs[..pci_n].iter().flatten() {
        let mut line = LineBuf { buf: [0; 160], len: 0 };
        if azos_pci::format_function_line(info, &mut line).is_ok() {
            if let Ok(s) = core::str::from_utf8(&line.buf[..line.len]) {
                kprintln!("[PCI] {}", s);
            }
        }
    }

    // Before a bridge or a BAR moves: the firmware reaches its devices where it left them.
    let quiet = quiet_firmware(&mut cfg, &funcs[..pci_n], &window);

    boot::boot_part::locate(&cfg, &funcs[..pci_n]);

    // Forwarding windows around the devices behind a bridge. Later users take the BAR address from `window`.
    let bridges = azos_pci::place_behind_bridges(&mut cfg, &funcs[..pci_n], &mut window);
    if !bridges.is_empty() {
        kprintln!("[PCI] {}", bridges);
    }

    note_groups(&mut cfg, &funcs[..pci_n]);

    // Bring the IOMMU up before any PCI driver touches its device. A driver that maps DMA gets a translating domain,
    // blocked until the driver enables it. One that does not is unconfined, one nobody binds is blocked, and `iommu_settle`
    // blocks what a driver left unfinished. Behind a unit no function masters the bus until a driver enables it.
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    boot::iommu_init(&mut cfg, &funcs[..pci_n], &mut window, &quiet);

    // `virt,aia=aplic-imsic` only. A PLIC machine has no MSI target.
    // The self-tests map their rings through the NIC's own DMA domain, as its driver does.
    #[cfg(all(target_arch = "riscv64", feature = "boot-selftests"))]
    if azos_irq::irqchip::is_aia() {
        let hart = azos_arch::Cpu::hart_id(&azos_arch::ARCH) as u32;
        if let Some(net) = boot::hwbus::function_for("virtio-net-pci", &funcs[..pci_n]) {
            use azos_drv_virtio::virtio::pci::msix_selftest;
            let held = azos_irq::irqchip::msi_ids_held();
            let mut route = msix_selftest::AiaRoute::new(hart, net.bdf.requester_id(), crate::boot_hooks::identity_unrouted);
            msix_said(net.bdf, msix_selftest::tx_selftest(&mut cfg, net, &mut window, &mut route,
                &azos_drv_virtio::virtio::Dma::pci(net.bdf.requester_id())), ("id", "count"));
            kprintln!("[IRQ] MSI ids held before={} after={}", held, azos_irq::irqchip::msi_ids_held());
        }
    }

    #[cfg(all(target_arch = "aarch64", feature = "boot-selftests", feature = "its-six-device-probe", not(feature = "hyp-monitor")))]
    crate::entry::aarch64::ext::its_route::probe_six(&mut cfg, &funcs[..pci_n]);

    // The ITS route resolves the firmware MSI map. The self-test releases its mapping after reset.
    #[cfg(all(target_arch = "aarch64", feature = "boot-selftests"))]
    use crate::entry::aarch64::ext::its_route::ItsRoute;
    #[cfg(all(target_arch = "aarch64", feature = "boot-selftests"))]
    if crate::boot_hooks::its_ready() {
        if let Some(net) = boot::hwbus::function_for("virtio-net-pci", &funcs[..pci_n]) {
            use azos_drv_virtio::virtio::pci::msix_selftest;
            let mut route = ItsRoute::new(net.bdf);
            msix_said(net.bdf, msix_selftest::tx_selftest(&mut cfg, net, &mut window, &mut route,
                &azos_drv_virtio::virtio::Dma::pci(net.bdf.requester_id())), ("event", "lpis"));
        }
    }

    // MSI-X goes to the boot CPU's local APIC. The vector is the MSI data word, counted by `entry::x86_64::irq`.
    #[cfg(all(target_arch = "x86_64", feature = "boot-selftests"))]
    if let Some(net) = boot::hwbus::function_for("virtio-net-pci", &funcs[..pci_n]) {
        use azos_drv_virtio::virtio::pci::msix_selftest;
        let mut route = crate::entry::x86_64::ext::apic_route::ApicMsiRoute::new(
            azos_sched::smp::current_cpu_id() as u32, net.bdf.requester_id());
        msix_said(net.bdf, msix_selftest::tx_selftest(&mut cfg, net, &mut window, &mut route,
            &azos_drv_virtio::virtio::Dma::pci(net.bdf.requester_id())), ("vector", "count"));
    }

    master_gate(&mut cfg, &funcs[..pci_n], azos_pci::MasterGate::Before, &quiet);
    // NVMe counts its own interrupts because its LPIs start past the eight shared counters.
    struct PciBind<'a> {
        cfg: &'a mut KernelConfigSpace,
        window: &'a mut azos_pci::BarWindow,
        funcs: &'a [Option<azos_pci::FunctionInfo>],
        /// CPUs the machine will run (the DTB's or MADT's count). Bounds the NVMe I/O queue pairs.
        #[cfg(any(feature = "nvme", feature = "igc"))]
        cpus: usize,
        left_out: azos_pci::left_out::LeftOut,
    }
    impl boot::hwbus::PciProbe for PciBind<'_> {
        fn function(&mut self, dev: &azos_drv_bus::hwbus::Device) -> Option<boot::hwbus::PciFn<'_>> {
            let f = self.funcs.iter().flatten().find(|f| {
                f.bdf.bus == dev.pci.bus && f.bdf.device == dev.pci.device && f.bdf.function == dev.pci.function
            })?;
            if boot::unit_required_absent() {
                kprintln!("[PCI] {} not probed: no IOMMU unit confines its DMA (DMA_MASTER_NEEDS_IOMMU)", f.bdf);
                self.left_out.note(f.class);
                return None;
            }
            #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
            if boot::iommu_blocks(f) {
                kprintln!("[PCI] {} not probed: the IOMMU blocks its DMA", f.bdf);
                return None;
            }
            Some(boot::hwbus::PciFn {
                cfg: &mut *self.cfg,
                f,
                window: &mut *self.window,
                #[cfg(any(feature = "nvme", feature = "igc"))]
                cpus: self.cpus,
            })
        }
    }
    let mut pci_bind = PciBind {
        cfg: &mut cfg,
        window: &mut window,
        funcs: &funcs[..pci_n],
        #[cfg(any(feature = "nvme", feature = "igc"))]
        cpus: num_cpus,
        left_out: azos_pci::left_out::LeftOut::NONE,
    };
    #[cfg(feature = "nvme")]
    boot::hwbus::bind_pci(&["nvme"], &mut pci_bind);
    // After NVMe, which wins the boot disk when both are present. The second is refused.
    #[cfg(feature = "ahci")]
    boot::hwbus::bind_pci(&["ahci"], &mut pci_bind);
    // After both: a disk with a controller of its own wins over the hypervisor's.
    boot::hwbus::bind_pci(&["virtio-blk-pci"], &mut pci_bind);
    boot::hwbus::bind_pci(&["virtio-net-pci"], &mut pci_bind);
    #[cfg(any(feature = "e1000e", feature = "igc"))]
    if canary!("nic-msi-off") {
        azos_drv_net::pci_nic::set_irq_silent(true);
        kprintln!("[CANARY] nic-msi-off: an Intel NIC raises no interrupt");
    }
    #[cfg(feature = "e1000e")]
    boot::hwbus::bind_pci(&["e1000e"], &mut pci_bind);
    #[cfg(feature = "igc")]
    boot::hwbus::bind_pci(&["igc"], &mut pci_bind);
    #[cfg(feature = "usb-xhci")]
    boot::hwbus::bind_pci(&["xhci"], &mut pci_bind);
    // Before `boot::fb::init`, which asks the driver for its display.
    #[cfg(feature = "fb-generic")]
    boot::hwbus::bind_pci(&["virtio-gpu-pci"], &mut pci_bind);
    // The sound function's vector is armed here. The scheduler's sleep and wake are handed over later (`wire_virtio_snd_irq`).
    #[cfg(feature = "virtio-snd")]
    boot::hwbus::bind_pci(&["virtio-snd-pci"], &mut pci_bind);
    // The AMD FCH, 6300ESB and ICH9 LPC watchdogs, long before `watchdog::hw_init` arms them.
    #[cfg(any(feature = "wdt-sp5100", feature = "wdt-i6300esb", feature = "wdt-itco"))]
    boot::hwbus::bind_pci(&["wdt"], &mut pci_bind);
    // Intel LPSS I2C functions, buses from 0 in PCI order. A PC has no device tree to bind them from.
    #[cfg(feature = "i2c-dw")]
    boot::hwbus::bind_pci(&["i2c-lpss-spt", "i2c-lpss-cnl"], &mut pci_bind);
    #[cfg(feature = "smbus-i801")]
    boot::hwbus::bind_pci(&["smbus-i801"], &mut pci_bind);
    let left_out = pci_bind.left_out;
    say_left_out(left_out);

    // Every PCI driver has had its turn. What none of them took is blocked.
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    boot::iommu_settle(&funcs[..pci_n], counts);
    #[cfg(not(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")))]
    { counts.without_iommu += pci_n as u32; }
    #[cfg(any(feature = "iommu-vtd", feature = "iommu-amdvi"))]
    crate::boot_hooks::intr_remap_verdict();
    master_gate(&mut cfg, &funcs[..pci_n], azos_pci::MasterGate::After, &quiet);

    #[cfg(feature = "mmc-flush-smoke")]
    mmc_flush_smoke(&mut cfg, &funcs[..pci_n], &mut window);
    boot::pci_errors::watch(&mut cfg, &funcs[..pci_n], boot_route);
    boot::hwbus::open_pci_to_ring3(&mut cfg, &funcs[..pci_n], &mut window, dma_mask);
    *CONFIG.lock() = cfg;
}

/// What this start left out for want of an IOMMU.
static LEFT_OUT: azos_sync::SpinLock<azos_pci::left_out::LeftOut> = azos_sync::SpinLock::new(azos_pci::left_out::LeftOut::NONE);

/// The firmware of a PC whose IOMMU is off lists no unit. The two drivers of such units are x86_64's.
const FIRMWARE_HIDES_UNIT: bool = cfg!(any(feature = "iommu-vtd", feature = "iommu-amdvi"));

fn say_left_out(left_out: azos_pci::left_out::LeftOut) {
    *LEFT_OUT.lock() = left_out;
    if left_out.all() == 0 {
        return;
    }
    azos_records::kwarn!("[PCI] left out, because no IOMMU confines them: {} disk controller(s), {} network card(s), {} other device(s)",
        left_out.disks, left_out.networks, left_out.others);
    azos_records::kwarn!("[PCI] {}", azos_pci::left_out::advice(FIRMWARE_HIDES_UNIT));
}

/// How many PCI functions with a driver this start left out.
#[cfg(feature = "inspect")]
pub(crate) fn left_out_count() -> u32 {
    LEFT_OUT.lock().all()
}

/// `said`, or the notice of the disks that were left out in its place.
pub(super) fn left_out_screen(said: Option<[&'static str; 5]>) -> Option<[&'static str; 5]> {
    LEFT_OUT.lock().screen(said, FIRMWARE_HIDES_UNIT)
}

/// The MSI-X self-test's result: `names` are what the route calls a vector's identity and its delivery count.
#[cfg(feature = "boot-selftests")]
fn msix_said(
    bdf: Bdf,
    r: Result<azos_drv_virtio::virtio::pci::msix_selftest::Report, azos_drv_virtio::virtio::pci::msix_selftest::SelftestError>,
    (id, count): (&str, &str),
) {
    match r {
        Ok(r) => {
            kprintln!("[PCI] msix {} enabled={} vectors={} target={:#x} tx used={}",
                bdf, if r.msix_enabled { "y" } else { "n" }, r.table_size, r.target, r.used);
            kprintln!("[PCI] msix {} vec0 {id}={} {count}={} vec1 {id}={} {count}={}",
                bdf, r.ids[0], r.counts[0], r.ids[1], r.counts[1]);
            if r.counts[1] == 0 {
                azos_records::kerr!("[PCI] msix {} delivery FAILED: used={} but vec1 {count}=0", bdf, r.used);
            }
        }
        Err(e) => azos_records::kerr!("[PCI] msix {} selftest error: {:?}", bdf, e),
    }
}

/// Every function that shares an isolation group with another one, and the lead of its group.
static GROUPS: azos_sync::SpinLock<azos_pci::GroupTable<{ azos_limits::PCI_MAX_FUNCTIONS }>> =
    azos_sync::SpinLock::new(azos_pci::GroupTable::new());

/// Set when the table could not hold every function: no function is then known alone in its group, so every one is
/// grouped with members that cannot be named, and none is confinable for ring 3.
static GROUPS_INCOMPLETE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The lead of the isolation group function `rid` shares with others; `None` for one alone in its group. A grouped
/// function's DMA can reach a peer the IOMMU does not tell apart, so it is confinable only with its whole group.
#[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
pub(crate) fn group_lead(rid: u32) -> Option<u32> {
    if GROUPS_INCOMPLETE.load(core::sync::atomic::Ordering::Acquire) {
        return Some(rid);
    }
    GROUPS.lock().lead_of(rid)
}

/// The members of the group led by `lead` into `out`; how many there are in all.
#[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
pub(crate) fn group_members(lead: u32, out: &mut [u32]) -> usize {
    if GROUPS_INCOMPLETE.load(core::sync::atomic::Ordering::Acquire) {
        return 0;
    }
    GROUPS.lock().members(lead, out)
}

fn note_groups<C: ConfigSpace>(cfg: &mut C, funcs: &[Option<azos_pci::FunctionInfo>]) {
    let mut g = [0u16; azos_limits::PCI_MAX_FUNCTIONS];
    azos_pci::isolation_groups(cfg, funcs, azos_limits::PCI_ACS_OVERRIDE, &mut g);
    if azos_limits::PCI_ACS_OVERRIDE {
        azos_records::kwarn!("[PCI] PCI_ACS_OVERRIDE: every PCIe port is taken as isolating");
    }
    let mut groups = GROUPS.lock();
    let room = groups.note_all(funcs, &g);
    if !room {
        GROUPS_INCOMPLETE.store(true, core::sync::atomic::Ordering::Release);
        azos_records::kerr!("[PCI] isolation groups do not fit: no function is confined for ring 3");
    }
    for f in funcs.iter().flatten() {
        let lead = groups.lead_of(f.bdf.requester_id()).and_then(|l| funcs.iter().flatten().find(|h| h.bdf.requester_id() == l));
        if let Some(lead) = lead {
            kprintln!("[PCI] {} shares isolation group {}", f.bdf, lead.bdf);
        }
    }
}

/// The device ids the functions behind the driven host bridge have at the unit whose registers the tree puts at `unit`
/// (`None`: a unit that is a PCI function, which the tree gives no such address). A tree that says nothing, or damage, puts
/// no function behind it.
#[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3"))]
pub(crate) fn iommu_ids(unit: Option<u64>, funcs: &[Option<azos_pci::FunctionInfo>]) -> azos_iommu::idmap::IdMap {
    use azos_iommu::idmap::IdMap;
    let map = crate::boot::dt_tree::with_tree(|fdt| {
        let bridge = fdt.find_compatible("pci-host-ecam-generic")?;
        let phandle = match unit {
            Some(base) => {
                let node = azos_drv_bus::hwbus::with(|b| b.iter().find(|(_, s)| s.dev.base == base).and_then(|(_, s)| s.dev.dt_node))?;
                Some(fdt.u32_prop(azos_soc::NodeId(node), "phandle")?)
            }
            None => None,
        };
        let mask = match fdt.prop(bridge, "iommu-map-mask") {
            Some(_) => fdt.u32_prop(bridge, "iommu-map-mask")?,
            None => u32::MAX,
        };
        IdMap::parse(fdt.prop(bridge, "iommu-map")?, mask, phandle)
    });
    match map.flatten() {
        Some(map) => map.with_functions(funcs.iter().flatten().map(|f| f.bdf.requester_id())),
        None => {
            azos_records::kerr!("[IOMMU] no usable iommu-map on the host bridge: no PCI function is behind the unit");
            IdMap::NONE
        }
    }
}

/// The firmware drives no PCI function any more. Whatever cuts a function's DMA asks for it, so the cut cannot come first.
pub(crate) struct FirmwareQuiet(());

/// The `why` word of a `dma-gate` record at gate 0: the firmware did not give the function up.
const WHY_FIRMWARE: u8 = 1;

/// Take from the firmware every controller it may still run for its USB keyboard emulation. One it does not let go of loses
/// its bus master bit whatever the posture, until its driver has reset it.
fn quiet_firmware<C: ConfigSpace>(cfg: &mut C, funcs: &[Option<azos_pci::FunctionInfo>], window: &azos_pci::BarWindow) -> FirmwareQuiet {
    for f in funcs.iter().flatten().filter(|f| f.class == azos_usb::xhci::PCI_CLASS) {
        let Some(bar) = azos_pci::live_bar(cfg, f, 0) else { continue };
        let base = window.bar_cpu_addr(bar.address, bar.size).map(|a| a as usize);
        let taken = match base.filter(|&b| boot::map_mmio_region(b, bar.size as usize)) {
            Some(base) => boot::usb::quiesce_xhci(base, bar.size as usize),
            None => Err(azos_usb::xhci::Error::BadCaps),
        };
        match taken {
            Ok(false) => {}
            Ok(true) => kprintln!("[USB] xHCI {}: taken over from the firmware", f.bdf),
            Err(e) => {
                azos_pci::stop_master(cfg, f);
                azos_decision::record_dma_gate(f.bdf.requester_id(), azos_decision::DmaGate::MasterBefore, WHY_FIRMWARE, 0);
                azos_records::kwarn!("[USB] xHCI {}: the firmware did not give it up ({:?}): bus master off", f.bdf, e);
            }
        }
    }
    FirmwareQuiet(())
}

fn decision_gate(gate: azos_pci::MasterGate) -> azos_decision::DmaGate {
    match gate {
        azos_pci::MasterGate::Before => azos_decision::DmaGate::MasterBefore,
        azos_pci::MasterGate::After => azos_decision::DmaGate::MasterAfter,
    }
}

/// Clear Bus Master Enable where a unit confines or DEVICE_FAIL_CLOSED asks, say which functions lost it and why, and record
/// each. After the drivers settled, record too each function left mastering with nothing to confine it.
fn master_gate<C: azos_pci::ConfigSpace>(cfg: &mut C, funcs: &[Option<azos_pci::FunctionInfo>], gate: azos_pci::MasterGate, _: &FirmwareQuiet) {
    if !boot::refuse_unconfined() {
        return;
    }
    let mut cleared = 0;
    azos_pci::close_all(cfg, funcs, boot::fail_closed(), gate, boot::master_standing, |f| {
        cleared += 1;
        let s = boot::master_standing(f);
        azos_decision::record_dma_gate(f.bdf.requester_id(), decision_gate(gate), 0, s.map_or(0, azos_pci::Standing::bits));
        let why = match s {
            Some(s) if s.confined => "held by the IOMMU",
            Some(s) if s.unit => "the IOMMU does not hold it",
            _ => "no driver enabled it",
        };
        kprintln!("[PCI] {} bus master off ({:?}: {})", f.bdf, gate, why);
    });
    if cleared != 0 {
        kprintln!("[PCI] bus mastering cleared on {} function(s) ({:?})", cleared, gate);
    }
    if gate == azos_pci::MasterGate::Before {
        return;
    }
    let mut open = 0;
    azos_pci::unconfined_masters(cfg, funcs, boot::master_standing, |f, s| {
        open += 1;
        azos_decision::record_dma_gate(f.bdf.requester_id(), azos_decision::DmaGate::Unconfined, 0, s.bits());
    });
    if open != 0 {
        azos_records::kwarn!("[PCI] {} function(s) master the bus with no IOMMU to confine them: recorded", open);
    }
}

use azos_drv_bus::hwbus::{Device, ProbeError};
use boot::hwbus::PciFn;

/// One-vector MSI route for the boot hart. Its vectors come from the interrupt domain of the machine, not from a table of drivers.
#[cfg(target_arch = "riscv64")]
pub(super) fn boot_route(f: &azos_pci::FunctionInfo) -> azos_drv_virtio::virtio::pci::msix_selftest::AiaRoute {
    azos_drv_virtio::virtio::pci::msix_selftest::AiaRoute::new(azos_arch::Cpu::hart_id(&azos_arch::ARCH) as u32, f.bdf.requester_id(), crate::boot_hooks::identity_unrouted)
}
#[cfg(target_arch = "aarch64")]
pub(super) fn boot_route(f: &azos_pci::FunctionInfo) -> crate::entry::aarch64::ext::its_route::ItsRoute {
    crate::entry::aarch64::ext::its_route::ItsRoute::new(f.bdf)
}
#[cfg(target_arch = "x86_64")]
pub(super) fn boot_route(f: &azos_pci::FunctionInfo) -> crate::entry::x86_64::ext::apic_route::ApicMsiRoute {
    crate::entry::x86_64::ext::apic_route::ApicMsiRoute::new(boot::percpu::BOOT_CPU as u32, f.bdf.requester_id())
}

/// Queue `q` to CPU `q`. Secondaries enable their IMSIC file or local APIC as they come up. The ITS prepares every vector on the boot CPU, and each
/// moves once its CPU has a collection.
/// A refusal is a disk that is neither the boot disk nor a data disk.
#[cfg(feature = "nvme")]
pub(crate) fn probe_nvme(p: PciFn<'_>, dev: &Device) -> Result<(), ProbeError> {
    #[cfg(target_arch = "riscv64")]
    let mut route = azos_drv_block::nvme::PerCpuRoute::new(|cpu| {
        azos_drv_virtio::virtio::pci::msix_selftest::AiaRoute::new(cpu as u32, p.f.bdf.requester_id(), crate::boot_hooks::identity_unrouted)
    });
    // The ITS slots 8-15 are the first controller's. One more is polled.
    #[cfg(target_arch = "aarch64")]
    if azos_drv_block::nvme::active() != 0 {
        let up = azos_drv_block::nvme_boot::attach_nvme(p.cfg, p.f, p.window, &mut azos_drv_block::nvme::Polled, dev.dma_mask, p.cpus);
        return if up { Ok(()) } else { Err(ProbeError::Failed) };
    }
    #[cfg(target_arch = "aarch64")]
    let mut route = boot_route(p.f);
    #[cfg(target_arch = "x86_64")]
    let mut route = azos_drv_block::nvme::PerCpuRoute::new(|cpu| {
        crate::entry::x86_64::ext::apic_route::ApicMsiRoute::new(cpu as u32, p.f.bdf.requester_id())
    });
    if !azos_drv_block::nvme_boot::attach_nvme(p.cfg, p.f, p.window, &mut route, dev.dma_mask, p.cpus) {
        return Err(ProbeError::Failed);
    }
    #[cfg(target_arch = "aarch64")]
    let id = route.its_slot();
    #[cfg(not(target_arch = "aarch64"))]
    let id = Some(p.f.bdf.requester_id());
    if let Some(id) = id {
        manage_nvme(id, p.f.bdf.requester_id());
    }
    Ok(())
}

/// What [`crate::boot_hooks::retarget_vector`] knows each controller's vectors by.
#[cfg(feature = "nvme")]
static NVME_ROUTE: [core::sync::atomic::AtomicU32; azos_limits::NVME_CONTROLLERS as usize] =
    [const { core::sync::atomic::AtomicU32::new(0) }; azos_limits::NVME_CONTROLLERS as usize];

/// Each I/O queue's vector follows its CPU from now on: off it while it is offline or isolated, back when it returns.
#[cfg(feature = "nvme")]
fn manage_nvme(route: u32, device: u32) {
    use azos_irq::managed::{self, Vector};
    let Some(c) = azos_drv_block::nvme::controller_of(device) else { return };
    NVME_ROUTE[c].store(route, core::sync::atomic::Ordering::Release);
    azos_drv_block::nvme::queue_vectors(c, |q, _, token, at| {
        let Some(desc) = azos_irq::desc::index(boot::line_handlers::vector_hwirq(token)) else { return };
        if !managed::manage(Vector { desc, device, home: q as u32, arg: (c as u32) << 8 | q as u32, point: point_nvme }, at) {
            azos_records::kwarn!("[NVME] controller {} queue {}'s vector stays on CPU {}: IRQ_MANAGED_VECTORS are taken", c, q, at);
        }
    });
}

#[cfg(feature = "nvme")]
fn point_nvme(arg: u32, cpu: Option<u32>) -> bool {
    let (c, q) = (arg as usize >> 8, arg as usize & 0xff);
    let route = NVME_ROUTE[c].load(core::sync::atomic::Ordering::Acquire);
    let mut vector = None;
    azos_drv_block::nvme::queue_vectors(c, |i, vec, token, _| {
        if i == q {
            vector = Some((vec, token));
        }
    });
    let Some((vec, token)) = vector else { return false };
    azos_drv_block::nvme::point_queue(c, q, cpu, |cpu| crate::boot_hooks::retarget_vector(route, vec, token, cpu))
}

/// A refusal leaves the block device as it was.
#[cfg(feature = "ahci")]
pub(crate) fn probe_ahci(p: PciFn<'_>, dev: &Device) -> Result<(), ProbeError> {
    let mut route = boot_route(p.f);
    if azos_drv_block::ahci_boot::attach_ahci(p.cfg, p.f, p.window, &mut route, dev.dma_mask) { Ok(()) } else { Err(ProbeError::Failed) }
}

/// Without a route it is polled.
#[cfg(feature = "usb-xhci")]
pub(crate) fn probe_xhci(p: PciFn<'_>, dev: &Device) -> Result<(), ProbeError> {
    let mut route = boot_route(p.f);
    boot::usb::attach_pci(p.cfg, p.f, p.window, dev.dma_mask, &mut route).map_err(|()| ProbeError::Failed)
}

/// `blkdev::init` then finds it, unless NVMe or AHCI is the disk.
pub(crate) fn probe_virtio_blk_pci(p: PciFn<'_>) -> Result<(), ProbeError> {
    if !azos_drv_block::boot_part::virtio_blk_wants(p.f.bdf.requester_id(), azos_drv_virtio::virtio::blk::init().is_ok()) {
        return Err(ProbeError::Failed);
    }
    let mut route = boot_route(p.f);
    azos_drv_virtio::virtio::blk::init_pci(p.cfg, p.f, p.window, &mut route).map_err(|()| ProbeError::Failed)
}

/// `install_net` then keeps it and does not probe MMIO.
pub(crate) fn probe_virtio_net_pci(p: PciFn<'_>, _dev: &Device) -> Result<(), ProbeError> {
    let mut route = boot_route(p.f);
    azos_drv_virtio::virtio::net::init_pci(p.cfg, p.f, p.window, &mut route).map_err(|e| {
        kprintln!("[NET] virtio-net-pci {} not used: {:?}", p.f.bdf, e);
        ProbeError::Failed
    })?;
    let place = azos_pci::path_to(p.cfg, p.f.bdf).and_then(|path| azos_drv_net::place::Place::new(path.steps()));
    azos_drv_net::net_queue::note_virtio_place(place);
    if let Some(at) = place {
        kprintln!("[NET] virtio-net-pci {} at {}", p.f.bdf, at);
    }
    Ok(())
}

#[cfg(feature = "e1000e")]
pub(crate) fn probe_e1000e(p: PciFn<'_>, dev: &Device) -> Result<(), ProbeError> {
    let mut route = boot_route(p.f);
    azos_drv_net::e1000e::init_pci(p.cfg, p.f, p.window, &mut route, dev.dma_mask).map_err(|e| {
        kprintln!("[NET] e1000e {} not used: {:?}", p.f.bdf, e);
        ProbeError::Failed
    })
}

/// The Intel I225/I226, and QEMU's `igb`.
#[cfg(feature = "igc")]
pub(crate) fn probe_igc(p: PciFn<'_>, dev: &Device) -> Result<(), ProbeError> {
    #[cfg(target_arch = "riscv64")]
    let mut route = azos_drv_net::per_cpu::PerCpu::<_, _, { azos_drv_net::igc::RX_QUEUES + 1 }>::new(|cpu| {
        if cpu == 0 { boot_route(p.f) } else { azos_drv_virtio::virtio::pci::msix_selftest::AiaRoute::new(cpu as u32, p.f.bdf.requester_id(), crate::boot_hooks::identity_unrouted) }
    });
    // The ITS has only the boot CPU's collection: every queue's interrupt is taken there and wakes the queue's CPU.
    #[cfg(target_arch = "aarch64")]
    let mut route = boot_route(p.f);
    #[cfg(target_arch = "x86_64")]
    let mut route = azos_drv_net::per_cpu::PerCpu::<_, _, { azos_drv_net::igc::RX_QUEUES + 1 }>::new(|cpu| {
        if cpu == 0 { boot_route(p.f) } else { crate::entry::x86_64::ext::apic_route::ApicMsiRoute::new(cpu as u32, p.f.bdf.requester_id()) }
    });
    azos_drv_net::igc::init_pci(p.cfg, p.f, p.window, &mut route, p.cpus, dev.dma_mask).map_err(|e| {
        kprintln!("[NET] igc {} not used: {:?}", p.f.bdf, e);
        ProbeError::Failed
    })
}

/// One MSI-X vector for its three queues, to the boot hart as the NICs'.
#[cfg(feature = "virtio-snd")]
pub(crate) fn probe_virtio_snd_pci(p: PciFn<'_>, _dev: &Device) -> Result<(), ProbeError> {
    let mut route = boot_route(p.f);
    azos_drv_virtio::virtio::snd::init_pci(p.cfg, p.f, p.window, &mut route).map_err(|_| ProbeError::Failed)
}

/// The window is mapped and the blocks named. No driver behind them yet.
#[cfg(feature = "pci-soc-host")]
pub(crate) fn probe_rp1(p: PciFn<'_>, _dev: &Device) -> Result<(), ProbeError> {
    attach_rp1(p.cfg, p.f, p.window).map_err(|()| ProbeError::Failed)
}

/// The development display. Its vector is taken as soon as it is armed.
#[cfg(feature = "fb-generic")]
pub(crate) fn probe_virtio_gpu_pci(p: PciFn<'_>, _dev: &Device) -> Result<(), ProbeError> {
    let mut route = boot_route(p.f);
    azos_drv_virtio::virtio::gpu::init_pci(p.cfg, p.f, p.window, &mut route).map_err(|_| ProbeError::Failed)
}

/// A PCI watchdog: the vendor and device the id table matched name which.
#[cfg(any(feature = "wdt-sp5100", feature = "wdt-i6300esb", feature = "wdt-itco"))]
pub(crate) fn probe_wdt(p: PciFn<'_>, dev: &Device) -> Result<(), ProbeError> {
    #[cfg(feature = "wdt-i6300esb")]
    if p.f.vendor == azos_wdt::wdt_i6300esb::VENDOR_INTEL && p.f.device == azos_wdt::wdt_i6300esb::DEVICE_6300ESB {
        return boot::hwbus::attach_i6300esb(dev, p.cfg, p.f, p.window);
    }
    #[cfg(feature = "wdt-itco")]
    if p.f.vendor == azos_wdt::wdt_itco::VENDOR_INTEL && p.f.device == azos_wdt::wdt_itco::DEVICE_ICH9_LPC {
        return boot::hwbus::attach_itco(dev, p.cfg, p.f);
    }
    let _ = dev;
    #[cfg(feature = "wdt-sp5100")]
    return probe_sp5100(p);
    #[cfg(not(feature = "wdt-sp5100"))]
    Err(ProbeError::NoSuchDriver)
}

/// The AMD FCH's SMBus function names the FCH. Its revision picks the layout.
#[cfg(feature = "wdt-sp5100")]
fn probe_sp5100(p: PciFn<'_>) -> Result<(), ProbeError> {
    boot::hwbus::attach_sp5100(p.f.vendor, p.f.device, ConfigSpace::read32(&*p.cfg, p.f.bdf, azos_pci::OFF_CLASS_REV) as u8)
}

/// An Intel chipset's SMBus: I/O ports the firmware assigned, polled. A second one stays unbound.
#[cfg(feature = "smbus-i801")]
pub(crate) fn probe_smbus(p: PciFn<'_>) -> Result<(), ProbeError> {
    boot::hwbus::attach_smbus(p.cfg, p.f)
}

/// A DesignWare controller in BAR 0. Polled, no MSI.
#[cfg(feature = "i2c-dw")]
pub(crate) fn probe_lpss_i2c(p: PciFn<'_>, driver: &str, dev: &Device) -> Result<(), ProbeError> {
    boot::hwbus::attach_lpss_i2c(driver, dev, p.cfg, p.f, p.window)
}
