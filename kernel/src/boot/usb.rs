// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB host wiring (Kconfig `USB_HOST`, `USB_XHCI`, `USB_DWC2`). The host itself is `azos_usb`.
//! One controller is driven, the first the bus binds. The pipe rings and the device table are not per controller yet.

#[cfg(feature = "usb-hc")]
pub(crate) use host::*;

/// The serial function as a `Uart` port (Kconfig `USB_CDC`).
#[cfg(feature = "usb-cdc")]
mod serial;

/// The console over the serial function (Kconfig `USB_CDC_CONSOLE`).
#[cfg(feature = "usb-cdc-console")]
mod console;

/// Lister rows. The spinlock covers an attach, a detach, or a read.
#[cfg(any(feature = "usb-hc", feature = "inspect"))]
static LISTER: azos_sync::SpinLock<azos_usb::listing::Lister> =
    azos_sync::SpinLock::new(azos_usb::listing::Lister::new());

/// The controller: the traits, the probe, the `usb` task.
#[cfg(feature = "usb-hc")]
mod host {
    use azos_dma::{Direction, DmaDomain, DomainKind};
    use azos_rings::{Consumer, Full, Queue};
    use azos_sync::kmutex::Mutex;
    use azos_syscall::sleep;
    use azos_syscall_api::KernelSleep;
    use azos_usb::class::{Registry, UsbClass, UsbClassDirect};
    use azos_usb::hw::{Clock, DmaBuf, Memory};
    use super::LISTER;
    use azos_usb::listing::Lister;
    #[cfg(feature = "usb-storage")]
    use azos_usb_msc::{Event, UsbDisk};
    #[cfg(feature = "usb-storage")]
    use azos_usb::class::msc::Msc;
    #[cfg(feature = "usb-net")]
    use azos_usb_net::{Event as NicEvent, UsbNic};
    #[cfg(feature = "usb-net")]
    use azos_usb::class::net::NetFunction;
    #[cfg(feature = "usb-cdc")]
    use azos_usb::class::cdc::{CdcAcm, CdcNet};
    #[cfg(feature = "usb-smsc95xx")]
    use azos_usb::class::smsc95xx::Smsc95xx;
    #[cfg(feature = "usb-cdc")]
    use super::serial::{Event as SerialEvent, UsbSerial};
    #[cfg(feature = "usb-uvc")]
    use azos_usb::class::uvc::{State as CamState, Uvc, Want};
    #[cfg(feature = "usb-uvc")]
    use azos_syscall::frame_host::{Pool, POOL};
    use azos_usb::usbcore::pipe::PipeRings;
    use azos_usb::usbcore::Usb;
    use azos_usb::{EventKind, UsbEvent, EVENT_DEPTH, MAX_PIPES};

    use crate::kprintln;

    /// The controller's register window, mapped.
    pub(crate) type KRegs = azos_drvkit::Window;

    /// Registers at `base`, mapped by the attach before the first access. Offsets come from the capability registers.
    fn kregs(base: usize) -> KRegs {
        // SAFETY: as the doc says.
        unsafe { azos_drvkit::Window::new(base) }
    }

    /// Runs of contiguous frames for [`azos_dma::alloc_below`]. The driver counts 4 KiB pages. The allocator counts the kernel granule, so a request rounds up.
    struct Pmm;

    fn frames(len: usize) -> usize {
        len.div_ceil(azos_arch_api::PAGE_SIZE)
    }

    impl azos_dma::PageSource for Pmm {
        fn alloc(&self, len: usize) -> Option<u64> {
            azos_mm::pmm::alloc_contiguous(frames(len)).ok().map(|p| p.0 as u64)
        }
        fn alloc_within(&self, len: usize, top: u64) -> Option<Option<u64>> {
            Some(azos_mm::pmm::alloc_contiguous_below(frames(len), top).ok().map(|p| p.0 as u64))
        }
        fn free(&self, pa: u64, len: usize) {
            for i in 0..frames(len) {
                let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa as usize + i * azos_arch_api::PAGE_SIZE));
            }
        }
    }

    /// Controller memory: pages under the device's DMA limit, mapped for it.
    pub(crate) struct KMem {
        domain: &'static dyn DmaDomain,
    }

    /// The controller went dead without proof that it stopped ([`Memory::quarantine`]).
    static QUARANTINE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    static LEAKED_REGIONS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    impl Memory for KMem {
        fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
            // `mask` is the bus reach. The domain maps that onto CPU addresses.
            let pa = azos_dma::alloc_below(&Pmm, self.domain.cpu_limit(mask), len).ok()?;
            if pa % align as u64 != 0 {
                azos_dma::PageSource::free(&Pmm, pa, len);
                return None;
            }
            let bus = match self.domain.map(pa, len, Direction::Bidirectional) {
                Ok(b) if b.0.checked_add(len as u64 - 1).is_some_and(|e| e <= mask) => b.0,
                Ok(b) => {
                    let _ = azos_dma::unmap_and_free(self.domain, &Pmm, pa, b, len);
                    return None;
                }
                Err(e) => {
                    azos_dma::free_after_failed_map(&Pmm, pa, len, e);
                    return None;
                }
            };
            let cpu = azos_mm::addr::phys_to_virt(pa as usize) as *mut u8;
            // Zeroed through the CPU caches. A controller that does not snoop them would otherwise see stale RAM, or have its writes overwritten by a dirty eviction.
            // SAFETY: `len` bytes of the direct map at `pa`, ours until freed.
            unsafe { azos_dma::cache::sync_for_device(self.domain, cpu as usize, len, Direction::Bidirectional) };
            // SAFETY: as above.
            Some(unsafe { DmaBuf::new(cpu, bus, len) })
        }

        fn quarantine(&self) {
            QUARANTINE.store(true, core::sync::atomic::Ordering::Release);
        }

        fn free_region(&self, b: DmaBuf) {
            use core::sync::atomic::Ordering;
            if QUARANTINE.load(Ordering::Acquire) {
                let n = LEAKED_REGIONS.fetch_add(1, Ordering::Relaxed) + 1;
                azos_records::kwarn!("[USB] {} bytes kept from the dead controller ({} regions so far)", b.len(), n);
                return;
            }
            let pa = azos_mm::addr::virt_to_phys(b.cpu() as usize) as u64;
            if let Err(e) = azos_dma::unmap_and_free(self.domain, &Pmm, pa, azos_dma::DmaAddr(b.bus()), b.len()) {
                azos_records::kerr!("[USB] {} bytes at {:#x} stay allocated, the unmap failed: {:?}", b.len(), pa, e);
            }
        }

        fn enable(&self) -> bool {
            self.domain.enable().is_ok()
        }

        fn to_device(&self, cpu: *const u8, len: usize) {
            // SAFETY: a range of a region `alloc_region` handed out.
            unsafe { azos_dma::cache::sync_for_device(self.domain, cpu as usize, len, Direction::Bidirectional) }
        }

        fn from_device(&self, cpu: *const u8, len: usize) {
            // SAFETY: as for `to_device`.
            unsafe { azos_dma::cache::sync_for_cpu(self.domain, cpu as usize, len, Direction::Bidirectional) }
        }

        /// Direct map of a buffer whose bus address is `phys_of` arithmetic, and RAM the kernel manages. DWC2 copies a short IN through it. An IOMMU domain returns `None`.
        fn cpu_of(&self, bus: u64, len: usize) -> Option<*mut u8> {
            if len == 0 || !matches!(self.domain.kind(), DomainKind::Identity | DomainKind::Soft) {
                return None;
            }
            let start = usize::try_from(self.domain.phys_of(bus)).ok()?;
            let end = start.checked_add(len - 1)?;
            // `frame_index` wants the frame's own address. A byte inside the frame is not one.
            let page = azos_arch_api::PAGE_SIZE - 1;
            azos_mm::pmm::frame_index(start & !page)?;
            azos_mm::pmm::frame_index(end & !page)?;
            Some(azos_mm::addr::phys_to_virt(start) as *mut u8)
        }
    }

    /// The arch counter. A wait of a millisecond or more sleeps. A shorter one spins. Before the scheduler exists, sleep spins anyway.
    pub(crate) struct KClock;

    impl KernelSleep for KClock {
        fn sleep_ms(ms: u64) {
            sleep::sleep_ms(ms);
        }

        fn ms_to_ticks(ms: u64) -> u64 {
            sleep::ms_to_ticks(ms)
        }
    }

    impl Clock for KClock {
        fn now_us(&self) -> u64 {
            azos_time::now().saturating_mul(1_000_000) / azos_time::TIMER_FREQ
        }
        fn delay_us(&self, us: u32) {
            if us >= 1_000 {
                azos_syscall::sleep::sleep_ms(us.div_ceil(1_000) as u64);
            } else {
                let until = self.now_us() + us as u64;
                while self.now_us() < until {
                    core::hint::spin_loop();
                }
            }
        }
    }

    type Host = Usb<'static, KRegs, KMem, KClock>;

    pub(crate) static RINGS: [PipeRings; MAX_PIPES] = [const { PipeRings::new() }; MAX_PIPES];
    static EVENTS: Queue<UsbEvent, EVENT_DEPTH> = Queue::new(Full::Backpressure);

    struct State {
        usb: alloc::boxed::Box<Host>,
        events: Consumer<'static, UsbEvent, EVENT_DEPTH>,
        /// What the controller's DMA reaches, for the class drivers' buffers.
        #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
        dma: (&'static dyn DmaDomain, u64),
    }

    /// Leaked. The block layer holds it as `&'static dyn HwQueue`.
    #[cfg(feature = "usb-storage")]
    type Disk = UsbDisk<'static, KMem, KClock>;
    #[cfg(feature = "usb-storage")]
    static DISK: azos_sync::SpinLock<Option<&'static Disk>> = azos_sync::SpinLock::new(None);
    /// Leaked. The device table holds one as `&'static dyn NetQueue`. CDC-ECM/NCM, and the Pi 3 B's LAN95xx.
    #[cfg(feature = "usb-cdc")]
    type Nic = UsbNic<CdcNet<'static, KMem, KClock>>;
    #[cfg(feature = "usb-cdc")]
    static NIC: azos_sync::SpinLock<Option<&'static Nic>> = azos_sync::SpinLock::new(None);
    #[cfg(feature = "usb-smsc95xx")]
    type SmscNic = UsbNic<Smsc95xx<'static, KMem, KClock>>;
    #[cfg(feature = "usb-smsc95xx")]
    static SMSC: azos_sync::SpinLock<Option<&'static SmscNic>> = azos_sync::SpinLock::new(None);
    /// Which function holds the one USB NIC: [`NIC_CDC`], [`NIC_SMSC`], or 0. The other must not unregister the holder.
    #[cfg(feature = "usb-net")]
    static NIC_HOLDER: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    #[cfg(feature = "usb-cdc")]
    const NIC_CDC: u8 = 1;
    #[cfg(feature = "usb-smsc95xx")]
    const NIC_SMSC: u8 = 2;
    /// Leaked. The `Uart` table holds it as `&'static dyn SerialLine`.
    #[cfg(feature = "usb-cdc")]
    type Serial = UsbSerial<'static, KMem, KClock>;
    #[cfg(feature = "usb-cdc")]
    static SERIAL: azos_sync::SpinLock<Option<&'static Serial>> = azos_sync::SpinLock::new(None);
    /// The `Uart` port the serial function was offered as; 0: it is not offered.
    #[cfg(feature = "usb-cdc")]
    static SERIAL_PORT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    /// The registry takes the lock per call ([`SharedCamera`]). The `usb` task takes it for its turn.
    #[cfg(feature = "usb-uvc")]
    type Camera = Uvc<'static, KMem, KClock, Pool>;
    #[cfg(feature = "usb-uvc")]
    static CAMERA: Mutex<Option<Camera>> = Mutex::new(None);
    /// A camera is the frame source, so the CSI task stands down. A stream or a step in flight makes the `usb` task nap 1 ms.
    #[cfg(feature = "usb-uvc")]
    static CAMERA_SOURCE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    #[cfg(feature = "usb-uvc")]
    static CAMERA_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    /// The stream's first frame was reported.
    #[cfg(feature = "usb-uvc")]
    static CAMERA_FIRST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    /// The state the last status line was printed for.
    #[cfg(feature = "usb-uvc")]
    static CAMERA_SEEN: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(u8::MAX);
    /// The `usb` task, for [`usb_kick`].
    #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
    static USB_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    /// Held across a service call, which sleeps in enumeration. A sleeping mutex, not a spinlock.
    static STATE: Mutex<Option<State>> = Mutex::new(None);
    /// Refusals the console has been told about, and how many lines it gets.
    static REFUSED_SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    const REFUSED_LOGGED_MAX: u32 = 8;

    /// Class driver that takes `LISTER`'s lock per call. The registry holds that lock across a service call, which sleeps.
    struct SharedLister;

    impl UsbClass for SharedLister {
        fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> azos_devif::Out<u32> {
            LISTER.lock_irqsave().attach(claim, vid_pid, triple, speed_port)
        }
        fn detach(&mut self, claim: u64) -> azos_devif::Out<u32> {
            LISTER.lock_irqsave().detach(claim)
        }
    }

    /// Class driver that takes `CAMERA`'s lock per call.
    #[cfg(feature = "usb-uvc")]
    struct SharedCamera;

    #[cfg(feature = "usb-uvc")]
    impl UsbClass for SharedCamera {
        fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> azos_devif::Out<u32> {
            match CAMERA.lock().as_mut() {
                Some(c) => UsbClass::attach(c, claim, vid_pid, triple, speed_port),
                None => azos_devif::Out::new(azos_devif::outcome::UNSUPPORTED, 0),
            }
        }
        fn detach(&mut self, claim: u64) -> azos_devif::Out<u32> {
            match CAMERA.lock().as_mut() {
                Some(c) => UsbClass::detach(c, claim),
                None => azos_devif::Out::new(azos_devif::outcome::OK, 0),
            }
        }
    }

    /// Which controller a window holds. An xHCI carries the window's length in bytes: its capability offsets are checked against it.
    #[derive(Clone, Copy)]
    enum Kind {
        #[cfg(feature = "usb-xhci")]
        Xhci(usize),
        #[cfg(feature = "usb-dwc2")]
        Dwc2,
    }

    /// Highest bus address DMA reaches: the CPU limit (`dma-ranges`) plus the bus offset. The same number on an identity bus.
    fn bus_reach(dev: &azos_drv_bus::hwbus::Device) -> u64 {
        dev.dma_mask.checked_add(dev.dma_offset).unwrap_or(u64::MAX)
    }

    /// Start the controller whose registers are at `base` and publish the host.
    fn bring_up(base: usize, domain: &'static dyn DmaDomain, dma_mask: u64, what: impl core::fmt::Display, kind: Kind) -> Result<(), ()> {
        if STATE.lock().is_some() {
            kprintln!("[USB] {}: a controller is driven already; this one is left alone", what);
            return Err(());
        }
        let (Some(producer), Some(events)) = (EVENTS.producer(), EVENTS.consumer()) else { return Err(()) };
        // Built in the box (`Usb::init_controller`). The core is tens of KB, and `tools/lint/stack_frames.py` holds a non-boot function to 8 KiB.
        let mut slot = alloc::boxed::Box::<Host>::new_uninit();
        let (regs, mem) = (kregs(base), KMem { domain });
        let started = match kind {
            #[cfg(feature = "usb-xhci")]
            Kind::Xhci(window) => Usb::init_controller(&mut slot, regs, window, mem, KClock, dma_mask, false, &RINGS, producer),
            #[cfg(feature = "usb-dwc2")]
            Kind::Dwc2 => Usb::init_dwc2(&mut slot, regs, mem, KClock, dma_mask, &RINGS, producer),
        };
        let usb = match started {
            Ok(u) => u,
            Err(e) => {
                azos_records::kwarn!("[USB] {}: the controller did not start: {:?}", what, e);
                return Err(());
            }
        };
        let hc = usb.controller();
        if let Some(x) = hc.as_xhci() {
            kprintln!(
                "[USB] xHCI {}: {} ports, {} slots, {} DMA, {}-byte contexts; polled every {} ms",
                what, x.ports(), x.max_slots(), if x.caps().ac64 { "64-bit" } else { "32-bit" },
                x.caps().ctx_size(), azos_limits::USB_POLL_MS);
        }
        #[cfg(feature = "usb-dwc2")]
        if let Some(d) = hc.as_dwc2() {
            kprintln!("[USB] DWC2 {}: 1 port, {} host channels, 32-bit DMA; polled every {} ms",
                what, d.channels(), azos_limits::USB_POLL_MS);
        }
        // Class-driver buffers stay under the controller's reach, which can be less than the bus (xHCI without AC64, a DWC2).
        #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
        let reach = hc.dma_mask();
        // SAFETY: the controller started: every field is written.
        let usb = unsafe { slot.assume_init() };
        *STATE.lock() = Some(State {
            usb,
            events,
            #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
            dma: (domain, reach),
        });
        Ok(())
    }

    /// The signed topology's `[usb.*]` rows. No verified topology means no rows, and the build default applies.
    fn admission() -> azos_usb::admit::Admission {
        let mut a = azos_usb::admit::Admission::build();
        for r in azos_topology::get().map_or(&[][..], |t| t.usb_rules()) {
            a.push(azos_usb::admit::Row {
                port: r.port,
                vid: r.vid,
                pid: r.pid,
                class: r.class,
                allow: r.authorize == azos_topology::UsbAuthorize::Allow,
            });
        }
        a
    }

    /// Attach the xHCI function `f`. `dma_mask` is how high the host bridge lets it DMA.
    #[cfg(all(feature = "pci", feature = "usb-xhci"))]
    pub(crate) fn attach_pci<C: azos_pci::ConfigSpace>(
        cfg: &mut C,
        f: &azos_pci::FunctionInfo,
        window: &mut azos_pci::BarWindow,
        dma_mask: u64,
    ) -> Result<(), ()> {
        let bars = azos_drv_virtio::virtio::pci::msix_selftest::map_bars(cfg, f, window).map_err(|e| {
            azos_records::kwarn!("[USB] xHCI {}: BARs not mapped: {:?}", f.bdf, e);
        })?;
        if bars[0] == 0 {
            azos_records::kwarn!("[USB] xHCI {}: BAR 0 is not a memory window", f.bdf);
            return Err(());
        }
        let rid = (f.bdf.bus as u32) << 8 | (f.bdf.device as u32) << 3 | f.bdf.function as u32;
        let domain = azos_dma::registry::domain_for(Some(rid));
        let window = f.bars.iter().flatten().find(|b| b.index == 0).map_or(0, |b| usize::try_from(b.size).unwrap_or(usize::MAX));
        bring_up(bars[0], domain, dma_mask, f.bdf, Kind::Xhci(window))
    }

    /// Device tree physical address, or 0. The probes read one property from it.
    static DTB: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// Remember the device tree, before the hardware bus binds anything.
    pub(crate) fn note_dtb(dtb_ptr: usize) {
        DTB.store(dtb_ptr, core::sync::atomic::Ordering::Relaxed);
    }

    /// What `f` makes of the device tree. `None` when the tree cannot be read.
    fn dt_blob<T>(f: impl FnOnce(&azos_soc::Fdt<'_>) -> T) -> Option<T> {
        crate::boot::dt_tree::with_tree(DTB.load(core::sync::atomic::Ordering::Relaxed), f)
    }

    /// What `f` makes of `dr_mode` at `node` (`None` when the node has none). `None` when the tree cannot be read.
    fn dt_dr_mode<T>(node: u32, f: impl FnOnce(Option<&[u8]>) -> T) -> Option<T> {
        dt_blob(|fdt| f(fdt.prop(azos_soc::NodeId(node), "dr_mode")))
    }

    /// Map a device-tree window. `false` when it has none or the mapping failed.
    fn map_dt_window(dev: &azos_drv_bus::hwbus::Device) -> bool {
        if dev.size == 0 || !crate::boot::map_mmio_region(dev.base as usize, dev.size as usize) {
            return false;
        }
        use azos_arch::Mmu;
        azos_arch::ARCH.flush_tlb_all();
        true
    }

    /// A `generic-xhci` node, or `snps,dwc3` with `dr_mode` `host`. Peripheral, otg, or no `dr_mode` is left for the gadget stack.
    /// PHY, clocks and resets are the board's. A controller the firmware did not bring up fails here.
    #[cfg(feature = "usb-xhci")]
    pub(crate) fn attach_dt(dev: &azos_drv_bus::hwbus::Device) -> Result<(), azos_drv_bus::hwbus::ProbeError> {
        use azos_drv_bus::hwbus::ProbeError;
        let dwc3 = dev.compatible().any(|c| c == "snps,dwc3");
        if dwc3 {
            let host = dev.dt_node.and_then(|n| dt_dr_mode(n, azos_usb::dwc3::is_host_only)).unwrap_or(false);
            if !host {
                kprintln!("[USB] {}: snps,dwc3 without dr_mode = \"host\": not driven as a host", dev.name.as_str());
                return Err(ProbeError::Failed);
            }
            if dev.size < azos_usb::dwc3::MIN_WINDOW {
                azos_records::kwarn!("[USB] {}: the snps,dwc3 window is too small for its global registers", dev.name.as_str());
                return Err(ProbeError::Failed);
            }
        }
        if !map_dt_window(dev) {
            return Err(ProbeError::Failed);
        }
        if dwc3 {
            azos_usb::dwc3::set_host_mode(&kregs(dev.base as usize));
        }
        let domain = azos_dma::registry::domain_for_mmio(dev.base);
        bring_up(dev.base as usize, domain, bus_reach(dev), dev.name.as_str(), Kind::Xhci(dev.size as usize)).map_err(|_| ProbeError::Failed)
    }

    /// A DesignWare USB 2.0 core (`brcm,bcm2835-usb`, `brcm,bcm2708-usb`, `snps,dwc2`) as a host, unless `dr_mode` makes it a gadget (`azos_usb::dwc2::may_host`).
    /// On a Pi the firmware leaves the PHY and clocks running.
    #[cfg(feature = "usb-dwc2")]
    pub(crate) fn attach_dwc2(dev: &azos_drv_bus::hwbus::Device) -> Result<(), azos_drv_bus::hwbus::ProbeError> {
        use azos_drv_bus::hwbus::ProbeError;
        // A tree that cannot be read names no gadget port.
        let host = dev.dt_node.and_then(|n| dt_dr_mode(n, azos_usb::dwc2::may_host)).unwrap_or(true);
        if !host {
            kprintln!("[USB] {}: DWC2 with dr_mode = \"peripheral\": not driven as a host", dev.name.as_str());
            return Err(ProbeError::Failed);
        }
        if dev.size < azos_usb::dwc2::MIN_WINDOW {
            azos_records::kwarn!("[USB] {}: the DWC2 window is too small for its host registers", dev.name.as_str());
            return Err(ProbeError::Failed);
        }
        if !map_dt_window(dev) {
            return Err(ProbeError::Failed);
        }
        // arch-only: the Raspberry Pi's firmware power domains are aarch64's.
        #[cfg(all(feature = "rpi-firmware", target_arch = "aarch64"))]
        if let Some(node) = dev.dt_node {
            if !rpi_power_domains_on(node, dev.name.as_str()) {
                return Err(ProbeError::Failed);
            }
        }
        let domain = azos_dma::registry::domain_for_mmio(dev.base);
        bring_up(dev.base as usize, domain, bus_reach(dev), dev.name.as_str(), Kind::Dwc2).map_err(|_| ProbeError::Failed)
    }

    /// Switch on each `power-domains` entry that `raspberrypi,bcm2835-power` provides, before the registers are touched. The Pi's USB host is off until then.
    /// Another provider is not this function's. `false`, and said on the console, when the firmware cannot power a domain the device needs.
    // arch-only: the Raspberry Pi firmware is aarch64's.
    #[cfg(all(feature = "rpi-firmware", target_arch = "aarch64"))]
    fn rpi_power_domains_on(node: u32, what: &str) -> bool {
        use azos_soc::consumer;
        const PROVIDER: &str = "raspberrypi,bcm2835-power";
        let mut domains = [0u32; 4];
        let mut n = 0usize;
        let mut root = [0u8; 64];
        let mut root_len = 0usize;
        let ok = dt_blob(|fdt| {
            let me = azos_soc::NodeId(node);
            let count = consumer::count(fdt, me, "power-domains", "#power-domain-cells").unwrap_or(0);
            for i in 0..count {
                let Ok(e) = consumer::entry(fdt, me, "power-domains", "#power-domain-cells", i) else { return false };
                if !fdt.is_compatible(e.provider, PROVIDER) {
                    continue;
                }
                let Ok(id) = e.id() else { return false };
                if n == domains.len() {
                    return false;
                }
                domains[n] = id;
                n += 1;
            }
            if let Some(c) = fdt.prop(azos_soc::NodeId(0), "compatible") {
                root_len = c.len().min(root.len());
                root[..root_len].copy_from_slice(&c[..root_len]);
            }
            true
        })
        .unwrap_or(true);
        if !ok {
            azos_records::kwarn!("[USB] {}: its power-domains cannot be read", what);
            return false;
        }
        for &id in &domains[..n] {
            let Some(device) = azos_firmware::power_device_for_domain(id) else {
                azos_records::kwarn!("[USB] {}: firmware power domain {} has no device this kernel knows", what, id);
                return false;
            };
            match crate::entry::aarch64::ext::rpi_mbox::power_on(&root[..root_len], device) {
                Ok(()) => kprintln!("[USB] {}: firmware power domain {} (device {}) on", what, id, device),
                Err(e) => {
                    azos_records::kwarn!("[USB] {}: the firmware did not power domain {} (device {}): {:?}", what, id, device, e);
                    return false;
                }
            }
        }
        true
    }

    /// Start the `usb` task once the scheduler exists. A no-op without a controller.
    pub(crate) fn start_usb_task() {
        // The signed topology is installed after the controller starts and before this task. Enumeration happens only here.
        if let Some(st) = STATE.lock().as_mut() {
            st.usb.set_admission(admission());
        }
        #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
        let Some((domain, mask)) = STATE.lock().as_ref().map(|s| s.dma) else { return };
        #[cfg(feature = "usb-hid-ring3")]
        crate::boot::usb_hid::arm(domain, mask);
        #[cfg(feature = "usb-storage")]
        {
            let msc = Msc::new(KMem { domain }, KClock, mask, &RINGS[..]);
            // Built in the box. The request queue is too big for a frame (`tools/lint/stack_frames.py`).
            let mut slot = alloc::boxed::Box::<Disk>::new_uninit();
            Disk::init(&mut slot, msc);
            // SAFETY: `init` wrote every field.
            let disk: &'static Disk = alloc::boxed::Box::leak(unsafe { slot.assume_init() });
            azos_usb_msc::enable_sleep(usb_kick);
            *DISK.lock_irqsave() = Some(disk);
            #[cfg(feature = "usb-storage-volume")]
            stick::start();
        }
        #[cfg(feature = "usb-cdc")]
        {
            let cdc = CdcNet::new(KMem { domain }, KClock, mask, &RINGS[..]);
            let nic: &'static Nic = alloc::boxed::Box::leak(alloc::boxed::Box::new(UsbNic::new(cdc, usb_kick)));
            *NIC.lock_irqsave() = Some(nic);
            let acm = CdcAcm::new(KMem { domain }, KClock, mask, &RINGS[..]);
            let serial: &'static Serial = alloc::boxed::Box::leak(alloc::boxed::Box::new(UsbSerial::new(acm, usb_kick)));
            *SERIAL.lock_irqsave() = Some(serial);
            // Once, before the boot seals the hooks. It does nothing until a serial function is the console.
            #[cfg(feature = "usb-cdc-console")]
            azos_console::uart::set_console_tee(super::console::tee);
        }
        #[cfg(feature = "usb-smsc95xx")]
        {
            let f = Smsc95xx::new(KMem { domain }, KClock, mask, &RINGS[..], smsc_mac());
            let nic: &'static SmscNic = alloc::boxed::Box::leak(alloc::boxed::Box::new(UsbNic::new(f, usb_kick)));
            *SMSC.lock_irqsave() = Some(nic);
        }
        #[cfg(feature = "usb-uvc")]
        {
            // The camera path's capture size and rate, and one ring slot.
            let want = Want {
                width: azos_cam_ring::JPEG_CAP_W as u16,
                height: azos_cam_ring::JPEG_CAP_H as u16,
                fps: (1000 / azos_limits::COMPANION_CAMERA_PERIOD_MS.max(1)).max(1) as u16,
                max_frame: Pool::slot_size(),
                max_jpeg: Pool::slot_size(),
            };
            let cam = Uvc::new(KMem { domain }, KClock, mask, &RINGS[..], &POOL, want, camera_stamp);
            *CAMERA.lock() = Some(cam);
        }
        #[cfg(not(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3")))]
        if STATE.lock().is_none() {
            return;
        }
        azos_sched::task_create("usb", usb_task, 0, azos_sched::DEFAULT_PRIORITY);
    }

    /// Wake the `usb` task. A queued transfer moves to the controller on its next turn.
    #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
    pub(crate) fn usb_kick() {
        let tid = USB_TID.load(core::sync::atomic::Ordering::Acquire);
        if tid != 0 {
            crate::boot::blk_wake(tid);
        }
    }

    fn usb_task(_arg: usize) {
        #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
        USB_TID.store(azos_sync::waitqueue::caller_tid(), core::sync::atomic::Ordering::Release);
        loop {
            service_once();
            nap();
        }
    }

    /// Sleep until the next turn, or until a class driver kicks the task.
    fn nap() {
        #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
        {
            let ticks = KClock::ms_to_ticks(nap_ms());
            if crate::boot::blk_block_until(azos_time::now().saturating_add(ticks)) {
                return;
            }
        }
        KClock::sleep_ms(nap_ms());
    }

    /// `USB_POLL_MS`, or 1 ms while a camera streams. An isochronous camera needs a transfer per service interval, and the queued descriptors last `USB_PIPE_DEPTH` intervals.
    fn nap_ms() -> u64 {
        #[cfg(feature = "usb-uvc")]
        if CAMERA_BUSY.load(core::sync::atomic::Ordering::Relaxed) {
            return 1;
        }
        azos_limits::USB_POLL_MS as u64
    }

    /// Read sector 0 through the request queue. A task of its own: the `usb` task runs the transfers this one waits for.
    #[cfg(all(feature = "usb-storage", not(feature = "usb-storage-volume")))]
    fn sector0_task(_arg: usize) {
        let Some(disk) = *DISK.lock_irqsave() else { return };
        let mut sector = [0u8; 512];
        match disk.read(azos_devif::block::OWNER_KERNEL, 0, 1, &mut sector) {
            Ok(()) => crate::kprintln!(
                "[USB] mass storage sector 0 read: {}",
                if sector[510] == 0x55 && sector[511] == 0xaa { "boot signature present" } else { "no boot signature" }
            ),
            Err(e) => crate::kprintln!("[USB] mass storage sector 0 read failed: {:?}", e),
        }
    }

    /// Eject the stick's volume, or SYNCHRONIZE CACHE a ready disk. Bounded by `USB_MSC_TIMEOUT_MS`. Runs on the task that asked, never on the `usb` task.
    #[cfg(feature = "usb-storage")]
    pub(crate) fn storage_shutdown() {
        #[cfg(feature = "usb-storage-volume")]
        match azos_fs::usbvol::eject() {
            Some(Ok(azos_fs::usbvol::Ejected::Clean)) => {
                crate::kprintln!("[ORDERLY] usb volume: written back, marked clean, synchronize cache ok");
                return;
            }
            Some(Ok(azos_fs::usbvol::Ejected::Dirty)) => {
                crate::kprintln!("[ORDERLY] usb volume: written back, left dirty (lost clusters), synchronize cache ok");
                return;
            }
            Some(Err(())) => {
                azos_records::kwarn!("[ORDERLY] usb volume: eject FAILED (the stick may be left dirty)");
                return;
            }
            None => {}
        }
        let Some(disk) = *DISK.lock_irqsave() else { return };
        if !disk.ready() {
            return;
        }
        match disk.flush(azos_devif::block::OWNER_KERNEL) {
            Ok(()) => crate::kprintln!("[ORDERLY] usb disk: synchronize cache ok"),
            Err(e) => azos_records::kwarn!("[ORDERLY] usb disk: synchronize cache FAILED ({:?})", e),
        }
    }

    /// FAT32 at [`azos_topology::USB_VOLUME_PATH`], mounted when the disk is ready and retired when it goes.
    /// Its own task: mount and unmount take locks a reader may hold while the `usb` task serves that I/O, so the `usb` task only notes the event.
    #[cfg(feature = "usb-storage-volume")]
    pub(crate) mod stick {
        use core::sync::atomic::{AtomicU8, Ordering};

        use azos_drv_api::block::{DeviceWait, FlushError};
        use azos_drv_block::queue::{Failure, HwQueue, Outcome};
        use azos_fs::usbvol;

        use super::{Disk, DISK};

        /// The disk became ready.
        pub(crate) const READY: u8 = 1;
        /// The disk went away.
        pub(crate) const GONE: u8 = 2;
        static PENDING: AtomicU8 = AtomicU8::new(0);
        static WAITER: DeviceWait = DeviceWait::new();

        /// Kernel requests (`OWNER_KERNEL`) through the disk's queue.
        struct Volume(&'static Disk);

        impl usbvol::Disk for Volume {
            fn sectors(&self) -> u64 {
                HwQueue::caps(self.0).sectors
            }
            fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
                self.0.read(azos_devif::block::OWNER_KERNEL, sector, count, buf).map_err(|_| ())
            }
            fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()> {
                let flags = if preflush { azos_devif::block::FLAG_PREFLUSH } else { 0 };
                self.0.write(azos_devif::block::OWNER_KERNEL, sector, count, flags, buf).map_err(|_| ())
            }
            fn flush(&self) -> Result<(), FlushError> {
                match self.0.flush(azos_devif::block::OWNER_KERNEL) {
                    Ok(()) => Ok(()),
                    Err(Failure::Ended(Outcome::Unsupported)) => Err(FlushError::Unsupported),
                    Err(_) => Err(FlushError::Io),
                }
            }
        }

        /// Start the `usb-vol` task: once, with the disk.
        pub(crate) fn start() {
            azos_sched::task_create("usb-vol", task, 0, azos_sched::DEFAULT_PRIORITY);
        }

        /// The `usb` task saw `what` ([`READY`], [`GONE`]) happen to the disk.
        pub(crate) fn note(what: u8) {
            // The event first, then who is listed (`DeviceWait`).
            PENDING.fetch_or(what, Ordering::SeqCst);
            let tid = WAITER.sleeper();
            if tid != 0 {
                crate::boot::blk_wake(tid);
            }
        }

        fn task(_arg: usize) {
            let Some(disk) = *DISK.lock_irqsave() else { return };
            let vol: &'static Volume = alloc::boxed::Box::leak(alloc::boxed::Box::new(Volume(disk)));
            let tid = azos_sync::waitqueue::caller_tid();
            loop {
                let what = PENDING.swap(0, Ordering::SeqCst);
                // An unplug and a plug in the same look: the old stick goes first.
                if what & GONE != 0 && usbvol::mounted() {
                    usbvol::unplugged();
                    crate::kprintln!("[USB] volume at {} retired: the stick is gone",
                        core::str::from_utf8(azos_topology::USB_VOLUME_PATH).unwrap_or("?"));
                    forget_trust();
                }
                if what & READY != 0 {
                    mount(vol);
                }
                if what == 0 {
                    // Until the `usb` task notes something. The re-check after listing keeps a note made just before from being slept through.
                    let until = azos_time::now()
                        .saturating_add(azos_syscall::sleep::ms_to_ticks(60_000));
                    WAITER.park(tid, || PENDING.load(Ordering::SeqCst) != 0, || crate::boot::blk_block_until(until));
                }
            }
        }

        /// The medium is gone or changed. A digest or image from it does not stand for a later volume at the same path.
        fn forget_trust() {
            let gone = azos_syscall::image_cache::forget_fs(azos_syscall::file_ops::STAMP_FS_REMOVABLE);
            use azos_decision::numbers::{record_purge, PurgeWhy, Purged};
            record_purge(0, Purged::RemovableImages, gone as u64, PurgeWhy::MediumChanged);
        }

        fn mount(vol: &'static Volume) {
            let at = azos_topology::USB_VOLUME_PATH;
            let at_s = core::str::from_utf8(at).unwrap_or("?");
            match usbvol::mount(vol, at) {
                Ok(m) if m.partitions == 0 => {
                    crate::kprintln!("[USB] volume mounted at {}: FAT32 on the whole medium", at_s)
                }
                Ok(m) => crate::kprintln!(
                    "[USB] volume mounted at {}: FAT32 at LBA {} ({} partition(s))", at_s, m.base, m.partitions
                ),
                Err(why) => crate::kprintln!("[USB] volume not mounted at {}: {:?}", at_s, why),
            }
        }
    }

    /// What one turn did to the network and serial functions, applied after the host lock is dropped.
    #[derive(Default)]
    struct Turn {
        #[cfg(feature = "usb-cdc")]
        nic: Option<NicEvent>,
        #[cfg(feature = "usb-cdc")]
        serial: Option<SerialEvent>,
        #[cfg(feature = "usb-smsc95xx")]
        smsc: Option<NicEvent>,
    }

    fn service_once() {
        let turn = service_core();
        #[cfg(feature = "usb-cdc")]
        {
            if let (Some(nic), Some(t)) = (*NIC.lock_irqsave(), turn.nic) {
                nic_turn(nic, t, NIC_CDC);
            }
            if let Some(t) = turn.serial {
                serial_turn(t);
            }
        }
        #[cfg(feature = "usb-smsc95xx")]
        if let (Some(nic), Some(t)) = (*SMSC.lock_irqsave(), turn.smsc) {
            nic_turn(nic, t, NIC_SMSC);
        }
        let _ = turn;
    }

    /// Offer the serial function to the `Uart` table when it comes up, and withdraw it when it goes. `USB_CDC_CONSOLE` then puts the console on it.
    #[cfg(feature = "usb-cdc")]
    fn serial_turn(turn: SerialEvent) {
        use azos_syscall::devices::{plug_line, unplug_line};
        let Some(line) = *SERIAL.lock_irqsave() else { return };
        match turn {
            SerialEvent::Up => {
                let Some(port) = plug_line(line) else {
                    azos_records::kwarn!("[USB-CDC] a serial function is up, but the Uart table has no port for it");
                    return;
                };
                SERIAL_PORT.store(port, core::sync::atomic::Ordering::Release);
                kprintln!("[USB-CDC] serial function up: uart.{}", port);
                #[cfg(feature = "usb-cdc-console")]
                bind_console(line, port);
            }
            SerialEvent::Down => {
                #[cfg(feature = "usb-cdc-console")]
                super::console::unbind();
                let port = SERIAL_PORT.swap(0, core::sync::atomic::Ordering::AcqRel);
                if port != 0 {
                    unplug_line(port);
                }
                kprintln!("[USB-CDC] serial function removed");
            }
            SerialEvent::None => {}
        }
    }

    /// Put the console on the serial function that just came up as `port`.
    #[cfg(feature = "usb-cdc-console")]
    fn bind_console(line: &'static Serial, port: u32) {
        use azos_syscall::devices::{attach_client, SerialLine};
        // A CDC gadget ignores the line coding. An ACM USB-UART uses it. No line coding answers `UNSUPPORTED` and is used as it is.
        let _ = line.configure(azos_limits::USB_CDC_CONSOLE_BAUD as u32, 8, azos_devif::uart::PARITY_NONE, 1);
        super::console::bind();
        let r = attach_client(port, &super::console::CONSOLE);
        if r.code == azos_devif::outcome::OK {
            // After the bind: this line is the first the device shows.
            kprintln!("[USB-CDC] console on uart.{} ({} baud)", port, azos_limits::USB_CDC_CONSOLE_BAUD);
        } else {
            super::console::unbind();
            azos_records::kwarn!("[USB-CDC] console not put on uart.{}: attach answered {}", port, r.code);
        }
    }

    #[cfg(all(feature = "usb-net", feature = "net"))]
    static NO_POLLER_SAID: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    /// Tell the device table and the stack when the function comes or goes, and the poller when frames wait. `who` is its [`NIC_HOLDER`] value.
    #[cfg(feature = "usb-net")]
    fn nic_turn<F: NetFunction + Send>(nic: &'static UsbNic<F>, turn: NicEvent, who: u8) {
        use azos_drv_api::net::NetQueue;
        use core::sync::atomic::Ordering;
        if !crate::boot::network_allowed() {
            return;
        }
        match turn {
            NicEvent::Up => {
                let mac = nic.mac();
                if NIC_HOLDER.compare_exchange(0, who, Ordering::AcqRel, Ordering::Acquire).is_err() {
                    azos_records::kwarn!("[USB-NET] a network function is up, but another holds the USB NIC");
                    return;
                }
                let Some(n) = azos_drv_net::net_queue::register_usb(nic) else {
                    NIC_HOLDER.store(0, Ordering::Release);
                    azos_records::kwarn!("[USB-NET] a network function is up, but the NIC table has no number for it");
                    return;
                };
                kprintln!(
                    "[USB-NET] network function up: NIC {}, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    n, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                if azos_net::net_nic_added(n) == Some(azos_net::PRIMARY_IF) {
                    #[cfg(feature = "net")]
                    crate::lease_for_new_nic();
                }
            }
            NicEvent::Down => {
                if NIC_HOLDER.compare_exchange(who, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    azos_drv_net::net_queue::unregister_usb();
                    kprintln!("[USB-NET] network function removed");
                }
            }
            NicEvent::None => {}
        }
        // Kconfig NET: the first NIC of the boot gets its poller here, and one there was no room for is tried again each turn.
        #[cfg(feature = "net")]
        if nic.is_ready() && !crate::start_net_poll() && !NO_POLLER_SAID.swap(true, Ordering::Relaxed) {
            azos_records::kerr!("[USB-NET] no room for the net-poll task: the interface hears nothing until a task ends");
        }
        if nic.is_ready() && nic.rx_pending() {
            crate::net_rx_kick();
        }
    }

    /// `local-mac-address` or `mac-address` of the `usb424,ec00` node, filled by the Pi firmware from OTP.
    /// Else a local address from the entropy pool (these chips have no EEPROM).
    #[cfg(feature = "usb-smsc95xx")]
    fn smsc_mac() -> [u8; 6] {
        let from_tree = dt_blob(|fdt| {
            let n = ["usb424,ec00", "usb424,ec01", "usb424,9500", "usb424,9e00"].iter().find_map(|c| fdt.find_compatible(c))?;
            let v = fdt.prop(n, "local-mac-address").or_else(|| fdt.prop(n, "mac-address"))?;
            let m: [u8; 6] = v.get(..6)?.try_into().ok()?;
            // Not all-zero (a tree the firmware did not fill in), not multicast.
            (m != [0; 6] && m[0] & 1 == 0).then_some(m)
        })
        .flatten();
        if let Some(m) = from_tree {
            return m;
        }
        let mut m = [0u8; 6];
        // Not a secret, so an unseeded pool's draw is good enough.
        azos_crypto::rng::fill_any(&mut m);
        // Locally administered, unicast.
        m[0] = (m[0] & !1) | 2;
        m
    }

    /// The camera's steps and stream, with its claim's session, after the core's turn.
    #[cfg(feature = "usb-uvc")]
    fn camera_turn(usb: &mut Host) {
        use core::sync::atomic::Ordering::Relaxed;
        let mut g = CAMERA.lock();
        let Some(cam) = g.as_mut() else { return };
        let mut session = cam.claim().map(|c| usb.session(c));
        cam.service(session.as_mut().map(|s| s as &mut dyn azos_usb::UsbDevice));
        let st = cam.state();
        CAMERA_SOURCE.store(
            matches!(st, CamState::Negotiating | CamState::Ready | CamState::Starting | CamState::Streaming | CamState::Stopping),
            Relaxed,
        );
        CAMERA_BUSY.store(
            matches!(st, CamState::Negotiating | CamState::Starting | CamState::Streaming | CamState::Stopping),
            Relaxed,
        );
        let code = match st {
            CamState::Idle => 0,
            CamState::Claimed => 1,
            CamState::Negotiating => 2,
            CamState::Ready => 3,
            CamState::Starting => 4,
            CamState::Streaming => 5,
            CamState::Stopping => 6,
            CamState::Failed(_) => 7,
        };
        // One line per state reached, not for the steps between.
        let prev = CAMERA_SEEN.swap(code, Relaxed);
        if prev != code {
            let n = cam.stats();
            let streamed = matches!(prev, 5 | 6);
            match (st, cam.stream_choice(), cam.mode()) {
                (CamState::Ready, _, _) if streamed => kprintln!(
                    "[UVC] stream stopped: {} frames, {} dropped, {} intervals lost, {} refused by the ring, {} too big, {} restarts",
                    n.frames, n.dropped, n.lost, n.refused, n.oversize, n.restarts),
                (CamState::Ready, Some(c), Some(m)) => kprintln!(
                    "[UVC] {:?} {}x{} at {} fps, {:?}: ready",
                    c.pixels, c.width, c.height, c.fps(), m),
                (CamState::Failed(f), _, _) => azos_records::kwarn!("[UVC] camera failed: {:?}", f),
                (CamState::Streaming, _, _) => kprintln!("[UVC] streaming"),
                (CamState::Idle, _, _) => kprintln!(
                    "[UVC] camera removed: {} frames, {} dropped, {} intervals lost, {} declined",
                    n.frames, n.dropped, n.lost, n.declined),
                _ => {}
            }
        }
        // The first frame of a stream, once.
        if st != CamState::Streaming {
            CAMERA_FIRST.store(false, Relaxed);
        } else if cam.stats().frames != 0 && !CAMERA_FIRST.swap(true, Relaxed) {
            kprintln!("[UVC] first frame delivered");
        }
    }

    /// Arch counter as vDSO nanoseconds, the same stamp the CSI path uses.
    #[cfg(feature = "usb-uvc")]
    fn camera_stamp() -> u64 {
        azos_time::vdso_ns(azos_time::now())
    }

    /// A USB camera is the frame source, so the CSI capture task stands down.
    #[cfg(all(feature = "usb-uvc", feature = "use-robot"))]
    pub(crate) fn uvc_is_source() -> bool {
        CAMERA_SOURCE.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// A reader attached. The camera starts on the next `usb` turn, which is woken for it.
    #[cfg(feature = "usb-uvc")]
    pub(crate) fn uvc_kick() {
        if CAMERA_SOURCE.load(core::sync::atomic::Ordering::Relaxed) {
            usb_kick();
        }
    }

    fn service_core() -> Turn {
        let mut g = STATE.lock();
        let Some(st) = g.as_mut() else { return Turn::default() };
        let mut lister = UsbClassDirect(SharedLister);
        #[cfg(feature = "usb-hid")]
        let mut hid = crate::boot::usb_hid::HID.lock();
        #[cfg(feature = "usb-storage")]
        let disk = *DISK.lock_irqsave();
        #[cfg(feature = "usb-storage")]
        let mut storage = disk.map(|d| UsbClassDirect(d.class()));
        #[cfg(feature = "usb-cdc")]
        let nic = *NIC.lock_irqsave();
        #[cfg(feature = "usb-cdc")]
        let serial = *SERIAL.lock_irqsave();
        // Registered twice, once per interface.
        #[cfg(feature = "usb-cdc")]
        let mut nic_comm = nic.map(|n| UsbClassDirect(n.class()));
        #[cfg(feature = "usb-cdc")]
        let mut nic_data = nic.map(|n| UsbClassDirect(n.class()));
        // After the network function. A communications interface of Ethernet is that driver's. Of ACM, this one's.
        #[cfg(feature = "usb-cdc")]
        let mut serial_comm = serial.map(|p| UsbClassDirect(p.class()));
        #[cfg(feature = "usb-cdc")]
        let mut serial_data = serial.map(|p| UsbClassDirect(p.class()));
        #[cfg(feature = "usb-smsc95xx")]
        let smsc = *SMSC.lock_irqsave();
        #[cfg(feature = "usb-smsc95xx")]
        let mut smsc_class = smsc.map(|n| UsbClassDirect(n.class()));
        #[cfg(feature = "usb-uvc")]
        let mut camera = UsbClassDirect(SharedCamera);
        let mut reg = Registry::new();
        let _ = reg.register(0, Lister::rule(), &mut lister);
        #[cfg(feature = "usb-hid")]
        let _ = reg.register(1, azos_usb_hid::HidClass::rule(), &mut hid.class);
        #[cfg(feature = "usb-storage")]
        if let Some(s) = storage.as_mut() {
            let _ = reg.register(2, Disk::rule(), s);
        }
        #[cfg(feature = "usb-cdc")]
        {
            let rules = <CdcNet<'static, KMem, KClock> as NetFunction>::RULES;
            let (comm, data) = (rules[0], rules[1]);
            if let Some(c) = nic_comm.as_mut() {
                let _ = reg.register(3, comm, c);
            }
            if let Some(d) = nic_data.as_mut() {
                let _ = reg.register(4, data, d);
            }
            let [comm, data] = Serial::rules();
            if let Some(c) = serial_comm.as_mut() {
                let _ = reg.register(5, comm, c);
            }
            if let Some(d) = serial_data.as_mut() {
                let _ = reg.register(6, data, d);
            }
        }
        #[cfg(feature = "usb-uvc")]
        let _ = reg.register(7, Camera::rule(), &mut camera);
        // Vendor-class interfaces. Product ids are checked at attach.
        #[cfg(feature = "usb-smsc95xx")]
        if let Some(c) = smsc_class.as_mut() {
            let _ = reg.register(8, Smsc95xx::<'static, KMem, KClock>::rule(), c);
        }
        st.usb.service(&mut reg);
        drop(reg);
        // A refusal is a decision record. The console says one was made.
        let refused = st.usb.stats().refused;
        let seen = REFUSED_SEEN.swap(refused, core::sync::atomic::Ordering::Relaxed);
        if refused > seen && seen < REFUSED_LOGGED_MAX {
            match st.usb.last_refusal() {
                Some(r) => kprintln!(
                    "[USB] admission refused an interface: {:04x}:{:04x} class {:02x}:{:02x}:{:02x} on root port {}: no [usb.*] row admits it (decision record usb-authorize{})",
                    r.vid_pid >> 16,
                    r.vid_pid & 0xffff,
                    r.triple >> 16,
                    (r.triple >> 8) & 0xff,
                    r.triple & 0xff,
                    r.root_port,
                    if r.receipt == 0 { ", not stored" } else { "" }
                ),
                None => kprintln!("[USB] admission refused an interface: no [usb.*] row admits it (decision record usb-authorize)"),
            }
        }
        // What needs the core, after its turn.
        #[cfg(feature = "usb-uvc")]
        camera_turn(&mut st.usb);
        #[cfg(feature = "usb-hid")]
        hid.poll(&mut st.usb);
        #[cfg(feature = "usb-storage")]
        match disk.map_or(Event::None, |d| d.drive(&mut st.usb)) {
            #[cfg(not(feature = "usb-storage-volume"))]
            Event::Ready | Event::Swapped => {
                if azos_sched::task_create_if_room("usb-msc", sector0_task, 0, azos_sched::DEFAULT_PRIORITY, -1).is_none() {
                    azos_records::kwarn!("[USB] no room for the task that reads the new disk's first sector");
                }
            }
            #[cfg(feature = "usb-storage-volume")]
            Event::Ready => stick::note(stick::READY),
            #[cfg(feature = "usb-storage-volume")]
            Event::Gone => stick::note(stick::GONE),
            #[cfg(feature = "usb-storage-volume")]
            Event::Swapped => stick::note(stick::GONE | stick::READY),
            _ => {}
        }
        let turn = Turn {
            #[cfg(feature = "usb-cdc")]
            nic: nic.map(|n| n.drive(&mut st.usb)),
            #[cfg(feature = "usb-cdc")]
            serial: serial.map(|p| p.drive(&mut st.usb)),
            #[cfg(feature = "usb-smsc95xx")]
            smsc: smsc.map(|n| n.drive(&mut st.usb)),
        };
        while let Some(ev) = st.events.pop() {
            match ev.kind {
                EventKind::Attached => kprintln!(
                    "[USB] slot {} on root port {}: {:04x}:{:04x} class {:02x}:{:02x}:{:02x} attached",
                    ev.slot, ev.root_port, ev.vid_pid >> 16, ev.vid_pid & 0xffff,
                    ev.class >> 16, (ev.class >> 8) & 0xff, ev.class & 0xff),
                EventKind::Detached => kprintln!(
                    "[USB] slot {} ({:04x}:{:04x}) removed", ev.slot, ev.vid_pid >> 16, ev.vid_pid & 0xffff),
            }
        }
        turn
    }
}

#[cfg(feature = "inspect")]
static TREE: azos_sync::SpinLock<Option<azos_usb::listing::Ids>> = azos_sync::SpinLock::new(None);

/// Add the `usb` subtree to the public tree.
#[cfg(feature = "inspect")]
pub(crate) fn inspect_build(
    b: &mut azos_inspect::Builder<'_, '_>,
    parent: azos_inspect::NodeId,
) -> Result<(), azos_inspect::Error> {
    let ids = azos_usb::listing::build(b, parent)?;
    *TREE.lock_irqsave() = Some(ids);
    Ok(())
}

/// Rewrite the `usb` values from the lister's rows. Values that were not published.
#[cfg(feature = "inspect")]
pub(crate) fn inspect_refresh(w: &azos_inspect::Writer<'_>) -> u32 {
    if canary!("usb-refresh-tail-guard") && REFRESH_CANARY_ARMED.load(core::sync::atomic::Ordering::Relaxed) {
        return inspect_refresh_tail_guard(w);
    }
    let g = TREE.lock_irqsave();
    let Some(ids) = g.as_ref() else { return 0 };
    // A local, not a tail temporary. In edition 2021 that drops after `g` and restores the masked state, leaving interrupts off.
    let lister = LISTER.lock_irqsave();
    azos_usb::listing::refresh(w, ids, &lister)
}

/// Set only around the ktest's own refresh, under inspect's `STATE` mutex, so
/// the periodic pass never takes the canary's path and the row fails by that
/// test's name alone.
#[cfg(feature = "inspect")]
static REFRESH_CANARY_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(all(feature = "inspect", feature = "ktest"))]
pub(crate) fn arm_refresh_canary(armed: bool) {
    REFRESH_CANARY_ARMED.store(armed, core::sync::atomic::Ordering::Relaxed);
}

/// Runtime canary `usb-refresh-tail-guard`: the lister guard as a tail temporary.
#[cfg(feature = "inspect")]
fn inspect_refresh_tail_guard(w: &azos_inspect::Writer<'_>) -> u32 {
    let g = TREE.lock_irqsave();
    let Some(ids) = g.as_ref() else { return 0 };
    azos_usb::listing::refresh(w, ids, &LISTER.lock_irqsave())
}
