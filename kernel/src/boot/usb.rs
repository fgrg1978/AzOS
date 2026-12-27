// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB host wiring (Kconfig `USB_HOST`, `USB_XHCI`, `USB_DWC2`). The host itself is `azos_usb`.
//! A kernel with PCI and no host still takes every xHCI from the firmware ([`quiesce_xhci`]).
//! Up to `USB_HC_MAX` controllers, each with its own device table, pipe rings and DMA reach, served in turn by one task. A class driver takes devices of any of them ([`Controllers`](azos_usb::class::Controllers)).

#[cfg(feature = "usb-hc")]
pub(crate) use host::*;

/// The controllers' interrupts.
#[cfg(feature = "usb-xhci")]
pub(crate) mod irq;

/// The serial function as a `Uart` port (Kconfig `USB_CDC`).
#[cfg(feature = "usb-cdc")]
mod serial;

/// The code a device that can type is asked for (Kconfig `USB_HID_CONFIRM`).
#[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
pub(crate) mod gate;

/// The console over the serial function (Kconfig `USB_CDC_CONSOLE`).
#[cfg(feature = "usb-cdc-console")]
mod console;

/// The console over an xHCI's Debug Capability (Kconfig `USB_XHCI_DBC`).
#[cfg(feature = "usb-xhci-dbc")]
mod dbc;

/// Everything the console says, for the lines of this module that carry it.
#[cfg(any(feature = "usb-cdc-console", feature = "usb-xhci-dbc"))]
fn tap(bytes: &[u8]) {
    #[cfg(feature = "usb-cdc-console")]
    console::tee(bytes);
    #[cfg(feature = "usb-xhci-dbc")]
    dbc::tee(bytes);
}

/// Listen to the console from now on. Before the boot seals the hooks.
#[cfg(any(feature = "usb-cdc-console", feature = "usb-xhci-dbc"))]
fn listen() {
    static ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if ON.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    azos_console::uart::set_console_tee(tap);
    #[cfg(feature = "usb-xhci-dbc")]
    azos_console::uart::set_console_halt_tee(dbc::last_words);
}

/// Lister rows. The spinlock covers an attach, a detach, or a read.
#[cfg(any(feature = "usb-hc", all(feature = "usb-host", feature = "inspect")))]
static LISTER: azos_sync::SpinLock<azos_usb::listing::Lister> =
    azos_sync::SpinLock::new(azos_usb::listing::Lister::new());

#[cfg(any(feature = "usb-hc", feature = "pci"))]
use crate::boot::registers as kregs;

/// The arch counter. A wait of a millisecond or more sleeps. A shorter one spins. Before the scheduler exists, sleep spins anyway.
#[cfg(any(feature = "usb-hc", feature = "pci"))]
pub(crate) struct KClock;

#[cfg(any(feature = "usb-hc", feature = "pci"))]
impl azos_usb::hw::Clock for KClock {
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

/// Take the xHCI whose registers are mapped at `base` from the firmware and halt it (`azos_usb::xhci::quiesce`).
#[cfg(feature = "pci")]
pub(crate) fn quiesce_xhci(base: usize, window: usize) -> Result<bool, azos_usb::xhci::Error> {
    azos_usb::xhci::quiesce(&kregs(base), &KClock, window)
}

/// The controller: the traits, the probe, the `usb` task.
#[cfg(feature = "usb-hc")]
mod host {
    use azos_dma::{Direction, DmaDomain, DomainKind};
    use azos_rings::{Consumer, Full, Queue};
    use azos_sync::kmutex::Mutex;
    use azos_syscall::sleep;
    use azos_syscall_api::KernelSleep;
    use azos_usb::class::{Registry, UsbClass, UsbClassDirect};
    #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
    use azos_usb::class::{Claim, Controllers, DeviceFacts, UsbDevice};
    use azos_usb::hw::{Clock as _, DmaBuf, Memory, Quarantine};
    #[cfg(feature = "usb-xhci")]
    use super::irq;
    use super::{kregs, KClock, LISTER};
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
    use azos_usb::rest::Rest;
    use azos_usb::seats::Seats;
    use azos_usb::{EventKind, UsbEvent, EVENT_DEPTH, HC_MAX, MAX_PIPES};

    use crate::kprintln;
    use azos_mm::dma_pages::DmaPages;

    /// The controller's register window, mapped.
    pub(crate) type KRegs = azos_drvkit::Window;

    /// The memory one controller's DMA reaches. Kept when the controller is gone: a class driver may still hold a buffer of it.
    pub(crate) struct Reach {
        domain: &'static dyn DmaDomain,
        /// What the controller still holds if it never confirmed its stop, class buffers included.
        kept: Quarantine,
    }

    /// The controllers that run, by index, each with the highest bus address it can use. A class driver's memory is one of these ([`Memory::aim`]).
    static REACHES: azos_sync::SpinLock<[Option<(&'static Reach, u64)>; HC_MAX]> = azos_sync::SpinLock::new([None; HC_MAX]);

    /// Pages under one controller's DMA limit, mapped for it. `None` reaches nothing: a class driver before its first device.
    pub(crate) struct KMem(Option<&'static Reach>);

    impl Memory for KMem {
        fn aim(&mut self, index: u8) -> Option<u64> {
            let (reach, mask) = REACHES.lock_irqsave().get(index as usize).copied().flatten()?;
            self.0 = Some(reach);
            Some(mask)
        }

        fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
            let r = self.0?;
            if r.kept.is_on() {
                return None;
            }
            let domain = r.domain;
            // `mask` is the bus reach. The domain maps that onto CPU addresses.
            let pa = azos_dma::alloc_below(&DmaPages, domain.cpu_limit(mask), len).ok()?;
            if pa % align as u64 != 0 {
                azos_dma::PageSource::free(&DmaPages, pa, len);
                return None;
            }
            let bus = match domain.map(pa, len, Direction::Bidirectional) {
                Ok(b) if b.0.checked_add(len as u64 - 1).is_some_and(|e| e <= mask) => b.0,
                Ok(b) => {
                    let _ = azos_dma::unmap_and_free(domain, &DmaPages, pa, b, len);
                    return None;
                }
                Err(e) => {
                    azos_dma::free_after_failed_map(&DmaPages, pa, len, e);
                    return None;
                }
            };
            let cpu = azos_mm::addr::phys_to_virt(pa as usize) as *mut u8;
            // Zeroed through the CPU caches. A controller that does not snoop them would otherwise see stale RAM, or have its writes overwritten by a dirty eviction.
            // SAFETY: `len` bytes of the direct map at `pa`, ours until freed.
            unsafe { azos_dma::cache::sync_for_device(domain, cpu as usize, len, Direction::Bidirectional) };
            // SAFETY: as above.
            Some(unsafe { DmaBuf::new(cpu, bus, len) })
        }

        fn quarantine(&self) {
            if let Some(r) = self.0 {
                r.kept.enter();
            }
        }

        fn free_region(&self, b: DmaBuf) {
            let Some(r) = self.0 else { return };
            if r.kept.keep(&b) {
                let (regions, pages) = r.kept.kept();
                azos_records::kwarn!("[USB] {} bytes kept: the controller did not confirm its stop ({} regions, {} pages so far)", b.len(), regions, pages);
                return;
            }
            let pa = azos_mm::addr::virt_to_phys(b.cpu() as usize) as u64;
            if let Err(e) = azos_dma::unmap_and_free(r.domain, &DmaPages, pa, azos_dma::DmaAddr(b.bus()), b.len()) {
                azos_records::kerr!("[USB] {} bytes at {:#x} stay allocated, the unmap failed: {:?}", b.len(), pa, e);
            }
        }

        fn enable(&self) -> bool {
            self.0.is_some_and(|r| r.domain.enable().is_ok())
        }

        fn to_device(&self, cpu: *const u8, len: usize) {
            let Some(r) = self.0 else { return };
            // SAFETY: a range of a region `alloc_region` handed out.
            unsafe { azos_dma::cache::sync_for_device(r.domain, cpu as usize, len, Direction::Bidirectional) }
        }

        fn from_device(&self, cpu: *const u8, len: usize) {
            let Some(r) = self.0 else { return };
            // SAFETY: as for `to_device`.
            unsafe { azos_dma::cache::sync_for_cpu(r.domain, cpu as usize, len, Direction::Bidirectional) }
        }

        /// Direct map of a buffer whose bus address is `phys_of` arithmetic, and RAM the kernel manages. DWC2 copies a short IN through it. An IOMMU domain returns `None`.
        fn cpu_of(&self, bus: u64, len: usize) -> Option<*mut u8> {
            let domain = self.0?.domain;
            if len == 0 || !matches!(domain.kind(), DomainKind::Identity | DomainKind::Soft) {
                return None;
            }
            let start = usize::try_from(domain.phys_of(bus)).ok()?;
            let end = start.checked_add(len - 1)?;
            // `frame_index` wants the frame's own address. A byte inside the frame is not one.
            let page = azos_arch_api::PAGE_SIZE - 1;
            azos_mm::pmm::frame_index(start & !page)?;
            azos_mm::pmm::frame_index(end & !page)?;
            Some(azos_mm::addr::phys_to_virt(start) as *mut u8)
        }
    }

    impl KernelSleep for KClock {
        fn sleep_ms(ms: u64) {
            sleep::sleep_ms(ms);
        }

        fn ms_to_ticks(ms: u64) -> u64 {
            sleep::ms_to_ticks(ms)
        }
    }

    type Host = Usb<'static, KRegs, KMem, KClock>;

    /// Every controller's pipe rings, by pipe number.
    pub(crate) static RINGS: [PipeRings; HC_MAX * MAX_PIPES] = [const { PipeRings::new() }; HC_MAX * MAX_PIPES];
    static EVENTS: [Queue<UsbEvent, EVENT_DEPTH>; HC_MAX] = [const { Queue::new(Full::Backpressure) }; HC_MAX];
    static SEATS: azos_sync::SpinLock<Seats> = azos_sync::SpinLock::new(Seats::new());

    struct State {
        usb: alloc::boxed::Box<Host>,
        events: Consumer<'static, UsbEvent, EVENT_DEPTH>,
        /// Refusals told on the console.
        refused_seen: u32,
        #[cfg(feature = "usb-xhci")]
        watch: azos_usb::xhci::vector::Watch,
        /// Where it is, as a `[usb.NAME]` row says it.
        at: At,
    }

    impl State {
        /// Its interrupts work.
        fn announces(&self) -> bool {
            #[cfg(feature = "usb-xhci")]
            {
                self.watch.works()
            }
            #[cfg(not(feature = "usb-xhci"))]
            {
                false
            }
        }
    }

    /// A controller's place, in the spelling of [`azos_topology::usb_controller_ok`]. Empty when it has none that lasts: no row names it.
    #[derive(Clone, Copy)]
    struct At {
        text: [u8; azos_topology::USB_CONTROLLER_MAX],
        len: usize,
    }

    impl At {
        fn new(place: core::fmt::Arguments<'_>) -> At {
            let mut at = At { text: [0; azos_topology::USB_CONTROLLER_MAX], len: 0 };
            if core::fmt::Write::write_fmt(&mut at, place).is_err() {
                at.len = 0;
            }
            at
        }

        fn as_bytes(&self) -> &[u8] {
            &self.text[..self.len]
        }
    }

    impl core::fmt::Write for At {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let end = self.len + s.len();
            self.text.get_mut(self.len..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }

    /// The controllers that run, by index.
    type Running = [Option<State>; HC_MAX];

    /// Lends a class driver the controller its claim is on.
    #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
    struct Every<'a>(&'a mut Running);

    #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
    impl Every<'_> {
        fn of(&mut self, claim: Claim) -> Option<&mut Host> {
            self.0.iter_mut().flatten().map(|s| &mut *s.usb).find(|u| u.drives(claim))
        }
    }

    #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc", feature = "usb-ring3"))]
    impl Controllers for Every<'_> {
        fn with(&mut self, claim: Claim, f: &mut dyn FnMut(&mut dyn UsbDevice)) -> bool {
            self.of(claim).is_some_and(|u| u.with(claim, f))
        }
        fn start_over(&mut self, claim: Claim) -> bool {
            self.of(claim).is_some_and(|u| u.start_over(claim))
        }
        fn facts(&self, claim: Claim, conflicting: fn(u8) -> bool) -> Option<DeviceFacts> {
            let host = self.0.iter().flatten().find(|s| s.usb.drives(claim))?;
            Controllers::facts(&*host.usb, claim, conflicting)
        }
        fn mem(&self, claim: Claim) -> Option<&dyn Memory> {
            self.0.iter().flatten().find_map(|s| Controllers::mem(&*s.usb, claim))
        }
    }

    /// Leaked. The block layer holds it as `&'static dyn HwQueue`.
    #[cfg(feature = "usb-storage")]
    type Disk = UsbDisk<'static, KMem, KClock>;
    #[cfg(feature = "usb-storage")]
    const DISKS_MAX: usize = azos_limits::USB_MSC_MAX as usize;
    #[cfg(feature = "usb-storage")]
    static DISKS: azos_sync::SpinLock<[Option<&'static Disk>; DISKS_MAX]> = azos_sync::SpinLock::new([None; DISKS_MAX]);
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
    /// The `usb` task, for [`usb_kick`]. 0: not started.
    static USB_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    /// Held across a service call, which sleeps in enumeration. A sleeping mutex, not a spinlock.
    static STATE: Mutex<Running> = Mutex::new([const { None }; HC_MAX]);
    /// Refusals of one controller the console tells one by one.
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

    /// Which controller a window holds. An xHCI carries the window's length in bytes, because its capability offsets are checked against it, and its interrupt. Without one it is polled.
    #[derive(Clone, Copy)]
    enum Kind {
        #[cfg(feature = "usb-xhci")]
        Xhci(usize, Option<azos_usb::xhci::vector::Message>),
        #[cfg(feature = "usb-dwc2")]
        Dwc2,
    }

    /// Highest bus address DMA reaches: the CPU limit (`dma-ranges`) plus the bus offset. The same number on an identity bus.
    fn bus_reach(dev: &azos_drv_bus::hwbus::Device) -> u64 {
        dev.dma_mask.checked_add(dev.dma_offset).unwrap_or(u64::MAX)
    }

    /// Start the controller whose registers are at `base` and publish the host.
    fn bring_up(base: usize, domain: &'static dyn DmaDomain, dma_mask: u64, what: impl core::fmt::Display, at: At, kind: Kind) -> Result<(), ()> {
        let Some((index, generation)) = SEATS.lock_irqsave().take() else {
            azos_records::kwarn!("[USB] {}: {} controllers are driven already (USB_HC_MAX); this one is left alone", what, HC_MAX);
            return Err(());
        };
        let started = start_at((index, generation), base, domain, dma_mask, (&what, at), kind);
        if started.is_err() {
            SEATS.lock_irqsave().leave(index);
        }
        started
    }

    fn start_at((index, generation): (u8, u8), base: usize, domain: &'static dyn DmaDomain, dma_mask: u64, (what, at): (&dyn core::fmt::Display, At), kind: Kind) -> Result<(), ()> {
        let k = index as usize;
        let (Some(producer), Some(events)) = (EVENTS[k].producer(), EVENTS[k].consumer()) else { return Err(()) };
        let Some(rings) = RINGS.as_chunks::<MAX_PIPES>().0.get(k) else { return Err(()) };
        // Built in the box (`Usb::init_controller`). The core is tens of KB, and `tools/lint/stack_frames.py` holds a non-boot function to 8 KiB.
        let mut slot = alloc::boxed::Box::<Host>::new_uninit();
        let reach: &'static Reach = alloc::boxed::Box::leak(alloc::boxed::Box::new(Reach {
            domain,
            kept: Quarantine::new(),
        }));
        let (regs, mem) = (kregs(base), KMem(Some(reach)));
        // Before the controller starts: its first command already interrupts.
        #[cfg(feature = "usb-xhci")]
        if let Kind::Xhci(_, Some(m)) = kind {
            irq::arm(k, m);
        }
        let started = match kind {
            #[cfg(feature = "usb-xhci")]
            Kind::Xhci(window, message) => Usb::init_controller(&mut slot, regs, window, mem, KClock, dma_mask, message.is_some(), rings, producer),
            #[cfg(feature = "usb-dwc2")]
            Kind::Dwc2 => Usb::init_dwc2(&mut slot, regs, mem, KClock, dma_mask, rings, producer),
        };
        let usb = match started {
            Ok(u) => u,
            Err(e) => {
                #[cfg(feature = "usb-xhci")]
                irq::disarm(k);
                azos_records::kwarn!("[USB] {}: the controller did not start: {:?}", what, e);
                return Err(());
            }
        };
        usb.place(index, generation);
        let hc = usb.controller();
        if let Some(x) = hc.as_xhci() {
            #[cfg(feature = "usb-xhci")]
            if x.irq_mode() {
                irq::started(k, base + x.iman_at());
            }
            kprintln!(
                "[USB] xHCI {}: {} ports, {} slots, {} DMA, {}-byte contexts; {} every {} ms",
                what, x.ports(), x.max_slots(), if x.caps().ac64 { "64-bit" } else { "32-bit" },
                x.caps().ctx_size(), if x.irq_mode() { "interrupts, looked at" } else { "polled" }, azos_limits::USB_POLL_MS);
        }
        #[cfg(feature = "usb-xhci-dbc")]
        if let Kind::Xhci(window, _) = kind {
            super::listen();
            super::dbc::offer(kregs(base), window, KMem(Some(reach)), dma_mask, what);
        }
        #[cfg(feature = "usb-dwc2")]
        if let Some(d) = hc.as_dwc2() {
            kprintln!("[USB] DWC2 {}: 1 port, {} host channels, 32-bit DMA; polled every {} ms",
                what, d.channels(), azos_limits::USB_POLL_MS);
        }
        if !at.as_bytes().is_empty() {
            kprintln!("[USB] {}: controller {} for a [usb.*] row is hc = \"{}\"", what, index, core::str::from_utf8(at.as_bytes()).unwrap_or("?"));
        }
        // Class-driver buffers stay under the controller's reach, which can be less than the bus (xHCI without AC64, a DWC2).
        REACHES.lock_irqsave()[k] = Some((reach, hc.dma_mask()));
        // SAFETY: the controller started: every field is written.
        let usb = unsafe { slot.assume_init() };
        #[cfg(feature = "usb-smsc95xx")]
        {
            PLACES.lock_irqsave()[k] = Some(at);
        }
        #[cfg(feature = "usb-xhci")]
        let watch = azos_usb::xhci::vector::Watch::new(usb.controller().as_xhci().is_some_and(|x| x.irq_mode()));
        STATE.lock()[k] = Some(State {
            usb,
            events,
            refused_seen: 0,
            #[cfg(feature = "usb-xhci")]
            watch,
            at,
        });
        Ok(())
    }

    /// The signed topology's `[usb.*]` rows, as controller `index` reads them. No verified topology means no rows, and the build default applies.
    fn admission(index: usize, at: &At) -> azos_usb::admit::Admission {
        use azos_usb::admit::On;
        let mut a = azos_usb::admit::Admission::build();
        for r in azos_topology::get().map_or(&[][..], |t| t.usb_rules()) {
            a.push(azos_usb::admit::Row {
                port: r.port,
                vid: r.vid,
                pid: r.pid,
                class: r.class,
                allow: r.authorize == azos_topology::UsbAuthorize::Allow,
                on: match r.hc.as_bytes() {
                    [] => On::Any,
                    hc if hc == at.as_bytes() => On::This,
                    _ => On::Other,
                },
                bulk_only: r.bulk_only,
            });
        }
        if index == 0 { a } else { a.beyond_first() }
    }

    /// Attach the xHCI function `f`. `dma_mask` is how high the host bridge lets it DMA. `route` delivers its interrupt.
    #[cfg(all(feature = "pci", feature = "usb-xhci"))]
    pub(crate) fn attach_pci<C: azos_pci::ConfigSpace, R: azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute>(
        cfg: &mut C,
        f: &azos_pci::FunctionInfo,
        window: &mut azos_pci::BarWindow,
        dma_mask: u64,
        route: &mut R,
    ) -> Result<(), ()> {
        use azos_drv_virtio::virtio::pci::msix_selftest::{map_bars, settle, Lease};
        let bars = map_bars(cfg, f, window).map_err(|e| {
            azos_records::kwarn!("[USB] xHCI {}: BARs not mapped: {:?}", f.bdf, e);
        })?;
        if bars[0] == 0 {
            azos_records::kwarn!("[USB] xHCI {}: BAR 0 is not a memory window", f.bdf);
            return Err(());
        }
        let rid = (f.bdf.bus as u32) << 8 | (f.bdf.device as u32) << 3 | f.bdf.function as u32;
        let domain = azos_dma::registry::domain_for(Some(rid));
        let window = usize::try_from(f.bar_len(0)).unwrap_or(usize::MAX);
        let at = azos_pci::path_to(cfg, f.bdf).map_or(At::new(format_args!("")), |p| At::new(format_args!("pci:{p}")));
        let mut lease = Lease::new(route, R::release_quiesced);
        let message = irq::message(cfg, f, &bars, domain, &mut *lease);
        let token = message.as_ref().map(|m| m.token);
        if let Some(token) = token {
            // Before the controller starts: its first event may already raise it.
            crate::boot::line_handlers::bind_vector(token, irq::msi);
            lease.running();
        }
        let up = bring_up(bars[0], domain, dma_mask, f.bdf, at, Kind::Xhci(window, message));
        if let (Err(()), Some(token)) = (up, token) {
            crate::boot::line_handlers::unbind(crate::boot::line_handlers::vector_hwirq(token));
        }
        settle(&mut lease, cfg, f, up.is_ok());
        up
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
        bring_up(dev.base as usize, domain, bus_reach(dev), dev.name.as_str(), At::new(format_args!("mmio:{:#x}", dev.base)), Kind::Xhci(dev.size as usize, None)).map_err(|_| ProbeError::Failed)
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
        bring_up(dev.base as usize, domain, bus_reach(dev), dev.name.as_str(), At::new(format_args!("mmio:{:#x}", dev.base)), Kind::Dwc2).map_err(|_| ProbeError::Failed)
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

    /// Registry id of the first disk. The others follow.
    #[cfg(feature = "usb-storage")]
    const MSC_ID: u8 = 16;

    /// Start the `usb` task once the scheduler exists. A no-op without a controller.
    pub(crate) fn start_usb_task() {
        // The signed topology is installed after the controller starts and before this task. Enumeration happens only here.
        for (k, st) in STATE.lock().iter_mut().enumerate() {
            if let Some(st) = st {
                st.usb.set_admission(admission(k, &st.at));
                st.usb.set_approval(azos_limits::USB_APPROVE);
            }
        }
        if STATE.lock().iter().all(|s| s.is_none()) {
            return;
        }
        #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
        {
            use azos_usb::confirm::boot_limit;
            let limit = STATE.lock().iter().enumerate().find_map(|(k, st)| {
                let rows = admission(k, &st.as_ref()?.at);
                boot_limit(azos_limits::USB_HID_CONFIRM, azos_limits::USB_HID_TRUST_NAMED, azos_limits::USB_HID_BOOT_MS, cfg!(feature = "usb-cdc-console"), &rows)
            });
            if let Some(limit) = limit {
                kprintln!("[USB] {}", limit);
            }
        }
        #[cfg(feature = "usb-xhci-dbc")]
        super::dbc::start();
        #[cfg(feature = "usb-hid-ring3")]
        {
            let reaches = *REACHES.lock_irqsave();
            for (k, r) in reaches.iter().enumerate() {
                if let Some((reach, mask)) = r {
                    crate::boot::usb_hid::arm(k, reach.domain, *mask);
                }
            }
            crate::boot::usb_hid::close_if_unarmed();
        }
        #[cfg(feature = "usb-storage")]
        {
            azos_usb_msc::enable_sleep(usb_kick);
            for i in 0..DISKS_MAX {
                let msc = Msc::new(KMem(None), KClock, &RINGS[..]);
                // Built in the box. The request queue is too big for a frame (`tools/lint/stack_frames.py`).
                let mut slot = alloc::boxed::Box::<Disk>::new_uninit();
                Disk::init(&mut slot, msc);
                // SAFETY: `init` wrote every field.
                let disk: &'static Disk = alloc::boxed::Box::leak(unsafe { slot.assume_init() });
                DISKS.lock_irqsave()[i] = Some(disk);
            }
            stick::start();
        }
        #[cfg(feature = "usb-cdc")]
        {
            let cdc = CdcNet::new(KMem(None), KClock, &RINGS[..]);
            let nic: &'static Nic = alloc::boxed::Box::leak(alloc::boxed::Box::new(UsbNic::new(cdc, usb_kick)));
            *NIC.lock_irqsave() = Some(nic);
            let acm = CdcAcm::new(KMem(None), KClock, &RINGS[..]);
            let serial: &'static Serial = alloc::boxed::Box::leak(alloc::boxed::Box::new(UsbSerial::new(acm, usb_kick)));
            *SERIAL.lock_irqsave() = Some(serial);
            // It does nothing until a serial function is the console.
            #[cfg(feature = "usb-cdc-console")]
            super::listen();
        }
        #[cfg(feature = "usb-smsc95xx")]
        {
            let f = Smsc95xx::new(KMem(None), KClock, &RINGS[..], nic_address);
            if azos_limits::NET_MAC_DEVICE {
                // Read here: it is on the boot disk, which the `usb` task must not wait for.
                *NIC_KEY.lock_irqsave() = azos_syscall::link_key::seed_key(azos_syscall::link_key::Use::NicMac);
            }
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
            let cam = Uvc::new(KMem(None), KClock, &RINGS[..], &POOL, want, camera_stamp);
            *CAMERA.lock() = Some(cam);
        }
        azos_sched::task_create("usb", usb_task, 0, azos_sched::DEFAULT_PRIORITY);
    }

    /// A controller started at its probe. Every probe runs before the scheduler.
    #[cfg(feature = "usb-hid-ring3")]
    pub(crate) fn controllers_up() -> bool {
        STATE.lock().iter().any(|s| s.is_some())
    }

    /// There is a `usb` task to wake.
    #[cfg(all(feature = "usb-xhci", feature = "pci"))]
    pub(crate) fn usb_started() -> bool {
        USB_TID.load(core::sync::atomic::Ordering::Acquire) != 0
    }

    /// Wake the `usb` task. A queued transfer moves to the controller on its next turn.
    pub(crate) fn usb_kick() {
        let tid = USB_TID.load(core::sync::atomic::Ordering::Acquire);
        if tid != 0 {
            crate::boot::blk_wake(tid);
        }
    }

    fn usb_task(_arg: usize) {
        USB_TID.store(azos_sync::waitqueue::caller_tid(), core::sync::atomic::Ordering::Release);
        #[cfg(feature = "usb-storage")]
        azos_usb_msc::serve_here();
        let mut ran_out = false;
        loop {
            let mut rest = service_once(ran_out);
            // What the drivers queued goes to the controller now, and not after a sleep. A few turns at most: other tasks of this priority run too.
            for _ in 1..TURNS_MAX {
                if !rest.wants_more() {
                    break;
                }
                rest = service_once(false);
            }
            ran_out = nap(&rest);
        }
    }

    /// Turns without a sleep between them.
    const TURNS_MAX: u32 = 8;

    /// Sleep until the next turn, or until an interrupt or a class driver kicks the task. `true`: nobody did.
    fn nap(rest: &Rest) -> bool {
        let ms = nap_ms(rest);
        let until = azos_time::now().saturating_add(KClock::ms_to_ticks(ms));
        if !crate::boot::blk_block_until(until) {
            KClock::sleep_ms(ms);
        }
        azos_time::now() >= until
    }

    /// `USB_WATCHDOG_MS` while nothing is under way and every controller interrupts, otherwise `USB_POLL_MS`, less while a device is being enumerated ([`Usb::next_deadline_us`]), or 1 ms while a camera streams. An isochronous camera needs a transfer per service interval, and the queued descriptors last `USB_PIPE_DEPTH` intervals.
    fn nap_ms(rest: &Rest) -> u64 {
        #[cfg(feature = "usb-uvc")]
        if CAMERA_BUSY.load(core::sync::atomic::Ordering::Relaxed) {
            return 1;
        }
        rest.nap_ms(KClock.now_us(), azos_limits::USB_POLL_MS as u64, azos_limits::USB_WATCHDOG_MS as u64)
    }

    /// Eject the mounted volume, and SYNCHRONIZE CACHE every other disk in use. All of it takes `USB_MSC_POWEROFF_MS` at most: a disk that does not answer is named and left. Runs on the task that asked, never on the `usb` task.
    #[cfg(feature = "usb-storage")]
    pub(crate) fn storage_shutdown() {
        let disks = *DISKS.lock_irqsave();
        for disk in disks.iter().flatten() {
            azos_drv_api::block::HwQueue::last_call(*disk);
        }
        #[cfg(feature = "usb-storage-volume")]
        let holder = stick::mounted_disk();
        #[cfg(not(feature = "usb-storage-volume"))]
        let holder: Option<usize> = None;
        // A data disk's flush was the request layer's. Side by side: a disk that says nothing takes no time from the others.
        let mut flushes = [None; DISKS_MAX];
        for (i, disk) in disks.iter().enumerate() {
            flushes[i] = disk.filter(|_| holder != Some(i) && !stick::is_data(i)).and_then(|d| d.start_flush(azos_devif::block::OWNER_KERNEL));
        }
        #[cfg(feature = "usb-storage-volume")]
        stick::eject();
        for (i, disk) in disks.iter().enumerate() {
            let Some(disk) = disk else { continue };
            let done = flushes[i].map(|t| t.and_then(|t| disk.flushed(t)));
            if let Some(id) = disk.unanswered() {
                azos_records::kwarn!(
                    "[ORDERLY] usb disk {} ({:04x}:{:04x} {} {}) did not answer in {} ms: its last writes may be lost",
                    i, id.vid_pid >> 16, id.vid_pid & 0xffff, azos_usb_msc::text(&id.inquiry.vendor), azos_usb_msc::text(&id.inquiry.product),
                    azos_limits::USB_MSC_POWEROFF_MS
                );
                continue;
            }
            match done {
                Some(Ok(())) => crate::kprintln!("[ORDERLY] usb disk {}: synchronize cache ok", i),
                Some(Err(e)) => azos_records::kwarn!("[ORDERLY] usb disk {}: synchronize cache FAILED ({:?})", i, e),
                None => {}
            }
        }
    }

    /// What a disk is used for. One request queue has it, because two would take each other's answers: the block layer's, when it is a data disk, and its own otherwise.
    /// FAT32 at [`azos_topology::USB_VOLUME_PATH`] is the first disk's that has one ([`usbvol::Holder`]), until that disk goes. A disk whose table names its partitions, or with nothing on it, is a data disk of the block layer too, and the volume is then a partition of it that no signed row uses.
    /// Its own task: this waits for the disk and takes locks a reader may hold while the `usb` task serves that I/O, so the `usb` task only notes the event.
    #[cfg(feature = "usb-storage")]
    pub(crate) mod stick {
        #[cfg(feature = "usb-storage-volume")]
        use core::sync::atomic::AtomicUsize;
        use core::sync::atomic::{AtomicU32, Ordering};

        use azos_drv_api::block::DeviceWait;
        #[cfg(feature = "usb-storage-volume")]
        use azos_drv_api::block::{BlockDev as _, FlushError, SECTOR};
        use azos_drv_block::queue::Bound;
        #[cfg(feature = "usb-storage-volume")]
        use azos_drv_block::queue::{Failure, HwQueue, Outcome};
        #[cfg(feature = "usb-storage-volume")]
        use azos_drv_block::blkdev;
        use azos_drv_block::data_disks;
        #[cfg(feature = "usb-storage-volume")]
        use azos_fs::usbvol;
        #[cfg(feature = "usb-storage-volume")]
        use azos_usb::class::msc::take_notes;
        use azos_usb::class::msc::Holder;

        use super::{Disk, DISKS, DISKS_MAX};

        /// The disk became ready.
        pub(crate) const READY: u32 = 1;
        /// The disk went away.
        pub(crate) const GONE: u32 = 1 << 16;
        const _: () = assert!(DISKS_MAX <= 16);
        /// [`READY`] and [`GONE`], shifted by the disk's index.
        static PENDING: AtomicU32 = AtomicU32::new(0);
        /// The disks the block layer has, one bit each.
        static DATA: AtomicU32 = AtomicU32::new(0);
        /// [`Holder::disk`], or `usize::MAX`.
        #[cfg(feature = "usb-storage-volume")]
        static HOLDER: AtomicUsize = AtomicUsize::new(usize::MAX);
        static WAITER: DeviceWait = DeviceWait::new();

        /// Kernel requests (`OWNER_KERNEL`) through the disk's queue.
        #[cfg(feature = "usb-storage-volume")]
        struct Volume {
            disk: &'static Disk,
            /// The data disk it is, if the block layer has it.
            data: azos_sync::SpinLock<Option<blkdev::Medium>>,
        }

        #[cfg(feature = "usb-storage-volume")]
        impl Volume {
            fn data(&self) -> Option<blkdev::Medium> {
                *self.data.lock()
            }
        }

        /// Disk `i` as its volume sees it. Made once: a descriptor may outlive a mount.
        #[cfg(feature = "usb-storage-volume")]
        fn volume(i: usize, disk: &'static Disk) -> &'static Volume {
            static VOLUMES: azos_sync::SpinLock<[Option<&'static Volume>; DISKS_MAX]> = azos_sync::SpinLock::new([None; DISKS_MAX]);
            if let Some(v) = VOLUMES.lock()[i] {
                return v;
            }
            let v: &'static Volume = alloc::boxed::Box::leak(alloc::boxed::Box::new(Volume { disk, data: azos_sync::SpinLock::new(None) }));
            VOLUMES.lock()[i] = Some(v);
            v
        }

        #[cfg(feature = "usb-storage-volume")]
        impl usbvol::Disk for Volume {
            fn sectors(&self) -> u64 {
                HwQueue::caps(self.disk).sectors
            }
            fn block_shift(&self) -> u8 {
                HwQueue::caps(self.disk).block_shift
            }
            fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
                if let Some(mut m) = self.data() {
                    let bytes = buf.get_mut(..count as usize * SECTOR).ok_or(())?;
                    return m.read(sector, bytes).map_err(|_| ());
                }
                self.disk.read(azos_devif::block::OWNER_KERNEL, sector, count, buf).map_err(|_| ())
            }
            fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()> {
                let flags = if preflush { azos_devif::block::FLAG_PREFLUSH } else { 0 };
                if let Some(mut m) = self.data() {
                    let bytes = buf.get(..count as usize * SECTOR).ok_or(())?;
                    return m.write_flagged(sector, bytes, flags).map_err(|_| ());
                }
                self.disk.write(azos_devif::block::OWNER_KERNEL, sector, count, flags, buf).map_err(|_| ())
            }
            fn is_taken(&self, guid: &[u8; 16]) -> bool {
                azos_topology::get().is_some_and(|t| t.uses_partition(guid))
            }
            fn flush(&self) -> Result<(), FlushError> {
                if let Some(mut m) = self.data() {
                    return m.flush().map_err(FlushError::from);
                }
                match self.disk.flush(azos_devif::block::OWNER_KERNEL) {
                    Ok(()) => Ok(()),
                    Err(Failure::Ended(Outcome::Unsupported)) => Err(FlushError::Unsupported),
                    Err(_) => Err(FlushError::Io),
                }
            }
        }

        /// The block layer has disk `i`.
        pub(crate) fn is_data(i: usize) -> bool {
            DATA.load(Ordering::Acquire) & 1 << i != 0
        }

        /// Start the `usb-vol` task: once, with the disks.
        pub(crate) fn start() {
            azos_sched::task_create("usb-vol", task, 0, azos_sched::DEFAULT_PRIORITY);
        }

        /// The disk [`eject`] writes back and flushes.
        #[cfg(feature = "usb-storage-volume")]
        pub(crate) fn mounted_disk() -> Option<usize> {
            Some(HOLDER.load(Ordering::Acquire)).filter(|_| usbvol::mounted())
        }

        /// Eject the mounted volume.
        #[cfg(feature = "usb-storage-volume")]
        pub(crate) fn eject() {
            match usbvol::eject() {
                Some(Ok(usbvol::Ejected::Clean)) => crate::kprintln!("[ORDERLY] usb volume: written back, marked clean, synchronize cache ok"),
                Some(Ok(usbvol::Ejected::Dirty)) => crate::kprintln!("[ORDERLY] usb volume: written back, left dirty (lost clusters), synchronize cache ok"),
                Some(Ok(usbvol::Ejected::Unchecked)) => crate::kprintln!("[ORDERLY] usb volume: its check was cut short, left as it was, synchronize cache ok"),
                Some(Err(())) => azos_records::kwarn!("[ORDERLY] usb volume: eject FAILED (the stick may be left dirty)"),
                None => {}
            }
        }

        /// The `usb` task saw `what` ([`READY`], [`GONE`]) happen to disk `i`.
        pub(crate) fn note(i: usize, what: u32) {
            // The event first, then who is listed (`DeviceWait`).
            PENDING.fetch_or(what << i, Ordering::SeqCst);
            let tid = WAITER.sleeper();
            if tid != 0 {
                crate::boot::blk_wake(tid);
            }
        }

        type Disks = [Option<&'static Disk>; DISKS_MAX];

        fn task(_arg: usize) {
            let disks: Disks = *DISKS.lock_irqsave();
            let holder = core::cell::RefCell::new(Holder::new());
            let tid = azos_sync::waitqueue::caller_tid();
            loop {
                let what = PENDING.swap(0, Ordering::SeqCst);
                look(&disks, &mut holder.borrow_mut(), what);
                #[cfg(feature = "usb-storage-volume")]
                usbvol::check(&|| serve_beside(&disks, &holder));
                if what == 0 {
                    // Until the `usb` task notes something. The re-check after listing keeps a note made just before from being slept through.
                    let until = azos_time::now()
                        .saturating_add(azos_syscall::sleep::ms_to_ticks(60_000));
                    WAITER.park(tid, || PENDING.load(Ordering::SeqCst) != 0, || crate::boot::blk_block_until(until));
                }
            }
        }

        /// Between two requests of the volume's check: what happened to the other disks. `false`: the volume's own went, and all of it waits
        /// for [`task`], so nothing is retired or mounted under the check.
        #[cfg(feature = "usb-storage-volume")]
        fn serve_beside(disks: &Disks, holder: &core::cell::RefCell<Holder>) -> bool {
            if canary!("usb-check-holds") && !HELD.swap(true, Ordering::AcqRel) {
                return hold(disks, holder);
            }
            serve_notes(disks, holder).is_some()
        }

        /// The notes served, or `None` when the volume's own disk went. Canary `usb-check-deaf`: they wait for the end of the check.
        #[cfg(feature = "usb-storage-volume")]
        fn serve_notes(disks: &Disks, holder: &core::cell::RefCell<Holder>) -> Option<u32> {
            if canary!("usb-check-deaf") {
                return Some(0);
            }
            let mut holder = holder.borrow_mut();
            let what = take_notes(&PENDING, |what| holder.is_gone(what >> 16))?;
            if what != 0 {
                look(disks, &mut holder, what);
            }
            Some(what)
        }

        /// The first pause of the check under gate aid `usb-check-holds`.
        #[cfg(feature = "usb-storage-volume")]
        static HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        #[cfg(feature = "usb-storage-volume")]
        const HOLD_MS: u32 = 120_000;

        /// Gate aid `usb-check-holds`: the check waits, up to [`HOLD_MS`], at its first pause for another disk to come and be served under it.
        #[cfg(feature = "usb-storage-volume")]
        fn hold(disks: &Disks, holder: &core::cell::RefCell<Holder>) -> bool {
            crate::kprintln!("[USB] the volume's check waits for another disk");
            for _ in 0..HOLD_MS / 50 {
                let own = holder.borrow().disk().map_or(0, |i| 1 << i);
                match serve_notes(disks, holder) {
                    None => return false,
                    Some(what) if what & 0xffff & !own != 0 => {
                        crate::kprintln!("[USB] another disk was served during the volume's check");
                        return true;
                    }
                    Some(_) => azos_syscall::sleep::sleep_ms(50),
                }
            }
            azos_records::kwarn!("[USB] the volume's check waited {} s and no other disk was served", HOLD_MS / 1000);
            true
        }

        /// Serves `what` the `usb` task noted.
        fn look(disks: &Disks, holder: &mut Holder, what: u32) {
            // An unplug and a plug in the same look: the old stick goes first.
            let (gone, ready) = (what >> 16, what & 0xffff);
            for (i, disk) in disks.iter().enumerate().filter(|(i, _)| gone & 1 << i != 0 && is_data(*i)) {
                if let Some(disk) = disk {
                    data_disks::device_gone(Bound::Usb(*disk));
                }
                DATA.fetch_and(!(1 << i), Ordering::AcqRel);
            }
            holder.turn(gone, 0, retire, |_| false);
            let (mut usable, mut unnamed) = (0, [None; DISKS_MAX]);
            for (i, disk) in disks.iter().enumerate().filter(|(i, _)| ready & 1 << i != 0) {
                // Only now: what is left of the old stick, and its volume's sectors, would reach the new one.
                let Some(disk) = disk.filter(|d| settled(i, d) && d.accept()) else { continue };
                usable |= 1 << i;
                match data_disks::add_waiting(Bound::Usb(disk), LOOKS, look_later) {
                    Ok(()) => { DATA.fetch_or(1 << i, Ordering::AcqRel); }
                    Err(why) => unnamed[i] = Some(why),
                }
            }
            holder.turn(0, usable, || (), |i| disks.get(i).copied().flatten().is_some_and(|d| mount(i, d)));
            #[cfg(feature = "usb-storage-volume")]
            HOLDER.store(holder.disk().unwrap_or(usize::MAX), Ordering::Release);
            for (i, why) in unnamed.iter().enumerate().filter(|(i, _)| holder.disk() != Some(*i)) {
                if let Some(why) = why {
                    crate::kprintln!("[USB] disk {} is not used: {} is in use or not on it, and {}", i, at(), why);
                }
            }
        }

        /// Looks at what the stick that was there before still holds, 10 ms apart, before the new one is left alone.
        const LOOKS: u32 = 200;

        fn look_later() {
            azos_syscall::sleep::sleep_ms(10);
        }

        /// The commands of the stick that was there before have their answers. Another queue over the disk would take them.
        fn settled(i: usize, disk: &Disk) -> bool {
            for _ in 0..LOOKS {
                if disk.is_quiet() {
                    return true;
                }
                look_later();
            }
            azos_records::kwarn!("[USB] disk {} is not used: a command of the last one there was never collected", i);
            false
        }

        fn at() -> &'static str {
            core::str::from_utf8(azos_topology::USB_VOLUME_PATH).unwrap_or("?")
        }

        #[cfg(feature = "usb-storage-volume")]
        fn retire() {
            // Not mounted any more when the shutdown ejected it.
            if usbvol::mounted() {
                usbvol::unplugged();
                crate::kprintln!("[USB] volume at {} retired: the stick is gone", at());
                forget_trust();
            }
        }

        /// The medium is gone or changed. A digest or image from it does not stand for a later volume at the same path.
        #[cfg(feature = "usb-storage-volume")]
        fn forget_trust() {
            let gone = azos_syscall::image_cache::forget_fs(azos_syscall::file_ops::STAMP_FS_REMOVABLE);
            use azos_decision::numbers::{record_purge, PurgeWhy, Purged};
            record_purge(0, Purged::RemovableImages, gone as u64, PurgeWhy::MediumChanged);
        }

        #[cfg(feature = "usb-storage-volume")]
        fn mount(i: usize, disk: &'static Disk) -> bool {
            let vol = volume(i, disk);
            let data = match data_disks::disk_of(Bound::Usb(disk)).map(blkdev::Medium::of) {
                // A data disk nobody may have now: an installer is erasing it.
                Some(None) => {
                    crate::kprintln!("[USB] volume not mounted at {}: the disk is being erased", at());
                    return false;
                }
                medium => medium.flatten(),
            };
            *vol.data.lock() = data;
            let at_s = at();
            let mounted = usbvol::mount(vol, azos_topology::USB_VOLUME_PATH);
            match mounted {
                Ok(m) if m.partitions == 0 => {
                    crate::kprintln!("[USB] volume mounted at {}: FAT32 on the whole medium", at_s)
                }
                Ok(m) => crate::kprintln!(
                    "[USB] volume mounted at {}: FAT32 at LBA {} ({} partition(s))", at_s, m.base, m.partitions
                ),
                Err(why) => crate::kprintln!("[USB] volume not mounted at {}: {:?}", at_s, why),
            }
            mounted.is_ok()
        }

        #[cfg(not(feature = "usb-storage-volume"))]
        fn retire() {}

        /// Nothing mounts a stick in this build. The read shows that the disk works.
        #[cfg(not(feature = "usb-storage-volume"))]
        fn mount(i: usize, disk: &'static Disk) -> bool {
            if is_data(i) {
                return false;
            }
            let mut sector = [0u8; 512];
            match disk.read(azos_devif::block::OWNER_KERNEL, 0, 1, &mut sector) {
                Ok(()) => crate::kprintln!(
                    "[USB] mass storage sector 0 read: {}",
                    if sector[510] == 0x55 && sector[511] == 0xaa { "boot signature present" } else { "no boot signature" }
                ),
                Err(e) => crate::kprintln!("[USB] mass storage sector 0 read failed: {:?}", e),
            }
            false
        }
    }

    /// What one turn did to the network and serial functions, applied after the host lock is dropped.
    #[derive(Default)]
    struct Turn {
        rest: Rest,
        #[cfg(feature = "usb-cdc")]
        nic: Option<NicEvent>,
        #[cfg(feature = "usb-cdc")]
        serial: Option<SerialEvent>,
        #[cfg(feature = "usb-smsc95xx")]
        smsc: Option<NicEvent>,
    }

    /// A monotonic clock, in milliseconds.
    #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
    pub(crate) fn now_ms() -> u64 {
        azos_time::now().saturating_mul(1000) / azos_time::TIMER_FREQ
    }

    fn service_once(ran_out: bool) -> Rest {
        let turn = service_core(ran_out);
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
        #[cfg(feature = "usb-cdc-console")]
        super::console::hear();
        #[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
        let nobody_asked = super::gate::turn(now_ms());
        #[cfg(not(any(feature = "usb-hid", feature = "usb-cdc-console")))]
        let nobody_asked = true;
        let mut rest = turn.rest;
        rest.and(nobody_asked);
        rest
    }

    /// Offer the serial function to the `Uart` table when it comes up, and withdraw it when it goes. `USB_CDC_CONSOLE` then puts the console on it.
    #[cfg(feature = "usb-cdc")]
    fn serial_turn(turn: SerialEvent) {
        use azos_syscall::devices::{plug_line, unplug_line};
        let Some(line) = *SERIAL.lock_irqsave() else { return };
        match turn {
            SerialEvent::Up(who) => {
                let Some(port) = plug_line(line) else {
                    azos_records::kwarn!("[USB-CDC] a serial function is up, but the Uart table has no port for it");
                    return;
                };
                SERIAL_PORT.store(port, core::sync::atomic::Ordering::Release);
                kprintln!("[USB-CDC] serial function up: uart.{}", port);
                #[cfg(feature = "use-robot")]
                if crate::tasks::gnss::line_up(line, port) {
                    return;
                }
                #[cfg(feature = "usb-cdc-console")]
                bind_console(line, port, &who);
                let _ = who;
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
    fn bind_console(line: &'static Serial, port: u32, who: &azos_usb::confirm::Subject) {
        use azos_syscall::devices::{attach_client, SerialLine};
        // A CDC gadget ignores the line coding. An ACM USB-UART uses it. No line coding answers `UNSUPPORTED` and is used as it is.
        let _ = line.configure(azos_limits::USB_CDC_CONSOLE_BAUD as u32, 8, azos_devif::uart::PARITY_NONE, 1);
        super::console::bind(who);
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
                    // A ring-3 program that held its queue does not hold the next NIC's.
                    if let Some(ifindex) = azos_drv_net::net_queue::unregister_usb().and_then(azos_net::net_nic_removed) {
                        azos_syscall::nicq::nic_gone(ifindex);
                    }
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
    /// Else the one of this board and port, or one drawn now ([`azos_crypto::nic_mac`]): these chips have no EEPROM. `None`: neither a seed nor entropy.
    #[cfg(feature = "usb-smsc95xx")]
    fn nic_address(controller: u8, port_path: u64) -> Option<[u8; 6]> {
        let from_tree = dt_blob(|fdt| {
            let n = ["usb424,ec00", "usb424,ec01", "usb424,9500", "usb424,9e00"].iter().find_map(|c| fdt.find_compatible(c))?;
            let v = fdt.prop(n, "local-mac-address").or_else(|| fdt.prop(n, "mac-address"))?;
            v.get(..6)?.try_into().ok()
        })
        .flatten();
        azos_usb::class::net::address(from_tree, || {
            use azos_crypto::nic_mac::{station, usb_place, Source};
            let at = PLACES.lock_irqsave().get(controller as usize).copied().flatten();
            let place = at.and_then(|at| usb_place(at.as_bytes(), port_path as u8, (port_path >> 8) as u32));
            let key = *NIC_KEY.lock_irqsave();
            let (key, (place, n)) = match place {
                Some(p) => (key, p),
                // An address of no known place would be the same in two of them.
                None => (None, ([0; azos_crypto::nic_mac::USB_AT_MAX + 6], 0)),
            };
            let (source, mac) = station(key.as_ref(), &place[..n], |m| azos_crypto::rng::fill(m))?;
            if source == Source::Random && azos_limits::NET_MAC_DEVICE {
                azos_records::kwarn!("[USB-NET] no board seed: the adapter's address is another one at the next boot");
            }
            Some(mac)
        })
    }

    /// The board's key for [`nic_address`]. `None`: no seed, or `NET_MAC_DEVICE` is off.
    #[cfg(feature = "usb-smsc95xx")]
    static NIC_KEY: azos_sync::SpinLock<Option<[u8; azos_crypto::board_seed::SEED_LEN]>> = azos_sync::SpinLock::new(None);

    /// Where each controller is, by index: [`State::at`] for who cannot take the controllers' lock.
    #[cfg(feature = "usb-smsc95xx")]
    static PLACES: azos_sync::SpinLock<[Option<At>; HC_MAX]> = azos_sync::SpinLock::new([None; HC_MAX]);

    /// The camera's steps and stream, with its claim's session, after the core's turn.
    #[cfg(feature = "usb-uvc")]
    fn camera_turn(every: &mut Every<'_>) {
        use core::sync::atomic::Ordering::Relaxed;
        let mut g = CAMERA.lock();
        let Some(cam) = g.as_mut() else { return };
        let mut session = cam.claim().and_then(|c| every.of(c).map(|u| u.session(c)));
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

    /// An administrator's answer about a waiting device ([`azos_syscall::device_answer::Answer`]).
    fn answer(device: u64, by: u32, yes: bool) -> u32 {
        let claim = azos_usb::class::Claim(device);
        let r = match STATE.lock().iter_mut().flatten().find(|st| st.usb.drives(claim)) {
            Some(st) => st.usb.answer(claim, by, yes),
            None => Err(azos_devif::outcome::GONE),
        };
        usb_kick();
        r.err().unwrap_or(azos_devif::outcome::OK)
    }

    /// Before the hooks are sealed.
    pub(crate) fn install_answer() {
        if azos_limits::USB_APPROVE {
            azos_syscall::device_answer::install(answer);
        }
    }

    /// Whether the machine has a keyboard that is let in, and whether it can show a code to one that is not. After the HID driver's lock.
    #[cfg(feature = "usb-hid")]
    fn keyboard() -> (bool, bool) {
        let has = has_keyboard();
        (has, (!has || azos_caps::cap::degraded_active()) && super::gate::can_ask())
    }

    /// No driver takes a USB keyboard, so none is asked.
    #[cfg(not(feature = "usb-hid"))]
    fn keyboard() -> (bool, bool) {
        (true, false)
    }

    /// Why this machine has no place to show a code.
    #[cfg(feature = "usb-hid")]
    fn code_unshown() -> Option<&'static str> {
        crate::boot::trusted_screen::why_not()
    }

    #[cfg(not(feature = "usb-hid"))]
    fn code_unshown() -> Option<&'static str> {
        None
    }

    /// A keyboard refused for want of a code that only the serial line showed waits for an administrator.
    #[cfg(feature = "usb-hid")]
    fn note_unanswered(states: &mut [Option<State>]) {
        let Some(claim) = super::gate::GATE.lock().take_unanswered() else { return };
        if let Some(st) = states.iter_mut().flatten().find(|st| st.usb.drives(claim)) {
            st.usb.code_unanswered(claim);
        }
    }

    #[cfg(feature = "usb-hid")]
    fn has_keyboard() -> bool {
        #[cfg(feature = "ps2")]
        if azos_drv_input::ps2::has_keyboard() {
            return true;
        }
        #[cfg(feature = "virtio-input")]
        if azos_drv_virtio::virtio::input::has_keyboard() {
            return true;
        }
        super::gate::GATE.lock().has_keyboard()
    }

    /// Show the devices that wait for an answer, and say each once.
    fn tell_waiting(k: usize, st: &State) {
        for d in st.usb.devices() {
            let began = LISTER.lock_irqsave().tell(st.usb.claim_of(d), d);
            if began {
                let (note, why) = match (azos_caps::cap::degraded_active(), code_unshown()) {
                    (false, _) => ("", ""),
                    (true, None) => ("; the machine is contained, so no yes counts: only a keyboard is let in, by the code typed on it", ""),
                    (true, Some(why)) => ("; the machine is contained, so no yes counts, and no keyboard is let in for want of a code: ", why),
                };
                kprintln!("[USB] {:04x}:{:04x} on root port {}{} waits for an administrator, no [usb.*] row names it: {} (usb/hc{}/dev{}){}{}",
                    d.vid_pid() >> 16, d.vid_pid() & 0xffff, d.root_port, Beyond(k), azos_usb::listing::Functions::of(d), k, d.slot - 1, note, why);
            }
        }
    }

    fn tell_refusals(st: &mut State) {
        // A refusal is a decision record. The console says one was made.
        let refused = st.usb.stats().refused;
        let seen = core::mem::replace(&mut st.refused_seen, refused);
        if refused > seen && seen < REFUSED_LOGGED_MAX {
            match st.usb.last_refusal() {
                Some(r) => kprintln!(
                    "[USB] admission refused an interface: {:04x}:{:04x} class {:02x}:{:02x}:{:02x} on root port {}: {} (decision record usb-authorize{})",
                    r.vid_pid >> 16,
                    r.vid_pid & 0xffff,
                    r.triple >> 16,
                    (r.triple >> 8) & 0xff,
                    r.triple & 0xff,
                    r.root_port,
                    if r.reason == azos_usb::admit::Reason::Contained { "the machine is contained and takes only a keyboard until that ends" } else { "no [usb.*] row admits it" },
                    if r.receipt == 0 { ", not stored" } else { "" }
                ),
                None => kprintln!("[USB] admission refused an interface: no [usb.*] row admits it (decision record usb-authorize)"),
            }
        }
    }

    fn tell_undriven(k: usize, st: &mut State) {
        while let Some(u) = st.usb.take_undriven() {
            kprintln!("[USB] {:04x}:{:04x} class {:02x}:{:02x}:{:02x} on root port {}{}: no driver takes it",
                u.vid_pid >> 16, u.vid_pid & 0xffff, u.triple >> 16, (u.triple >> 8) & 0xff, u.triple & 0xff, u.root_port, Beyond(k));
        }
    }

    fn tell_events(k: usize, st: &mut State) {
        let on = Beyond(k);
        while let Some(ev) = st.events.pop() {
            match ev.kind {
                EventKind::Attached => kprintln!(
                    "[USB] slot {} on root port {}{}: {:04x}:{:04x} class {:02x}:{:02x}:{:02x} attached",
                    ev.slot, ev.root_port, on, ev.vid_pid >> 16, ev.vid_pid & 0xffff,
                    ev.class >> 16, (ev.class >> 8) & 0xff, ev.class & 0xff),
                EventKind::Detached => kprintln!(
                    "[USB] slot {}{} ({:04x}:{:04x}) removed", ev.slot, on, ev.vid_pid >> 16, ev.vid_pid & 0xffff),
            }
        }
    }

    /// ` of controller K`, and nothing for the first.
    struct Beyond(usize);

    impl core::fmt::Display for Beyond {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            if self.0 == 0 { Ok(()) } else { write!(f, " of controller {}", self.0) }
        }
    }

    /// Controller `index` runs.
    #[cfg(feature = "inspect")]
    pub(crate) fn controller_runs(index: u8) -> bool {
        REACHES.lock_irqsave().get(index as usize).is_some_and(|r| r.is_some())
    }

    /// `ran_out`: nobody woke the task for this turn.
    fn service_core(ran_out: bool) -> Turn {
        let mut g = STATE.lock();
        let mut lister = UsbClassDirect(SharedLister);
        #[cfg(feature = "usb-hid")]
        let mut hid = crate::boot::usb_hid::HID.lock();
        #[cfg(feature = "usb-storage")]
        let disks = *DISKS.lock_irqsave();
        #[cfg(feature = "usb-storage")]
        let mut storage = disks.map(|d| d.map(|d| UsbClassDirect(d.class())));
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
        for (i, s) in storage.iter_mut().flatten().enumerate() {
            // A stick is offered to each until one is free.
            let _ = reg.register(MSC_ID + i as u8, Disk::rule(), s);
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
        let contained = azos_caps::cap::degraded_active() && !canary!("usb-contained-unsaid");
        for (k, st) in g.iter_mut().enumerate() {
            let Some(st) = st else { continue };
            st.usb.set_contained(contained);
            #[cfg(not(feature = "usb-xhci"))]
            let _ = (k, ran_out);
            #[cfg(feature = "usb-xhci")]
            let seen = irq::turn(k);
            st.usb.service(&mut reg);
            #[cfg(feature = "usb-xhci")]
            irq::judge(k, &mut st.watch, &mut st.usb, seen, ran_out);
        }
        drop(reg);
        for st in g.iter_mut().flatten() {
            tell_refusals(st);
        }
        // What needs the core, after its turn.
        #[cfg(all(feature = "usb-hid", not(feature = "usb-hid-ring3")))]
        for st in g.iter_mut().flatten() {
            hid.poll(&mut st.usb);
        }
        #[cfg(feature = "usb-hid-ring3")]
        hid.poll(&mut Every(&mut g));
        #[cfg(any(feature = "usb-storage", feature = "usb-net", feature = "usb-uvc"))]
        let mut every = Every(&mut g);
        #[cfg(feature = "usb-uvc")]
        camera_turn(&mut every);
        #[cfg(feature = "usb-storage")]
        for (i, disk) in disks.iter().flatten().enumerate() {
            match disk.drive(&mut every) {
                Event::Ready => stick::note(i, stick::READY),
                Event::Gone => stick::note(i, stick::GONE),
                Event::Swapped => stick::note(i, stick::GONE | stick::READY),
                Event::None => {}
            }
        }
        let mut turn = Turn {
            rest: Rest::new(),
            #[cfg(feature = "usb-cdc")]
            nic: nic.map(|n| n.drive(&mut every)),
            #[cfg(feature = "usb-cdc")]
            serial: serial.map(|p| p.drive(&mut every)),
            #[cfg(feature = "usb-smsc95xx")]
            smsc: smsc.map(|n| n.drive(&mut every)),
        };
        // A further unit found is a disk from the next turn on.
        #[cfg(feature = "usb-storage")]
        turn.rest.more(azos_usb_msc::share(&disks));
        for (k, st) in g.iter_mut().enumerate() {
            if let Some(st) = st {
                tell_events(k, st);
                tell_undriven(k, st);
            }
        }
        if azos_limits::USB_APPROVE {
            #[cfg(feature = "usb-hid")]
            note_unanswered(&mut g[..]);
            let (has, can_ask) = keyboard();
            for (k, st) in g.iter_mut().enumerate() {
                if let Some(st) = st {
                    st.usb.set_keyboard(has, can_ask);
                    tell_waiting(k, st);
                }
            }
        }
        let rest = &mut turn.rest;
        for st in g.iter().flatten() {
            rest.due(st.usb.next_deadline_us());
            rest.more(st.usb.submissions_wait());
            rest.and(st.usb.at_rest());
            rest.and_until(Some(st.usb.power_due_us().unwrap_or(u64::MAX)));
            // A polled controller announces nothing.
            rest.and(st.announces());
        }
        // The driver in ring 3 keeps its own time and says nothing of it.
        #[cfg(feature = "usb-hid-ring3")]
        rest.and(false);
        #[cfg(all(feature = "usb-hid", not(feature = "usb-hid-ring3")))]
        rest.and(hid.class.0.at_rest());
        #[cfg(feature = "usb-uvc")]
        rest.and(CAMERA.lock().as_ref().is_none_or(|c| c.at_rest()));
        #[cfg(feature = "usb-storage")]
        for disk in disks.iter().flatten() {
            rest.and_until(disk.rests_until_us());
        }
        #[cfg(feature = "usb-cdc")]
        {
            rest.and(nic.is_none_or(|n| n.inspect(|f| f.at_rest())));
            rest.and(serial.is_none_or(|p| p.at_rest()));
        }
        #[cfg(feature = "usb-smsc95xx")]
        rest.and(smsc.is_none_or(|n| n.inspect(|f| f.at_rest())));
        turn
    }
}

#[cfg(all(feature = "usb-host", feature = "inspect"))]
static TREE: azos_sync::SpinLock<Option<azos_usb::listing::Ids>> = azos_sync::SpinLock::new(None);
/// The nodes of the view `inspect.usb`. None when no row declares it.
#[cfg(all(feature = "usb-host", feature = "inspect"))]
static NAMES: azos_sync::SpinLock<Option<azos_usb::listing::NameIds>> = azos_sync::SpinLock::new(None);

/// Build the view `inspect.usb` under `parent` (`inspect_views::install_views`).
#[cfg(all(feature = "usb-host", feature = "inspect"))]
pub(crate) fn names_build(b: &mut azos_inspect::Builder<'_, '_>, parent: azos_inspect::NodeId) -> Result<(), azos_inspect::Error> {
    let ids = azos_usb::listing::build_names(b, parent, controller_runs)?;
    *NAMES.lock_irqsave() = Some(ids);
    Ok(())
}

/// No controller driver in this build.
#[cfg(all(feature = "usb-host", feature = "inspect", not(feature = "usb-hc")))]
fn controller_runs(_index: u8) -> bool {
    false
}

/// Add the `usb` subtree to the public tree.
#[cfg(all(feature = "usb-host", feature = "inspect"))]
pub(crate) fn inspect_build(
    b: &mut azos_inspect::Builder<'_, '_>,
    parent: azos_inspect::NodeId,
) -> Result<(), azos_inspect::Error> {
    let ids = azos_usb::listing::build(b, parent, controller_runs, azos_limits::USB_APPROVE)?;
    *TREE.lock_irqsave() = Some(ids);
    Ok(())
}

/// Rewrite the `usb` values from the lister's rows, the view's also where the public subtree did not fit. Values that were not published.
#[cfg(all(feature = "usb-host", feature = "inspect"))]
pub(crate) fn inspect_refresh(w: &azos_inspect::Writer<'_>) -> u32 {
    if canary!("usb-refresh-tail-guard") && REFRESH_CANARY_ARMED.load(core::sync::atomic::Ordering::Relaxed) {
        return inspect_refresh_tail_guard(w);
    }
    let g = TREE.lock_irqsave();
    let names = NAMES.lock_irqsave();
    // A local, not a tail temporary. In edition 2021 that drops after `g` and restores the masked state, leaving interrupts off.
    let lister = LISTER.lock_irqsave();
    let public = g.as_ref().map_or(0, |ids| azos_usb::listing::refresh(w, ids, &lister));
    let own = match (names.as_ref(), super::inspect_views::usb_writer()) {
        (Some(ids), Some(v)) => azos_usb::listing::refresh_names(v, ids, &lister),
        _ => 0,
    };
    public + own
}

/// Set only around the ktest's own refresh, under inspect's `STATE` mutex, so
/// the periodic pass never takes the canary's path and the row fails by that
/// test's name alone.
#[cfg(all(feature = "usb-host", feature = "inspect"))]
static REFRESH_CANARY_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(all(feature = "usb-host", feature = "inspect", feature = "ktest"))]
pub(crate) fn arm_refresh_canary(armed: bool) {
    REFRESH_CANARY_ARMED.store(armed, core::sync::atomic::Ordering::Relaxed);
}

/// Runtime canary `usb-refresh-tail-guard`: the lister guard as a tail temporary.
#[cfg(all(feature = "usb-host", feature = "inspect"))]
fn inspect_refresh_tail_guard(w: &azos_inspect::Writer<'_>) -> u32 {
    let g = TREE.lock_irqsave();
    let Some(ids) = g.as_ref() else { return 0 };
    azos_usb::listing::refresh(w, ids, &LISTER.lock_irqsave())
}
