// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bring-up maps registers and binds the queue and buffer object before enabling IRQ delivery.
//! On timeout the supervisor restarts the driver. Exit resets the device before the DMA pages leave its domain.
//! One thread and one port: between feeds it serves `DevicePower` on `endpoint.pm-io-rng`. A suspended device is reset, and the next feed brings it up again.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_abi::call_error::DeviceError;
use azos_abi::cap::CapPerms;
use azos_drvkit::{Ticks, Window};
use azos_inspect_lib::Inspector;
use azos_libsys as sys;
use sys::dev::MsgDesc;
use azos_virtio_pci::{common_cfg_bar, find_virtio_caps, ConfigPage, VirtioPciDevice};
use azos_virtio_rng::{Error, Layout, MmioTransport, PciTransport, Rng, Transport, BUF_BYTES, QUEUE_ENTRIES};

const IRQ_KEY: u64 = 0x524e_4744;
const CALLS_KEY: u64 = 0x524e_5057;
/// Maximum time in nanoseconds before giving up on a read.
const ANSWER_NS: u64 = 1_000_000_000;
/// How often a device that cannot interrupt is looked at while it answers.
const POLL_NS: u64 = 1_000_000;
/// The MSI-X vector of the queue: the first of the function's table.
const VECTOR: u16 = 0;
/// The device on virtio-mmio, and the modern function on PCI.
const ON_MMIO: &[u8] = b"virtio:4";
const ON_PCI: &[u8] = b"pci:1af4:1044";

fn fail(why: &[u8]) -> ! {
    let mut line = [0u8; 120];
    let head = b"[rngdrv] FAIL: ";
    let n = head.len() + why.len().min(line.len() - head.len());
    line[..head.len()].copy_from_slice(head);
    line[head.len()..n].copy_from_slice(&why[..n - head.len()]);
    sys::println(&line[..n]);
    sys::exit(1);
}

/// What acknowledges an interrupt: the handle its bind answered, else the line's own.
type Line<'a> = sys::CapRef<'a, sys::targets::Irq>;

/// The device in public introspection under `devices/`: its bus handle, and its line on virtio-mmio. A PCI function has none for
/// ring 3.
fn find_device() -> Option<(u32, Option<u32>)> {
    let m = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok()?;
    let mut tree = Inspector::from_words(m, None).ok()?;
    let mmio = tree.device(ON_MMIO).map(|(handle, line)| (handle, Some(line)));
    mmio.or_else(|| tree.device(ON_PCI).map(|(handle, _)| (handle, None)))
}

#[derive(Clone, Copy)]
struct Vdso;

impl Ticks for Vdso {
    fn now(&self) -> u64 {
        sys::vdso_now_ns()
    }
    fn freq_hz(&self) -> u64 {
        1_000_000_000
    }
}

#[derive(Clone, Copy)]
enum Regs {
    Mmio(MmioTransport<Window>),
    Pci(PciTransport<Window, Vdso>),
}

impl Regs {
    fn with<R>(&mut self, f: impl FnOnce(&mut dyn Transport) -> R) -> R {
        match self {
            Regs::Mmio(t) => f(t),
            Regs::Pci(t) => f(t),
        }
    }
}

impl Transport for Regs {
    fn begin(&mut self) -> Result<(), Error> {
        self.with(|t| t.begin())
    }
    fn queue_max(&mut self) -> u16 {
        self.with(|t| t.queue_max())
    }
    fn start(&mut self, layout: &Layout, bus: u64, page: u64) -> Result<(), Error> {
        self.with(|t| t.start(layout, bus, page))
    }
    fn notify(&mut self) {
        self.with(|t| t.notify())
    }
    fn ack_interrupt(&mut self) -> u32 {
        self.with(|t| t.ack_interrupt())
    }
    fn reset(&mut self) -> bool {
        self.with(|t| t.reset())
    }
}

/// Memory this task mapped and never unmaps; whoever is given it stays inside the mapping.
fn window(mapped: core::ptr::NonNull<u8>) -> Window {
    // SAFETY: every caller passes the start of such a mapping: registers, a configuration page or the queue's object.
    unsafe { Window::new(mapped.as_ptr() as usize) }
}

/// The registers of a PCI function: its configuration space names the BAR they are in, which is then the one mapped. And its
/// interrupt, `None` where the platform gives ring 3 no message.
fn pci_registers(dev: &sys::device::Device, port: sys::CapRef<'_, sys::targets::Port>) -> (Regs, Option<sys::Cap<sys::targets::Irq>>) {
    let Ok((page, len)) = sys::device::config_map(dev) else { fail(b"the configuration space did not map") };
    let config = ConfigPage::new(window(page), len);
    // The page is one function's, whatever address it is asked for.
    let (caps, n) = find_virtio_caps(&config, azos_pci::Bdf::new(0, 0, 0));
    let Some(bar) = common_cfg_bar(&caps, n) else { fail(b"no virtio capability in the configuration space") };
    let Ok((regs, size)) = sys::device::mmio_map_part(dev, CapPerms::RW, bar as u32, 0, 0) else {
        fail(b"the BAR with the registers did not map")
    };
    // It refuses a capability past the `size` bytes mapped.
    let Some(device) = VirtioPciDevice::new(window(regs), &caps, n, bar, size as u64) else {
        fail(b"the virtio structures do not lie in one BAR")
    };
    let transport = PciTransport::new(device, Vdso);
    match sys::device::msi_bind(dev, VECTOR, port, IRQ_KEY, None) {
        Ok(message) => (Regs::Pci(transport.with_vector(VECTOR)), Some(message)),
        Err(DeviceError::Unsupported | DeviceError::NoDevice) => (Regs::Pci(transport), None),
        Err(_) => fail(b"the message did not bind to a port"),
    }
}

/// The device and what brings it up again after a reset.
struct Host {
    rng: Rng<Regs, Window>,
    regs: Regs,
    mem: Window,
    bus: u64,
    bytes: u64,
    page: u64,
}

impl Host {
    fn bring_up(regs: Regs, mem: Window, bus: u64, bytes: u64, page: u64) -> Option<Host> {
        let rng = Rng::bring_up(regs, mem, bus, bytes, page).ok()?;
        Some(Host { rng, regs, mem, bus, bytes, page })
    }
}

impl sys::dev::power::runtime::PmDevice for Host {
    /// The confirmed reset: no DMA after it.
    fn suspend(&mut self) -> bool {
        let down = self.rng.stop();
        sys::println(if down { b"[rngdrv] pm: suspended" as &[u8] } else { b"[rngdrv] pm: the device did not stop" });
        down
    }
    fn resume(&mut self) -> bool {
        let Some(up) = Host::bring_up(self.regs, self.mem, self.bus, self.bytes, self.page) else { return false };
        *self = up;
        sys::println(b"[rngdrv] pm: resumed");
        true
    }
}

/// Answer every queued call. A read may take the port's `Calls` event, so the queue is drained once a turn whatever the event was.
fn serve_calls(pm: &mut sys::dev::power::runtime::RuntimePm, host: &mut Host) {
    let mut req = MsgDesc::default();
    while let Ok(Some(call)) = sys::ipc::accept_msg_poll(&mut req) {
        let mut rep = MsgDesc::default();
        let mut srv = sys::dev::power::runtime::PmServer { pm: &mut *pm, dev: &mut *host, now_ns: sys::vdso_now_ns(), classes: sys::dev::power::runtime::classes_of(&req) };
        let _ = sys::dev::power::DevicePowerIdl::dispatch(&mut srv, &req, &mut rep);
        let _ = sys::ipc::reply_msg(call, &mut rep);
        req = MsgDesc::default();
    }
}

/// Quiet the device, then acknowledge its interrupt.
fn acknowledge(rng: &mut Rng<Regs, Window>, line: Option<Line<'_>>) {
    rng.ack_interrupt();
    if let Some(line) = line {
        if sys::device::irq_ack(line).is_err() {
            sys::println(b"[rngdrv] FAIL: the kernel refused the acknowledgement of the interrupt");
        }
    }
}

/// With an interrupt, one posted before the wait is queued, and the used ring is read only after delivery: `None` on timeout
/// without a look at it. Without one, the ring is looked at every [`POLL_NS`].
fn read(
    rng: &mut Rng<Regs, Window>,
    port: &sys::Cap<sys::targets::Port>,
    line: Option<Line<'_>>,
    out: &mut [u8; BUF_BYTES],
) -> Option<usize> {
    rng.request(BUF_BYTES).ok()?;
    let deadline = sys::vdso_now_ns().saturating_add(ANSWER_NS);
    let polled = line.is_none();
    loop {
        let now = sys::vdso_now_ns();
        let until = if polled { deadline.min(now.saturating_add(POLL_NS)) } else { deadline };
        let interrupted = match sys::port::wait(port.as_ref(), until) {
            Ok(Some(ev)) => ev.source_type == sys::PORT_EVENT_IRQ && ev.key == IRQ_KEY,
            Ok(None) if until < deadline => false,
            _ => return None,
        };
        if !polled && !interrupted {
            continue;
        }
        acknowledge(rng, line);
        if let Some(n) = rng.complete() {
            rng.copy_out(&mut out[..n]);
            return Some(n);
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some((handle, irq)) = find_device() else { fail(b"no virtio entropy device in devices/") };
    let (Ok(dev), Ok(line)) = (sys::device::open(handle), irq.map(sys::device::irq).transpose()) else {
        fail(b"the row grants the device or its line not")
    };
    let Some(entropy) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else { fail(b"no entropy endpoint") };
    let Ok(port) = sys::port::create() else { fail(b"the interrupt port did not open") };
    let (regs, message) = if line.is_some() {
        let Ok(regs) = sys::device::mmio_map(&dev, CapPerms::RW) else { fail(b"the registers did not map") };
        (Regs::Mmio(MmioTransport::new(window(regs))), None)
    } else {
        pci_registers(&dev, port.as_ref())
    };
    let page = sys::page_size() as u64;
    let bytes = Layout::of(QUEUE_ENTRIES, page).bytes;
    let pages = bytes.div_ceil(page);
    let Ok(obj) = sys::mem::create(
        pages,
        sys::SHM_RW | azos_abi::syscall_nr::SHM_KIND_CONTIG << azos_abi::syscall_nr::SHM_CREATE_KIND_SHIFT,
    ) else {
        fail(b"no contiguous memory for the queue");
    };
    let Ok(mem) = sys::mem::map(&obj) else {
        fail(b"the queue memory did not map");
    };
    let Ok(dma) = sys::device::dma_map(&dev, &obj, sys::device::DmaDir::Bidirectional) else {
        fail(b"the device may not reach the queue memory (DEVICE_DMA_MAP)")
    };
    let Some(mut host) = Host::bring_up(regs, window(mem), dma.bus(), dma.len(), page) else {
        fail(b"the device did not come up")
    };
    let binding = match line.map(|line| sys::device::irq_bind(line, port.as_ref(), IRQ_KEY, None)) {
        None => message,
        Some(Ok(binding)) => binding,
        Some(Err(_)) => fail(b"the line did not bind to a port"),
    };
    let ack_with: Option<Line<'_>> = binding.as_ref().map(|b| b.as_ref()).or(line);
    sys::println(match (line, ack_with) {
        (Some(_), _) => b"[rngdrv] virtio-rng up: queue in a DMA object, line on a port" as &[u8],
        (None, Some(_)) => b"[rngdrv] virtio-rng-pci up: BAR named by the configuration space, queue in a DMA object, message on a port",
        (None, None) => b"[rngdrv] virtio-rng-pci up: BAR named by the configuration space, queue in a DMA object, polled",
    });
    // A row without the endpoint leaves a driver that never suspends.
    if let Ok(ep) = sys::caps::lookup_endpoint(b"pm-io-rng", CapPerms::READ, CapPerms::NONE) {
        if sys::port::bind(port.as_ref(), sys::port::Source::Calls(ep.leak()), CALLS_KEY).is_err() {
            fail(b"the DevicePower endpoint did not bind to the port");
        }
    }
    let quota = sys::dev::power::runtime::Quota::new(azos_limits::DEVICE_WAKELOCKS as u32, azos_limits::DEVICE_WAKELOCK_TTL_MAX_MS as u32);
    let mut pm = sys::dev::power::runtime::RuntimePm::new(quota, sys::vdso_now_ns()).named("rng");
    let period_ns = azos_limits::DRV_VIRTIO_RNG_FEED_S as u64 * 1_000_000_000;
    let mut buf = [0u8; BUF_BYTES];
    let mut feeds = 0u32;
    let mut next_feed = 0u64;
    loop {
        serve_calls(&mut pm, &mut host);
        let now = sys::vdso_now_ns();
        pm.tick(&mut host, now);
        if now < next_feed {
            let until = pm.next_deadline_ns().map_or(next_feed, |d| d.min(next_feed));
            match sys::port::wait(port.as_ref(), until) {
                Ok(Some(ev)) if ev.source_type == sys::PORT_EVENT_IRQ && ev.key == IRQ_KEY => {
                    acknowledge(&mut host.rng, ack_with);
                }
                Ok(Some(_)) => {}
                Ok(None) if until == next_feed => next_feed = 0,
                Ok(None) => {}
                Err(_) => fail(b"the port refused a wait"),
            }
            continue;
        }
        if pm.on_use(&mut host, now).is_err() {
            fail(b"the device did not come back from its suspend");
        }
        if cfg!(feature = "exit-mid-request") && feeds == 1 {
            let _ = host.rng.request(BUF_BYTES);
            sys::println(b"[rngdrv] exiting with a request in the device");
            sys::exit(3);
        }
        let Some(n) = read(&mut host.rng, &port, ack_with, &mut buf) else {
            host.rng.stop();
            fail(b"no answer from the device")
        };
        let fed = sys::dev::entropy_feed(entropy, &buf[..n]);
        // Clear the returned entropy so the sample does not remain in this stack frame.
        // SAFETY: a valid, aligned `&mut [u8; N]`; volatile so it is not elided.
        unsafe { core::ptr::write_volatile(&mut buf, [0; BUF_BYTES]) };
        if fed.is_err() {
            fail(b"the entropy endpoint refused the feed");
        }
        feeds = feeds.saturating_add(1);
        match feeds {
            1 if ack_with.is_none() => sys::println(b"[rngdrv] fed the pool from the device (DMA through the object, polled)"),
            1 => sys::println(b"[rngdrv] fed the pool from the device (DMA through the object, interrupt by port)"),
            3 => sys::println(b"[rngdrv] fed the pool 3 times"),
            _ => {}
        }
        let now = sys::vdso_now_ns();
        pm.idle(now);
        next_feed = now.saturating_add(period_ns);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
