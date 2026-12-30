// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `ACPID.ELF`: the firmware's AML in ring 3 (Kconfig `X86_ACPI_SERVICE`). It starts the devices, answers the kernel (`acpi.answers`) and serves the events;
//! no program calls it. The row is the whole authority: the tables
//! (`acpi.tables`, read-only), the firmware's memory (`mmio.acpi:nvs`), the configuration pages of the chipset's bridges (`mmio.acpi:pci1f0`, read-only), the event registers (`ioport.acpi:gpe0`) with the line the kernel raises when one fired
//! (`irq.acpi:gpe0`), and any port region written into it. Everything decided is in `firmware.rs`, `events.rs` and `service.rs`; this file is the machine.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

extern crate alloc;

mod events;
mod firmware;
mod service;

use alloc::format;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;
use azos_abi::call_error::DeviceError;
use azos_abi::cap::CapPerms;
use azos_devif::acpi_answers;
use azos_devif::acpi_tables::Tables;
use azos_drvkit::{Mmio, PortIo, Width, Window};
use azos_libsys as sys;
use azos_ualloc::UserAlloc;
use firmware::{Firmware, Hardware};
use service::Service;
use sys::device::{Device, IoPorts};

#[global_allocator]
static ALLOC: UserAlloc = UserAlloc::new();

const FIRED: u64 = 1;
/// How often the events are looked at when their line reaches no port.
const LOOK_MS: u64 = 1000;

fn put(line: &str) {
    let _ = sys::console_write(sys::STDOUT, line.as_bytes());
}

struct Pc {
    /// The firmware's memory.
    windows: Vec<Window>,
    configs: Vec<Window>,
    ports: Vec<IoPorts>,
}

/// The width of an access of `bytes`, where the address is aligned to it. Any other is made of bytes.
fn aligned(w: &Window, offset: usize, bytes: u8) -> Option<Width> {
    let width = match bytes {
        2 => Width::W16,
        4 => Width::W32,
        8 => Width::W64,
        _ => return None,
    };
    (w.base() + offset).is_multiple_of(width.bytes()).then_some(width)
}

fn read(w: &Window, offset: usize, bytes: u8) -> u64 {
    match aligned(w, offset, bytes) {
        Some(width) => w.load(offset, width),
        None => (0..usize::from(bytes)).fold(0, |v, i| v | u64::from(w.read8(offset + i)) << (8 * i)),
    }
}

impl Hardware for Pc {
    fn open_ports(&mut self, first: u16, count: u16) -> bool {
        match sys::device::ioport_open(first, count) {
            Ok(p) => {
                self.ports.push(p);
                true
            }
            Err(_) => false,
        }
    }

    fn port_read(&mut self, port: u16, bytes: u8) -> u32 {
        self.ports.iter().find_map(|p| p.read(port, bytes)).unwrap_or(u32::MAX)
    }

    fn port_write(&mut self, port: u16, bytes: u8, value: u32) {
        let _ = self.ports.iter().any(|p| p.write(port, bytes, value));
    }

    fn memory_read(&mut self, n: usize, offset: usize, bytes: u8) -> u64 {
        read(&self.windows[n], offset, bytes)
    }

    fn memory_write(&mut self, n: usize, offset: usize, bytes: u8, value: u64) {
        let w = &self.windows[n];
        match aligned(w, offset, bytes) {
            Some(width) => w.store(offset, width, value),
            None => (0..usize::from(bytes)).for_each(|i| w.write8(offset + i, (value >> (8 * i)) as u8)),
        }
    }

    fn config_read(&mut self, n: usize, offset: usize, bytes: u8) -> u32 {
        read(&self.configs[n], offset, bytes) as u32
    }

    fn now_ns(&self) -> u64 {
        sys::vdso_now_ns()
    }

    fn sleep(&mut self, us: u64) {
        if us >= 1000 {
            return sys::sleep(us.div_ceil(1000));
        }
        let end = self.now_ns().saturating_add(us * 1000);
        while self.now_ns() < end {
            core::hint::spin_loop();
        }
    }
}

/// The ports of the event registers.
struct Gpe(IoPorts);

impl PortIo for Gpe {
    fn inb(&self, port: u16) -> u8 {
        self.0.inb(port)
    }
    fn outb(&self, port: u16, v: u8) {
        self.0.outb(port, v)
    }
}

/// The line of the events, told on a port of its own.
struct Line {
    line: sys::CapRef<'static, sys::targets::Irq>,
    port: sys::Cap<sys::targets::Port>,
    /// What the binding answered to acknowledge with.
    bound: Option<sys::Cap<sys::targets::Irq>>,
}

impl Line {
    /// `None` when it reaches no port: Kconfig `IRQ_THREADED` wants a reservation the row does not have.
    fn listen(number: u32) -> Option<Line> {
        let line = sys::device::irq(number).ok()?;
        let port = sys::port::create().ok()?;
        let bound = sys::device::irq_bind(line, port.as_ref(), FIRED, None).ok()?;
        Some(Line { line, port, bound })
    }

    /// Acknowledged before the events are looked at: one that fires meanwhile is told again. What the acknowledgement answered, or
    /// `None` when the wait was refused.
    fn wait(&self) -> Option<Result<(), DeviceError>> {
        sys::port::wait(self.port.as_ref(), u64::MAX).ok()?;
        Some(events::acknowledge(self.bound.as_ref().map(|b| b.as_ref()), self.line, |line| sys::device::irq_ack(line).map(drop)))
    }
}

fn tables() -> Option<Tables<'static>> {
    let (at, bytes) = sys::map_region(azos_abi::cap::SHM_ACPI_TABLES).ok()?;
    // SAFETY: the kernel's object of `bytes` bytes, mapped read-only for the task's life; the kernel wrote it before any task ran and never again.
    Tables::open(unsafe { core::slice::from_raw_parts(at, bytes) })
}

/// Where the kernel waits for answers, if it asked.
fn asked() -> Option<acpi_answers::Page<'static>> {
    let words = sys::shared_region(azos_abi::cap::SHM_ACPI_ANSWERS).ok()?.cells::<AtomicU32>(0, acpi_answers::WORDS)?;
    Some(acpi_answers::Page::over(words.first_chunk()?)).filter(|page| page.errors_asked())
}

/// Window `n` of `dev`, and how many bytes of it are mapped.
fn window(dev: &Device, access: CapPerms, n: u32) -> Option<(Window, usize)> {
    let (at, bytes) = sys::device::mmio_map_part(dev, access, n, 0, 0).ok()?;
    // SAFETY: mapped for the task's life. `Firmware` keeps every access inside the bytes it is told of, and `aligned` picks its width.
    Some((unsafe { Window::new(at.as_ptr() as usize) }, bytes))
}

/// Map the windows of `acpi:nvs`. One that does not map ends the list: a window is known by its place in it.
fn memory(t: &Tables<'static>) -> (Vec<(u64, u64)>, Vec<Window>) {
    let (mut spans, mut mapped) = (Vec::new(), Vec::new());
    let Ok(dev) = sys::device::open(t.nvs_handle()) else { return (spans, mapped) };
    for (n, (base, size)) in t.windows().enumerate() {
        let Some((w, bytes)) = window(&dev, CapPerms::RW, n as u32) else { break };
        spans.push((base, size.min(bytes as u64)));
        mapped.push(w);
    }
    (spans, mapped)
}

/// Map the configuration pages the row grants, each with its function; one that is not granted is left out.
fn configs(t: &Tables<'static>) -> (Vec<u8>, Vec<Window>) {
    t.configs()
        .filter_map(|c| {
            let dev = sys::device::open(c.handle).ok()?;
            let (w, bytes) = window(&dev, CapPerms::READ, 0)?;
            (bytes >= 4096).then_some((c.devfn, w))
        })
        .unzip()
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let Some(t) = tables() else {
        put("[acpid] the kernel published no AML tables, or the row does not grant acpi.tables\n");
        sys::exit(1);
    };
    let (spans, windows) = memory(&t);
    let (functions, pages) = configs(&t);
    let (n_windows, n_configs) = (spans.len(), functions.len());
    let fw = Firmware::new(Pc { windows, configs: pages, ports: Vec::new() }, spans, functions);
    let (mut svc, did) = match Service::start(t.tables(), fw) {
        Ok(started) => started,
        Err(e) => {
            put(&format!("[acpid] the DSDT is refused: {e:?}\n"));
            sys::exit(1);
        }
    };
    let ev = t.events();
    let (mut events, mut line) = (0, None);
    if ev.half != 0 {
        if let Ok(ports) = sys::device::ioport_open(ev.first, 2 * ev.half) {
            line = Line::listen(ev.line);
            events = svc.take_events(Gpe(ports), ev.first, ev.half);
        }
    }
    let how = if events != 0 && line.is_none() { ", looked at each second" } else { "" };
    put(&format!(
        "[acpid] {} AML table(s), {} refused, {} missing; {} window(s) of firmware memory; {} configuration page(s); {} event(s){how}\n",
        did.tables, did.tables_refused, t.missing(), n_windows, n_configs, events
    ));
    if did.failed != 0 || svc.fw.refused != 0 {
        put(&format!("[acpid] at the start {} method(s) failed and {} access(es) were refused\n", did.failed, svc.fw.refused));
    }
    if let Some(page) = asked() {
        let (mut given, mut kept) = (0u32, 0u32);
        svc.take_errors(|bus, yes| {
            page.answer_errors(bus, yes);
            *(if yes { &mut given } else { &mut kept }) += 1;
        });
        page.finish();
        put(&format!("[acpid] PCI Express errors: {given} root bridge(s) gave them to the kernel, {kept} kept them\n"));
    }
    if events == 0 {
        sys::exit(0);
    }
    let (mut served, mut refused) = (0u32, 0u32);
    loop {
        match line.as_ref().and_then(Line::wait) {
            Some(Ok(())) => {}
            Some(Err(e)) => {
                let before = refused;
                refused = refused.saturating_add(1);
                if events::told(before, refused) {
                    put(&format!("[acpid] the kernel refused {refused} acknowledgement(s) of the event line: {e:?}\n"));
                }
            }
            None => sys::sleep(LOOK_MS),
        }
        let did = svc.fired();
        let before = served;
        served = served.saturating_add(did.served);
        if events::told(before, served) {
            put(&format!("[acpid] {served} event(s) served\n"));
        }
        if did.lost != 0 {
            put(&format!("[acpid] {} event(s) turned off: the method failed\n", did.lost));
        }
    }
}
