// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `ACPID.ELF`: the firmware's AML in ring 3, behind `Acpi` on `endpoint.acpi` (Kconfig `X86_ACPI_SERVICE`). The row is the whole authority: the tables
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
use azos_abi::cap::CapPerms;
use azos_devif::acpi::{AcpiIdl, EVAL_BADGE};
use azos_devif::acpi_answers;
use azos_devif::acpi_tables::Tables;
use azos_drvkit::{Mmio, PortIo, Width, Window};
use azos_idl::MsgDesc;
use azos_libsys as sys;
use azos_srv::sys::Port;
use azos_srv::{Handler, Idle, Server};
use azos_ualloc::UserAlloc;
use firmware::{Firmware, Hardware};
use service::Service;
use sys::device::{Device, IoPorts};

#[global_allocator]
static ALLOC: UserAlloc = UserAlloc::new();

const CALLS: u64 = 1;
const FIRED: u64 = 2;
/// How often the events are looked at when their line reaches no port (Kconfig `IRQ_THREADED` wants a reservation the row does not have).
const LOOK_NS: u64 = 1_000_000_000;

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

struct Acpid {
    svc: Service<'static, Pc, Gpe>,
    line: Option<sys::CapRef<'static, sys::targets::Irq>>,
    look: bool,
}

impl Acpid {
    fn serve_events(&mut self) {
        let lost = self.svc.fired();
        if lost != 0 {
            put(&format!("[acpid] {lost} event(s) turned off: the method failed\n"));
        }
    }
}

impl Handler<Port> for Acpid {
    fn call(&mut self, _port: &mut Port, _handle: u64, req: &MsgDesc, rep: &mut MsgDesc) {
        self.svc.may_eval = req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 && req.badge as u32 == EVAL_BADGE;
        let _ = AcpiIdl::dispatch(&mut self.svc, req, rep);
    }

    fn irq(&mut self, _port: &mut Port, _key: u64, _cpu: u8) {
        // Before the look: an event that fires during it is told again.
        if let Some(line) = self.line {
            let _ = sys::device::irq_ack(line);
        }
        self.serve_events();
    }

    fn idle(&mut self, _port: &mut Port) -> Idle {
        if !self.look {
            return Idle::Sleep;
        }
        self.serve_events();
        Idle::Until(sys::vdso_now_ns().saturating_add(LOOK_NS))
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
    let Ok(port) = Port::create() else {
        put("[acpid] no event port\n");
        sys::exit(1);
    };
    if port.bind_served(CALLS).is_err() {
        put("[acpid] the calls on endpoint.acpi reach no port\n");
        sys::exit(1);
    }
    let ev = t.events();
    let (mut events, mut line, mut look) = (0, None, false);
    if ev.half != 0 {
        if let Ok(ports) = sys::device::ioport_open(ev.first, 2 * ev.half) {
            line = sys::device::irq(ev.line).ok().filter(|&l| sys::device::irq_bind(l, port.cap.as_ref(), FIRED, None).is_ok());
            look = line.is_none();
            events = svc.take_events(Gpe(ports), ev.first, ev.half);
        }
    }
    put(&format!(
        "[acpid] {} AML table(s), {} refused, {} missing; {} window(s) of firmware memory; {} configuration page(s); {} event(s){}\n",
        did.tables, did.tables_refused, t.missing(), n_windows, n_configs, events, if look { ", looked at each second" } else { "" }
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
    let mut acpid = Acpid { svc, line, look };
    Server::new(port).run(&mut acpid)
}
