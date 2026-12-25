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
use azos_abi::cap::CapPerms;
use azos_devif::acpi::{AcpiIdl, EVAL_BADGE};
use azos_devif::acpi_answers;
use azos_devif::acpi_tables::Tables;
use azos_idl::MsgDesc;
use azos_libsys as sys;
use azos_srv::sys::Port;
use azos_srv::{Handler, Idle, Server};
use azos_ualloc::UserAlloc;
use events::Registers;
use firmware::{Firmware, Hardware};
use service::Service;
use sys::device::IoPorts;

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
    /// Where each window of the firmware's memory is mapped.
    windows: Vec<usize>,
    configs: Vec<usize>,
    ports: Vec<IoPorts>,
}

impl Pc {
    fn cell(&self, n: usize, offset: usize) -> usize {
        self.windows[n] + offset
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
        let at = self.cell(n, offset);
        // SAFETY: `Firmware` keeps `offset + bytes` inside window `n`, mapped for the task's life; an access that is not aligned is made of bytes.
        unsafe {
            match bytes {
                2 if at % 2 == 0 => u64::from((at as *const u16).read_volatile()),
                4 if at % 4 == 0 => u64::from((at as *const u32).read_volatile()),
                8 if at % 8 == 0 => (at as *const u64).read_volatile(),
                _ => (0..usize::from(bytes)).fold(0, |v, i| v | u64::from(((at + i) as *const u8).read_volatile()) << (8 * i)),
            }
        }
    }

    fn memory_write(&mut self, n: usize, offset: usize, bytes: u8, value: u64) {
        let at = self.cell(n, offset);
        // SAFETY: as `memory_read`; the window is mapped writable.
        unsafe {
            match bytes {
                2 if at % 2 == 0 => (at as *mut u16).write_volatile(value as u16),
                4 if at % 4 == 0 => (at as *mut u32).write_volatile(value as u32),
                8 if at % 8 == 0 => (at as *mut u64).write_volatile(value),
                _ => (0..usize::from(bytes)).for_each(|i| ((at + i) as *mut u8).write_volatile((value >> (8 * i)) as u8)),
            }
        }
    }

    fn config_read(&mut self, n: usize, offset: usize, bytes: u8) -> u32 {
        let at = self.configs[n] + offset;
        // SAFETY: `Firmware` keeps `offset + bytes` inside page `n`, mapped for the task's life, and `offset` a multiple of `bytes`.
        unsafe {
            match bytes {
                1 => u32::from((at as *const u8).read_volatile()),
                2 => u32::from((at as *const u16).read_volatile()),
                _ => (at as *const u32).read_volatile(),
            }
        }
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

/// `first` is the first status port; `half` further on is the first enable port.
struct Gpe {
    ports: IoPorts,
    half: u16,
}

impl Registers for Gpe {
    fn status(&mut self, i: u16) -> u8 {
        self.ports.inb(self.ports.bounds().0 + i)
    }
    fn clear(&mut self, i: u16, events: u8) {
        self.ports.outb(self.ports.bounds().0 + i, events);
    }
    fn enable(&mut self, i: u16, events: u8) {
        self.ports.outb(self.ports.bounds().0 + self.half + i, events);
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

/// The kernel's object named `key`, mapped for the task's life with the rights the row has: its address and bytes.
fn object(key: u32) -> Option<(usize, usize)> {
    sys::map_region(key).ok().map(|(va, bytes)| (va as usize, bytes))
}

fn tables() -> Option<Tables<'static>> {
    let (va, bytes) = object(azos_abi::cap::SHM_ACPI_TABLES)?;
    // SAFETY: the kernel's object of `bytes` bytes, mapped read-only for the task's life; the kernel wrote it before any task ran and never again.
    Tables::open(unsafe { core::slice::from_raw_parts(va as *const u8, bytes) })
}

/// Where the kernel waits for answers, if it asked.
fn asked() -> Option<&'static acpi_answers::Page> {
    let (va, _) = object(azos_abi::cap::SHM_ACPI_ANSWERS)?;
    // SAFETY: the kernel's object of one page, page-aligned and mapped for the task's life. Every field is an atomic.
    let page = unsafe { &*(va as *const acpi_answers::Page) };
    page.errors_asked().then_some(page)
}

/// Map the windows of `acpi:nvs`. One that does not map ends the list: a window is known by its place in it.
fn memory(t: &Tables<'static>) -> (Vec<(u64, u64)>, Vec<usize>) {
    let (mut spans, mut mapped) = (Vec::new(), Vec::new());
    let Ok(dev) = sys::device::open(t.nvs_handle()) else { return (spans, mapped) };
    for (n, (base, size)) in t.windows().enumerate() {
        let Ok((va, bytes)) = sys::device::mmio_map_part(&dev, CapPerms::RW, n as u32, 0, 0) else { break };
        spans.push((base, size.min(bytes as u64)));
        mapped.push(va.as_ptr() as usize);
    }
    (spans, mapped)
}

/// Map the configuration pages the row grants. `(function, address)`; one that is not granted is left out.
fn configs(t: &Tables<'static>) -> (Vec<u8>, Vec<usize>) {
    t.configs()
        .filter_map(|c| {
            let dev = sys::device::open(c.handle).ok()?;
            let (va, bytes) = sys::device::mmio_map_part(&dev, CapPerms::READ, 0, 0, 0).ok()?;
            (bytes >= 4096).then_some((c.devfn, va.as_ptr() as usize))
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
            events = svc.take_events(Gpe { ports, half: ev.half }, ev.half);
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
