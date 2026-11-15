// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 USB HID driver: the host of `crates/drivers/usb-hid`, built into the
//! image when Kconfig `DRV_USB_HID_PLACEMENT` is `ring3`.
//!
//! Started at boot by the component manager (its row's `start = true`) with
//! one capability, `MemObj usb.hid`, the region the kernel shares with it. The
//! kernel keeps the controller, the USB core and the decision of which device
//! may bind (rule `usb-authorize`); this program is the class logic only:
//!
//! 1. maps the region and checks its header (`azos_usb::ring3::View::open`);
//! 2. says hello, which makes the kernel reset the region and offer again the
//!    claims it holds (a restart finds its keyboards);
//! 3. loops: the kernel's offers and withdrawals become `attach` and `detach`
//!    of the same `HidClass` the kernel runs in its own placement, `Port`
//!    moves the pipes' descriptors, `poll` advances every interface, and the
//!    events go into the region's event ring (`azos_usb_hid::ring3`), which the
//!    kernel drains into the console's keymap.
//!
//! It never holds a bus address, a Device capability or a mapping of the
//! controller: a transfer names an offset in the window the kernel mapped for
//! the controller, and the kernel checks it before it becomes an address. The
//! driver sleeps on one futex word (the driver door) that the kernel rings
//! when it leaves something for it; with a keyboard idle that is a wake per
//! report, with no interface to serve a wake each `IDLE_PARK_MS`.

#![no_std]
#![no_main]

use core::sync::atomic::AtomicU32;

use azos_abi::cap::SHM_USB_HID;
use azos_libsys as sys;
use azos_rings::region::atomic_at;
use azos_usb::class::UsbClass;
use azos_usb::ring3::{DoorSleep, Event, Port, Sys, View, WindowMemory};
use azos_usb::usbcore::pipe::PipeRings;
use azos_usb::MAX_PIPES;
use azos_usb_hid::ring3::{RingSink, POLICY, UPPER_BYTES};
use azos_usb_hid::HidClass;

fn log(line: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, line);
}

/// Wait this long, at most, with an interface being set up or reporting: the
/// kernel's own poll period, which also paces the autorepeat.
const BUSY_PARK_MS: u64 = azos_limits::USB_POLL_MS as u64;
/// Wait this long with nothing to serve.
const IDLE_PARK_MS: u64 = 500;

static RINGS: [PipeRings; MAX_PIPES] = [const { PipeRings::new() }; MAX_PIPES];

/// The program's end of the region's doors.
struct Doors {
    busy: bool,
}

impl Sys for Doors {
    fn wake(&mut self, addr: usize) {
        let _ = sys::futex_wake(atomic_at::<AtomicU32>(addr, 0), 1);
    }

    fn park(&mut self, view: &View, seen: u32) -> bool {
        let ms = if self.busy { BUSY_PARK_MS } else { IDLE_PARK_MS };
        sys::futex_wait(view.driver_door_word(), seen, ms * 1_000_000) == 0
    }
}

fn map_region() -> Option<(usize, usize)> {
    let cap = sys::cap_lookup(sys::ty::SHM.raw(), SHM_USB_HID);
    if cap < 0 {
        return None;
    }
    let mut info = [0u8; sys::SHM_INFO_BYTES];
    if sys::shm_acquire_typed(cap as u32, &mut info) < 0 {
        return None;
    }
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    let va = sys::shm_map_typed(cap as u32);
    (va > 0).then_some((va as usize, pages * sys::PAGE_SIZE))
}

fn now_ms() -> u64 {
    sys::vdso_now_ns() / 1_000_000
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let Some((base, mapped)) = map_region() else {
        log(b"[HIDDRV] no region granted: nothing to serve\n");
        sys::exit(0);
    };
    // SAFETY: the kernel mapped `mapped` bytes read-write at `base` for the life of the task.
    let Some(view) = (unsafe { View::open(base, mapped, UPPER_BYTES) }) else {
        log(b"[HIDDRV] the region is not this driver's layout\n");
        sys::exit(1);
    };
    // SAFETY: the window of the region just opened, which nothing else here touches.
    let Some(mem) = (unsafe { WindowMemory::new(view.window(), view.layout.window_len) }) else {
        log(b"[HIDDRV] the window is not usable\n");
        sys::exit(1);
    };
    let mut port = Port::new(view, Doors { busy: false }, mem, &RINGS);
    if !port.hello() {
        log(b"[HIDDRV] the kernel did not answer\n");
        sys::exit(1);
    }
    let mut hid = HidClass::new(&RINGS, POLICY);
    let mut sink = RingSink::new(view.upper());
    log(b"[HIDDRV] serving\n");
    loop {
        // Read before looking: a ring rung after this is a door that moved.
        let seen = view.driver_door();
        let mut work = false;
        while let Some(e) = port.next_event() {
            work = true;
            match e {
                Event::Attach { claim, vid_pid, triple, speed_port } => {
                    let _ = hid.attach(claim.0, vid_pid, triple, speed_port);
                }
                Event::Detach { claim } => {
                    let _ = hid.detach(claim.0);
                }
            }
        }
        work |= port.pump();
        hid.poll(&mut port, now_ms(), &mut sink);
        work |= port.pump();
        if sink.take_pushed() {
            work = true;
            if let Some(addr) = view.ring_kernel() {
                port.sys().wake(addr);
            }
        }
        port.sys().busy = hid.active();
        if !work && matches!(view.sleep_driver(seen), DoorSleep::Wait { .. }) {
            port.sys().park(&view, seen);
        }
        view.woke_driver();
    }
}
