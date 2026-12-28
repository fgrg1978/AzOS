// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 host of `crates/drivers/usb-hid` when `DRV_USB_HID_PLACEMENT` is `ring3`. Maps `MemObj usb.hid` and runs `HidClass`. The kernel keeps the controller, the USB core, and `usb-authorize`.
//! `hello` makes the kernel reset the region and re-offer the claims it holds, so a restart finds its keyboards. A transfer is an offset in the kernel's window, checked before it becomes an address.
//! Sleeps on the driver-door futex the kernel rings when it leaves something: one wake per report while a keyboard is idle, or a wake each `IDLE_PARK_MS` with no interface to serve.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_abi::call_error::MemError;
use azos_abi::cap::{CapError, SHM_USB_CLASS};
use azos_libsys as sys;
use azos_usb::class::UsbClass;
use azos_usb::ring3::{DoorSleep, Event, Port, Sys, View, WindowMemory};
use azos_usb::usbcore::pipe::PipeRings;
use azos_usb::MAX_PIPES;
use azos_usb_hid::ring3::{RingSink, POLICY, UPPER_BYTES};
use azos_usb_hid::HidClass;
use core::sync::atomic::AtomicU32;

fn log(line: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, line);
}

/// At most this long while an interface is being set up or reporting: the kernel poll period (`USB_POLL_MS`), which also paces autorepeat.
const BUSY_PARK_MS: u64 = azos_limits::USB_POLL_MS as u64;
const IDLE_PARK_MS: u64 = 500;

static RINGS: [PipeRings; MAX_PIPES] = [const { PipeRings::new() }; MAX_PIPES];

static HID: sys::Claim<HidClass<'static>> = sys::Claim::new(HidClass::new(&RINGS, POLICY));

struct Doors {
    busy: bool,
}

impl Sys for Doors {
    fn wake(&mut self, addr: usize) {
        let _ = sys::futex::wake(addr, 1);
    }

    fn park(&mut self, view: &View, seen: u32) -> bool {
        let ms = if self.busy { BUSY_PARK_MS } else { IDLE_PARK_MS };
        sys::futex::wait(view.driver_door_word(), seen, ms * 1_000_000).is_ok()
    }

    fn now_us(&mut self) -> u64 {
        sys::vdso_now_ns() / 1_000
    }
}

fn now_ms() -> u64 {
    sys::vdso_now_ns() / 1_000_000
}

/// Map the region. A contained machine maps none that can be written, so a driver started there waits for the end of that:
/// if it ended instead, nothing would start it again.
fn map() -> View {
    let never = AtomicU32::new(0);
    let mut told = false;
    let region = loop {
        match sys::shared_region(SHM_USB_CLASS) {
            Ok(region) => break region,
            Err(MemError::Cap(CapError::Contained)) => {
                if !told {
                    log(b"[HIDDRV] the machine is contained: no USB keyboard works until that ends\n");
                    told = true;
                }
                let _ = sys::futex::wait(&never, 0, IDLE_PARK_MS * 1_000_000);
            }
            Err(_) => {
                log(b"[HIDDRV] no region granted: nothing to serve\n");
                sys::exit(0);
            }
        }
    };
    let Some(view) = View::open(region, UPPER_BYTES) else {
        log(b"[HIDDRV] the region is not this driver's layout\n");
        sys::exit(1);
    };
    view
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let view = map();
    // SAFETY: the window of the region just opened, which nothing else here touches.
    let Some(mem) = (unsafe { WindowMemory::slices(&view) }) else {
        log(b"[HIDDRV] the window is not usable\n");
        sys::exit(1);
    };
    let mut port = Port::new(view, Doors { busy: false }, mem, &RINGS);
    if !port.hello() {
        if view.nothing_to_serve() {
            log(b"[HIDDRV] no USB controller window: nothing to serve\n");
            sys::exit(0);
        }
        log(b"[HIDDRV] the kernel did not answer\n");
        sys::exit(1);
    }
    let Some(hid) = HID.take() else {
        log(b"[HIDDRV] the HID class state is already taken\n");
        sys::exit(1);
    };
    let Some(mut sink) = view.upper().and_then(RingSink::new) else {
        log(b"[HIDDRV] the region has no room for the input rings\n");
        sys::exit(1);
    };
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
