// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `FLIGHT.ELF`: the ring-3 form of the recovery console's `flight arm` and `flight disarm`,
//! through the kernel-hosted `flight` endpoint its row grants. Its topology row is the whole
//! of its authority: `Cap<Motor>` WRITE on both wheels of the drivetrain, and only under the actuation profile.
//! Usage: `flight arm | disarm`. Exit 0 on success, 1 when refused, 2 on a usage error. A disarm in the air is a landing, and says so.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[path = "../common.rs"]
mod common;

use common::*;
use azos_libsys as sys;
use sys::dev::{outcome, FlightCall, StopTaken};

fn run() -> i32 {
    let name = sys::arg(1).unwrap_or(b"");
    if !matches!(name, b"arm" | b"disarm") || sys::arg(2).is_some() {
        return usage(b"flight arm | disarm");
    }
    let mut c = sys::dev::FlightClient::new(sys::dev::Ep(endpoint(sys::dev::key::FLIGHT)));
    let r = if name == b"arm" { served(c.arm()).map(|()| StopTaken::NotTaken) } else { valued(c.disarm()) };
    match r {
        Err(outcome::UNSUPPORTED) => {
            put(Role::Log, b"flight: ");
            put(Role::Log, name);
            put(Role::Log, b" refused: this robot does not fly\n");
            return 1;
        }
        Err(outcome::NO_RESOURCE) => {
            put(Role::Log, b"flight: arm refused: no stop pin is read (estop_gpio_pin)\n");
            return 1;
        }
        Err(code) => return refused(b"flight", name, code),
        Ok(StopTaken::Landing) => {
            put(Role::Out, b"flight: in the air, landing\n");
            return 0;
        }
        Ok(_) => {}
    }
    put(Role::Out, b"flight: ");
    put(Role::Out, name);
    put(Role::Out, b" ok\n");
    0
}

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: sys::StartupWord) -> ! {
    sys::startup_init(a1);
    let code = run();
    sys::exit(code)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(70);
}
