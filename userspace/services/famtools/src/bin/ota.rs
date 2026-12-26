// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `OTA.ELF`: the ring-3 form of the recovery console's `ota status` and
//! `ota rollback`, through the kernel-hosted
//! `ota` endpoint its row grants: READ for the status, WRITE to roll back or to
//! switch. `switch` makes the whole-system set the installer staged (`pkg
//! update`) the one that boots next: the kernel verifies it again and flips one
//! boot record.
//!
//! Usage: `ota status | rollback | switch`. Exit 0 on success, 1 when refused,
//! 2 on a usage error.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[path = "../common.rs"]
mod common;

use common::*;
use azos_libsys as sys;
use sys::dev::OtaCall;

fn slot(s: u8) -> &'static [u8] {
    match s {
        0 => b"A",
        1 => b"B",
        2 => b"R",
        _ => b"?",
    }
}

fn run() -> i32 {
    let name = sys::arg(1).unwrap_or(b"");
    if !matches!(name, b"status" | b"rollback" | b"switch") || sys::arg(2).is_some() {
        return usage(b"ota status | rollback | switch");
    }
    let mut c = sys::dev::OtaClient::new(sys::dev::Ep(endpoint(sys::dev::key::OTA)));
    if name == b"status" {
        match valued(c.status()) {
            Ok(w) => {
                let (active, good, boots, bad) = sys::families::ota_status_unpack(w);
                put(Role::Out, b"ota: active ");
                put(Role::Out, slot(active));
                put(Role::Out, b" last-good ");
                put(Role::Out, slot(good));
                put(Role::Out, b" boots ");
                put_num(Role::Out, false, boots as u64);
                put(Role::Out, b" bad-mask ");
                put_num(Role::Out, false, bad as u64);
                put(Role::Out, b" running ");
                put(Role::Out, sys::families::ota_status_running(w).map_or(&b"?"[..], slot));
                put(Role::Out, b"\n");
            }
            Err(code) => return refused(b"ota", name, code),
        }
    } else if name == b"switch" {
        match valued(c.switch()) {
            Ok(epoch) => {
                put(Role::Out, b"ota: switched to the staged system set, epoch ");
                put_num(Role::Out, false, epoch as u64);
                put(Role::Out, b" (reboot to apply)\n");
            }
            Err(code) => return refused(b"ota", name, code),
        }
    } else {
        match valued(c.rollback()) {
            Ok(1) => put(Role::Out, b"ota: already on the last good slot\n"),
            Ok(_) => put(Role::Out, b"ota: rolled back (reboot to apply)\n"),
            Err(code) => return refused(b"ota", name, code),
        }
    }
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
