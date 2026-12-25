// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native system from ring 3. Each module checks one kernel area through the calls a native program makes, and judges
//! a good path by its effect. The other side of a check is this image started again with `SYS_SPAWN_EX` as `<area>-<mode>`,
//! holding only what it is lent. No fork, nothing of another system's ABI.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use ntest::*;

mod caps;
mod dirs;
mod exhaust;
mod files;
mod ipc;
mod memory;
mod sched;

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: sys::StartupWord) -> ! {
    sys::startup_init(a1);
    if let Some(arg) = sys::arg(1) {
        sys::exit(run_mode(arg));
    }
    let mut t = Tap::new(b"");
    Line::new().end_with(b"[NTEST] start");
    type Run = fn(&mut Tap);
    let areas: [(&'static [u8], Run); 7] = [
        (&b"ipc"[..], ipc::run as Run),
        (&b"caps"[..], caps::run as Run),
        (&b"dirs"[..], dirs::run as Run),
        (&b"memory"[..], memory::run as Run),
        (&b"exhaust"[..], exhaust::run as Run),
        (&b"sched"[..], sched::run as Run),
        (&b"files"[..], files::run as Run),
    ];
    for (area, run) in areas {
        t.area = area;
        run(&mut t);
    }
    sys::exit(t.done())
}

/// `<area>-<mode>`: the area's `child` runs the mode and exits; it returns only for a mode it does not have.
fn run_mode(arg: &[u8]) -> i32 {
    let Some(dash) = arg.iter().position(|&b| b == b'-') else { return EXIT_NO_MODE };
    let (area, mode) = (&arg[..dash], &arg[dash + 1..]);
    match area {
        b"ipc" => ipc::child(mode),
        b"caps" => caps::child(mode),
        b"memory" => memory::child(mode),
        b"sched" => sched::child(mode),
        _ => {}
    }
    EXIT_NO_MODE
}
