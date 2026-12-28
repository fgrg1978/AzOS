// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `NTFILES.ELF`: the children of the `files` area of `NTEST.ELF`, started as `files-<mode>`. Its row alone holds what the area
//! needs: its scratch under `/tmp`, the directory `/fat/NTEST.D` and three ports. A mode prints its checks and exits with their
//! counts, for the parent to add up. Started with no mode, as the autorun program of a gate row, it is one boot of [`cut`].

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use ntest::{Tap, EXIT_NO_MODE};

mod cut;
mod fill;
mod full;
mod names;
mod race;
mod record;
mod tcp;

#[sys::main]
fn main() -> i32 {
    let Some(arg) = sys::arg(1) else { cut::run() };
    let Some(mode) = arg.strip_prefix(b"files-") else { return EXIT_NO_MODE };
    let mut t = Tap::new(b"files");
    match mode {
        b"full" => full::run(&mut t),
        b"names" => names::run(&mut t),
        b"tcp" => tcp::run(&mut t),
        b"race-judge" => race::judge(&mut t),
        _ => return race::task(mode).unwrap_or(EXIT_NO_MODE),
    }
    t.code()
}
