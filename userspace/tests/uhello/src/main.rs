// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez


#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    sys::println(b"[uhello] Rust user-space ELF running");
    // The word names nothing: the trap is what is refused.
    let nothing = sys::CapRef::<sys::targets::Endpoint>::from_nonzero(core::num::NonZeroUsize::MIN);
    let _ = sys::ipc::call(nothing, [0; sys::ipc::WORDS]);
    sys::println(b"[uhello] FAILED: a fast IPC call outside the UHELLO.ELF profile was answered");
    sys::exit(1);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(1);
}
