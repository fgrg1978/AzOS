// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shared object of the Linux vDSO: build.rs and vdso.ld give it the Linux layout.
#![no_std]

use azos_linux_vdso::{VgetrandomState, __vdso_getrandom};

type Getrandom = unsafe extern "C" fn(*mut u8, usize, u32, *mut VgetrandomState, usize) -> isize;

#[used]
static GETRANDOM: Getrandom = __vdso_getrandom;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: address 1 is never mapped on any ISA; the fault ends the process and nothing follows it.
    unsafe { core::ptr::write_volatile(1 as *mut u8, 0) };
    loop {}
}
