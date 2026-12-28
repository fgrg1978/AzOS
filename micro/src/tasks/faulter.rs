// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_libsys as sys;
use azos_micro::kernel::StartInfo;

pub extern "C" fn main(_region: usize, _info: &'static StartInfo) -> ! {
    sys::print(b"[FAULTER] storing into the code window\n");
    // SAFETY: deliberately not: the PMP entry for the window has no W.
    unsafe { core::ptr::write_volatile(azos_limits::MICRO_RAM_BASE as *mut u32, 0) };
    sys::print(b"[FAULTER] FAIL the store was not refused\n");
    sys::exit(3)
}
