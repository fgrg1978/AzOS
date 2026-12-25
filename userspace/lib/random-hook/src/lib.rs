// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The std port's entropy source for both versions of getrandom.
#![cfg_attr(target_os = "azos", feature(random))]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_os = "azos")]
use std::random::{DefaultRandomSource, RandomSource};

#[cfg(target_os = "azos")]
fn kernel_pool(buf: &mut [u8]) -> Result<(), getrandom02::Error> {
    DefaultRandomSource.fill_bytes(buf);
    Ok(())
}

#[cfg(target_os = "azos")]
getrandom02::register_custom_getrandom!(kernel_pool);

/// # Safety
/// `dest` names `len` writable, possibly uninitialized bytes.
#[cfg(any(test, all(target_os = "azos", feature = "v04")))]
pub(crate) unsafe fn fill_buffer(dest: *mut u8, len: usize, fill: impl FnOnce(&mut [u8])) {
    if len != 0 {
        // SAFETY: initialize the foreign buffer before forming a byte slice.
        unsafe { dest.write_bytes(0, len) };
        fill(unsafe { std::slice::from_raw_parts_mut(dest, len) });
    }
}

/// # Safety
/// getrandom guarantees the buffer's size and writability.
#[cfg(all(target_os = "azos", feature = "v04"))]
#[no_mangle]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom04::Error> {
    // SAFETY: the caller's contract.
    unsafe { fill_buffer(dest, len, |buf| DefaultRandomSource.fill_bytes(buf)) };
    Ok(())
}
