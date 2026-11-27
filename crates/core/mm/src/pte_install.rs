// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A plain store after the empty read would overwrite the other writer's table.

use core::sync::atomic::{AtomicU64, Ordering};

/// `Err(cur)`: another writer installed `cur`. The caller adopts it and frees what it built for `new`.
#[inline]
pub fn install(slot: &AtomicU64, seen: u64, new: u64) -> Result<(), u64> {
    crate::pt::pt_cas(slot, seen, new).map(|_| ())
}

/// A word another writer installed is kept, and so is a reservation marker.
pub fn fill_empty(
    dst: &[AtomicU64],
    src: &[AtomicU64],
    empty: u64,
    valid: impl Fn(u64) -> bool,
    take: impl Fn(u64) -> bool,
) -> usize {
    let mut written = 0usize;
    for (d, s) in dst.iter().zip(src.iter()) {
        let w = s.load(Ordering::Relaxed);
        if !valid(w) || !take(w) {
            continue;
        }
        if install(d, empty, w).is_ok() {
            written += 1;
        }
    }
    written
}

/// A USER leaf under a shared kernel table would be mapped in every address space.
#[inline]
pub fn shadow_step(
    kt: usize,
    child: usize,
    kword: impl FnOnce() -> u64,
    is_table: impl Fn(u64) -> bool,
    phys: impl Fn(u64) -> usize,
) -> Result<usize, ()> {
    if kt == 0 {
        return Ok(0);
    }
    let w = kword();
    if !is_table(w) {
        return Ok(0);
    }
    let k = phys(w);
    if k == child { Err(()) } else { Ok(k) }
}

/// A device window the kernel-half merge copied. The kernel reaches the device through it.
#[inline]
pub fn user_may_modify(
    word: u64,
    valid: impl Fn(u64) -> bool,
    user: impl Fn(u64) -> bool,
    kernel_maps_same: impl FnOnce() -> bool,
) -> bool {
    !valid(word) || user(word) || !kernel_maps_same()
}
