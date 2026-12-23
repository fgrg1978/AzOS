// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Object budgets sized from the RAM detected at boot.

const PAGE_BYTES: usize = 1usize << crate::PAGE_SHIFT;

/// Floor of the square root of `n`.
pub const fn isqrt(n: usize) -> usize {
    let mut rem = n;
    let mut root = 0usize;
    let mut bit = 1usize << (usize::BITS - 2);
    while bit > n {
        bit >>= 2;
    }
    while bit != 0 {
        let step = root.saturating_add(bit);
        if rem >= step {
            rem -= step;
            root = (root >> 1).saturating_add(bit);
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

/// Objects for `ram_pages` of RAM: `per_isqrt * isqrt(MiB)`, never more than
/// `1/share` of RAM in `obj_size` objects nor `max`, never under `min(floor, max)`.
pub const fn sublinear(
    ram_pages: usize,
    per_isqrt: u32,
    share: u32,
    obj_size: usize,
    floor: usize,
    max: usize,
) -> usize {
    let ram_bytes = ram_pages.saturating_mul(PAGE_BYTES);
    let ram_mib = ram_bytes >> 20;
    #[cfg(not(feature = "tcp-sizing-linear-canary"))]
    let curve = (per_isqrt as usize).saturating_mul(isqrt(ram_mib));
    #[cfg(feature = "tcp-sizing-linear-canary")]
    let curve = {
        let _ = per_isqrt;
        ram_mib / 4
    };
    let share = if share == 0 { 1 } else { share as usize };
    let obj_size = if obj_size == 0 { 1 } else { obj_size };
    let hard = (ram_bytes / share) / obj_size;
    let mut n = curve;
    if hard < n {
        n = hard;
    }
    if max < n {
        n = max;
    }
    let low = if floor < max { floor } else { max };
    if n < low {
        n = low;
    }
    n
}
