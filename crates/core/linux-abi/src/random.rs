// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Entropy for Linux process startup and `getrandom(2)`.

use crate::errno::{EAGAIN, EFAULT, EINVAL};

pub const GRND_NONBLOCK: u32 = 1;
pub const GRND_RANDOM: u32 = 2;
pub const GRND_INSECURE: u32 = 4;
pub const GETRANDOM_MAX: usize = 256;

/// Linux accepts three flag bits. RANDOM and INSECURE are mutually exclusive.
pub fn getrandom_flags_ok(flags: u32) -> bool {
    flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) == 0
        && flags & (GRND_RANDOM | GRND_INSECURE) != (GRND_RANDOM | GRND_INSECURE)
}

/// An empty fill only probes readiness. The real fill can report a different
/// strength than that probe. Each copy stays inside one page, so a fault on
/// the next page still returns how many bytes were already written.
pub fn getrandom<const PAGE: usize>(
    addr: u64,
    len: u64,
    flags: u32,
    fail_closed: bool,
    source: Option<impl FnMut(&mut [u8]) -> bool>,
    mut copy_out: impl FnMut(u64, &[u8]) -> bool,
) -> i64 {
    const { assert!(PAGE.is_power_of_two() && PAGE >= GETRANDOM_MAX) };
    if !getrandom_flags_ok(flags) {
        return -EINVAL;
    }
    let Some(mut fill) = source else { return -EAGAIN };
    let strict = fail_closed || flags & GRND_INSECURE == 0;
    if strict && !fill(&mut []) {
        return -EAGAIN;
    }
    let n = len.min(GETRANDOM_MAX as u64) as usize;
    if n == 0 {
        return 0;
    }
    let mut buf = [0; GETRANDOM_MAX];
    let bytes = &mut buf[..n];
    let result = if !fill(bytes) && strict {
        -EAGAIN
    } else {
        let first = n.min(PAGE - (addr as usize & (PAGE - 1)));
        if !copy_out(addr, &bytes[..first]) {
            -EFAULT
        } else if first < n && !addr.checked_add(first as u64).is_some_and(|next| copy_out(next, &bytes[first..])) {
            first as i64
        } else {
            n as i64
        }
    };
    bytes.fill(0);
    core::hint::black_box(bytes);
    result
}

/// Sixteen bytes for the `AT_RANDOM` aux vector. The source fills every byte
/// and reports whether the draw was seeded. No source, and exec is refused.
pub fn at_random(require_seeded: bool, source: Option<fn(&mut [u8]) -> bool>) -> Option<[u8; 16]> {
    let fill = source?;
    let mut bytes = [0; 16];
    let seeded = fill(&mut bytes);
    (seeded || !require_seeded).then_some(bytes)
}
