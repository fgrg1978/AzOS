// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Constant-time and secret-erasure primitives.

/// Lengths are public. For equal lengths the comparison visits every byte.
/// The accumulator passes through a compiler barrier to discourage an early-exit comparison.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Overwrite `buf` with zeros in a way the optimiser may not elide.
#[inline]
pub fn secure_zero<T: azos_crng::Zeroable>(buf: &mut [T]) {
    azos_crng::wipe(buf);
}

/// The scrub must cover the deepest HMAC or HKDF stack on every supported ISA.
pub const STACK_SCRUB_BYTES: usize = 3072;

/// HMAC and HKDF leave key material in returned stack frames. Keep this call
/// out of line so its scrub area overlaps those frames.
#[inline(never)]
pub fn scrub_stack() {
    azos_crng::scrub_area::<{ STACK_SCRUB_BYTES / 8 }>();
}

pub use azos_crng::scrub_area;
