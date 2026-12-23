// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[inline]
fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

/// SipHash over whole little-endian message words.
#[inline]
pub(super) fn siphash<const C: usize, const D: usize>([k0, k1]: [u64; 2], words: &[u64]) -> u64 {
    let mut v = [k0 ^ 0x736f_6d65_7073_6575, k1 ^ 0x646f_7261_6e64_6f6d,
                 k0 ^ 0x6c79_6765_6e65_7261, k1 ^ 0x7465_6462_7974_6573];
    let length_word = (words.len() as u64) << 59;
    for &w in words.iter().chain(core::iter::once(&length_word)) {
        v[3] ^= w;
        for _ in 0..C { round(&mut v); }
        v[0] ^= w;
    }
    v[2] ^= 0xff;
    for _ in 0..D { round(&mut v); }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[inline]
pub(super) fn sip13(key: [u64; 2], words: &[u64]) -> u64 {
    siphash::<1, 3>(key, words)
}

#[inline]
pub(super) fn header_sum(key: [u64; 2], p: usize, w0: u64, front: u32) -> u32 {
    sip13(key, &[p as u64, w0, u64::from(front)]) as u32 | 1
}
