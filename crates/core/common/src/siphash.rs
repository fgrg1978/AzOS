// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A short keyed hash for tables and names that others put things into.

fn le(s: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w[..s.len()].copy_from_slice(s);
    u64::from_le_bytes(w)
}

fn sipround(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]); v[1] = v[1].rotate_left(13) ^ v[0]; v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]); v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]); v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]); v[1] = v[1].rotate_left(17) ^ v[2]; v[2] = v[2].rotate_left(32);
}

/// SipHash-2-4: whoever does not know `k` can neither foretell the hash of `m` nor make two messages that share one.
pub fn siphash24(k: &[u64; 2], m: &[u8]) -> u64 {
    let mut v = [k[0] ^ 0x736f_6d65_7073_6575, k[1] ^ 0x646f_7261_6e64_6f6d,
                 k[0] ^ 0x6c79_6765_6e65_7261, k[1] ^ 0x7465_6462_7974_6573];
    let tail = m.len() & !7;
    let mut absorb = |w: u64| { v[3] ^= w; sipround(&mut v); sipround(&mut v); v[0] ^= w; };
    for c in m[..tail].chunks_exact(8) { absorb(le(c)); }
    absorb(le(&m[tail..]) | (m.len() as u64) << 56);
    v[2] ^= 0xff;
    for _ in 0..4 { sipround(&mut v); }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}
