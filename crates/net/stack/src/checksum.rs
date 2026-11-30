// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kept out of `ip.rs`, which pulls in the link layer. A host test that copied the sum would agree with itself on a wrong value; `tcp::handle_checked` verifies against this.

/// Unfolded pseudo-header sum (RFC 793 §3.1, RFC 768). Callers add the segment body before folding.
pub fn pseudo_checksum(src: &[u8; 4], dst: &[u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += len as u32;
    sum
}

pub fn sum_be16(sum: u32, data: &[u8]) -> u32 {
    // SAFETY: `u64` has no invalid bit patterns; `align_to` only splits.
    let (head, mid, tail) = unsafe { data.align_to::<u64>() };
    let mut acc: u64 = 0;
    for &w in mid {
        let (s, carry) = acc.overflowing_add(w);
        acc = s + carry as u64;
    }
    acc = (acc & 0xFFFF_FFFF) + (acc >> 32);
    acc = (acc & 0xFFFF_FFFF) + (acc >> 32);
    acc = (acc & 0xFFFF) + (acc >> 16);
    acc = (acc & 0xFFFF) + (acc >> 16);
    acc = (acc & 0xFFFF) + (acc >> 16);
    let native = acc as u16;
    // A native word of `mid` holds bytes (k, k+1); k has the parity of `head.len()`. Little-endian swaps when k is even (odd k is already network order). Big-endian is reversed.
    let odd = head.len() & 1 == 1;
    let mid_be = if cfg!(target_endian = "little") != odd { native.swap_bytes() } else { native };
    let mut s = sum as u64 + mid_be as u64;
    for (j, &b) in head.iter().enumerate() {
        s += if j & 1 == 0 { (b as u64) << 8 } else { b as u64 };
    }
    let base = head.len() + mid.len() * 8;
    for (j, &b) in tail.iter().enumerate() {
        s += if (base + j) & 1 == 0 { (b as u64) << 8 } else { b as u64 };
    }
    s = (s & 0xFFFF_FFFF) + (s >> 32);
    s = (s & 0xFFFF_FFFF) + (s >> 32);
    s as u32
}
