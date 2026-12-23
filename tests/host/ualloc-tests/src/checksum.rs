// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::{free, is, poke, LARGE_SIZE};
use crate::model::*;
use azos_ualloc::engine::{Fault, Sys, HDR, LARGE};
use std::hash::{DefaultHasher, Hasher};

#[path = "../../../../userspace/lib/ualloc/src/sip.rs"]
mod sip;

const VECTOR_KEY: [u64; 2] = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];

#[test]
fn sip24_reference_vectors() {
    // The reference vectors_sip64 for messages of 0, 8, 16 and 24 bytes.
    let words = [VECTOR_KEY[0], VECTOR_KEY[1], 0x1716_1514_1312_1110];
    let tags = [0x726f_db47_dd0e_0e31, 0x93f5_f579_9a93_2462,
                0x3f2a_cc7f_57c2_9bdb, 0xb8ad_50c6_f649_af94];
    for (n, tag) in tags.into_iter().enumerate() {
        assert_eq!(sip::siphash::<2, 4>(VECTOR_KEY, &words[..n]), tag);
    }
}

// The stable host library's DefaultHasher::new wraps SipHasher13 with zero keys.
fn rust_sip13(words: &[u64]) -> u64 {
    let mut h = DefaultHasher::new();
    for w in words { h.write(&w.to_le_bytes()); }
    h.finish()
}

#[test]
fn sip13_matches_rust_core() {
    let words = [0, u64::MAX, VECTOR_KEY[0], VECTOR_KEY[1]];
    for n in 0..=words.len() {
        assert_eq!(sip::sip13([0; 2], &words[..n]), rust_sip13(&words[..n]));
    }
}

#[test]
fn old_header_tag_refused() {
    // Recorded legacy tag for this address, seed prefix and allocated 64-byte slot.
    let w0 = (1 << 56) | (2 << 48) | 48;
    assert_ne!(sip::header_sum(VECTOR_KEY, 0x1010, w0, 0), 0x6d0d_b485);
}

#[test]
fn unkeyed_header_refused() {
    let mut h = heap(plain(), Some(5));
    let mut refused = 0;
    for size in [41u64, 42, 43] {
        let p = h.alloc(size as usize, HDR);
        let w0 = (1 << 56) | (2 << 48) | size;
        let public_tag = rust_sip13(&[p as u64, w0, 0]) as u32 | 1;
        for (i, b) in public_tag.to_ne_bytes().into_iter().enumerate() {
            poke(p as usize - 4 + i, b);
        }
        if is(fault_of(|| free(&mut h, p)), Fault::HeaderCorrupt) { refused += 1; }
    }
    // Allow an incidental collision in a truncated tag.
    assert!(refused > 0, "free accepted every public tag");
}

fn model_keys(seed: u64) -> ([u64; 2], [u64; 2]) {
    let mut bytes = [0; 32];
    Model::new(Some(seed)).entropy(&mut bytes);
    let word = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
    ([word(0), word(8)], [word(16), word(24)])
}

#[test]
fn live_header_matches_seed() {
    let mut h = heap(plain(), Some(7));
    let (key, _) = model_keys(7);
    let size = LARGE_SIZE;
    let p = h.alloc(size, 256) as usize;
    let &(base, _) = h.sys().mapped.last().unwrap();
    let front = (p - HDR - base) as u64;
    assert_ne!(front, 0);
    let w0 = (1 << 56) | (u64::from(LARGE) << 48) | size as u64;
    let tag = sip::sip13(key, &[p as u64, w0, front]) as u32 | 1;
    // SAFETY: the live, aligned header occupies the preceding two words.
    let w1 = unsafe { ((p - 8) as *const u64).read() };
    assert_eq!(w1, (u64::from(tag) << 32) | front);
    free(&mut h, p as *mut u8);
}

#[test]
fn placement_follows_keyed_counter() {
    let mut h = heap(hardened(), Some(7));
    let (_, key) = model_keys(7);
    // Each large allocation draws once. Compare user-visible offsets in each mapping.
    for counter in 0..16 {
        let p = h.alloc(LARGE_SIZE, HDR) as usize;
        let &(base, len) = h.sys().mapped.last().unwrap();
        let slots = (len - LARGE_SIZE) / HDR;
        let draw = sip::sip13(key, &[counter]) >> 32;
        assert_eq!(p - base, HDR * (1 + ((draw * slots as u64) >> 32) as usize));
    }
}

#[test]
fn link_mask_uses_empty_message() {
    let mut h = heap(plain(), Some(7));
    let p = h.alloc(48, HDR);
    free(&mut h, p);
    // SAFETY: the model retains the mapped slot. Its first payload word holds the null link.
    let link = unsafe { p.cast::<u64>().read() };
    assert_eq!(link, sip::sip13(model_keys(7).0, &[]));
}
