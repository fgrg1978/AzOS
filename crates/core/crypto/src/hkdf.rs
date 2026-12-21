// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! HMAC-SHA256 (any key length) and HKDF-SHA256 (RFC 5869).
//! Keyed state is wiped on drop. Stack the hash crates leave is scrubbed on return.

use crate::ct::scrub_stack;
use crate::sha256::{Digest, Hasher};
use hmac::{Hmac, Mac};

pub const HASH_LEN: usize = 32;
/// RFC 5869 §2.3: L <= 255 * HashLen.
pub const MAX_OKM: usize = 255 * HASH_LEN;

type Hkdf = hkdf::Hkdf<Hasher>;

/// `HMAC-SHA256(key, parts[0] || parts[1] || ...)` (RFC 2104).
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Digest {
    let tag = hmac_inner(key, parts);
    scrub_stack();
    tag
}

/// HKDF-Extract. An empty salt is HashLen zeros (RFC 5869 §2.2). HMAC's zero padding is the same.
pub fn extract(salt: &[u8], ikm: &[u8]) -> Digest {
    let prk = extract_inner(salt, ikm);
    scrub_stack();
    prk
}

/// HKDF-Expand into `okm`. False, and nothing written, when `okm.len() > MAX_OKM`.
pub fn expand(prk: &[u8; HASH_LEN], info: &[u8], okm: &mut [u8]) -> bool {
    let ok = expand_inner(prk, info, okm);
    scrub_stack();
    ok
}

pub fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> bool {
    let ok = hkdf_inner(salt, ikm, info, okm);
    scrub_stack();
    ok
}

// Out of line so these frames sit where `scrub_stack` wipes.

#[inline(never)]
fn hmac_inner(key: &[u8], parts: &[&[u8]]) -> Digest {
    let Ok(mut mac) = <Hmac<Hasher> as Mac>::new_from_slice(key) else {
        unreachable!("HMAC takes a key of any length")
    };
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

#[inline(never)]
fn extract_inner(salt: &[u8], ikm: &[u8]) -> Digest {
    Hkdf::extract(Some(salt), ikm).0.into()
}

#[inline(never)]
fn expand_inner(prk: &[u8; HASH_LEN], info: &[u8], okm: &mut [u8]) -> bool {
    Hkdf::from_prk(prk).is_ok_and(|h| h.expand(info, okm).is_ok())
}

#[inline(never)]
fn hkdf_inner(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> bool {
    Hkdf::new(Some(salt), ikm).expand(info, okm).is_ok()
}
