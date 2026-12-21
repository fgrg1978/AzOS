// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Cookie a loaded node sends instead of a key agreement (Kconfig `RPC_COOKIE`).
//!
//! A MAC over the source address and node id. The key is derived from this node's
//! static key, the boot epoch, and the rotation period. The answerer stores nothing.
//! mac1 is checked first on every Hello. One that is not from the named node costs a single MAC.
//! Taken off the link, the cookie is useless.

use azos_crypto::ct::secure_zero;
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::noise::StaticDh;

use crate::NodeId;

pub const COOKIE_BYTES: usize = 16;
pub const TAG_BYTES: usize = 16;
pub const REPLY_BYTES: usize = COOKIE_BYTES + TAG_BYTES;

/// Pair key for a peer, kept while the topology pins `pk`.
/// `key_ok` false means `pk` yields no shared secret. That answer is cached as well.
pub struct Pair {
    pub used: bool,
    pub key_ok: bool,
    pub peer: NodeId,
    pub pk: [u8; 32],
    pub key: [u8; 32],
}

impl Pair {
    pub const NONE: Pair = Pair { used: false, key_ok: false, peer: 0, pk: [0; 32], key: [0; 32] };
}

fn first16(d: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

pub fn pair_key(dh: &impl StaticDh, peer_pk: &[u8; 32]) -> Option<[u8; 32]> {
    let mut ss = dh.dh(peer_pk)?;
    let key = hmac_sha256(&ss, &[b"azos-rpc cookie pair key v1"]);
    secure_zero(&mut ss);
    Some(key)
}

pub fn root_key(dh: &impl StaticDh) -> Option<[u8; 32]> {
    crate::keys::derive(dh, b"azos-rpc cookie secret v1")
}

pub fn cookie(root: &[u8; 32], epoch: u32, period: u64, src: &[u8], node: NodeId) -> [u8; COOKIE_BYTES] {
    let src = if cfg!(feature = "rpc-cookie-addr-canary") { &[][..] } else { src };
    let mut secret = hmac_sha256(root, &[&epoch.to_le_bytes(), &period.to_le_bytes()]);
    let len = (src.len() as u32).to_le_bytes();
    let c = first16(&hmac_sha256(&secret, &[&len, src, &node.to_le_bytes()]));
    secure_zero(&mut secret);
    c
}

pub fn reply_tag(pair: &[u8; 32], head: &[u8], cookie: &[u8]) -> [u8; TAG_BYTES] {
    first16(&hmac_sha256(pair, &[b"azos-rpc cookie reply", head, cookie]))
}

pub fn mac1(pair: &[u8; 32], head: &[u8], noise: &[u8]) -> [u8; crate::wire::MAC1_BYTES] {
    let head = if cfg!(feature = "rpc-hello-mac1-head-canary") { &[][..] } else { head };
    first16(&hmac_sha256(pair, &[b"azos-rpc mac1", head, noise]))
}

pub fn ack_mac(pair: &[u8; 32], head: &[u8], noise: &[u8]) -> [u8; crate::wire::ACK_MAC_BYTES] {
    let head = if cfg!(feature = "rpc-ack-mac-head-canary") { &[][..] } else { head };
    first16(&hmac_sha256(pair, &[b"azos-rpc ack mac", head, noise]))
}

pub fn mac2(pair: &[u8; 32], cookie: &[u8], head: &[u8], rest: &[u8]) -> [u8; crate::wire::MAC2_BYTES] {
    let mut key = *pair;
    if cfg!(feature = "rpc-cookie-key-canary") {
        key = [0; 32];
        key[..cookie.len()].copy_from_slice(cookie);
    }
    let m = first16(&hmac_sha256(&key, &[b"azos-rpc mac2", cookie, head, rest]));
    secure_zero(&mut key);
    m
}
