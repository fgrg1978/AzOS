// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The cookie a loaded node sends instead of a key agreement (Kconfig `RPC_COOKIE`).
//!
//! A forged Hello costs a key agreement and names its node in plaintext, so no
//! budget keyed by that id tells a forger from the peer. The cookie is a MAC of
//! the source address and node id under a secret of this node's static key, boot
//! epoch and rotation period; the answerer stores nothing for it. The reply is
//! tagged under the pair key (X25519 of the two static keys, once per peer), and
//! the next Hello ends in mac2 over that cookie. mac1 is checked first on every
//! Hello: one not from the named node costs one MAC. A cookie off the link is
//! useless to anyone else. The HelloAck's ack mac is the same check, before the
//! dialer's key agreements.

use azos_crypto::ct::secure_zero;
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::x25519::x25519_checked;

use crate::NodeId;

/// Bytes of a cookie.
pub const COOKIE_BYTES: usize = 16;
/// Bytes of the tag of a cookie reply.
pub const TAG_BYTES: usize = 16;
/// Bytes of a cookie reply's body: the cookie, then its tag.
pub const REPLY_BYTES: usize = COOKIE_BYTES + TAG_BYTES;

/// Pair key of a peer, kept while the topology pins `pk`. `key_ok` false: `pk` gives no shared secret, and that answer is kept too.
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

/// Pair key of `sk` and `peer_pk`, the same on both nodes. `None` for a low-order point.
pub fn pair_key(sk: &[u8; 32], peer_pk: &[u8; 32]) -> Option<[u8; 32]> {
    let mut ss = x25519_checked(sk, peer_pk)?;
    let key = hmac_sha256(&ss, &[b"azos-rpc cookie pair key v1"]);
    secure_zero(&mut ss);
    Some(key)
}

/// The root of this node's cookie secrets, from its static key.
pub fn root_key(sk: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(sk, &[b"azos-rpc cookie secret v1"])
}

/// Cookie of a Hello from `src` naming `node`, in rotation period `period` of boot `epoch`.
pub fn cookie(root: &[u8; 32], epoch: u32, period: u64, src: &[u8], node: NodeId) -> [u8; COOKIE_BYTES] {
    let src = if cfg!(feature = "rpc-cookie-addr-canary") { &[][..] } else { src };
    let mut secret = hmac_sha256(root, &[&epoch.to_le_bytes(), &period.to_le_bytes()]);
    let len = (src.len() as u32).to_le_bytes();
    let c = first16(&hmac_sha256(&secret, &[&len, src, &node.to_le_bytes()]));
    secure_zero(&mut secret);
    c
}

/// The tag of the cookie reply whose header is `head`.
pub fn reply_tag(pair: &[u8; 32], head: &[u8], cookie: &[u8]) -> [u8; TAG_BYTES] {
    first16(&hmac_sha256(pair, &[b"azos-rpc cookie reply", head, cookie]))
}

/// mac1 of the Hello (`head`, `noise`): one MAC proving a holder of the pair key.
pub fn mac1(pair: &[u8; 32], head: &[u8], noise: &[u8]) -> [u8; crate::wire::MAC1_BYTES] {
    let head = if cfg!(feature = "rpc-hello-mac1-head-canary") { &[][..] } else { head };
    first16(&hmac_sha256(pair, &[b"azos-rpc mac1", head, noise]))
}

/// Ack mac of the HelloAck (`head`, `noise`): one MAC proving the dialed node answered.
pub fn ack_mac(pair: &[u8; 32], head: &[u8], noise: &[u8]) -> [u8; crate::wire::ACK_MAC_BYTES] {
    let head = if cfg!(feature = "rpc-ack-mac-head-canary") { &[][..] } else { head };
    first16(&hmac_sha256(pair, &[b"azos-rpc ack mac", head, noise]))
}

/// mac2 of the Hello whose header is `head` and whose body up to mac2 is `rest`.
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
