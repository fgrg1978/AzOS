// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The cookie a node under load answers a Hello with, in place of a key
//! agreement.
//!
//! A forged Hello costs its receiver a key agreement before it fails, and the
//! node id it names travels in plaintext, so no budget keyed by it can tell a
//! forger from the peer. Under load (Kconfig `RPC_COOKIE`) the answerer asks
//! for proof first, at the price of a few MACs and no key agreement: that the
//! dialer receives what is sent to the node it names, at the source address
//! its Hello came from, and that it holds that node's static key.
//!
//! * The **cookie** is a MAC over the Hello's source address and node id, under
//!   a secret derived from this node's static key, its boot epoch and the
//!   current rotation period (`RPC_COOKIE_ROTATE_S`). The answerer keeps no
//!   state for it: it computes it again from the next Hello, and a cookie of
//!   another period or another address is another value.
//! * The **reply** ([`crate::wire::Kind::CookieReply`]) carries the cookie and a
//!   tag under the **pair key**, so the dialer takes a cookie only from the
//!   node it dials.
//! * The dialer's next Hello ends in **mac2**, a MAC under the pair key over the
//!   cookie and the whole Hello before it (header, Noise message, mac1).
//!
//! Every Hello also carries **mac1** (Kconfig `RPC_HELLO_MAC1`), a MAC under the
//! pair key over its header and Noise message, checked before anything else: a
//! Hello not made by the node it names costs one MAC, under load or not. The
//! cookie then binds what mac1 cannot: the source address and the period. The
//! answer, a HelloAck, ends in an **ack mac** under the same key over its header
//! and Noise message, which the dialer checks before its key agreements.
//!
//! The pair key is derived from the X25519 of the two nodes' static keys,
//! which only those two can compute; each computes it once per peer, never per
//! Hello. A cookie read off the link is therefore of no use to anyone else,
//! wherever they send from.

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

/// The cookie key of a peer, kept for as long as the topology pins `pk` to it.
/// `key_ok` false: `pk` gives no shared secret, and that answer is kept too.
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

/// The pair key of this node (static key `sk`) and the peer whose static
/// public key is `peer_pk`: the same on both nodes. `None` for a key that
/// gives no shared secret (a low-order point).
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

/// The cookie of a Hello from `src` naming `node`, in rotation period `period`
/// of boot `epoch`.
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

/// The mac1 of the Hello whose header is `head` and whose Noise message is
/// `noise`: proof, for one MAC, that it comes from a holder of the pair key.
pub fn mac1(pair: &[u8; 32], head: &[u8], noise: &[u8]) -> [u8; crate::wire::MAC1_BYTES] {
    let head = if cfg!(feature = "rpc-hello-mac1-head-canary") { &[][..] } else { head };
    first16(&hmac_sha256(pair, &[b"azos-rpc mac1", head, noise]))
}

/// The ack mac of the HelloAck whose header is `head` and whose Noise message
/// is `noise`: proof, for one MAC, that the node dialed made the answer.
pub fn ack_mac(pair: &[u8; 32], head: &[u8], noise: &[u8]) -> [u8; crate::wire::ACK_MAC_BYTES] {
    let head = if cfg!(feature = "rpc-ack-mac-head-canary") { &[][..] } else { head };
    first16(&hmac_sha256(pair, &[b"azos-rpc ack mac", head, noise]))
}

/// The mac2 of the Hello whose header is `head` and whose body up to mac2
/// (Noise message and mac1) is `rest`.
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
