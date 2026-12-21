// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The board key is also the DICE device seed, and it lives in a sector no USB host can address. The raw key never leaves the kernel.
//! `READ` on `linkkey` returns public keys and Diffie-Hellman results only, never a private key. There is no write path. One key per board, so the endpoint carries no resource.

use crate::outcome::Out;
use azos_idl::azos_interface;

/// Interface id, ASCII "LKEY".
pub const LINK_KEY_ID: u32 = 0x4C4B_4559;
/// Four little-endian words. 32 bytes.
pub const KEY_WORDS: usize = 4;
/// `OP_MASK` bit for [`LinkKey::node_dh`] only: bit 5, because ops are numbered from 1 and `node_dh` is op 5.
pub const NODE_DH_OPS: u64 = 1 << 5;

/// Op numbers are explicit: 1 returned the link's static private key, 2 the node key and 4 the public key of the retired `Noise_XX` identity. None is reused, so a stale mask for them admits nothing.
#[azos_interface(id = 0x4C4B_4559, level = 2)]
pub trait LinkKey {
    /// Companion X25519 public key, four little-endian words: `noise_pk` of `[peer.companion]`, the `Noise_IK` pin.
    /// `NO_RESOURCE` if that row is missing or pins no key: the link then has no companion and does not start. Needs `READ`.
    #[op = 3]
    fn companion_pk(&mut self) -> Out<[u64; KEY_WORDS]>;

    /// X25519 of `peer` with the key of the service bound to the caller's image digest. The key derives from the board's DICE secret and the row name, qualified by signer and package name for a packaged service. The base point gives its public half.
    /// Every version of a service keeps this key across boots and updates; another service gets another. `NOT_READY` without a seed or a measurement, `DENIED` for a measurement bound to no row, `BAD_ARGUMENT` for a low-order `peer`. Needs `READ`. [`NODE_DH_OPS`] allows this op and no other.
    #[op = 5]
    fn node_dh(&mut self, peer: [u64; KEY_WORDS]) -> Out<[u64; KEY_WORDS]>;

    /// X25519 of `peer` with the link's static private key (the board seed's `RobotStatic` key); the key stays in the kernel and the base point gives its public half, which the `Noise` handshake of the link shows.
    /// `NOT_READY` if the board key is absent, `BAD_ARGUMENT` for a low-order `peer`. Needs `READ`.
    #[op = 6]
    fn link_dh(&mut self, peer: [u64; KEY_WORDS]) -> Out<[u64; KEY_WORDS]>;

    /// Static Noise pin for this node in the installed signed topology. Needs READ.
    #[op = 7]
    fn peer_pk(&mut self, node: u32) -> Out<[u64; KEY_WORDS]>;
}
