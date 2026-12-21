// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Node RPC server rows and the decision-server grants they carry.

use super::*;

/// The proxy endpoint of `decisions` (`endpoint.rpc-decisions`): the local face
/// of the decision server of the peer node. The name starts with
/// [`PROXY_PREFIX`](crate::types::PROXY_PREFIX), which is what makes the kernel
/// treat it as a proxy (a real-time caller is refused) and `neverallow` allow
/// only `RPCSRV.ELF` to serve it.
pub(super) const RPC_DECISIONS_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_RPC_DECISIONS), transfer: false, ops: 0,
};

/// The server half of the proxy: `READ` claims it for `RPCSRV.ELF`.
pub(super) const RPC_DECISIONS_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_RPC_DECISIONS), transfer: false, ops: 0,
};

pub(super) const RESOURCE_ENDPOINT_RPC_DECISIONS: &[u8] = b"endpoint.rpc-decisions";

/// What `RPCSRV.ELF` may lend to a peer: the call right on
/// `endpoint.decisions` with `DUP` and `TRANSFER` (`transfer = true`), from which it derives
/// each peer session's attenuated, expiring warrant. `WRITE` claims no
/// service: `DECISD.ELF` stays the server.
pub(super) const DECISIONS_LEND: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DECISIONS), transfer: true, ops: 0,
};

/// Frame budget of `RPCSRV.ELF`: image, stack, a second thread's stack and its
/// static buffers (the engine's three message buffers, the reassembly slots,
/// the sessions with their dedupe windows: about 130 KiB); no heap.
pub(super) const RPCSRV_MEM_PAGES: u32 = 128;

/// `RPCSRV.ELF`'s authority: to serve the proxy of each service it carries, and
/// to lend what its `export` key names. The classes and exports come from
/// Kconfig `RPC_PEER_NODE` here; a signed topology states its own.
///
/// Plus the two secrets of the Noise handshake, `READ` on each of the kernel's
/// `entropy` (the ephemeral keys) and `READ` on `linkkey` masked to `node_dh`
/// ([`LINK_KEY_IDENTITY`]: the node's static key, derived from the board key, which the task never
/// reads); the seccomp row lists the same two interfaces.
pub(super) const RPCSRV_CAPS: &[CapSpec] = &[
    RPC_DECISIONS_SERVE,
    DECISIONS_LEND,
    ENTROPY_READ,
    LINK_KEY_IDENTITY,
    // Its view of the topology: the peers, the exports of what it holds.
    INSPECT_RPC_CAP,
    // This boot's number, the boot epoch the peers order Hellos by.
    INSPECT_DEVICE_CAP,
];

/// Frame budget of `RPCQUIC.ELF`: a `std` image of about 1 MiB (250 pages), the
/// stack and a thread's, and the heap: the connection's state, its stream
/// buffers and the TLS handshake's.
pub(super) const RPCQUIC_MEM_PAGES: u32 = 1024;

/// `RPCQUIC.ELF`'s authority: `READ` on the kernel's `entropy` endpoint.
pub(super) const RPCQUIC_CAPS: &[CapSpec] = &[ENTROPY_READ];

/// The peer's static Noise key of Kconfig `RPC_PEER_NOISE_PK` (64 hex digits)
/// as a list of one key, or none when the option is empty. A value that is not
/// 64 hex digits (or is all zero) is a configuration error: the build says so
/// rather than pin nothing.
pub(super) fn rpc_peer_noise_pk() -> Option<[u8; 32]> {
    let t = azos_limits::RPC_PEER_NOISE_PK.as_bytes();
    if t.is_empty() {
        return None;
    }
    assert!(t.len() == 64, "RPC_PEER_NOISE_PK must be 64 hex digits");
    let nib = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("RPC_PEER_NOISE_PK must be 64 hex digits"),
    };
    let mut k = [0u8; 32];
    for (i, o) in k.iter_mut().enumerate() {
        *o = nib(t[2 * i]) << 4 | nib(t[2 * i + 1]);
    }
    assert!(k != [0u8; 32], "RPC_PEER_NOISE_PK must not be all zero");
    Some(k)
}
