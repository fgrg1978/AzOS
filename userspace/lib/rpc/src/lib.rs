// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Transparent RPC: a proxy endpoint is called like a local service, and the peer runs it on the real one.
//!
//! Sessions are Noise IK under the topology's pinned static keys. A node serves
//! only an interface its row exports to the peer's class. Calls carry a warrant
//! token chained under the session key; a `QUOTA` is counted per lineage, so
//! narrowing a token never renews it. A broken session revokes everything minted
//! over it, and waiters hear `NoConnection` (outcome unknown), not `PeerDied`.
//! A withdrawn export is revoked on the peers within a bound; silence breaks
//! that session. Delivery is the op's: idempotent ops resend, at-most-once ops
//! resend one number and never run twice, once-only ops are sent once, and an
//! op with no delivery crosses no link. Clock, capabilities, keys and datagrams
//! are [`Host`] and [`Link`], one datagram per frame.
#![no_std]
#![forbid(unsafe_code)]

pub mod chan;
pub mod cookie;
pub mod engine;
pub mod journal;
pub mod keys;
pub mod policy;
pub mod session;
pub mod wire;

pub use azos_abi::ipc_msg::MsgDesc;
pub use engine::{Call, Rpc, Started};
pub use policy::{Policy, Service};
pub use session::State;

/// Non-zero node id, the one the topology's `[peer.NAME]` lists.
pub type NodeId = u32;

/// Set when the rest of a boot epoch is the device's boot count. The Hello prologue binds the header, so a Hello cannot change what the bit claims.
pub const EPOCH_ORDERED: u32 = 1 << 31;

/// The epoch of boot number `count`; `None` for 0 or a count past the bit.
pub const fn ordered_epoch(count: u32) -> Option<u32> {
    if count == 0 || count >= EPOCH_ORDERED { None } else { Some(count | EPOCH_ORDERED) }
}

/// Unordered epoch from `raw` (a clock or a pid). Never 0.
pub const fn unordered_epoch(raw: u32) -> u32 {
    (raw & !EPOCH_ORDERED) | 1
}

/// Whether `hello` is ordered against `kept`. Only when both are boot counts; an unordered epoch is judged inside itself, and neither blocks nor is blocked by a counted boot.
pub fn by_order(kept: u32, hello: u32) -> bool {
    if cfg!(feature = "rpc-epoch-floor-canary") {
        return false;
    }
    let hello = if cfg!(feature = "rpc-epoch-mixed-canary") { EPOCH_ORDERED } else { hello };
    kept & hello & EPOCH_ORDERED != 0
}

/// Sessions at once (one per peer node).
pub const MAX_SESSIONS: usize = 4;
/// Most entries in a session's dedupe window (Kconfig `RPC_DEDUPE_WINDOW` is at most this).
pub const DEDUPE_CAP: usize = 16;
/// Bytes of a reply the dedupe window keeps. A larger one is dropped, and a repeat finds its outcome unknown.
pub const REPLY_KEEP: usize = 512;
/// Interfaces a session can carry each way.
pub const IFACES_MAX: usize = 8;
/// Warrants held at once, keyed by interface and caveat set. The soonest to lapse is closed to make room.
pub const WARRANTS_MAX: usize = 16;
/// `QUOTA` budgets counted at once. A spent budget is never evicted, so a new lineage is refused when the table is full.
pub const QUOTAS_MAX: usize = 16;
/// Re-minted objects held at once. The soonest to lapse is closed, and its lent copy with it.
pub const MINTED_CAP: usize = 16;
/// Calls remembered as having spent their `QUOTA`, so a resend within the caller's patience does not pay again.
pub const PAID_KEPT: usize = 8;
/// Records of the provenance journal.
pub const JOURNAL_CAP: usize = 32;

/// Unordered [`Config::epoch`] when this boot keeps no count, drawn from `entropy`. A task id or the boot clock would repeat next boot, and the peer would take the new sessions for the old ones.
pub fn boot_epoch(entropy: [u8; 4]) -> u32 {
    #[cfg(feature = "badge-from-pid-canary")]
    let entropy = {
        let _ = entropy;
        [7, 0, 0, 0]
    };
    unordered_epoch(u32::from_le_bytes(entropy))
}

/// The server's settings (Kconfig `RPC_*`, read by `rpcsrv`'s `main`).
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// This node's id.
    pub node: NodeId,
    /// This boot's epoch. A different one under the same node id ends the sessions the peer had.
    pub epoch: u32,
    /// How long a warrant, or a lent copy of a re-minted object, lives.
    pub warrant_ttl_ns: u64,
    /// Entries of a session's dedupe window (1 to [`DEDUPE_CAP`]).
    pub dedupe_window: usize,
    /// Resends before a call is given up. A once-only op is sent once.
    pub retries: u8,
    /// How long to wait for an answer before a resend.
    pub rto_ns: u64,
    /// Silence after which a session is probed.
    pub ping_ns: u64,
    /// Unanswered probes or calls in a row after which a session is broken.
    pub miss_limit: u8,
    /// Check every Hello's mac1 ([`crate::cookie::mac1`]) before anything else.
    pub mac1: bool,
    /// Under load, answer a Hello that has no valid mac2 with a cookie instead of a key agreement.
    pub cookie: bool,
    /// How long one secret makes the same cookies.
    pub cookie_rotate_ns: u64,
    /// Key agreements begun in one `rto` window, over every peer, after which a Hello needs a cookie.
    pub cookie_load: u8,
}

/// The host the server runs on: the clock, the capability and memory calls.
pub trait Host {
    /// Monotonic nanoseconds on this node's clock.
    fn now_ns(&mut self) -> u64;
    /// One line for the console.
    fn log(&mut self, line: &[u8]);
    /// Handle this task holds on the endpoint at pool `index` (an `export` line); `None` if none.
    fn endpoint(&mut self, index: u32) -> Option<u32>;
    /// `ENDPOINT_DERIVE` from unbadged `ep`. `expiry_ns` is absolute on this clock (0 none),
    /// with at most [`wire::CAVEATS_MAX`] caveats after the source's. Never less restricted than `ep`.
    fn derive(&mut self, ep: u32, rights: u16, badge: u32, expiry_ns: u64, caveats: &[wire::Caveat]) -> Result<u32, i64>;
    /// Close `h` and, with it, everything derived from it: `SYS_CAP_CLOSE`.
    fn close(&mut self, h: u32);
    /// Call local endpoint `ep` with `msg`; the reply replaces it. 0 when answered, else the kernel's negative code.
    fn call(&mut self, ep: u32, msg: &mut MsgDesc) -> i64;
    /// Bytes of the memory object `h`, or `None` if it is not one.
    fn mo_size(&mut self, h: u32) -> Option<usize>;
    /// Copy memory object `h` into `out` (at most `out.len()` bytes); how many.
    fn mo_read(&mut self, h: u32, out: &mut [u8]) -> Option<usize>;
    /// New memory object holding `data`, zero-filled to whole pages, with read, write and `DUP`: the server's handle.
    fn mo_create(&mut self, data: &[u8]) -> Result<u32, i64>;
    /// This image's DICE static key ([`keys::NodeKey`]). `None`: the node neither dials nor answers.
    fn static_key(&mut self) -> Option<[u8; 32]>;
    /// Fill `out` from the kernel's entropy. `false`: no handshake starts.
    fn entropy(&mut self, out: &mut [u8; 32]) -> bool;
}

/// The datagrams. One call is one frame; delivery is not promised.
pub trait Link {
    /// Send `frame` to node `peer`; `false` if it could not be sent at all.
    fn send(&mut self, peer: NodeId, frame: &[u8]) -> bool;
}
