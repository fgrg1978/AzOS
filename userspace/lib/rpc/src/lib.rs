// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A proxy endpoint is called like a local service. The peer runs that call on the real one.
//! Sessions are Noise IK under the topology's pinned static keys. A node serves an interface
//! only when its row exports that interface to the peer's class.
//!
//! A warrant token chains under the session key. `QUOTA` is per lineage, so narrowing never
//! renews the count. Breaking a session revokes everything minted over it. A waiter hears
//! `NoConnection`: the outcome is unknown. `PeerDied` means the call reached a peer, and that
//! peer died. A withdrawn export is revoked on the peers within a bound. Silence breaks the session.
//!
//! Idempotent ops are resent. At-most-once ops resend one number and never run twice.
//! Once-only ops are sent once. An op with no delivery crosses no link. Clock,
//! capabilities, keys, and datagrams come from [`Host`] and [`Link`]. One datagram per frame.
//! Delivery is not promised.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "endpoint")]
extern crate alloc;

pub mod chan;
pub mod cookie;
#[cfg(feature = "endpoint")]
pub mod endpoint;
pub mod engine;
pub mod journal;
pub mod keys;
pub mod policy;
pub mod session;
pub mod stream;
pub mod wire;

pub use azos_abi::ipc_msg::MsgDesc;
pub use engine::{Call, Rpc, Started};
pub use policy::{Policy, Service};
pub use session::State;
pub use wire::CAVEATS_MAX;

const _: () = assert!(CAVEATS_MAX == azos_abi::cap::caveat::CAVEATS_MAX);

/// Non-zero node id, as the topology's `[peer.NAME]` lists it.
pub type NodeId = u32;

/// Set when the rest of a boot epoch is the device's boot count. The Hello prologue
/// binds the header, so a Hello cannot change what this bit claims.
pub const EPOCH_ORDERED: u32 = 1 << 31;

/// Epoch for boot number `count`. `None` for 0, or for a count that already uses the high bit.
pub const fn ordered_epoch(count: u32) -> Option<u32> {
    if count == 0 || count >= EPOCH_ORDERED { None } else { Some(count | EPOCH_ORDERED) }
}

/// Unordered epoch drawn from `raw` (a clock or a pid). Never zero.
pub const fn unordered_epoch(raw: u32) -> u32 {
    (raw & !EPOCH_ORDERED) | 1
}

/// Whether `hello` is ordered against `kept`. True only when both are boot counts.
/// An unordered epoch is judged inside itself. A counted boot and an unordered epoch leave each other alone.
pub fn by_order(kept: u32, hello: u32) -> bool {
    if cfg!(feature = "rpc-epoch-floor-canary") {
        return false;
    }
    let hello = if cfg!(feature = "rpc-epoch-mixed-canary") { EPOCH_ORDERED } else { hello };
    kept & hello & EPOCH_ORDERED != 0
}

/// Sessions held at once. One per peer.
pub const MAX_SESSIONS: usize = 4;
/// Largest dedupe window a session may use. Kconfig `RPC_DEDUPE_WINDOW` stops here.
pub const DEDUPE_CAP: usize = 16;
/// Reply bytes the dedupe window keeps. A larger reply is dropped, and a repeat then sees an unknown outcome.
pub const REPLY_KEEP: usize = 512;
/// Interfaces one session carries in each direction.
pub const IFACES_MAX: usize = 8;
/// Warrants held at once, keyed by interface and caveat set. To make room, the soonest to lapse is closed.
pub const WARRANTS_MAX: usize = 16;
/// `QUOTA` budgets held at once. A spent budget is never evicted, so a new lineage is refused once the table is full.
pub const QUOTAS_MAX: usize = 16;
/// Re-minted objects held at once. The soonest to lapse is closed, and the copy lent from it goes with it.
pub const MINTED_CAP: usize = 16;
/// Calls that already spent their `QUOTA`. A resend inside the caller's patience does not pay again.
pub const PAID_KEPT: usize = 8;
/// Provenance records the journal retains.
pub const JOURNAL_CAP: usize = 32;

/// Unordered [`Config::epoch`] when this boot keeps no count, drawn from `entropy`.
/// A task id or the boot clock would repeat next boot, and the peer would treat the new sessions as the old ones.
pub fn boot_epoch(entropy: [u8; 4]) -> u32 {
    #[cfg(feature = "badge-from-pid-canary")]
    let entropy = {
        let _ = entropy;
        [7, 0, 0, 0]
    };
    unordered_epoch(u32::from_le_bytes(entropy))
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Id of this node.
    pub node: NodeId,
    /// Epoch of this boot. A different value under the same node id ends the sessions the peer still has.
    pub epoch: u32,
    /// Lifetime of a warrant, and of a copy lent from a re-minted object.
    pub warrant_ttl_ns: u64,
    /// Dedupe-window length for a session, from 1 to [`DEDUPE_CAP`].
    pub dedupe_window: usize,
    /// Resends before a call is given up. A once-only op goes out once.
    pub retries: u8,
    /// Wait for an answer this long, then resend.
    pub rto_ns: u64,
    /// Quiet this long, and the session is probed.
    pub ping_ns: u64,
    /// Unanswered probes or calls in a row. Past this, the session is broken.
    pub miss_limit: u8,
    /// This node keeps provenance labels (Kconfig `IPC_LABELS`). Without them it refuses the calls of an agent.
    pub labels: bool,
    /// Check mac1 ([`crate::cookie::mac1`]) on every Hello before doing anything else.
    pub mac1: bool,
    /// Under load, a Hello with no valid mac2 gets a cookie back instead of a key agreement.
    pub cookie: bool,
    /// How long one secret keeps producing the same cookies.
    pub cookie_rotate_ns: u64,
    /// Key agreements started in one `rto` window, across every peer. Past this, a Hello needs a cookie.
    pub cookie_load: u8,
}

/// Clock, capabilities, and memory for the node this server runs on.
pub trait Host {
    type Dh: azos_crypto::noise::StaticDh;
    /// Monotonic nanoseconds from this node's clock.
    fn now_ns(&mut self) -> u64;
    /// One console line.
    fn log(&mut self, line: &[u8]);
    /// Handle this task holds for the endpoint at pool `index` (an `export` line). `None` if it holds none.
    fn endpoint(&mut self, index: u32) -> Option<azos_abi::cap::HandleWord>;
    /// `ENDPOINT_DERIVE` from unbadged `ep`. `expiry_ns` is absolute on this clock, 0 for none.
    /// At most [`azos_abi::cap::caveat::CAVEATS_PER_DERIVE_MAX`] caveats past the source's, and never looser than `ep`.
    fn derive(&mut self, ep: azos_abi::cap::HandleWord, rights: u16, badge: u32, expiry_ns: u64, caveats: &[wire::Caveat]) -> Result<azos_abi::cap::HandleWord, i64>;
    /// Close `h` and everything derived from it (`SYS_CAP_CLOSE`).
    fn close(&mut self, h: azos_abi::cap::HandleWord);
    /// Call local endpoint `ep` with `msg`. The reply overwrites `msg`.
    /// 0 if it answered, otherwise the kernel's negative code.
    fn call(&mut self, ep: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> i64;
    /// Size of memory object `h`, in bytes. `None` when `h` is not a memory object.
    fn mo_size(&mut self, h: azos_abi::cap::HandleWord) -> Option<usize>;
    /// Copy memory object `h` into `out`, at most `out.len()` bytes. How many were copied.
    fn mo_read(&mut self, h: azos_abi::cap::HandleWord, out: &mut [u8]) -> Option<usize>;
    /// Memory object holding `data`, zero-filled out to whole pages, with read, write, and `DUP`.
    /// The handle belongs to the server.
    fn mo_create(&mut self, data: &[u8]) -> Result<azos_abi::cap::HandleWord, i64>;
    /// This image's static key ([`keys::NodeDh`]) as a handle. `None` means the node neither dials nor answers.
    fn static_dh(&mut self) -> Option<Self::Dh>;
    /// Fill `out` from the kernel's entropy. `false` means no handshake starts.
    fn entropy(&mut self, out: &mut [u8; 32]) -> bool;
}

/// Datagrams. One call is one frame. Delivery is not promised.
pub trait Link {
    /// Send `frame` to node `peer`. `false` if it could not be sent at all.
    fn send(&mut self, peer: NodeId, frame: &[u8]) -> bool;
}
