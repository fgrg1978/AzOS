// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AzOS volume format and its read/write engine: snapshots, change groups and per-block ChaCha20-Poly1305 at rest.
//! `core` and `alloc` only, behind a [`BlockDev`], with no global state.
//! The same code runs in the kernel and on the host.
//!
//! # Layout (4096-byte blocks, all fields little-endian)
//!
//! ```text
//!   block 0, 64      superblock copies A and B (see below)
//!   other blocks below 128 are reserved
//!   128..            free-space bitmap   bitmap_blocks   one bit per volume block
//!                    per-block table     csum_blocks     checksum or seal entry
//!   data_start..     everything else: file data, directory blocks, tree nodes,
//!                    the inode table's data
//! ```
//!
//! [`layout::Geometry`] derives the static region sizes from the block count and sealing mode. Mount checks these sizes.
//!
//! **Superblock.** Two copies. Generation `g` is written to copy `g & 1`.
//! Mount keeps the valid copy with the highest generation.
//! Magic is `AZVOLUME`, with a crc32c over the whole block. An unknown incompat bit is refused.
//! A zero key slot means unsealed.
//! With no snapshot, the snapshot and dead-list records are zero and the incompat bit is clear.
//!
//! **Checksums.** On an unsealed volume each data-area block has a crc32c in a side table, indexed by block number.
//! A mismatch is an error. Keeping the checksum outside the data block leaves the full block available for payload.
//! During a transaction only entries that no committed tree names are changed, so the table is updated in place.
//! A sealed volume stores a tag and a write sequence there (24 bytes a block). A bad tag is an error too.
//!
//! **Inodes.** The inode table is a file of 256-byte records. Its own record sits in the superblock.
//! Slot 0 is reserved, inode 1 is the root directory, and a freed slot joins a list threaded through the table.
//!
//! **Extents.** Up to [`layout::INLINE_CAP`] extents fit in the inode. For larger lists the inode holds
//! index entries and all extents are in leaves. [`layout::MAX_LEVEL`] bounds the depth of the tree.
//! A node names its block, owner and generation, so a stale or misdirected node is refused. A hole is no extent.
//! A directory is a file of name records.
//!
//! **Copy on write.** A committed block is never overwritten.
//! The previous tree stays whole until the new superblock is durable, so keeping it is a snapshot.
//! Which blocks that snapshot holds follows from the generations on the extents. A change group shares one commit.
//!
//! **Verity.** A read-only volume may carry a SHA-256 hash tree after it, on the same partition.
//! The volume format does not change. `verity_root` in the topology row is the trust anchor.
//! Every block the engine reads is checked against that root.
//!
//! **Swap.** [`Volume::swap_hold`] takes free blocks for a swap area written raw, in memory only ([`swap`]).
//!
//! The limits sit in the engine, not in the format. The free-space map and each extent list are held in memory.
//! A commit rewrites a changed inode's extent tree whole, and directories are scanned linearly.

pub mod allocator;
pub mod blockio;
pub mod check;
pub mod csumcache;
pub mod engine;
pub use azos_common::crc32c;
pub mod dev;
pub mod dir;
pub mod extent;
pub mod freemap;
pub mod group;
pub mod key;
pub mod layout;
pub mod seal;
pub mod snap;
pub mod swap;
pub mod verity;
pub mod volume;

pub use check::{CheckReport, Problem};
pub use dev::{BlockDev, Blocks, DevError};
pub use layout::{Kind, BLOCK_SIZE};
pub use seal::VolumeKey;
pub use snap::{SnapInfo, SnapView};
pub use volume::{DirEntry, FormatOptions, MountReport, Stat, StatFs, Volume};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The device failed a read, write or flush.
    Io,
    /// Neither superblock copy carries the azvol magic.
    BadMagic,
    /// A copy has the magic but no copy checks out.
    NoSuperblock,
    /// A feature or version this implementation does not have.
    Unsupported(&'static str),
    /// A structure fails validation; the string says which.
    Corrupt(&'static str),
    /// The block fails its checksum (the block number).
    Checksum(u64),
    /// A sealed block fails its AEAD tag (the block number): it was changed,
    /// moved, or sealed under another key. Its content is never returned.
    Auth(u64),
    /// The volume is sealed and no key was given (see [`Volume::mount_sealed`]).
    KeyRequired,
    /// The key does not match the one the volume was formatted with.
    WrongKey,
    /// A sealed write would repeat a nonce: 2^28 block writes in one
    /// transaction, or generation 2^36. Commit (or reformat) and go on.
    NonceExhausted,
    NoSpace,
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    NameInvalid,
    TooBig,
    /// The device or requested size is too small for a volume.
    TooSmall,
    /// An earlier commit failed; remount.
    Poisoned,
    /// A change group is open. Plain commit, check, snapshot creation or deletion, and starting
    /// another group return this error until the caller commits or aborts the open group.
    GroupOpen,
    /// `commit_group` or `abort_group` without a group.
    NoGroup,
    /// No retained generation has that id (never created, or deleted).
    NoSnapshot,
    /// A delete the caller's envelope row does not allow ([`Volume::set_delete_gate`]). Nothing was changed.
    Denied,
    /// Blocks are held for swap ([`Volume::swap_hold`]): a second hold and a snapshot are refused until the release.
    SwapHeld,
}

/// Asked before a delete the engine takes (a snapshot drop), with the op and the volume id, the first eight uuid bytes.
/// Return `true` to proceed. The engine has no global state, so the mount supplies each volume's gate.
pub type DeleteGate = fn(op: azos_common::envelope::DeleteOp, volume: u64) -> bool;
