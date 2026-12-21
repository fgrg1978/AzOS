// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SHA-256 hash tree over a whole read-only azvol volume, checked on every read.
//! [`VerityDev`] is a [`BlockDev`] between the engine and the partition; the engine does not know it is there.
//!
//! **What is covered.** Every block of `[0, N)`, including the superblocks, free-space map and checksum table.
//! A tree over the data alone would leave the superblock free to redirect files at other authentic blocks.
//! Covering the whole volume means every engine read is checked.
//!
//! **Where the tree lives.** After the volume on the same partition, so the format does not change.
//! The engine sees `N` blocks; the tree starts past that.
//!
//! ```text
//!   [0, N)            the volume
//!   N                 header (one block, below)
//!   N+1 ..            level 0: one 32-byte SHA-256 per volume block,
//!                     128 to a hash block, in block order
//!   ..                level 1: one hash per level-0 hash block, and so on
//!                     until a level is a single block (the top)
//! ```
//!
//! Slots past the last child of a level are zero. A hash block is hashed whole.
//! Levels are bottom-up and their sizes follow from `N` alone ([`Shape`]), so the header cannot name another layout.
//! The partition may be larger than the tree.
//!
//! **Header.** `AZVERITY`, version 1, algorithm 1 (SHA-256), `N`, the level count and the SHA-256 of the top block.
//! Every other byte is zero. The verity root is the SHA-256 of the header.
//! It commits to `N`, the shape and the top, and through them to every block.
//! The root is the trust anchor and is not stored on the volume; the topology row carries `verity_root`.
//!
//! **Open.** The header's place depends on `N`, which only the untrusted superblock states.
//! Its block count is only a hint: the block there must hash to the root, and the authenticated `N` is the header's.
//! With no usable hint, open returns [`OpenError::NoHeader`]. If none of the candidate headers hashes
//! to the expected root after reading them, it returns [`OpenError::RootMismatch`].
//!
//! **Read.** One device read fetches the requested data blocks. Each is hashed against its level-0 slot.
//! Checking the path to the top reads any hash blocks missing from the cache.
//! A hash block that checked out stays cached ([`CACHE_BLOCKS`]).
//! The lowest level and block leave first, so the upper levels stay.
//! While its level-0 block is cached, a repeat needs only the data read and its hash.
//! Any mismatch fails the whole call, zeroes the caller's buffer and is reported through the [`Record`].
//! A successful read verifies the entire buffer.
//!
//! **Write.** Refused. The device is read-only, and a read-only mount writes nothing.
//!
//! **Not covered: freshness.** The root names one image. An older image with its own root is a different volume.
//! Which root the device accepts is the signed topology's decision.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use azos_crypto::sha256::sha256;

use super::dev::{BlockDev, BlockError, Blocks, DevError};
use azos_drv_api::block::{BlockData, BlockOp, BlockReq, Geometry, SECTOR};
use super::layout::{rd32, rd64, sbo, BLOCK_SIZE, MAGIC, SB_SLOTS};

pub const HEADER_MAGIC: [u8; 8] = *b"AZVERITY";
pub const VERSION: u32 = 1;
/// Hash algorithm id of the header: SHA-256.
pub const ALG_SHA256: u32 = 1;
pub const HASH_LEN: usize = 32;
/// Hashes in one hash block.
pub const FANOUT: u64 = (BLOCK_SIZE / HASH_LEN) as u64;
/// Deepest tree: `FANOUT^6` is past the largest volume (2^40 blocks).
pub const MAX_LEVELS: usize = 6;
/// Verified hash blocks kept (256 KiB).
pub const CACHE_BLOCKS: usize = 64;

pub type Hash = [u8; HASH_LEN];

/// Where the levels of the tree of an `N`-block volume lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// `N`: volume blocks covered.
    pub data_blocks: u64,
    pub levels: usize,
    /// Hash blocks in each level.
    pub count: [u64; MAX_LEVELS],
    /// Device block of each level's first hash block.
    pub start: [u64; MAX_LEVELS],
    /// Hash blocks in all levels.
    pub total: u64,
}

impl Shape {
    pub fn new(n: u64) -> Option<Shape> {
        if n == 0 || n > (1 << 40) {
            return None;
        }
        let mut s = Shape { data_blocks: n, levels: 0, count: [0; MAX_LEVELS], start: [0; MAX_LEVELS], total: 0 };
        let mut children = n;
        let mut at = n + 1;
        loop {
            if s.levels == MAX_LEVELS {
                return None;
            }
            let c = children.div_ceil(FANOUT);
            s.count[s.levels] = c;
            s.start[s.levels] = at;
            s.levels += 1;
            s.total += c;
            at += c;
            if c == 1 {
                return Some(s);
            }
            children = c;
        }
    }

    /// Device blocks the header and the tree take after the volume.
    pub fn blocks_after(&self) -> u64 {
        1 + self.total
    }
}

/// The header block as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Header {
    data_blocks: u64,
    levels: u32,
    top: Hash,
}

const H_VERSION: usize = 8;
const H_ALG: usize = 12;
const H_BLOCKS: usize = 16;
const H_LEVELS: usize = 24;
const H_RESERVED: usize = 28;
const H_TOP: usize = 32;

impl Header {
    fn decode(b: &[u8]) -> Result<Header, OpenError> {
        if b[..8] != HEADER_MAGIC {
            return Err(OpenError::Malformed("verity header magic"));
        }
        if rd32(b, H_VERSION) != VERSION || rd32(b, H_ALG) != ALG_SHA256 {
            return Err(OpenError::Malformed("verity version or algorithm"));
        }
        if rd32(b, H_RESERVED) != 0 || b[H_TOP + HASH_LEN..BLOCK_SIZE].iter().any(|&x| x != 0) {
            return Err(OpenError::Malformed("verity header padding"));
        }
        let mut top = [0u8; HASH_LEN];
        top.copy_from_slice(&b[H_TOP..H_TOP + HASH_LEN]);
        Ok(Header { data_blocks: rd64(b, H_BLOCKS), levels: rd32(b, H_LEVELS), top })
    }
}

/// Why a device was not opened as a verity volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The device failed a read.
    Io,
    /// No superblock copy names a place to look for the header.
    NoHeader,
    /// Nothing at the place a superblock names hashes to the root.
    RootMismatch,
    /// The block hashes to the root but is not a header this build understands, or its tree does not fit the device.
    Malformed(&'static str),
}

/// Which check a failed read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// At open: no superblock names a header block, or that block does not hash to the root.
    Header,
    /// A volume block does not hash to its level-0 slot.
    Data,
    /// A hash block of this level does not hash to the slot above it.
    Hash(u8),
}

/// One verification failure, handed to the [`Record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tamper {
    /// Device block that failed: a volume block, or a hash block.
    pub block: u64,
    pub what: Fail,
    /// Failures of this device so far, this one included.
    pub count: u64,
}

/// Sink for verification failures. The mount forwards each one to the rest of the system.
pub trait Record {
    fn tampered(&self, t: &Tamper);
}

enum Bad {
    Io,
    Tamper(u64, Fail),
}

/// A read-only device that returns only blocks that hash into the root.
pub struct VerityDev<D: BlockDev, R: Record> {
    dev: D,
    shape: Shape,
    top: Hash,
    rec: R,
    failures: u64,
    cache: BTreeMap<(u8, u64), Vec<u8>>,
}

impl<D: BlockDev, R: Record> VerityDev<D, R> {
    /// Open `dev` as the volume whose verity root is `root`.
    pub fn open(mut dev: D, root: &Hash, rec: R) -> Result<Self, OpenError> {
        let have = dev.block_count();
        let mut hints = [0u64; SB_SLOTS.len()];
        let mut nhints = 0;
        let mut blk = vec![0u8; BLOCK_SIZE];
        for slot in SB_SLOTS {
            if slot >= have || dev.read_blocks(slot, &mut blk).is_err() || blk[..8] != MAGIC {
                continue;
            }
            let n = rd64(&blk, sbo::BLOCK_COUNT);
            if n > 0 && n < have && !hints[..nhints].contains(&n) {
                hints[nhints] = n;
                nhints += 1;
            }
        }
        if nhints == 0 {
            rec.tampered(&Tamper { block: SB_SLOTS[0], what: Fail::Header, count: 1 });
            return Err(OpenError::NoHeader);
        }
        for &n in &hints[..nhints] {
            dev.read_blocks(n, &mut blk).map_err(|_| OpenError::Io)?;
            if sha256(&blk) != *root {
                continue;
            }
            // Authentic from here on: a header that is wrong is the builder's.
            let h = Header::decode(&blk)?;
            let shape = Shape::new(h.data_blocks).ok_or(OpenError::Malformed("verity block count"))?;
            if h.data_blocks != n || h.levels as usize != shape.levels {
                return Err(OpenError::Malformed("verity header disagrees with its place"));
            }
            if n + shape.blocks_after() > have {
                return Err(OpenError::Malformed("verity tree past the end of the device"));
            }
            return Ok(VerityDev { dev, shape, top: h.top, rec, failures: 0, cache: BTreeMap::new() });
        }
        rec.tampered(&Tamper { block: hints[0], what: Fail::Header, count: 1 });
        Err(OpenError::RootMismatch)
    }

    /// Stored hash of child `child` at `level` (a volume block at level 0, otherwise a hash block below).
    fn slot(&mut self, level: usize, child: u64) -> Result<Hash, Bad> {
        let idx = child / FANOUT;
        self.verified(level, idx)?;
        let at = (child % FANOUT) as usize * HASH_LEN;
        let blk = &self.cache[&(level as u8, idx)];
        let mut h = [0u8; HASH_LEN];
        h.copy_from_slice(&blk[at..at + HASH_LEN]);
        Ok(h)
    }

    /// Cache hash block `idx` of `level`, checked against the slot above (the header's top at the last level).
    fn verified(&mut self, level: usize, idx: u64) -> Result<(), Bad> {
        let key = (level as u8, idx);
        if self.cache.contains_key(&key) {
            return Ok(());
        }
        let dev_blk = self.shape.start[level] + idx;
        let mut blk = vec![0u8; BLOCK_SIZE];
        self.dev.read_blocks(dev_blk, &mut blk).map_err(|_| Bad::Io)?;
        let want = if level + 1 == self.shape.levels { self.top } else { self.slot(level + 1, idx)? };
        if sha256(&blk) != want {
            return Err(Bad::Tamper(dev_blk, Fail::Hash(level as u8)));
        }
        if self.cache.len() >= CACHE_BLOCKS {
            self.cache.pop_first();
        }
        self.cache.insert(key, blk);
        Ok(())
    }

    fn check(&mut self, first: u64, buf: &[u8]) -> Result<(), Bad> {
        for (i, b) in buf.chunks_exact(BLOCK_SIZE).enumerate() {
            let blk = first + i as u64;
            if sha256(b) != self.slot(0, blk)? {
                return Err(Bad::Tamper(blk, Fail::Data));
            }
        }
        Ok(())
    }
}

impl<D: BlockDev, R: Record> VerityDev<D, R> {
    /// Whole blocks from `first` are checked against the tree. One that does not hash into the root is never returned.
    fn read_checked(&mut self, first: u64, buf: &mut [u8]) -> Result<(), DevError> {
        let n = (buf.len() / BLOCK_SIZE) as u64;
        if n == 0 || buf.len() % BLOCK_SIZE != 0 || first.checked_add(n).map_or(true, |e| e > self.shape.data_blocks) {
            return Err(DevError);
        }
        self.dev.read_blocks(first, buf)?;
        match self.check(first, buf) {
            Ok(()) => Ok(()),
            Err(bad) => {
                buf.fill(0);
                if let Bad::Tamper(block, what) = bad {
                    self.failures += 1;
                    self.rec.tampered(&Tamper { block, what, count: self.failures });
                }
                Err(DevError)
            }
        }
    }
}

/// The engine sees the volume's `N` blocks. The tree after them is outside that.
/// Writes are refused. Nothing is pending, so flush returns `Ok`, and discard is a no-op.
impl<D: BlockDev, R: Record> BlockDev for VerityDev<D, R> {
    fn geometry(&self) -> Geometry {
        Geometry { sectors: self.shape.data_blocks * (BLOCK_SIZE / SECTOR) as u64, fua: false }
    }

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        match (req.op, req.data) {
            (BlockOp::Read, BlockData::Read(buf)) => {
                if req.sector % (BLOCK_SIZE / SECTOR) as u64 != 0 {
                    return Err(BlockError::Invalid);
                }
                self.read_checked(req.sector / (BLOCK_SIZE / SECTOR) as u64, buf).map_err(|_| BlockError::Io)
            }
            (BlockOp::Write, _) => Err(BlockError::Unsupported),
            (BlockOp::Flush, _) | (BlockOp::Discard, _) => Ok(()),
            _ => Err(BlockError::Invalid),
        }
    }
}

/// Host-test builder for an image's tree. The suite compares its root with the one from `tools/image/mkazvol.py`.
#[cfg(test)]
pub mod build {
    use super::*;
    use super::super::layout::{wr32, wr64};

    /// Header and tree for the `n`-block volume at the start of `image`.
    /// `image` has the `n` volume blocks, then room for [`Shape::blocks_after`] more. Returns the verity root.
    pub fn build_in(image: &mut [u8], n: u64) -> Hash {
        let s = Shape::new(n).expect("a volume this size has a tree");
        let bs = BLOCK_SIZE;
        assert!(image.len() as u64 >= (n + s.blocks_after()) * bs as u64);
        let mut below: Vec<Hash> = (0..n as usize).map(|i| sha256(&image[i * bs..(i + 1) * bs])).collect();
        let mut top = [0u8; HASH_LEN];
        for level in 0..s.levels {
            let mut hashes = Vec::new();
            for c in 0..s.count[level] as usize {
                let at = (s.start[level] as usize + c) * bs;
                let blk = &mut image[at..at + bs];
                blk.fill(0);
                for (k, h) in below.iter().skip(c * FANOUT as usize).take(FANOUT as usize).enumerate() {
                    blk[k * HASH_LEN..(k + 1) * HASH_LEN].copy_from_slice(h);
                }
                hashes.push(sha256(blk));
            }
            if level + 1 == s.levels {
                top = hashes[0];
            }
            below = hashes;
        }
        let at = n as usize * bs;
        let out = &mut image[at..at + bs];
        out.fill(0);
        out[..8].copy_from_slice(&HEADER_MAGIC);
        wr32(out, H_VERSION, VERSION);
        wr32(out, H_ALG, ALG_SHA256);
        wr64(out, H_BLOCKS, n);
        wr32(out, H_LEVELS, s.levels as u32);
        out[H_TOP..H_TOP + HASH_LEN].copy_from_slice(&top);
        sha256(out)
    }
}
