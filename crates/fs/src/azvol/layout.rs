// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! On-disk azvol structures, little-endian at fixed offsets.
//! [`Extent::decode`] and [`IndexEnt::decode`] unpack entries. The engine validates the tree when it loads it.

use super::crc32c::crc32c_update;
use super::Error;

pub const BLOCK_SIZE: usize = 4096;
pub const BLOCK_LOG2: u32 = 12;
pub const BS: u64 = BLOCK_SIZE as u64;

pub const MAGIC: [u8; 8] = *b"AZVOLUME";
pub const VERSION: u32 = 1;

/// Block numbers of the two superblock copies.
pub const SB_SLOTS: [u64; 2] = [0, 64];
/// `[0, RESERVED_BLOCKS)` holds the superblocks. The allocator must leave it alone.
/// The spare room is for boot code or a key header.
pub const RESERVED_BLOCKS: u64 = 128;

/// A bitmap block carries `BLOCK_SIZE - 4` bytes of bits and a crc32c trailer.
pub const BITMAP_PAYLOAD: usize = BLOCK_SIZE - 4;
pub const BITMAP_BITS_PER_BLOCK: u64 = (BITMAP_PAYLOAD as u64) * 8;
/// One crc32c per volume block.
pub const CSUMS_PER_BLOCK: u64 = BS / 4;
/// Sealed table entry: a 16-byte Poly1305 tag and the 8-byte write sequence the nonce is built from.
/// 170 fit in a table block; the last 16 bytes stay zero.
pub const SEAL_ENTRY_SIZE: usize = 24;
pub const SEALS_PER_BLOCK: u64 = BS / SEAL_ENTRY_SIZE as u64;

pub const INODE_SIZE: usize = 256;
pub const INODES_PER_BLOCK: u64 = (BLOCK_SIZE / INODE_SIZE) as u64;
/// Extent or index entries held inline in an inode record.
pub const INLINE_CAP: usize = 6;
pub const ENTRY_SIZE: usize = 32;
pub const NODE_HDR: usize = 32;
/// Entries per tree node block.
pub const NODE_CAP: usize = (BLOCK_SIZE - NODE_HDR) / ENTRY_SIZE;
/// Deepest root level a record may declare (`INLINE_CAP * NODE_CAP^3` extents).
pub const MAX_LEVEL: u8 = 3;
pub const NODE_MAGIC: u32 = 0x4E58_5A41; // "AZXN"

/// Extent flags this build accepts; any other bit is refused on read.
/// No sealed flag, because sealing is per volume, and no shared bit.
/// Whether a snapshot names a block follows from the extent generation and the retained generations.
pub const EXT_KNOWN_FLAGS: u32 = 0;
/// Reserved extent flag: the data came from outside the machine, or was made from what did.
pub const EXT_RESERVED_OUTSIDE: u32 = 1 << 0;
/// Reserved: the top 24 bits of the flags, an index into a table of who wrote the extent and for which action; 0 not told.
pub const EXT_RESERVED_ORIGIN_SHIFT: u32 = 8;
const _: () = assert!(EXT_KNOWN_FLAGS & (EXT_RESERVED_OUTSIDE | !0 << EXT_RESERVED_ORIGIN_SHIFT) == 0);

/// Reserved inode kind: a secret sealed for one user and one signed program. Its data is [`SECRET_HDR`] bytes, the sealed
/// bytes, and a 16-byte tag over both; the fields below are at their byte in that header, the rest of it zero.
pub const KIND_RESERVED_SECRET: u8 = 4;
/// `u64`: the account id of the user.
pub const SECRET_OWNER: usize = 0;
/// 32 bytes: SHA-256 of the signer's public key and the program's name, which an update of the program keeps.
pub const SECRET_PROGRAM: usize = 8;
/// `u64`: rises with every save. One below the keystore's own count is an old copy put back.
pub const SECRET_COUNTER: usize = 40;
/// `u32`: sealed bytes after the header.
pub const SECRET_LEN: usize = 48;
/// `u32`: how it is sealed.
pub const SECRET_ALG: usize = 52;
pub const SECRET_HDR: usize = 64;

/// Set exactly when the snapshot table or the dead list is non-empty.
/// A volume with neither stays readable by a build that has no snapshots.
/// Sealing needs no bit: `key_alg != 0` is refused by a build without that algorithm.
pub const INCOMPAT_SNAPSHOTS: u32 = 1;
/// Owner id of the snapshot-table file, and of its tree nodes. Outside the inode number space, as is [`DEAD_OWNER`].
pub const SNAP_OWNER: u64 = u64::MAX;
pub const DEAD_OWNER: u64 = u64::MAX - 1;

pub const MAX_NAME: usize = 255;
pub const ROOT_INO: u64 = 1;
/// Largest file offset: keeps `off + len` and block arithmetic in range.
pub const MAX_FILE_BYTES: u64 = 1 << 62;

#[inline]
pub fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
pub fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
pub fn rd64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
#[inline]
pub fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn div_ceil(a: u64, b: u64) -> u64 {
    a / b + (a % b != 0) as u64
}

/// Where the static regions of a `block_count`-block volume lie.
/// Derived from the block count and the sealed flag. Mount refuses a superblock that disagrees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub block_count: u64,
    pub bitmap_start: u64,
    pub bitmap_blocks: u64,
    pub csum_start: u64,
    /// Length in blocks of the checksum table or, on a sealed volume, the tag and sequence table.
    pub csum_blocks: u64,
    pub data_start: u64,
    /// The table holds AEAD entries ([`SEAL_ENTRY_SIZE`]) instead of crc32c.
    pub sealed: bool,
}

impl Geometry {
    /// Room past the static regions for the root, the inode table and a few files.
    pub const MIN_DATA_BLOCKS: u64 = 16;

    /// Layout of an unsealed volume.
    pub fn new(block_count: u64) -> Option<Geometry> {
        Geometry::for_volume(block_count, false)
    }

    /// A sealed block number is a 32-bit nonce field, so the volume stays below 2^32 blocks (16 TiB).
    pub fn for_volume(block_count: u64, sealed: bool) -> Option<Geometry> {
        if block_count > (1 << 40) || (sealed && block_count > u32::MAX as u64) {
            return None;
        }
        let bitmap_blocks = div_ceil(block_count, BITMAP_BITS_PER_BLOCK);
        let per_block = if sealed { SEALS_PER_BLOCK } else { CSUMS_PER_BLOCK };
        let csum_blocks = div_ceil(block_count, per_block);
        let bitmap_start = RESERVED_BLOCKS;
        let csum_start = bitmap_start.checked_add(bitmap_blocks)?;
        let data_start = csum_start.checked_add(csum_blocks)?;
        if block_count < data_start.checked_add(Self::MIN_DATA_BLOCKS)? {
            return None;
        }
        Some(Geometry { block_count, bitmap_start, bitmap_blocks, csum_start, csum_blocks, data_start, sealed })
    }

    /// Table-block index from `csum_start`, and the byte offset of block `blk`'s entry.
    pub fn table_loc(&self, blk: u64) -> (u64, usize) {
        if self.sealed {
            (blk / SEALS_PER_BLOCK, (blk % SEALS_PER_BLOCK) as usize * SEAL_ENTRY_SIZE)
        } else {
            (blk / CSUMS_PER_BLOCK, (blk % CSUMS_PER_BLOCK) as usize * 4)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Free = 0,
    File = 1,
    Dir = 2,
    /// The inode table itself (only ever in the superblock).
    Table = 3,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        match v {
            0 => Some(Kind::Free),
            1 => Some(Kind::File),
            2 => Some(Kind::Dir),
            3 => Some(Kind::Table),
            _ => None,
        }
    }
}

/// Maps `nblocks` consecutive file blocks at `file_blk` to volume blocks at `disk_blk`.
/// Blocks written in the open transaction may be overwritten in place. Committed extents use copy-on-write.
/// On a sealed volume, [`super::seal::seq`] combines the writing generation `gen` with a counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub file_blk: u64,
    pub disk_blk: u64,
    pub nblocks: u32,
    pub flags: u32,
    pub gen: u64,
}

impl Extent {
    pub fn file_end(&self) -> u64 {
        self.file_blk + self.nblocks as u64
    }

    pub fn encode(&self) -> [u8; ENTRY_SIZE] {
        let mut b = [0u8; ENTRY_SIZE];
        wr64(&mut b, 0, self.file_blk);
        wr64(&mut b, 8, self.disk_blk);
        wr32(&mut b, 16, self.nblocks);
        wr32(&mut b, 20, self.flags);
        wr64(&mut b, 24, self.gen);
        b
    }

    pub fn decode(b: &[u8]) -> Extent {
        Extent {
            file_blk: rd64(b, 0),
            disk_blk: rd64(b, 8),
            nblocks: rd32(b, 16),
            flags: rd32(b, 20),
            gen: rd64(b, 24),
        }
    }
}

/// Index entry: `child` is the lower node whose first extent starts at file block `key`.
/// `child_gen` must equal that node's header generation, so a stale or misdirected node is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexEnt {
    pub key: u64,
    pub child: u64,
    pub child_gen: u64,
}

impl IndexEnt {
    pub fn encode(&self) -> [u8; ENTRY_SIZE] {
        let mut b = [0u8; ENTRY_SIZE];
        wr64(&mut b, 0, self.key);
        wr64(&mut b, 8, self.child);
        wr64(&mut b, 16, self.child_gen);
        b
    }

    pub fn decode(b: &[u8]) -> IndexEnt {
        IndexEnt { key: rd64(b, 0), child: rd64(b, 8), child_gen: rd64(b, 16) }
    }
}

/// Header of a tree node block (32 bytes, then `count` 32-byte entries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeHdr {
    pub level: u16,
    pub count: u16,
    pub self_blk: u64,
    pub gen: u64,
    pub owner: u64,
}

impl NodeHdr {
    pub fn encode(&self, out: &mut [u8]) {
        wr32(out, 0, NODE_MAGIC);
        wr16(out, 4, self.level);
        wr16(out, 6, self.count);
        wr64(out, 8, self.self_blk);
        wr64(out, 16, self.gen);
        wr64(out, 24, self.owner);
    }

    pub fn decode(b: &[u8]) -> Result<NodeHdr, Error> {
        if rd32(b, 0) != NODE_MAGIC {
            return Err(Error::Corrupt("tree node magic"));
        }
        Ok(NodeHdr {
            level: rd16(b, 4),
            count: rd16(b, 6),
            self_blk: rd64(b, 8),
            gen: rd64(b, 16),
            owner: rd64(b, 24),
        })
    }
}

/// An inode record as stored (256 bytes), the extent root left as raw bytes.
///
/// ```text
///   0 ino u64   8 size u64   16 gen u64   24 ctime_ns u64   32 mtime_ns u64
///  40 link u64 (dir: parent; free slot: next free inode)
///  48 igen u32  52 kind u8  53 level u8  54 count u16  56 mode u16
///  58 flags u16 (0)  60 reserved u32 (0)   64 root: 6 x 32-byte entries
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeDisk {
    pub ino: u64,
    pub size: u64,
    pub gen: u64,
    pub ctime_ns: u64,
    pub mtime_ns: u64,
    pub link: u64,
    pub igen: u32,
    pub kind: Kind,
    pub level: u8,
    pub count: u16,
    pub mode: u16,
    pub root: [u8; INLINE_CAP * ENTRY_SIZE],
}

impl InodeDisk {
    /// Record of an auxiliary file with no content (`ino` is [`SNAP_OWNER`] or [`DEAD_OWNER`]).
    pub fn empty_aux(ino: u64) -> InodeDisk {
        InodeDisk {
            ino,
            size: 0,
            gen: 0,
            ctime_ns: 0,
            mtime_ns: 0,
            link: 0,
            igen: 0,
            kind: Kind::Table,
            level: 0,
            count: 0,
            mode: 0,
            root: [0; INLINE_CAP * ENTRY_SIZE],
        }
    }

    /// An auxiliary file with no content is stored as zeros.
    pub fn is_empty_aux(&self) -> bool {
        self.size == 0 && self.count == 0
    }

    pub fn encode(&self, out: &mut [u8]) {
        for x in out[..INODE_SIZE].iter_mut() {
            *x = 0;
        }
        wr64(out, 0, self.ino);
        wr64(out, 8, self.size);
        wr64(out, 16, self.gen);
        wr64(out, 24, self.ctime_ns);
        wr64(out, 32, self.mtime_ns);
        wr64(out, 40, self.link);
        wr32(out, 48, self.igen);
        out[52] = self.kind as u8;
        out[53] = self.level;
        wr16(out, 54, self.count);
        wr16(out, 56, self.mode);
        out[64..64 + self.root.len()].copy_from_slice(&self.root);
    }

    pub fn decode(b: &[u8]) -> Result<InodeDisk, Error> {
        if b[52] == KIND_RESERVED_SECRET {
            return Err(Error::Unsupported("inode kind"));
        }
        let kind = Kind::from_u8(b[52]).ok_or(Error::Corrupt("inode kind"))?;
        let level = b[53];
        let count = rd16(b, 54);
        if level > MAX_LEVEL || count as usize > INLINE_CAP {
            return Err(Error::Corrupt("inode root"));
        }
        if rd16(b, 58) != 0 || rd32(b, 60) != 0 {
            return Err(Error::Unsupported("inode flags"));
        }
        let mut root = [0u8; INLINE_CAP * ENTRY_SIZE];
        root.copy_from_slice(&b[64..64 + INLINE_CAP * ENTRY_SIZE]);
        Ok(InodeDisk {
            ino: rd64(b, 0),
            size: rd64(b, 8),
            gen: rd64(b, 16),
            ctime_ns: rd64(b, 24),
            mtime_ns: rd64(b, 32),
            link: rd64(b, 40),
            igen: rd32(b, 48),
            kind,
            level,
            count,
            mode: rd16(b, 56),
            root,
        })
    }
}

/// Byte offsets in the superblock block.
pub mod sbo {
    pub const MAGIC: usize = 0;
    pub const VERSION: usize = 8;
    pub const BLOCK_LOG2: usize = 12;
    pub const CRC: usize = 16;
    pub const INCOMPAT: usize = 20;
    pub const GENERATION: usize = 24;
    pub const BLOCK_COUNT: usize = 32;
    pub const UUID: usize = 40;
    pub const LABEL: usize = 56;
    pub const FREE_HEAD: usize = 88;
    pub const INODE_SLOTS: usize = 96;
    pub const USED_BLOCKS: usize = 104;
    pub const BITMAP_START: usize = 112;
    pub const BITMAP_BLOCKS: usize = 120;
    pub const CSUM_START: usize = 128;
    pub const CSUM_BLOCKS: usize = 136;
    pub const DATA_START: usize = 144;
    pub const ROOT_INO: usize = 152;
    pub const CREATED_NS: usize = 160;
    pub const KEY_ALG: usize = 192;
    pub const KEY_ID: usize = 200;
    pub const WRAPPED_KEY: usize = 216;
    pub const ITABLE: usize = 256;
    /// The snapshot-table file's record, all zero while there is none.
    pub const SNAPTAB: usize = 512;
    /// The dead-list file's record, all zero while there is none.
    pub const DEADLIST: usize = 768;
}

pub const LABEL_LEN: usize = 32;

/// The superblock (one 4096-byte block, two copies, newest valid wins).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub generation: u64,
    pub geo: Geometry,
    pub uuid: [u8; 16],
    pub label: [u8; LABEL_LEN],
    /// Head of the free inode-slot list (0 = none).
    pub free_head: u64,
    /// Slots in the inode table, slot 0 (reserved) included.
    pub inode_slots: u64,
    /// Set bits in the free-space map once the commit is complete.
    pub used_blocks: u64,
    pub created_ns: u64,
    /// `key_alg == 0` means unsealed, and the key fields are zero.
    /// [`super::seal::ALG_CHACHA20_POLY1305`] seals every data-area block.
    /// `key_id` identifies the volume key (it is derived from that key).
    /// `wrapped_key` is reserved for per-user copies and must be zero.
    pub key_alg: u32,
    pub key_id: [u8; 16],
    pub wrapped_key: [u8; 40],
    /// The inode table is a file; its record lives here.
    pub itable: InodeDisk,
    /// Snapshot table and dead list, also files. An empty one is stored as zeros.
    pub snaptab: InodeDisk,
    pub deadlist: InodeDisk,
}

impl Superblock {
    pub fn encode(&self, out: &mut [u8]) {
        for x in out[..BLOCK_SIZE].iter_mut() {
            *x = 0;
        }
        out[..8].copy_from_slice(&MAGIC);
        wr32(out, sbo::VERSION, VERSION);
        wr32(out, sbo::BLOCK_LOG2, BLOCK_LOG2);
        let aux = !self.snaptab.is_empty_aux() || !self.deadlist.is_empty_aux();
        wr32(out, sbo::INCOMPAT, if aux { INCOMPAT_SNAPSHOTS } else { 0 });
        wr64(out, sbo::GENERATION, self.generation);
        wr64(out, sbo::BLOCK_COUNT, self.geo.block_count);
        out[sbo::UUID..sbo::UUID + 16].copy_from_slice(&self.uuid);
        out[sbo::LABEL..sbo::LABEL + LABEL_LEN].copy_from_slice(&self.label);
        wr64(out, sbo::FREE_HEAD, self.free_head);
        wr64(out, sbo::INODE_SLOTS, self.inode_slots);
        wr64(out, sbo::USED_BLOCKS, self.used_blocks);
        wr64(out, sbo::BITMAP_START, self.geo.bitmap_start);
        wr64(out, sbo::BITMAP_BLOCKS, self.geo.bitmap_blocks);
        wr64(out, sbo::CSUM_START, self.geo.csum_start);
        wr64(out, sbo::CSUM_BLOCKS, self.geo.csum_blocks);
        wr64(out, sbo::DATA_START, self.geo.data_start);
        wr64(out, sbo::ROOT_INO, ROOT_INO);
        wr64(out, sbo::CREATED_NS, self.created_ns);
        wr32(out, sbo::KEY_ALG, self.key_alg);
        out[sbo::KEY_ID..sbo::KEY_ID + 16].copy_from_slice(&self.key_id);
        out[sbo::WRAPPED_KEY..sbo::WRAPPED_KEY + 40].copy_from_slice(&self.wrapped_key);
        self.itable.encode(&mut out[sbo::ITABLE..sbo::ITABLE + INODE_SIZE]);
        if !self.snaptab.is_empty_aux() {
            self.snaptab.encode(&mut out[sbo::SNAPTAB..sbo::SNAPTAB + INODE_SIZE]);
        }
        if !self.deadlist.is_empty_aux() {
            self.deadlist.encode(&mut out[sbo::DEADLIST..sbo::DEADLIST + INODE_SIZE]);
        }
        let crc = sb_crc(out);
        wr32(out, sbo::CRC, crc);
    }

    /// Validate one copy. `BadMagic` means this is not an azvol block.
    /// Any other error means an azvol block that does not check out.
    pub fn decode(b: &[u8]) -> Result<Superblock, Error> {
        if b[..8] != MAGIC {
            return Err(Error::BadMagic);
        }
        if rd32(b, sbo::CRC) != sb_crc(b) {
            return Err(Error::Checksum(0));
        }
        if rd32(b, sbo::VERSION) != VERSION {
            return Err(Error::Unsupported("azvol version"));
        }
        if rd32(b, sbo::BLOCK_LOG2) != BLOCK_LOG2 {
            return Err(Error::Unsupported("block size"));
        }
        let incompat = rd32(b, sbo::INCOMPAT);
        if incompat & !INCOMPAT_SNAPSHOTS != 0 {
            return Err(Error::Unsupported("incompat feature"));
        }
        let key_alg = rd32(b, sbo::KEY_ALG);
        if key_alg != 0 && key_alg != super::seal::ALG_CHACHA20_POLY1305 {
            return Err(Error::Unsupported("key algorithm"));
        }
        if b[sbo::WRAPPED_KEY..sbo::WRAPPED_KEY + 40].iter().any(|&x| x != 0) {
            return Err(Error::Unsupported("wrapped key"));
        }
        let generation = rd64(b, sbo::GENERATION);
        if generation == 0 {
            return Err(Error::Corrupt("generation 0"));
        }
        let geo = Geometry::for_volume(rd64(b, sbo::BLOCK_COUNT), key_alg != 0).ok_or(Error::Corrupt("geometry"))?;
        if rd64(b, sbo::BITMAP_START) != geo.bitmap_start
            || rd64(b, sbo::BITMAP_BLOCKS) != geo.bitmap_blocks
            || rd64(b, sbo::CSUM_START) != geo.csum_start
            || rd64(b, sbo::CSUM_BLOCKS) != geo.csum_blocks
            || rd64(b, sbo::DATA_START) != geo.data_start
        {
            return Err(Error::Corrupt("geometry fields"));
        }
        if rd64(b, sbo::ROOT_INO) != ROOT_INO {
            return Err(Error::Corrupt("root inode"));
        }
        let inode_slots = rd64(b, sbo::INODE_SLOTS);
        let free_head = rd64(b, sbo::FREE_HEAD);
        let used_blocks = rd64(b, sbo::USED_BLOCKS);
        if inode_slots == 0 || inode_slots > (1 << 40) || free_head >= inode_slots {
            return Err(Error::Corrupt("inode slots"));
        }
        if used_blocks < geo.data_start || used_blocks > geo.block_count {
            return Err(Error::Corrupt("used blocks"));
        }
        let itable = InodeDisk::decode(&b[sbo::ITABLE..sbo::ITABLE + INODE_SIZE])?;
        if itable.kind != Kind::Table || itable.ino != 0 {
            return Err(Error::Corrupt("inode table record"));
        }
        if itable.size != inode_slots * INODE_SIZE as u64 {
            return Err(Error::Corrupt("inode table size"));
        }
        let snaptab = aux_record(b, sbo::SNAPTAB, SNAP_OWNER)?;
        let deadlist = aux_record(b, sbo::DEADLIST, DEAD_OWNER)?;
        // the feature bit says exactly whether the records exist
        if (incompat != 0) != (!snaptab.is_empty_aux() || !deadlist.is_empty_aux()) {
            return Err(Error::Corrupt("snapshot feature bit"));
        }
        if snaptab.is_empty_aux() && !deadlist.is_empty_aux() {
            return Err(Error::Corrupt("dead list without a snapshot table"));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[sbo::UUID..sbo::UUID + 16]);
        let mut label = [0u8; LABEL_LEN];
        label.copy_from_slice(&b[sbo::LABEL..sbo::LABEL + LABEL_LEN]);
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&b[sbo::KEY_ID..sbo::KEY_ID + 16]);
        let mut wrapped_key = [0u8; 40];
        wrapped_key.copy_from_slice(&b[sbo::WRAPPED_KEY..sbo::WRAPPED_KEY + 40]);
        Ok(Superblock {
            generation,
            geo,
            uuid,
            label,
            free_head,
            inode_slots,
            used_blocks,
            created_ns: rd64(b, sbo::CREATED_NS),
            key_alg,
            key_id,
            wrapped_key,
            itable,
            snaptab,
            deadlist,
        })
    }
}

/// Parse an auxiliary file's record at `at`: zeros mean "none".
fn aux_record(b: &[u8], at: usize, owner: u64) -> Result<InodeDisk, Error> {
    let raw = &b[at..at + INODE_SIZE];
    if raw.iter().all(|&x| x == 0) {
        return Ok(InodeDisk::empty_aux(owner));
    }
    let d = InodeDisk::decode(raw)?;
    if d.kind != Kind::Table || d.ino != owner || d.is_empty_aux() {
        return Err(Error::Corrupt("auxiliary file record"));
    }
    Ok(d)
}

/// crc32c of the superblock block with its own crc field read as zero.
fn sb_crc(b: &[u8]) -> u32 {
    let c = crc32c_update(0, &b[..sbo::CRC]);
    let c = crc32c_update(c, &[0, 0, 0, 0]);
    crc32c_update(c, &b[sbo::CRC + 4..BLOCK_SIZE])
}
