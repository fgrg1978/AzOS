// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copy-on-write block engine for one [`Inode`]. A committed block is never overwritten.
//! File operations take `&mut Inode` beside `&mut Core`, so the cache and the engine stay disjoint fields.

use alloc::vec;
use alloc::vec::Vec;

use super::allocator::MAX_RUN;
use super::csumcache::CsumCache;
use super::dev::BlockDev;
use super::extent;
use super::freemap::FreeMap;
use super::seal::Sealer;
use super::snap::{DeadEnt, SnapRec};
use super::layout::{
    Extent, Geometry, IndexEnt, InodeDisk, Kind, NodeHdr, BLOCK_SIZE, BS, ENTRY_SIZE, INLINE_CAP,
    MAX_FILE_BYTES, MAX_LEVEL, NODE_CAP, NODE_HDR,
};
use super::Error;

/// Blocks read per device call when filling a caller's buffer.
const READ_CHUNK: u64 = 64;

/// Record fields plus the whole extent list. The tree is rebuilt from the list when `ext_dirty` is set.
#[derive(Clone, Debug)]
pub struct Inode {
    pub ino: u64,
    pub kind: Kind,
    pub mode: u16,
    pub igen: u32,
    pub size: u64,
    pub gen: u64,
    pub ctime_ns: u64,
    pub mtime_ns: u64,
    /// Directory: parent inode. Free slot: next free inode.
    pub link: u64,
    pub extents: Vec<Extent>,
    /// `(block, generation)` of the tree nodes currently holding `extents`.
    pub nodes: Vec<(u64, u64)>,
    pub dirty: bool,
    pub ext_dirty: bool,
    /// Blocks given up may be named by a snapshot (files and the inode table).
    /// The snapshot table and the dead list are not versioned, so their old blocks are freed.
    pub versioned: bool,
    root_level: u8,
    root: [u8; INLINE_CAP * ENTRY_SIZE],
    root_count: u16,
}

impl Inode {
    pub fn blank(ino: u64, kind: Kind) -> Inode {
        Inode {
            ino,
            kind,
            mode: 0,
            igen: 0,
            size: 0,
            gen: 0,
            ctime_ns: 0,
            mtime_ns: 0,
            link: 0,
            extents: Vec::new(),
            nodes: Vec::new(),
            dirty: true,
            ext_dirty: true,
            versioned: true,
            root_level: 0,
            root: [0; INLINE_CAP * ENTRY_SIZE],
            root_count: 0,
        }
    }

    /// Header fields from a record; the extents are filled by `load_tree`.
    pub fn from_disk(ino: u64, d: &InodeDisk) -> Inode {
        Inode {
            ino,
            kind: d.kind,
            mode: d.mode,
            igen: d.igen,
            size: d.size,
            gen: d.gen,
            ctime_ns: d.ctime_ns,
            mtime_ns: d.mtime_ns,
            link: d.link,
            extents: Vec::new(),
            nodes: Vec::new(),
            dirty: false,
            ext_dirty: false,
            versioned: true,
            root_level: d.level,
            root: d.root,
            root_count: d.count,
        }
    }

    /// The record as it will be stored; the root is the one `store_tree` set.
    pub fn to_disk(&self) -> InodeDisk {
        InodeDisk {
            ino: self.ino,
            size: self.size,
            gen: self.gen,
            ctime_ns: self.ctime_ns,
            mtime_ns: self.mtime_ns,
            link: self.link,
            igen: self.igen,
            kind: self.kind,
            level: self.root_level,
            count: self.root_count,
            mode: self.mode,
            root: self.root,
        }
    }
}

pub struct Core<D: BlockDev> {
    pub dev: D,
    pub geo: Geometry,
    /// Last committed generation; the open transaction is `gen + 1`.
    pub gen: u64,
    pub bitmap: FreeMap,
    /// Blocks allocated, including ones whose free is still deferred.
    pub used: u64,
    /// Blocks given up by committed trees, free once the commit is durable.
    pub pending: Vec<(u64, u32)>,
    pub pending_total: u64,
    pub(super) csum: CsumCache,
    /// Retained generations, ascending (the snapshot table in memory).
    pub snaps: Vec<SnapRec>,
    /// First `snaps` index changed since the last commit (`usize::MAX` = none).
    pub snaps_from: usize,
    /// Runs the live tree gave up that a snapshot still names, with the generations it held them.
    pub dead: Vec<DeadEnt>,
    /// Entries below this index are committed. Rollback neither merges into them nor drops them.
    pub dead_base: usize,
    /// First `dead` index changed since the last commit (`usize::MAX` = none).
    pub dead_from: usize,
    /// Runs allocated in the open transaction, so a change-group abort can give them back.
    pub undo: Option<Vec<(u64, u32)>>,
    pub time_ns: u64,
    /// The key of a sealed volume ([`super::seal`]); `None` on a plain one.
    pub seal: Option<Sealer>,
    /// Unlink, truncate and commit may use the reserve ordinary writes leave free, so a copy-on-write volume can still delete.
    pub privileged: bool,
    pub(super) reserve: u64,
}

impl<D: BlockDev> Core<D> {
    pub fn new(dev: D, geo: Geometry, gen: u64, bitmap: FreeMap, used: u64) -> Core<D> {
        Core {
            dev,
            geo,
            gen,
            bitmap,
            used,
            pending: Vec::new(),
            pending_total: 0,
            csum: CsumCache::default(),
            snaps: Vec::new(),
            snaps_from: usize::MAX,
            dead: Vec::new(),
            dead_base: 0,
            dead_from: usize::MAX,
            undo: None,
            time_ns: 0,
            seal: None,
            privileged: false,
            reserve: 8 + geo.block_count / 256,
        }
    }

    /// Read the extent list from the record's root, checking each node's checksum, magic, level, owner, generation and block.
    pub fn load_tree(&mut self, d: &InodeDisk, owner: u64) -> Result<(Vec<Extent>, Vec<(u64, u64)>), Error> {
        let mut exts = Vec::new();
        let mut nodes = Vec::new();
        if d.level == 0 {
            for i in 0..d.count as usize {
                exts.push(Extent::decode(&d.root[i * ENTRY_SIZE..]));
            }
        } else {
            // Every node and every extent holds at least one data block of its own.
            let mut budget = self.geo.block_count - self.geo.data_start;
            for i in 0..d.count as usize {
                let ie = IndexEnt::decode(&d.root[i * ENTRY_SIZE..]);
                self.read_subtree(ie, d.level - 1, owner, &mut exts, &mut nodes, &mut budget)?;
            }
        }
        // A committed tree never carries the open transaction's generation.
        extent::validate(&exts, &self.geo, self.gen)?;
        let end = exts.last().map_or(0, |e| e.file_end());
        if d.size > MAX_FILE_BYTES || end.checked_mul(BS).map_or(true, |b| b > MAX_FILE_BYTES) {
            return Err(Error::Corrupt("file too large"));
        }
        if matches!(d.kind, Kind::Dir | Kind::Table) {
            if d.kind == Kind::Dir && d.size % BS != 0 {
                return Err(Error::Corrupt("directory size"));
            }
            let mut backed = 0;
            for e in &exts {
                if e.file_blk != backed {
                    return Err(Error::Corrupt("metadata file hole"));
                }
                backed = e.file_end();
            }
            if backed != d.size.div_ceil(BS) {
                return Err(Error::Corrupt("metadata file length"));
            }
        }
        Ok((exts, nodes))
    }

    fn read_subtree(
        &mut self,
        ie: IndexEnt,
        level: u8,
        owner: u64,
        exts: &mut Vec<Extent>,
        nodes: &mut Vec<(u64, u64)>,
        budget: &mut u64,
    ) -> Result<(), Error> {
        *budget = budget.checked_sub(1).ok_or(Error::Corrupt("extent tree larger than the volume"))?;
        let mut buf = vec![0u8; BLOCK_SIZE];
        self.read_run(ie.child, &mut buf)?;
        let h = NodeHdr::decode(&buf)?;
        if h.level != level as u16
            || h.count == 0
            || h.count as usize > NODE_CAP
            || h.self_blk != ie.child
            || h.owner != owner
            || h.gen != ie.child_gen
            || h.gen > self.gen
        {
            return Err(Error::Corrupt("tree node header"));
        }
        nodes.push((ie.child, h.gen));
        if level == 0 {
            *budget = budget.checked_sub(h.count as u64).ok_or(Error::Corrupt("extent tree larger than the volume"))?;
        }
        for i in 0..h.count as usize {
            let ent = &buf[NODE_HDR + i * ENTRY_SIZE..NODE_HDR + (i + 1) * ENTRY_SIZE];
            if level == 0 {
                exts.push(Extent::decode(ent));
            } else {
                self.read_subtree(IndexEnt::decode(ent), level - 1, owner, exts, nodes, budget)?;
            }
        }
        Ok(())
    }

    /// Write the extent list as a tree, inline when it fits, release the old nodes, and set the record's root.
    pub fn store_tree(&mut self, inode: &mut Inode) -> Result<(), Error> {
        let txn = self.txn_gen();
        for (b, g) in core::mem::take(&mut inode.nodes) {
            self.release(b, 1, g, inode.versioned);
        }
        let mut cur: Vec<(u64, [u8; ENTRY_SIZE])> = inode.extents.iter().map(|e| (e.file_blk, e.encode())).collect();
        let mut level = 0u8;
        loop {
            if cur.len() <= INLINE_CAP {
                break;
            }
            if level >= MAX_LEVEL {
                return Err(Error::TooBig);
            }
            let mut next = Vec::new();
            for chunk in cur.chunks(NODE_CAP) {
                let (blk, got) = self.alloc(1)?;
                debug_assert_eq!(got, 1);
                let mut buf = vec![0u8; BLOCK_SIZE];
                NodeHdr { level: level as u16, count: chunk.len() as u16, self_blk: blk, gen: txn, owner: inode.ino }
                    .encode(&mut buf[..NODE_HDR]);
                for (i, (_, ent)) in chunk.iter().enumerate() {
                    buf[NODE_HDR + i * ENTRY_SIZE..NODE_HDR + (i + 1) * ENTRY_SIZE].copy_from_slice(ent);
                }
                self.write_run(blk, &buf)?;
                inode.nodes.push((blk, txn));
                next.push((chunk[0].0, IndexEnt { key: chunk[0].0, child: blk, child_gen: txn }.encode()));
            }
            cur = next;
            level += 1;
        }
        inode.root = [0; INLINE_CAP * ENTRY_SIZE];
        for (i, (_, ent)) in cur.iter().enumerate() {
            inode.root[i * ENTRY_SIZE..(i + 1) * ENTRY_SIZE].copy_from_slice(ent);
        }
        inode.root_level = level;
        inode.root_count = cur.len() as u16;
        inode.ext_dirty = false;
        Ok(())
    }

    /// Fill `buf` from offset `off`, holes as zeros.
    /// No size clamp: the caller bounds the range.
    pub fn read_range(&mut self, exts: &[Extent], off: u64, buf: &mut [u8]) -> Result<(), Error> {
        for x in buf.iter_mut() {
            *x = 0;
        }
        if buf.is_empty() {
            return Ok(());
        }
        let end = off + buf.len() as u64;
        let (fb0, fb1) = (off / BS, (end - 1) / BS + 1);
        let mut tmp: Vec<u8> = Vec::new();
        let mut i = extent::first_after(exts, fb0);
        while i < exts.len() && exts[i].file_blk < fb1 {
            let e = exts[i];
            let t = e.file_end().min(fb1);
            let mut b = e.file_blk.max(fb0);
            while b < t {
                let c = (t - b).min(READ_CHUNK);
                tmp.resize(c as usize * BLOCK_SIZE, 0);
                self.read_run(e.disk_blk + (b - e.file_blk), &mut tmp)?;
                let lo = (b * BS).max(off);
                let hi = ((b + c) * BS).min(end);
                buf[(lo - off) as usize..(hi - off) as usize]
                    .copy_from_slice(&tmp[(lo - b * BS) as usize..(hi - b * BS) as usize]);
                b += c;
            }
            i += 1;
        }
        Ok(())
    }

    /// Read file bytes, clamped to the file size; returns the count.
    pub fn file_read(&mut self, inode: &Inode, off: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if off >= inode.size || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(inode.size - off) as usize;
        self.read_range(&inode.extents, off, &mut buf[..n])?;
        Ok(n)
    }

    /// Blocks `[fb0, fb1)` after writing `data` at `off`, reading old bytes only where the write covers a block partly.
    fn assemble(&mut self, exts: &[Extent], fb0: u64, fb1: u64, off: u64, data: &[u8]) -> Result<Vec<u8>, Error> {
        let n = (fb1 - fb0) as usize;
        let mut buf = vec![0u8; n * BLOCK_SIZE];
        let base = fb0 * BS;
        let end = off + data.len() as u64;
        for k in 0..n {
            let (bs, be) = (base + k as u64 * BS, base + (k as u64 + 1) * BS);
            if !(off <= bs && end >= be) {
                self.read_range(exts, bs, &mut buf[k * BLOCK_SIZE..(k + 1) * BLOCK_SIZE])?;
            }
        }
        let lo = off.max(base);
        let hi = end.min(base + n as u64 * BS);
        buf[(lo - base) as usize..(hi - base) as usize].copy_from_slice(&data[(lo - off) as usize..(hi - off) as usize]);
        Ok(buf)
    }

    /// Write `data` at `off` without changing the size.
    /// Blocks of the open transaction are overwritten in place. Everything else is written to new blocks, then the mapping is swapped.
    pub fn write_range(&mut self, inode: &mut Inode, off: u64, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(());
        }
        let end = off.checked_add(data.len() as u64).filter(|e| *e <= MAX_FILE_BYTES).ok_or(Error::TooBig)?;
        let fb1 = (end - 1) / BS + 1;
        let txn = self.txn_gen();
        let mut fb = off / BS;
        while fb < fb1 {
            match extent::containing(&inode.extents, fb) {
                Some(i) if inode.extents[i].gen == txn => {
                    let e = inode.extents[i];
                    let t = e.file_end().min(fb1);
                    let buf = self.assemble(&inode.extents, fb, t, off, data)?;
                    self.write_run(e.disk_blk + (fb - e.file_blk), &buf)?;
                    fb = t;
                }
                _ => {
                    // The segment runs up to the next extent of this transaction, or the end of the write.
                    let mut seg_end = fb1;
                    let mut j = extent::first_after(&inode.extents, fb);
                    while j < inode.extents.len() && inode.extents[j].file_blk < seg_end {
                        if inode.extents[j].gen == txn && inode.extents[j].file_blk > fb {
                            seg_end = inode.extents[j].file_blk;
                            break;
                        }
                        j += 1;
                    }
                    let buf = self.assemble(&inode.extents, fb, seg_end, off, data)?;
                    let mut runs: Vec<(u64, u64, u32)> = Vec::new();
                    let mut at = fb;
                    let mut failure = None;
                    while at < seg_end {
                        let want = (seg_end - at).min(MAX_RUN as u64) as u32;
                        match self.alloc(want) {
                            Ok((s, l)) => {
                                runs.push((at, s, l));
                                at += l as u64;
                            }
                            Err(e) => {
                                failure = Some(e);
                                break;
                            }
                        }
                    }
                    if failure.is_none() {
                        for (f, d, n) in &runs {
                            let o = ((f - fb) * BS) as usize;
                            if let Err(e) = self.write_run(*d, &buf[o..o + *n as usize * BLOCK_SIZE]) {
                                failure = Some(e);
                                break;
                            }
                        }
                    }
                    if let Some(e) = failure {
                        for (_, d, n) in &runs {
                            self.release(*d, *n, txn, true);
                        }
                        return Err(e);
                    }
                    self.punch(inode, fb, seg_end);
                    for (f, d, n) in runs {
                        extent::insert(&mut inode.extents, Extent { file_blk: f, disk_blk: d, nblocks: n, flags: 0, gen: txn });
                    }
                    inode.ext_dirty = true;
                    inode.dirty = true;
                    fb = seg_end;
                }
            }
        }
        Ok(())
    }

    /// Unmap file blocks `[start, end)` and release their volume blocks.
    pub fn punch(&mut self, inode: &mut Inode, start: u64, end: u64) {
        let mut freed = Vec::new();
        extent::punch(&mut inode.extents, start, end, &mut freed);
        if !freed.is_empty() {
            inode.ext_dirty = true;
            inode.dirty = true;
        }
        for f in freed {
            self.release(f.disk_blk, f.nblocks, f.gen, inode.versioned);
        }
    }

    /// Set the size. Shrinking zeros the tail of the last block and releases the blocks past it.
    /// Bytes past the size in a mapped block stay zero, so growing again exposes zeros.
    pub fn set_size(&mut self, inode: &mut Inode, size: u64) -> Result<(), Error> {
        if size > MAX_FILE_BYTES {
            return Err(Error::TooBig);
        }
        if size < inode.size {
            if size % BS != 0 && extent::containing(&inode.extents, size / BS).is_some() {
                let zeros = vec![0u8; (BS - size % BS) as usize];
                self.write_range(inode, size, &zeros)?;
            }
            self.punch(inode, size.div_ceil(BS), u64::MAX);
        }
        inode.size = size;
        inode.dirty = true;
        Ok(())
    }

    /// Undo a failed write past `size`: zero that block's tail and unmap everything after it.
    /// Zeroing is in place and allocates nothing. A committed block was never touched and already holds zeros there.
    pub fn discard_past(&mut self, inode: &mut Inode, size: u64) -> Result<(), Error> {
        if size % BS != 0 {
            if let Some(i) = extent::containing(&inode.extents, size / BS) {
                if inode.extents[i].gen == self.txn_gen() {
                    let zeros = vec![0u8; (BS - size % BS) as usize];
                    self.write_range(inode, size, &zeros)?;
                }
            }
        }
        self.punch(inode, size.div_ceil(BS), u64::MAX);
        Ok(())
    }

    /// Release everything an inode holds (data and tree nodes).
    pub fn drop_contents(&mut self, inode: &mut Inode) {
        self.punch(inode, 0, u64::MAX);
        for (b, g) in core::mem::take(&mut inode.nodes) {
            self.release(b, 1, g, inode.versioned);
        }
        inode.size = 0;
        inode.ext_dirty = true;
        inode.dirty = true;
    }
}
