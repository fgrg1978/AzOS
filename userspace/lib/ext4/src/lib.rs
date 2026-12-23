// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Read-only ext4. Mount refuses an incompatible feature, a journal that needs recovery, geometry that does not add up, or a bad checksum.
//! Every on-disk number is checked before it addresses anything, and every loop is bounded by the volume or a constant. Damage is [`Error::Corrupt`], never a panic.
//! The journal is not replayed. A volume that needs recovery is [`MountError::NeedsRecovery`].
#![no_std]
#![forbid(unsafe_code)]

mod dir;
mod inode;
mod map;
mod sb;

pub use dir::DirEntry;
pub use inode::Inode;
pub use sb::{Features, Super};

/// Largest block size read.
pub const MAX_BLOCK: usize = 4096;
pub const NAME_MAX: usize = 255;
/// Longest path [`Volume::resolve`] takes, symlink targets spliced in.
pub const PATH_MAX: usize = 1024;
pub const SYMLINKS_MAX: u32 = 8;
pub const ROOT_INO: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoError;

/// The partition, read by byte offset.
pub trait BlockSource {
    /// Metadata at byte `off` (superblock, descriptors, inodes, directory, extent, and indirect blocks).
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError>;
    /// File contents at byte `off`. A source that caches metadata need not keep them.
    fn read_data(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.read_at(off, buf)
    }
    fn len(&self) -> u64;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountError {
    Io,
    BadMagic,
    /// A block size other than 1, 2 or 4 KiB (the log₂ given, minus 10).
    BlockSize(u32),
    /// An inode size outside 128..=1024, not a power of two, or larger than a block.
    InodeSize(u32),
    DescSize(u32),
    /// Counts that do not add up (blocks, groups, inodes, the descriptor table, the volume against its partition).
    Geometry,
    /// Incompatible features this parser does not read: the bits.
    Incompat(u32),
    /// Read-only compatible features that change how blocks are addressed (bigalloc): the bits.
    RoCompat(u32),
    /// The journal holds transactions that were never checkpointed.
    NeedsRecovery,
    /// `metadata_csum` with a checksum type other than crc32c.
    ChecksumType(u8),
    SuperChecksum,
    /// Group `n`'s descriptor: its checksum, or an inode table outside the volume.
    Group(u32),
    Root,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// A checksum (inode, extent block, directory block) does not match.
    Checksum,
    BlockRange,
    /// An inode number outside the volume, or in a group with no inode table.
    InodeRange,
    Extent,
    DirEntry,
    Size,
    /// A field that does not fit where it says it is.
    Truncated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// Data inline in the inode (`inline_data`).
    Inline,
    Encrypted,
    Casefold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    NotFound,
    NotDir,
    /// A symlink where a directory or file was asked for, followed too often.
    Loop,
    NameTooLong,
    /// A name with `/`, NUL, or one that is `.`/`..` where a name is asked.
    BadName,
    /// Not a regular file or symlink where its data was asked for.
    NotFile,
    /// A symlink among the components of a directory named as a floor ([`Volume::resolve_plain`]).
    Escape,
    /// The work one call may do ([`Volume::begin_call`]) is spent.
    Busy,
    Corrupt(Corrupt),
    Unread(Unread),
}

impl From<IoError> for Error {
    fn from(_: IoError) -> Self {
        Error::Io
    }
}

impl From<Corrupt> for Error {
    fn from(c: Corrupt) -> Self {
        Error::Corrupt(c)
    }
}

pub(crate) fn le16(b: &[u8], off: usize) -> Result<u16, Corrupt> {
    let s = b.get(off..off.checked_add(2).ok_or(Corrupt::Truncated)?).ok_or(Corrupt::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn le32(b: &[u8], off: usize) -> Result<u32, Corrupt> {
    let s = b.get(off..off.checked_add(4).ok_or(Corrupt::Truncated)?).ok_or(Corrupt::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// ext4's checksum: CRC-32C from `seed` with no final inversion, so `csum(csum(s, a), b) == csum(s, a ‖ b)`.
pub(crate) fn csum(seed: u32, data: &[u8]) -> u32 {
    !azos_common::crc32c::crc32c_update(!seed, data)
}

pub(crate) fn read_run<S: BlockSource>(
    src: &mut S,
    sb: &Super,
    pblk: u64,
    off: usize,
    buf: &mut [u8],
    data: bool,
) -> Result<(), Error> {
    let bs = sb.block_size as u64;
    let end = (off as u64).checked_add(buf.len() as u64).ok_or(Corrupt::BlockRange)?;
    let blocks = end.div_ceil(bs);
    if pblk.checked_add(blocks).is_none_or(|e| e > sb.blocks_count) {
        return Err(Corrupt::BlockRange.into());
    }
    let at = pblk.checked_mul(bs).and_then(|b| b.checked_add(off as u64)).ok_or(Corrupt::BlockRange)?;
    if data {
        src.read_data(at, buf)?;
    } else {
        src.read_at(at, buf)?;
    }
    Ok(())
}

pub struct Volume<S: BlockSource> {
    src: S,
    sb: Super,
    /// One block: a directory block, an extent node, an indirect block.
    blk: [u8; MAX_BLOCK],
    /// Directory steps taken so far: one per block walked or hole skipped.
    work: u64,
    /// `work` at which the current call's allowance ends. None when unmetered.
    limit: Option<u64>,
}

impl<S: BlockSource> Volume<S> {
    pub fn mount(mut src: S) -> Result<Self, MountError> {
        let sb = Super::read(&mut src)?;
        let mut v = Volume { src, sb, blk: [0; MAX_BLOCK], work: 0, limit: None };
        v.check_groups()?;
        match v.inode(ROOT_INO) {
            Ok(root) if root.is_dir() => Ok(v),
            _ => Err(MountError::Root),
        }
    }

    /// Bound the following directory walks to `steps` steps ([`Error::Busy`]) so one directory cannot hold the caller. Never called, the volume is unmetered.
    pub fn begin_call(&mut self, steps: u32) {
        self.limit = Some(self.work + steps as u64);
    }

    pub fn work(&self) -> u64 {
        self.work
    }

    pub(crate) fn step(&mut self) -> Result<(), Error> {
        self.work += 1;
        match self.limit {
            Some(l) if self.work > l => Err(Error::Busy),
            _ => Ok(()),
        }
    }

    pub fn info(&self) -> &Super {
        &self.sb
    }

    pub fn into_source(self) -> S {
        self.src
    }

    pub(crate) fn read_blocks(&mut self, pblk: u64, off: usize, buf: &mut [u8]) -> Result<(), Error> {
        read_run(&mut self.src, &self.sb, pblk, off, buf, false)
    }

    pub(crate) fn load_block(&mut self, pblk: u64) -> Result<(), Error> {
        let bs = self.sb.block_size as usize;
        read_run(&mut self.src, &self.sb, pblk, 0, &mut self.blk[..bs], false)
    }

    /// Bytes of file `ino` from `off` into `dst`. Short only at the end of the file.
    /// A hole, or an unwritten extent, reads zeros.
    pub fn read(&mut self, ino: &Inode, off: u64, dst: &mut [u8]) -> Result<usize, Error> {
        if !(ino.is_file() || ino.is_symlink()) {
            return Err(Error::NotFile);
        }
        ino.readable()?;
        if ino.is_symlink() && ino.fast_symlink() {
            let t = ino.inline_target();
            let from = (off.min(t.len() as u64)) as usize;
            let n = dst.len().min(t.len() - from);
            dst[..n].copy_from_slice(&t[from..from + n]);
            return Ok(n);
        }
        let size = ino.size;
        if off >= size {
            return Ok(0);
        }
        let want = (size - off).min(dst.len() as u64) as usize;
        let bs = self.sb.block_size as u64;
        let mut done = 0usize;
        while done < want {
            let pos = off + done as u64;
            let lblk = u32::try_from(pos / bs).map_err(|_| Corrupt::Size)?;
            let inblk = (pos % bs) as usize;
            let run = self.map(ino, lblk)?;
            let run_bytes = (run.len as u64).saturating_mul(bs) - inblk as u64;
            let n = run_bytes.min((want - done) as u64) as usize;
            let out = &mut dst[done..done + n];
            match run.start {
                Some(p) => read_run(&mut self.src, &self.sb, p, inblk, out, true)?,
                None => out.fill(0),
            }
            done += n;
        }
        Ok(done)
    }

    /// A symlink's target into `out`, and its length. `NameTooLong` when `out` is shorter.
    pub fn readlink(&mut self, ino: &Inode, out: &mut [u8]) -> Result<usize, Error> {
        if !ino.is_symlink() {
            return Err(Error::NotFile);
        }
        let len = usize::try_from(ino.size).map_err(|_| Error::NameTooLong)?;
        if len > out.len() || len > PATH_MAX {
            return Err(Error::NameTooLong);
        }
        let n = self.read(ino, 0, &mut out[..len])?;
        if n != len {
            return Err(Corrupt::Size.into());
        }
        Ok(n)
    }
}
