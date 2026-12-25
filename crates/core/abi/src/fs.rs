// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words of the file calls: how a file is opened ([`OpenFlags`],
//! `NODE_OPENAT`'s `w1`) and what a name is ([`Stat`], `NODE_STATAT`'s
//! record). The Linux `O_*` words and `struct stat` are made in
//! `azos_linux_abi`.

use crate::cap::{CapPerms, DirRights};
use crate::error::Status;
use crate::syscall_nr::{STAT_BYTES, STAT_OFF_ATIME, STAT_OFF_CTIME, STAT_OFF_KIND, STAT_OFF_MTIME, STAT_OFF_RIGHTS, STAT_OFF_SIZE};

/// How `NODE_OPENAT` opens a name: a bit set, at least one of `READ` and
/// `WRITE`. A bit this type does not name is `-EINVAL`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct OpenFlags(u64);

impl OpenFlags {
    /// The handle reads (its `READ` right).
    pub const READ: Self = Self(1);
    /// The handle writes (its `WRITE` right).
    pub const WRITE: Self = Self(2);
    /// Make the file when the name does not exist.
    pub const CREATE: Self = Self(4);
    /// Cut the file to zero bytes at the open.
    pub const TRUNCATE: Self = Self(8);
    /// Every write lands at the end of the file.
    pub const APPEND: Self = Self(16);
    /// With [`CREATE`](Self::CREATE): the name has to be free. One that is taken is `Exists`, decided in the step that makes the file.
    pub const NEW: Self = Self(32);
    /// The file does not fall with the directory it is opened through, only with what that one was made from. Asks the right to lend
    /// ([`DirRights::LEND`]) of the directory; recorded.
    pub const DETACHED: Self = Self(64);
    /// Read and write.
    pub const READ_WRITE: Self = Self(1 | 2);
    /// Every bit the type names.
    pub const ALL: Self = Self(1 | 2 | 4 | 8 | 16 | 32 | 64);

    /// The word, `None` for a bit this type does not name.
    #[inline(always)]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !Self::ALL.0 == 0 {
            Some(Self(w))
        } else {
            None
        }
    }

    /// The register word.
    #[inline(always)]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Every bit of `other` is set.
    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits of both (`|` in a `const`).
    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The rights of the handle the open mints: `READ`, `WRITE` or both.
    /// `None` when neither is asked: such an open is `-EINVAL`.
    #[inline(always)]
    pub const fn perms(self) -> Option<CapPerms> {
        match (self.contains(Self::READ), self.contains(Self::WRITE)) {
            (true, true) => Some(CapPerms::RW),
            (true, false) => Some(CapPerms::READ),
            (false, true) => Some(CapPerms::WRITE),
            (false, false) => None,
        }
    }

    /// The bits of `self` without those of `other`.
    #[inline(always)]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// The classes a directory has to give for this open, whether the name is there or not ([`DirRights`]). `None` for
    /// [`NEW`](Self::NEW) without [`CREATE`](Self::CREATE), which asks for nothing that can be done.
    pub const fn needs(self) -> Option<DirRights> {
        if self.contains(Self::NEW) && !self.contains(Self::CREATE) {
            return None;
        }
        let mut need = DirRights::NONE;
        if self.contains(Self::READ) {
            need = need.union(DirRights::READ);
        }
        if self.contains(Self::CREATE) {
            need = need.union(DirRights::CREATE);
        }
        if self.contains(Self::NEW) {
            return Some(need);
        }
        if self.contains(Self::TRUNCATE) || (self.contains(Self::WRITE) && !self.contains(Self::APPEND)) {
            need = need.union(DirRights::MODIFY);
        } else if self.contains(Self::WRITE) {
            need = need.union(DirRights::APPEND);
        }
        Some(need)
    }

    /// The open changes the tree or a file: it writes, creates or truncates,
    /// so it needs write authority over the result.
    #[inline(always)]
    pub const fn changes_tree(self) -> bool {
        self.0 & (Self::WRITE.0 | Self::CREATE.0 | Self::TRUNCATE.0) != 0
    }
}

impl core::ops::BitOr for OpenFlags {
    type Output = Self;
    #[inline(always)]
    fn bitor(self, o: Self) -> Self {
        self.union(o)
    }
}

/// Where a read or a write of an open file lands: `w2` of `NODE_READ` and
/// `NODE_WRITE`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    /// At this offset, at most [`OFFSET_MAX`]. No cursor is read or moved, so
    /// two of them on one handle run side by side. A write through a handle
    /// opened `APPEND` refuses it: such a handle only adds.
    At(u64),
    /// At the end the file has when the bytes land. Writes only.
    End,
    /// At the place the programs of a Linux layer share in one open file
    /// (`dup`, `fork`, `execve`), which moves past the bytes. The foreign
    /// ABI's, with `NODE_SEEK`: `Unsupported` to a thread that registered no
    /// foreign entry. A native library keeps a [`Cursor`].
    Cursor,
}

/// The largest offset a [`Place::At`] names.
pub const OFFSET_MAX: u64 = i64::MAX as u64;
/// The word of [`Place::End`].
pub const FILE_END: u64 = u64::MAX - 1;
/// The word of [`Place::Cursor`].
pub const FILE_CURSOR: u64 = u64::MAX;

impl Place {
    /// The place a register word names, `None` for a word that names none.
    #[inline(always)]
    pub const fn from_word(w: u64) -> Option<Self> {
        match w {
            FILE_CURSOR => Some(Self::Cursor),
            FILE_END => Some(Self::End),
            0..=OFFSET_MAX => Some(Self::At(w)),
            _ => None,
        }
    }

    /// The register word. An offset past [`OFFSET_MAX`] gives a word that
    /// names no place, never another one.
    #[inline(always)]
    pub const fn word(self) -> u64 {
        match self {
            Self::At(o) if o <= OFFSET_MAX => o,
            Self::At(_) => OFFSET_MAX + 1,
            Self::End => FILE_END,
            Self::Cursor => FILE_CURSOR,
        }
    }

    /// The place `moved` bytes into a call that began here.
    #[inline(always)]
    pub const fn after(self, moved: usize) -> Self {
        match self {
            Self::At(o) => Self::At(o.saturating_add(moved as u64)),
            p => p,
        }
    }
}

/// What a rename does with an entry that has the new name: `w2` of
/// `NODE_RENAMEAT`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum RenameMode {
    /// A file there is replaced.
    Replace = 0,
    /// The rename is refused (`Exists`).
    NoReplace = 1,
    /// The two entries swap names. Both have to exist.
    Exchange = 2,
}

impl RenameMode {
    /// The mode a register word names.
    #[inline(always)]
    pub const fn from_word(w: u64) -> Option<Self> {
        match w {
            0 => Some(Self::Replace),
            1 => Some(Self::NoReplace),
            2 => Some(Self::Exchange),
            _ => None,
        }
    }
}

/// What a name in the tree is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum NodeKind {
    /// Bytes at offsets: read, written, mapped.
    File,
    /// A directory: names beneath it.
    Dir,
    /// A byte stream with no offsets (a device node).
    Stream,
    /// A kind this ABI does not name: the record's word, kept whole.
    Other(u32),
}

impl NodeKind {
    /// The record's word: every word decodes, one this ABI does not name as
    /// [`Other`](Self::Other).
    #[inline(always)]
    pub const fn from_word(w: u32) -> Self {
        match w {
            1 => Self::File,
            2 => Self::Dir,
            3 => Self::Stream,
            w => Self::Other(w),
        }
    }

    /// The word the record carries.
    #[inline(always)]
    pub const fn word(self) -> u32 {
        match self {
            Self::File => 1,
            Self::Dir => 2,
            Self::Stream => 3,
            Self::Other(w) => w,
        }
    }
}

/// Bytes of a directory record before its name.
pub const DIR_REC_HDR: usize = 24;
/// The longest name a directory record carries.
pub const DIR_NAME_MAX: usize = 255;
/// The smallest buffer `NODE_READDIR` takes: one record with the longest name.
pub const DIR_BUF_MIN: usize = (DIR_REC_HDR + DIR_NAME_MAX + 7) & !7;

/// One entry of a directory, as a record of `NODE_READDIR`'s buffer carries it:
/// `next` u64, `size` u64, the kind's word u32, the name's length u16, two zero
/// bytes, the name, zeros up to a multiple of 8. All little endian.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DirItem<'a> {
    /// The cookie that continues the listing after this entry.
    pub next: u64,
    /// Bytes (0 for a directory).
    pub size: u64,
    /// What the name is.
    pub kind: NodeKind,
    /// The whole name, with no NUL.
    pub name: &'a [u8],
}

impl DirItem<'_> {
    /// Bytes the record takes.
    #[inline(always)]
    pub const fn record_len(&self) -> usize {
        (DIR_REC_HDR + self.name.len() + 7) & !7
    }

    /// Write the record at the start of `out`. Its length, or `None`, with
    /// nothing written, when it does not fit whole or the name is too long.
    pub fn put(&self, out: &mut [u8]) -> Option<usize> {
        if self.name.len() > DIR_NAME_MAX {
            return None;
        }
        let rec = out.get_mut(..self.record_len())?;
        rec.fill(0);
        rec[..8].copy_from_slice(&self.next.to_le_bytes());
        rec[8..16].copy_from_slice(&self.size.to_le_bytes());
        rec[16..20].copy_from_slice(&self.kind.word().to_le_bytes());
        rec[20..22].copy_from_slice(&(self.name.len() as u16).to_le_bytes());
        rec[DIR_REC_HDR..DIR_REC_HDR + self.name.len()].copy_from_slice(self.name);
        Some(rec.len())
    }
}

/// The records of a buffer `NODE_READDIR` filled. A record cut short or with an
/// empty name ends it.
#[derive(Clone, Debug)]
pub struct DirItems<'a>(&'a [u8]);

impl<'a> DirItems<'a> {
    /// `filled` is the part of the buffer the call wrote.
    #[inline(always)]
    pub const fn new(filled: &'a [u8]) -> Self {
        Self(filled)
    }
}

impl<'a> Iterator for DirItems<'a> {
    type Item = DirItem<'a>;

    fn next(&mut self) -> Option<DirItem<'a>> {
        let b = self.0;
        let hdr = b.get(..DIR_REC_HDR)?;
        let u64_at = |o: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&hdr[o..o + 8]);
            u64::from_le_bytes(w)
        };
        let len = u16::from_le_bytes([hdr[20], hdr[21]]) as usize;
        let item = DirItem {
            next: u64_at(0),
            size: u64_at(8),
            kind: NodeKind::from_word(u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]])),
            name: b.get(DIR_REC_HDR..DIR_REC_HDR + len).filter(|n| !n.is_empty())?,
        };
        self.0 = b.get(item.record_len()..)?;
        Some(item)
    }
}

/// The record `NODE_STATAT` writes (`syscall_nr::STAT_BYTES`, the layout
/// that constant documents): what a name is, how large, when it changed, and
/// what the caller's trees allow on it. There are no owners and no mode bits:
/// authority is the capability, and `rights` is the part of it that reaches
/// this name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stat {
    /// Bytes.
    pub size: u64,
    /// What the name is.
    pub kind: NodeKind,
    /// What the caller may do with the name, in two bits: `READ` for a file it may read and a directory it may list or read
    /// in, `WRITE` for a file it may change or add to and a directory whose names it may make or take away.
    pub rights: CapPerms,
    /// Seconds since the Unix epoch, 0 when the filesystem keeps none.
    pub atime: u64,
    /// As `atime`, of the last change of the bytes.
    pub mtime: u64,
    /// As `atime`, of the last change of the entry.
    pub ctime: u64,
}

impl Stat {
    /// The wire record.
    pub fn to_bytes(&self) -> [u8; STAT_BYTES] {
        let mut b = [0u8; STAT_BYTES];
        b[STAT_OFF_SIZE..STAT_OFF_SIZE + 8].copy_from_slice(&self.size.to_le_bytes());
        b[STAT_OFF_KIND..STAT_OFF_KIND + 4].copy_from_slice(&self.kind.word().to_le_bytes());
        b[STAT_OFF_RIGHTS..STAT_OFF_RIGHTS + 4].copy_from_slice(&u32::from(self.rights.bits()).to_le_bytes());
        b[STAT_OFF_ATIME..STAT_OFF_ATIME + 8].copy_from_slice(&self.atime.to_le_bytes());
        b[STAT_OFF_MTIME..STAT_OFF_MTIME + 8].copy_from_slice(&self.mtime.to_le_bytes());
        b[STAT_OFF_CTIME..STAT_OFF_CTIME + 8].copy_from_slice(&self.ctime.to_le_bytes());
        b
    }

    /// The record in `b`. Every record decodes: a kind this ABI does not name
    /// is [`NodeKind::Other`], and a rights bit outside `READ | WRITE` is
    /// dropped (a stat reports no other). Canary `stat-unknown-fails-canary`:
    /// such a record reads as a plain file the caller may only read.
    pub fn from_bytes(b: &[u8; STAT_BYTES]) -> Self {
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(w)
        };
        let (mut kind, mut rights) = (NodeKind::from_word(u32_at(STAT_OFF_KIND)), u32_at(STAT_OFF_RIGHTS));
        if cfg!(feature = "stat-unknown-fails-canary") && (matches!(kind, NodeKind::Other(_)) || rights & !u32::from(CapPerms::RW.bits()) != 0) {
            (kind, rights) = (NodeKind::File, u32::from(CapPerms::READ.bits()));
        }
        Self {
            size: u64_at(STAT_OFF_SIZE),
            kind,
            rights: CapPerms::from_bits_truncate((rights & u32::from(CapPerms::RW.bits())) as u8),
            atime: u64_at(STAT_OFF_ATIME),
            mtime: u64_at(STAT_OFF_MTIME),
            ctime: u64_at(STAT_OFF_CTIME),
        }
    }

    /// A directory.
    #[inline(always)]
    pub fn is_dir(&self) -> bool {
        self.kind == NodeKind::Dir
    }

    /// An open for writing would be admitted.
    #[inline(always)]
    pub fn writable(&self) -> bool {
        self.rights.contains(CapPerms::WRITE)
    }
}

/// What `NODE_STAT` answers for a handle opened `APPEND`, which only adds; 0
/// for any other.
pub const FILE_ADDS: u64 = 1;

/// Where an open file is read and written next, for the libraries whose
/// callers expect one. The kernel keeps no such place: every call names its
/// offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    at: u64,
    /// The handle was opened `APPEND`: it takes no offset to write at.
    adds: bool,
}

impl Cursor {
    /// Past what was appended last. Where that is, the file says when it is asked.
    const AT_END: u64 = u64::MAX;

    /// `adds`: the handle was opened `APPEND`. Whoever did not open it asks
    /// `NODE_STAT` once ([`FILE_ADDS`]).
    pub const fn new(at: u64, adds: bool) -> Self {
        Cursor { at, adds }
    }

    fn offset(&mut self, size: impl FnOnce() -> Result<u64, Status>) -> Result<u64, Status> {
        if self.at == Self::AT_END {
            self.at = size()?;
        }
        Ok(self.at)
    }

    /// Read at the place and move past the bytes. `size` answers the file's size.
    pub fn read(&mut self, size: impl FnOnce() -> Result<u64, Status>, read: impl FnOnce(u64) -> Result<usize, Status>) -> Result<usize, Status> {
        let at = self.offset(size)?;
        let n = read(at)?;
        self.at = at.saturating_add(n as u64);
        Ok(n)
    }

    /// Write at the place and move past the bytes. With `append`, or through a
    /// handle that only adds, they go to the end.
    pub fn write(&mut self, append: bool, size: impl FnOnce() -> Result<u64, Status>, write: impl FnOnce(Place) -> Result<usize, Status>) -> Result<usize, Status> {
        if append || self.adds {
            let n = write(Place::End)?;
            if n > 0 {
                self.at = Self::AT_END;
            }
            return Ok(n);
        }
        let at = self.offset(size)?;
        let n = write(Place::At(at))?;
        self.at = at.saturating_add(n as u64);
        Ok(n)
    }

    /// Move `offset` bytes from the start (`whence` 0), from here (1) or from
    /// the end (2). The new offset; a refusal moves nothing.
    pub fn seek(&mut self, offset: i64, whence: u32, size: impl FnOnce() -> Result<u64, Status>) -> Result<u64, Status> {
        let from = match whence {
            0 => 0,
            1 => self.offset(size)?,
            2 => size()?,
            _ => return Err(Status::Invalid),
        };
        let to = i64::try_from(from).ok().and_then(|f| f.checked_add(offset)).and_then(|t| u64::try_from(t).ok());
        self.at = to.ok_or(Status::Invalid)?;
        Ok(self.at)
    }
}
