// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words of the file calls: how a file is opened ([`OpenFlags`],
//! `NODE_OPENAT`'s `w1`) and what a name is ([`Stat`], `NODE_STATAT`'s
//! record). The Linux `O_*` words and `struct stat` are made in
//! `azos_linux_abi`.

use crate::cap::CapPerms;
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
    /// Read and write.
    pub const READ_WRITE: Self = Self(1 | 2);
    /// Every bit the type names.
    pub const ALL: Self = Self(1 | 2 | 4 | 8 | 16);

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
    /// `READ`, and `WRITE` when a tree the caller holds with `WRITE` covers
    /// the name (an open for writing would be admitted).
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
