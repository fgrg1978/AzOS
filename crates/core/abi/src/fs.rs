// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `NODE_OPENAT` flags and the `NODE_STATAT` record. A bit [`OpenFlags`] does not name is `-EINVAL`.

use crate::cap::CapPerms;
use crate::syscall_nr::{STAT_BYTES, STAT_OFF_ATIME, STAT_OFF_CTIME, STAT_OFF_KIND, STAT_OFF_MTIME, STAT_OFF_RIGHTS, STAT_OFF_SIZE};

/// `NODE_OPENAT`'s `w1`. At least one of `READ` and `WRITE`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct OpenFlags(u64);

impl OpenFlags {
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const CREATE: Self = Self(4);
    pub const TRUNCATE: Self = Self(8);
    pub const APPEND: Self = Self(16);
    pub const READ_WRITE: Self = Self(1 | 2);
    pub const ALL: Self = Self(1 | 2 | 4 | 8 | 16);

    #[inline(always)]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !Self::ALL.0 == 0 {
            Some(Self(w))
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `None` when neither `READ` nor `WRITE` is set: that open is `-EINVAL`.
    #[inline(always)]
    pub const fn perms(self) -> Option<CapPerms> {
        match (self.contains(Self::READ), self.contains(Self::WRITE)) {
            (true, true) => Some(CapPerms::RW),
            (true, false) => Some(CapPerms::READ),
            (false, true) => Some(CapPerms::WRITE),
            (false, false) => None,
        }
    }

    /// Writes, creates, or truncates, so the open needs write authority over the result.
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum NodeKind {
    File,
    Dir,
    Stream,
    /// A kind this ABI does not name. The record's word, kept whole.
    Other(u32),
}

impl NodeKind {
    #[inline(always)]
    pub const fn from_word(w: u32) -> Self {
        match w {
            1 => Self::File,
            2 => Self::Dir,
            3 => Self::Stream,
            w => Self::Other(w),
        }
    }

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

/// No owners and no mode bits. `rights` is the part of the caller's authority that reaches this name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stat {
    pub size: u64,
    pub kind: NodeKind,
    /// `WRITE` when a tree the caller holds with `WRITE` covers the name.
    pub rights: CapPerms,
    /// Seconds since the Unix epoch, 0 when the filesystem keeps none.
    pub atime: u64,
    /// As `atime`, of the last change of the bytes.
    pub mtime: u64,
    /// As `atime`, of the last change of the entry.
    pub ctime: u64,
}

impl Stat {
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

    /// Canary `stat-unknown-fails-canary`: an unknown kind or a rights bit outside `READ|WRITE` reads as a plain file the caller may only read.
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

    #[inline(always)]
    pub fn is_dir(&self) -> bool {
        self.kind == NodeKind::Dir
    }

    #[inline(always)]
    pub fn writable(&self) -> bool {
        self.rights.contains(CapPerms::WRITE)
    }
}
