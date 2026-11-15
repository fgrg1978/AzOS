// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The version header every versioned surface starts with: `SpawnReq`,
//! `StartupBlock`, `MsgDesc` and the io_ring page.
//!
//! The rule is one for all of them, and [`check`] is its one implementation:
//!
//! - **major** changes with any change an older reader would misread (a field
//!   moved, a meaning changed, a field removed). A reader refuses any other.
//! - **minor** grows when fields are added at the end, and only then. A reader
//!   takes any minor at or above the oldest it was written against
//!   (`min_minor`) and reads only the fields it knows.
//! - **size** is the writer's: the bytes of the struct as the writer laid it
//!   out, header included. It tells the reader where the struct ends; a reader
//!   refuses a struct shorter than the fields of its `min_minor`. A reader
//!   never copies more than its own struct, whatever `size` says.
//!
//! A newer writer is read by an older reader (a larger minor, a larger size);
//! an older writer at a minor the reader still accepts is read with the fields
//! it lacks at their zero value. Each surface names its `*_MAJOR`, `*_MINOR`,
//! `*_MIN_MINOR` and `*_MIN_SIZE` next to its struct.

/// The first 8 bytes of a versioned struct, in this order on every ISA.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Refused unless equal to the reader's.
    pub major: u16,
    /// Fields added at the end since the major began.
    pub minor: u16,
    /// Bytes of the struct as written, header included.
    pub size: u32,
}

const _: () = assert!(core::mem::size_of::<Header>() == 8);
const _: () = assert!(core::mem::align_of::<Header>() == 4);

impl Header {
    /// The header a writer of `size` bytes at `major.minor` fills.
    pub const fn new(major: u16, minor: u16, size: usize) -> Self {
        Self { major, minor, size: size as u32 }
    }

    /// The header as the little-endian word a shared page stores it in
    /// (major in bits 0..16, minor in 16..32, size in 32..64).
    pub const fn to_word(self) -> u64 {
        self.major as u64 | (self.minor as u64) << 16 | (self.size as u64) << 32
    }

    /// The inverse of [`to_word`](Self::to_word).
    pub const fn from_word(w: u64) -> Self {
        Self { major: w as u16, minor: (w >> 16) as u16, size: (w >> 32) as u32 }
    }
}

/// Why a reader refused a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// Another major: the layout is not the reader's.
    Major,
    /// A minor older than the oldest the reader takes.
    Minor,
    /// Fewer bytes than the fields of the reader's oldest minor.
    Short,
}

/// Does a reader of `major`, taking minors from `min_minor` with at least
/// `min_size` bytes, accept `h`? Constants in, compares out: a `min_minor` of 0
/// costs nothing.
#[inline(always)]
pub const fn check(h: Header, major: u16, min_minor: u16, min_size: usize) -> Result<(), VersionError> {
    if h.major != major && !cfg!(feature = "version-major-ignored-canary") {
        return Err(VersionError::Major);
    }
    if h.minor < min_minor && !cfg!(feature = "version-minor-unchecked-canary") {
        return Err(VersionError::Minor);
    }
    if (h.size as usize) < min_size && !cfg!(feature = "version-size-unchecked-canary") {
        return Err(VersionError::Short);
    }
    if cfg!(feature = "version-exact-canary") && (h.minor != min_minor || h.size as usize != min_size) {
        return Err(VersionError::Minor);
    }
    Ok(())
}
