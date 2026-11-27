// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `major` changes only when an older reader would misread. `minor` grows when fields are added at the end.
//! `size` is the writer's byte length, header included. A reader refuses a shorter struct and never copies past its own.

pub const ABI_V1: Version = Version::new(1, 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// Changes only with a change an older reader would misread.
    pub major: u16,
    /// Grows with each addition since the major began.
    pub minor: u16,
}

impl Version {
    pub const fn new(major: u16, minor: u16) -> Version {
        Version { major, minor }
    }

    /// major in bits 0..16, minor in 16..32.
    pub const fn to_word(self) -> u32 {
        self.major as u32 | (self.minor as u32) << 16
    }

    pub const fn from_word(w: u32) -> Version {
        Version { major: w as u16, minor: (w >> 16) as u16 }
    }

    /// Any minor of the reader's major. A newer record's additions are skipped.
    pub const fn reads(self, surface: &'static str, record: Version) -> Result<(), FormatError> {
        if record.major == self.major {
            Ok(())
        } else {
            Err(FormatError { surface, reader: self, record })
        }
    }

    /// Same major, and a minor no newer than the provider. A newer consumer may call what this provider lacks.
    #[inline(always)]
    pub const fn serves(self, wanted: Version) -> Result<(), VersionError> {
        if wanted.major != self.major && !cfg!(feature = "version-major-ignored-canary") {
            return Err(VersionError::Major);
        }
        if wanted.minor > self.minor && !cfg!(feature = "version-newer-served-canary") {
            return Err(VersionError::Newer);
        }
        Ok(())
    }
}

impl core::fmt::Display for Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// A record whose major this reader does not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatError {
    pub surface: &'static str,
    pub reader: Version,
    pub record: Version,
}

impl FormatError {
    pub const fn newer(&self) -> bool {
        self.record.major > self.reader.major
    }
}

impl core::fmt::Display for FormatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let rel = if self.newer() { "newer" } else { "older" };
        write!(f, "{} format {} is {} than this reader's {}", self.surface, self.record, rel, self.reader)
    }
}

/// The first 8 bytes of a versioned struct, in this order on every ISA.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub major: u16,
    pub minor: u16,
    /// Bytes of the struct as written, header included.
    pub size: u32,
}

const _: () = assert!(core::mem::size_of::<Header>() == 8);
const _: () = assert!(core::mem::align_of::<Header>() == 4);

impl Header {
    pub const fn new(major: u16, minor: u16, size: usize) -> Self {
        Self { major, minor, size: size as u32 }
    }

    /// major in bits 0..16, minor in 16..32, size in 32..64.
    pub const fn to_word(self) -> u64 {
        self.major as u64 | (self.minor as u64) << 16 | (self.size as u64) << 32
    }

    pub const fn from_word(w: u64) -> Self {
        Self { major: w as u16, minor: (w >> 16) as u16, size: (w >> 32) as u32 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// Another major: the layout is not the reader's.
    Major,
    /// A minor older than the oldest the reader takes.
    Minor,
    /// Fewer bytes than the fields of the reader's oldest minor.
    Short,
    /// A consumer built against a newer minor than the provider has.
    Newer,
}

/// Reader of `major` accepts `h` from `min_minor` with at least `min_size` bytes.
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
