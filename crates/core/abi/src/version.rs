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
//! it lacks at their zero value. Skipping a field is safe only where it informs:
//! a reader that acts on what it reads (the kernel on a `MsgDesc` or a
//! `SpawnReq`) refuses a field it does not know unless it is zero, and a
//! `StartupBlock` marks what its reader must know. Each surface names its `*_MAJOR`, `*_MINOR`,
//! `*_MIN_MINOR` and `*_MIN_SIZE` next to its struct.
//!
//! A surface with no struct header (the syscall table, the vDSO page, a record
//! format) carries a [`Version`]: the same major and minor, the same rule for a
//! data reader ([`Version::reads`]), and the opposite one for a provider such
//! as the kernel serving a program ([`Version::serves`]): the program may be
//! older, never newer. Every surface started at [`ABI_V1`]; from there it only
//! grows by adding, each with its own minor.

/// Syntax errors in a signed TOML format value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TextError {
    /// The number or its delimiter is invalid.
    BadValue,
    /// Put the dotted version in quotes to preserve its minor.
    WriteAsString,
    /// The string has no closing quote.
    Unterminated,
    /// The quoted version exceeds the signed format's length bound.
    TooLong,
    /// The string contains an escape or a line break.
    Unsupported,
}

/// Read a trimmed format value: a bare decimal major or a quoted decimal major and minor.
pub fn read_text(value: &[u8]) -> Result<(u64, u16), TextError> {
    fn decimal(s: &[u8]) -> Result<u64, TextError> {
        if s.is_empty() || (s.len() > 1 && s[0] == b'0') {
            return Err(TextError::BadValue);
        }
        s.iter().try_fold(0u64, |n, &b| {
            if !b.is_ascii_digit() {
                return Err(TextError::BadValue);
            }
            n.checked_mul(10).and_then(|v| v.checked_add(u64::from(b - b'0'))).ok_or(TextError::BadValue)
        })
    }

    let quoted = value.starts_with(b"\"");
    let text = if quoted {
        let body = &value[1..];
        let end = body.iter().position(|&b| matches!(b, b'"' | b'\\' | b'\r' | b'\n')).ok_or(TextError::Unterminated)?;
        if body[end] != b'"' {
            return Err(TextError::Unsupported);
        }
        if end > 11 {
            return Err(TextError::TooLong);
        }
        if end + 1 != body.len() {
            return Err(TextError::BadValue);
        }
        &body[..end]
    } else {
        value
    };
    match text.iter().position(|&b| b == b'.') {
        Some(dot) => {
            let major = decimal(&text[..dot])?;
            if !quoted {
                return Err(TextError::WriteAsString);
            }
            let minor = u16::try_from(decimal(&text[dot + 1..])?).map_err(|_| TextError::BadValue)?;
            Ok((major, minor))
        }
        None if !quoted => Ok((decimal(text)?, 0)),
        None => Err(TextError::BadValue),
    }
}

/// The version every surface froze at. A surface's major stays its major; its
/// minor grows with each addition.
pub const ABI_V1: Version = Version::new(1, 0);

/// `major.minor` of a surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// Changes only with a change an older reader would misread.
    pub major: u16,
    /// Grows with each addition since the major began.
    pub minor: u16,
}

impl Version {
    /// `major.minor`.
    pub const fn new(major: u16, minor: u16) -> Version {
        Version { major, minor }
    }

    /// The word a note, a page or a record stores it as: major in bits 0..16,
    /// minor in 16..32.
    pub const fn to_word(self) -> u32 {
        self.major as u32 | (self.minor as u32) << 16
    }

    /// The inverse of [`to_word`](Self::to_word).
    pub const fn from_word(w: u32) -> Version {
        Version { major: w as u16, minor: (w >> 16) as u16 }
    }

    /// May a reader of `self` decode a record of `record`, of `surface`? Any
    /// minor of the reader's major: a newer one's additions are skipped.
    pub const fn reads(self, surface: &'static str, record: Version) -> Result<(), FormatError> {
        if record.major == self.major {
            Ok(())
        } else {
            Err(FormatError { surface, reader: self, record })
        }
    }

    /// May a provider of `self` serve a consumer built against `wanted`? The
    /// same major, and a minor no newer than the provider's: a consumer of a
    /// newer minor may call what this provider does not have.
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

/// A record of a major the reader does not read, naming the surface and both
/// versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatError {
    /// The surface the record belongs to.
    pub surface: &'static str,
    /// The reader's version.
    pub reader: Version,
    /// The record's version.
    pub record: Version,
}

impl FormatError {
    /// The record is of a later major than the reader's (otherwise an
    /// earlier one, no longer read).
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
    /// A consumer built against a newer minor than the provider has.
    Newer,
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
