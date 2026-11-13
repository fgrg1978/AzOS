// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The version of a record format, and the one rule every reader of one
//! applies to it.
//!
//! A reader reads every minor of its own major. A newer minor adds at the
//! end: a field after the known ones, a kind, class or value with the next
//! unused number. The reader decodes what it knows, keeps an unknown kind or
//! value as its raw number, and skips the bytes past the length it knows
//! (reserved bytes are written zero and ignored). An unknown item that would
//! carry trust or authority is refused instead: unknown narrows, never
//! widens. A record of another major is refused before anything in it is
//! decoded, with a [`FormatError`] that names the surface and both versions.

use core::fmt;

/// `major.minor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

impl Version {
    pub const fn new(major: u16, minor: u16) -> Version {
        Version { major, minor }
    }

    /// May a reader of `self` decode a record of `record`, of `surface`?
    pub const fn reads(self, surface: &'static str, record: Version) -> Result<(), FormatError> {
        if record.major == self.major {
            Ok(())
        } else {
            Err(FormatError { surface, reader: self, record })
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// A record of a major the reader does not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatError {
    pub surface: &'static str,
    pub reader: Version,
    pub record: Version,
}

impl FormatError {
    /// The record is of a later major than the reader's (otherwise an
    /// earlier one, no longer read).
    pub const fn newer(&self) -> bool {
        self.record.major > self.reader.major
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rel = if self.newer() { "newer" } else { "older" };
        write!(f, "{} format {} is {} than this reader's {}", self.surface, self.record, rel, self.reader)
    }
}
