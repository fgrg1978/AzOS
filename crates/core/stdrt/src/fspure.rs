// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Path, open-flag, and stat arithmetic on bytes. No call and no allocation, so host tests can build this file.


/// Bytes the kernel reads for a path, NUL included.
pub const PATH_MAX: usize = azos_abi::syscall_nr::PATH_MAX_BYTES;

/// An absolute path, lexically normal, NUL-terminated.
#[derive(Clone, Copy)]
pub struct AbsPath {
    pub buf: [u8; PATH_MAX],
    /// Bytes before the NUL.
    pub len: usize,
}

impl AbsPath {
    pub const ROOT: AbsPath = {
        let mut buf = [0u8; PATH_MAX];
        buf[0] = b'/';
        AbsPath { buf, len: 1 }
    };

    /// Path bytes, NUL excluded.
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Path bytes, NUL included.
    pub fn with_nul(&self) -> &[u8] {
        &self.buf[..self.len + 1]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// An empty path names nothing.
    Empty,
    /// A NUL byte. The kernel would stop the name there.
    Nul,
    /// Result plus NUL does not fit [`PATH_MAX`].
    TooLong,
}

/// `path` absolute against `base`, lexically normal: no `.` or doubled `/`, and `..` pops a component, stopping at the root.
/// `..` is lexical because the volumes have no symbolic links. It cannot climb above `/`, so a path cannot name something outside the root it is opened under.
pub fn normalize(base: &[u8], path: &[u8]) -> Result<AbsPath, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.contains(&0) {
        return Err(PathError::Nul);
    }
    let mut out = AbsPath { buf: [0; PATH_MAX], len: 0 };
    let mut n = 0usize;
    let chunks: [&[u8]; 2] = if path[0] == b'/' { [b"", path] } else { [base, path] };
    for chunk in chunks {
        for comp in chunk.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    while n > 0 && out.buf[n - 1] != b'/' {
                        n -= 1;
                    }
                    n = n.saturating_sub(1);
                }
                c => {
                    if n + 1 + c.len() >= PATH_MAX {
                        return Err(PathError::TooLong);
                    }
                    out.buf[n] = b'/';
                    out.buf[n + 1..n + 1 + c.len()].copy_from_slice(c);
                    n += 1 + c.len();
                }
            }
        }
    }
    if n == 0 {
        out.buf[0] = b'/';
        n = 1;
    }
    out.buf[n] = 0;
    out.len = n;
    Ok(out)
}

/// Directory that holds `abs`. `/` for the root and for a name directly under it.
pub fn parent_of(abs: &AbsPath) -> AbsPath {
    let mut p = *abs;
    let mut n = p.len;
    while n > 1 && p.buf[n - 1] != b'/' {
        n -= 1;
    }
    p.len = if n > 1 { n - 1 } else { 1 };
    p.buf[p.len] = 0;
    p
}

pub use azos_abi::fs::OpenFlags;

/// An `OpenOptions` combination the native open cannot carry out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// `std` refuses this combination: no access mode, or create or truncate without write.
    Invalid,
    /// `create_new`. Native open cannot reject an existing file, and a check-then-create would race.
    CreateNew,
}

/// Flags for read, write, append, truncate, create, and create_new, with the checks `std` makes on every platform.
pub fn open_flags(read: bool, write: bool, append: bool, truncate: bool, create: bool, create_new: bool) -> Result<OpenFlags, OpenError> {
    let access = match (read, write || append) {
        (true, true) => OpenFlags::READ_WRITE,
        (true, false) => OpenFlags::READ,
        (false, true) => OpenFlags::WRITE,
        (false, false) => return Err(OpenError::Invalid),
    };
    if !write && !append && (truncate || create || create_new) {
        return Err(OpenError::Invalid);
    }
    if append && truncate && !create_new {
        return Err(OpenError::Invalid);
    }
    if create_new {
        return Err(OpenError::CreateNew);
    }
    let mut f = access;
    for (on, bit) in [(append, OpenFlags::APPEND), (create, OpenFlags::CREATE), (truncate, OpenFlags::TRUNCATE)] {
        if on {
            f = f | bit;
        }
    }
    Ok(f)
}

/// Native stat record for a name.
pub use azos_abi::fs::Stat;
