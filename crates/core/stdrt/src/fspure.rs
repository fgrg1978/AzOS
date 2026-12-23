// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Path, open-flag, and stat arithmetic on bytes. No call and no allocation, so host tests can build this file.


/// Bytes the kernel reads for a path, NUL included.
pub const PATH_MAX: usize = azos_abi::syscall_nr::PATH_MAX_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// An empty path names nothing.
    Empty,
    /// A NUL byte. The kernel would stop the name there.
    Nul,
    /// Result plus NUL fits neither the buffer nor [`PATH_MAX`].
    TooLong,
}

/// `path` absolute against `base`, lexically normal and NUL-terminated in `out`: no `.` or doubled `/`, and `..` pops a component,
/// stopping at the root. Answers the bytes before the NUL. An `out` of `base.len() + path.len() + 2` bytes is always enough.
/// `..` is lexical because the volumes have no symbolic links. It cannot climb above `/`, so a path cannot name something outside the root it is opened under.
pub fn normalize(base: &[u8], path: &[u8], out: &mut [u8]) -> Result<usize, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.contains(&0) {
        return Err(PathError::Nul);
    }
    let room = out.len().min(PATH_MAX);
    if room < 2 {
        return Err(PathError::TooLong);
    }
    let mut n = 0usize;
    let chunks: [&[u8]; 2] = if path[0] == b'/' { [b"", path] } else { [base, path] };
    for chunk in chunks {
        for comp in chunk.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    while n > 0 && out[n - 1] != b'/' {
                        n -= 1;
                    }
                    n = n.saturating_sub(1);
                }
                c => {
                    if n + 1 + c.len() >= room {
                        return Err(PathError::TooLong);
                    }
                    out[n] = b'/';
                    out[n + 1..n + 1 + c.len()].copy_from_slice(c);
                    n += 1 + c.len();
                }
            }
        }
    }
    if n == 0 {
        out[0] = b'/';
        n = 1;
    }
    out[n] = 0;
    Ok(n)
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
