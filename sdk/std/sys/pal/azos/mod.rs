// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The platform layer of `*-unknown-azos`: what `std` needs of the OS, as
//! calls into `azos_stdrt` (crates/core/stdrt), which speaks the native ABI.
//! There is no errno here: a native result is a negative code, and
//! [`map_native_error`] gives it an `io::ErrorKind`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod futex;
pub mod os;

use crate::io;

// SAFETY: must be called only once during runtime initialization. The entry
// (`_azos_entry` in azos_stdrt) has already read the startup block.
pub unsafe fn init(_argc: isize, _argv: *const *const u8, _sigpipe: u8) {}

// SAFETY: must be called only once during runtime cleanup.
pub unsafe fn cleanup() {}

pub fn unsupported<T>() -> io::Result<T> {
    Err(unsupported_err())
}

pub fn unsupported_err() -> io::Error {
    io::Error::UNSUPPORTED_PLATFORM
}

pub fn abort_internal() -> ! {
    core::intrinsics::abort();
}

/// The `io::ErrorKind` of a negative native result.
pub(crate) fn map_native_error(code: isize) -> io::Error {
    use azos_stdrt::Status as S;
    use io::ErrorKind::*;
    if code == -1 {
        return io::Error::from(PermissionDenied);
    }
    io::Error::from(match S::from_syscall_ret(code as i64) {
        Some(S::Interrupted) => Interrupted,
        Some(S::BadHandle | S::Invalid) => InvalidInput,
        Some(S::Again) => WouldBlock,
        Some(S::NoMemory) => OutOfMemory,
        // The capability refusals: a write under a read-only root, a handle of the wrong kind or a stale one.
        Some(S::Denied | S::CapKind | S::CapPerms | S::CapStale) => PermissionDenied,
        Some(S::NotFound) => NotFound,
        Some(S::TableFull) => QuotaExceeded,
        Some(S::NoSpace) => StorageFull,
        Some(S::ReadOnly) => ReadOnlyFilesystem,
        Some(S::Exists) => AlreadyExists,
        Some(S::NotDir) => NotADirectory,
        Some(S::IsDir) => IsADirectory,
        Some(S::NameTooLong) => InvalidFilename,
        Some(S::Unsupported) => Unsupported,
        Some(S::NotEmpty) => DirectoryNotEmpty,
        Some(S::BrokenPipe) => BrokenPipe,
        Some(S::TimedOut) => TimedOut,
        _ => Uncategorized,
    })
}
