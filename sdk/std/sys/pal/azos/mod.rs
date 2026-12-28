// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What `std` needs of `*-unknown-azos`, as calls into `azos_stdrt` (the native ABI).
//! No errno here: a failure is a native status, and [`map_status`] gives it an `io::ErrorKind`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod futex;
pub mod os;

use azos_stdrt::{stopped, time, Status as S};

use crate::ffi::OsString;
use crate::io::{self, ErrorKind as K};
use crate::sys::FromInner;
use crate::sys::os_str::Buf;

// SAFETY: must be called only once during runtime initialization. The entry (`_azos_entry` in azos_stdrt) has already read the startup block.
pub unsafe fn init(_argc: isize, _argv: *const *const u8, _sigpipe: u8) {}

// SAFETY: must be called only once during runtime cleanup.
pub unsafe fn cleanup() {}

/// Every byte string is an `OsString` here: the encoding is bytes.
pub fn os_string(bytes: Vec<u8>) -> OsString {
    OsString::from_inner(Buf::from_inner(bytes))
}

pub fn unsupported<T>() -> io::Result<T> {
    Err(unsupported_err())
}

pub fn unsupported_err() -> io::Error {
    io::Error::UNSUPPORTED_PLATFORM
}

pub fn abort_internal() -> ! {
    core::intrinsics::abort();
}

/// What each native status is to `std`, in the ABI's order: a status it gains does not build without a row here.
const KINDS: [(S, K); S::ALL.len()] = [
    (S::Refused, K::PermissionDenied),
    (S::Invalid, K::InvalidInput),
    (S::Fault, K::Uncategorized),
    (S::Unsupported, K::Unsupported),
    (S::NoMemory, K::OutOfMemory),
    (S::Again, K::WouldBlock),
    (S::Busy, K::ResourceBusy),
    (S::Interrupted, K::Interrupted),
    (S::TimedOut, K::TimedOut),
    (S::Canceled, K::Uncategorized),
    (S::Deadline, K::TimedOut),
    (S::Deadlock, K::Deadlock),
    (S::Quota, K::QuotaExceeded),
    (S::AbiVersion, K::Unsupported),
    (S::BadHandle, K::InvalidInput),
    // The capability refusals: a write under a read-only root, a handle of the wrong kind or a stale one, a write
    // while the system is contained.
    (S::CapKind, K::PermissionDenied),
    (S::CapPerms, K::PermissionDenied),
    (S::CapStale, K::PermissionDenied),
    (S::Revoked, K::Uncategorized),
    (S::TableFull, K::QuotaExceeded),
    (S::Denied, K::PermissionDenied),
    (S::NotOwner, K::PermissionDenied),
    (S::NotFound, K::NotFound),
    (S::Exists, K::AlreadyExists),
    (S::NotDir, K::NotADirectory),
    (S::IsDir, K::IsADirectory),
    (S::NotEmpty, K::DirectoryNotEmpty),
    (S::NameTooLong, K::InvalidFilename),
    (S::NoSpace, K::StorageFull),
    (S::ReadOnly, K::ReadOnlyFilesystem),
    (S::Io, K::Uncategorized),
    (S::NoDevice, K::Uncategorized),
    (S::BrokenPipe, K::BrokenPipe),
    (S::Eof, K::UnexpectedEof),
    (S::Purged, K::Uncategorized),
    (S::NoTask, K::NotFound),
    (S::NotChild, K::InvalidInput),
    (S::PeerDied, K::Uncategorized),
    (S::NoSenders, K::Uncategorized),
    (S::Over, K::Uncategorized),
    (S::MsgForm, K::Uncategorized),
    (S::RtProxy, K::Uncategorized),
    (S::Admission, K::Uncategorized),
    (S::Topology, K::PermissionDenied),
    (S::Safety, K::PermissionDenied),
    (S::Auth, K::Uncategorized),
    (S::Replay, K::Uncategorized),
    (S::Signature, K::Uncategorized),
    (S::Rollback, K::Uncategorized),
    (S::MessageTooLong, K::Uncategorized),
    (S::Medium, K::Uncategorized),
    (S::DataCheck, K::InvalidData),
    (S::IsaFeature, K::Unsupported),
    (S::Contained, K::PermissionDenied),
    (S::CrossDevice, K::CrossesDevices),
    (S::FileTooLarge, K::FileTooLarge),
    (S::LinkLoop, K::FilesystemLoop),
    (S::PeerReset, K::ConnectionReset),
    (S::Unreachable, K::HostUnreachable),
    (S::TooDeep, K::QuotaExceeded),
    (S::NotRecoverable, K::Uncategorized),
    (S::PeerLost, K::TimedOut),
];

const _: () = {
    let mut i = 0;
    while i < KINDS.len() {
        assert!(KINDS[i].0 as i64 == S::ALL[i] as i64, "the rows follow the ABI's order");
        i += 1;
    }
};

/// The error of a failed native call: its status, or the call family's error that carries one. A wait that a stop cut is told after a
/// rest: `std` calls again.
pub(crate) fn map_status(s: impl Into<S>) -> io::Error {
    let s = stopped::heard(s.into(), u64::MAX, time::rest);
    io::Error::from(KINDS[s.index()].1)
}
