// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A failing call answers `-(Status)`. `Contained` and `Revoked` never come out of a word: the kernel answers `Again` and `CapStale`.
//! `Other` is a status this family does not name. A word that is not a negative status is `Other(NOT_A_STATUS)`.

use core::mem::size_of;
use core::num::NonZeroU16;

use crate::cap::{targets, Cap, CapError};
use crate::error::Status;

/// No `Status` has this number: zero, a success, or past `u16`.
pub const NOT_A_STATUS: NonZeroU16 = NonZeroU16::MAX;

const INVALID: u16 = Status::Invalid as u16;
const FAULT: u16 = Status::Fault as u16;
const NO_MEMORY: u16 = Status::NoMemory as u16;
const UNSUPPORTED: u16 = Status::Unsupported as u16;
const CAP_STALE: u16 = Status::CapStale as u16;
const CAP_KIND: u16 = Status::CapKind as u16;
const CAP_PERMS: u16 = Status::CapPerms as u16;
const TABLE_FULL: u16 = Status::TableFull as u16;
const AGAIN: u16 = Status::Again as u16;

/// A handle or an address is a value even when its top bit is set (32-bit ISA, type >= 32 or the upper half).
#[inline(always)]
pub const fn is_error_word(w: isize) -> bool {
    status_of(w).is_some()
}

#[inline(always)]
const fn status_of(w: isize) -> Option<NonZeroU16> {
    if w >= 0 || w < -(u16::MAX as isize) {
        return None;
    }
    NonZeroU16::new(w.unsigned_abs() as u16)
}

#[inline(always)]
const fn cap_error(e: u16) -> Option<CapError> {
    match e {
        CAP_STALE => Some(CapError::Stale),
        CAP_KIND => Some(CapError::WrongKind),
        CAP_PERMS => Some(CapError::MissingPerms),
        TABLE_FULL => Some(CapError::NoSpace),
        _ => None,
    }
}

#[inline(always)]
const fn cap_status(c: CapError) -> u16 {
    match c {
        CapError::Stale | CapError::Revoked => CAP_STALE,
        CapError::WrongKind => CAP_KIND,
        CapError::MissingPerms => CAP_PERMS,
        CapError::NoSpace => TABLE_FULL,
        CapError::Contained => AGAIN,
    }
}

macro_rules! family {
    (
        $(#[$doc:meta])*
        $name:ident {
            $(#[$fdoc:meta])* $first:ident = $first_s:ident,
            $( $(#[$vdoc:meta])* $var:ident = $s:ident, )*
        }
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $name {
            /// The capability table refused the handle the call named.
            Cap(CapError),
            /// Out of range or malformed (`Invalid`).
            Invalid,
            /// The caller cannot reach the memory (`Fault`).
            Fault,
            /// The kernel had no memory (`NoMemory`).
            NoMemory,
            /// An op or class this kernel was built without (`Unsupported`). A missing syscall number is `-1`.
            Unsupported,
            $(#[$fdoc])* $first,
            $( $(#[$vdoc])* $var, )*
            /// A status this family does not name.
            Other(NonZeroU16),
        }

        impl $name {
            #[inline(always)]
            pub const fn from_word(w: isize) -> Self {
                let Some(n) = status_of(w) else { return Self::Other(NOT_A_STATUS) };
                let e = n.get();
                if let Some(c) = cap_error(e) {
                    return Self::Cap(c);
                }
                if e == Status::$first_s as u16 && !cfg!(feature = "other-is-documented-canary") {
                    return Self::$first;
                }
                $( if e == Status::$s as u16 { return Self::$var; } )*
                match e {
                    INVALID => Self::Invalid,
                    FAULT => Self::Fault,
                    NO_MEMORY => Self::NoMemory,
                    UNSUPPORTED => Self::Unsupported,
                    _ => Self::Other(n),
                }
            }

            #[inline(always)]
            pub const fn code(self) -> u16 {
                match self {
                    Self::Cap(c) => cap_status(c),
                    Self::Invalid => INVALID,
                    Self::Fault => FAULT,
                    Self::NoMemory => NO_MEMORY,
                    Self::Unsupported => UNSUPPORTED,
                    Self::$first => Status::$first_s as u16,
                    $( Self::$var => Status::$s as u16, )*
                    Self::Other(n) => n.get(),
                }
            }

            #[inline(always)]
            pub const fn word(self) -> isize {
                -(self.code() as isize)
            }
        }

        const _: () = assert!(size_of::<Result<(), $name>>() == 4);
        const _: () = assert!(size_of::<Result<Cap<targets::File>, $name>>() <= 8);
    };
}

family! {
    TableError {
        Refused = Refused,
        NotFound = NotFound,
        /// `Deadline`.
        Expired = Deadline,
        Denied = Denied,
        /// `BadHandle`.
        Closed = BadHandle,
    }
}

family! {
    DomainError {
        Refused = Refused,
        /// `NotFound`.
        NoProfile = NotFound,
        Denied = Denied,
    }
}

family! {
    ThreadError {
        Refused = Refused,
        /// The process, the multi-thread processes, or the task pool is full, or the process is ending (`Again`).
        Again = Again,
    }
}

family! {
    SpawnError {
        Refused = Refused,
        /// `Denied`.
        NoGrant = Denied,
        Busy = Busy,
        /// Another major, a newer minor, or before the freeze (`AbiVersion`).
        Abi = AbiVersion,
    }
}

family! {
    StopError {
        Refused = Refused,
        NoTask = NoTask,
        /// Degraded mode holds `WRITE` back (`Again`).
        Contained = Again,
        Denied = Denied,
    }
}

family! {
    WaitError {
        /// `TimedOut`.
        Pending = TimedOut,
        /// `NotChild`.
        NotHeld = NotChild,
        Interrupted = Interrupted,
        Denied = Denied,
    }
}

family! {
    SleepError {
        Refused = Refused,
        Denied = Denied,
    }
}

family! {
    SchedError {
        Refused = Refused,
        Busy = Busy,
        Denied = Denied,
        /// Degraded mode contains the time warrant (`Again`).
        Contained = Again,
    }
}

family! {
    MemError {
        Refused = Refused,
        Denied = Denied,
        Busy = Busy,
        Purged = Purged,
        Exists = Exists,
        /// `BadHandle`.
        Closed = BadHandle,
        /// Degraded mode contains a writable mapping (`Again`).
        Contained = Again,
    }
}

family! {
    FsError {
        Refused = Refused,
        NotFound = NotFound,
        Exists = Exists,
        NotDir = NotDir,
        IsDir = IsDir,
        Denied = Denied,
        ReadOnly = ReadOnly,
        NoSpace = NoSpace,
        NameTooLong = NameTooLong,
        NotEmpty = NotEmpty,
        Busy = Busy,
        Io = Io,
    }
}

family! {
    IoError {
        Refused = Refused,
        Eof = Eof,
        Interrupted = Interrupted,
        Again = Again,
        Io = Io,
        NoSpace = NoSpace,
        ReadOnly = ReadOnly,
        BrokenPipe = BrokenPipe,
        Canceled = Canceled,
        BadHandle = BadHandle,
    }
}

family! {
    NetError {
        Refused = Refused,
        Eof = Eof,
        /// `Again`.
        WouldBlock = Again,
        /// `TimedOut`.
        Timeout = TimedOut,
        Busy = Busy,
        NotOwner = NotOwner,
        Denied = Denied,
        Auth = Auth,
        Replay = Replay,
        Quota = Quota,
    }
}

family! {
    IpcError {
        Refused = Refused,
        PeerDied = PeerDied,
        Revoked = Revoked,
        NoSenders = NoSenders,
        /// `MsgForm`.
        Form = MsgForm,
        Deadline = Deadline,
        Admission = Admission,
        RtProxy = RtProxy,
        /// `TimedOut`.
        Timeout = TimedOut,
        Canceled = Canceled,
        Busy = Busy,
        Again = Again,
        /// `AbiVersion`.
        Abi = AbiVersion,
        Purged = Purged,
        Over = Over,
        /// `NotOwner`.
        NotHolder = NotOwner,
        Denied = Denied,
        /// A lend would close a cycle, or pass `PI_MAX_DEPTH` (`Deadlock`).
        Deadlock = Deadlock,
    }
}

family! {
    RingError {
        Refused = Refused,
        /// The completion queue had no room. Nothing ran (`Busy`).
        Full = Busy,
        /// Degraded mode contains the call (`Again`).
        Contained = Again,
        Denied = Denied,
        Io = Io,
        /// `BadHandle`.
        Closed = BadHandle,
        /// Ring 3 decides it. The kernel never answers it (`AbiVersion`).
        Abi = AbiVersion,
    }
}

family! {
    PortError {
        /// `Refused`.
        NotServer = Refused,
        Busy = Busy,
        /// `Again`. A poll with nothing pending is not an error.
        Contained = Again,
        /// `NotFound`.
        NoSource = NotFound,
        /// `BadHandle`.
        Closed = BadHandle,
        NoDevice = NoDevice,
        Denied = Denied,
    }
}

family! {
    DeviceError {
        Refused = Refused,
        NoDevice = NoDevice,
        /// `Busy`.
        Taken = Busy,
        NotFound = NotFound,
        NotOwner = NotOwner,
        Denied = Denied,
        Io = Io,
        Safety = Safety,
        Topology = Topology,
    }
}

family! {
    ModuleError {
        Refused = Refused,
        Exists = Exists,
        Signature = Signature,
        Rollback = Rollback,
    }
}
