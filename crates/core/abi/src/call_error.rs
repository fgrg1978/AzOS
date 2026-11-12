// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The typed errors of the native calls, one enum per call family.
//!
//! The wire does not change: a failing call answers `-(Errno)`. The wrapper
//! decodes that word once, with its family's `from_word`, a compare chain on
//! the error path only. Every family has the same frame:
//!
//! * `Cap(CapError)`: the capability table refused the handle the call named
//!   (`ECAPSTALE`, `ECAPKIND`, `ECAPPERMS`, and `EMFILE` for a table with no
//!   free slot). `CapError::Contained` and `CapError::Revoked` never come out
//!   of a word: the kernel answers them as `EAGAIN` and `ECAPSTALE`.
//! * `Invalid`, `Fault`, `NoMemory` and `Unsupported` (`EINVAL`, `EFAULT`,
//!   `ENOMEM`, `ENOSYS`), which any call of a kernel cut by Kconfig can answer.
//! * The errnos the family's calls answer, by name. `-1` (`EPERM`) is the
//!   generic refusal of many handlers and of the fast-IPC calls, so every
//!   family names it.
//! * `Other(n)`: an errno the family does not name (a kernel ahead of this
//!   crate), never a documented outcome of a call. A word that is not a
//!   negative errno at all decodes to `Other(NOT_AN_ERRNO)`.
//!
//! An error is a `u8` tag and at most a `u16`, so `Result<(), E>` is one
//! 32-bit word and `Result<Cap<T>, E>` two, returned in registers on the three
//! ISAs; the asserts after each family pin it.

use core::mem::size_of;
use core::num::NonZeroU16;

use crate::cap::{targets, Cap, CapError};
use crate::error::Errno;

/// The `Other` payload of a word that is not a negative errno (zero, a
/// success value, or one past `u16`): no `Errno` has this number.
pub const NOT_AN_ERRNO: NonZeroU16 = NonZeroU16::MAX;

const EINVAL: u16 = Errno::EINVAL as u16;
const EFAULT: u16 = Errno::EFAULT as u16;
const ENOMEM: u16 = Errno::ENOMEM as u16;
const ENOSYS: u16 = Errno::ENOSYS as u16;
const ECAPSTALE: u16 = Errno::ECAPSTALE as u16;
const ECAPKIND: u16 = Errno::ECAPKIND as u16;
const ECAPPERMS: u16 = Errno::ECAPPERMS as u16;
const EMFILE: u16 = Errno::EMFILE as u16;
const EAGAIN: u16 = Errno::EAGAIN as u16;

#[inline(always)]
const fn errno_of(w: isize) -> Option<NonZeroU16> {
    if w >= 0 || w < -(u16::MAX as isize) {
        return None;
    }
    NonZeroU16::new(w.unsigned_abs() as u16)
}

#[inline(always)]
const fn cap_error(e: u16) -> Option<CapError> {
    match e {
        ECAPSTALE => Some(CapError::Stale),
        ECAPKIND => Some(CapError::WrongKind),
        ECAPPERMS => Some(CapError::MissingPerms),
        EMFILE => Some(CapError::NoSpace),
        _ => None,
    }
}

// The kernel's own mapping (`crates/core/syscall/src/handlers.rs`).
#[inline(always)]
const fn cap_errno(c: CapError) -> u16 {
    match c {
        CapError::Stale | CapError::Revoked => ECAPSTALE,
        CapError::WrongKind => ECAPKIND,
        CapError::MissingPerms => ECAPPERMS,
        CapError::NoSpace => EMFILE,
        CapError::Contained => EAGAIN,
    }
}

macro_rules! family {
    (
        $(#[$doc:meta])*
        $name:ident {
            $(#[$fdoc:meta])* $first:ident = $first_e:ident,
            $( $(#[$vdoc:meta])* $var:ident = $e:ident, )*
        }
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $name {
            /// The capability table refused the handle the call named.
            Cap(CapError),
            /// An argument is out of its range or malformed (`EINVAL`).
            Invalid,
            /// A pointer argument names memory the caller cannot reach (`EFAULT`).
            Fault,
            /// The kernel had no memory for the call (`ENOMEM`).
            NoMemory,
            /// The call or op is not in this kernel, or not served for this object (`ENOSYS`).
            Unsupported,
            $(#[$fdoc])* $first,
            $( $(#[$vdoc])* $var, )*
            /// An errno this family does not name: never a documented outcome.
            Other(NonZeroU16),
        }

        impl $name {
            /// Decodes the word of a failed call (negative).
            #[inline(always)]
            pub const fn from_word(w: isize) -> Self {
                let Some(n) = errno_of(w) else { return Self::Other(NOT_AN_ERRNO) };
                let e = n.get();
                if let Some(c) = cap_error(e) {
                    return Self::Cap(c);
                }
                if e == Errno::$first_e as u16 && !cfg!(feature = "other-is-documented-canary") {
                    return Self::$first;
                }
                $( if e == Errno::$e as u16 { return Self::$var; } )*
                match e {
                    EINVAL => Self::Invalid,
                    EFAULT => Self::Fault,
                    ENOMEM => Self::NoMemory,
                    ENOSYS => Self::Unsupported,
                    _ => Self::Other(n),
                }
            }

            /// The errno number the wire carried for this error.
            #[inline(always)]
            pub const fn errno(self) -> u16 {
                match self {
                    Self::Cap(c) => cap_errno(c),
                    Self::Invalid => EINVAL,
                    Self::Fault => EFAULT,
                    Self::NoMemory => ENOMEM,
                    Self::Unsupported => ENOSYS,
                    Self::$first => Errno::$first_e as u16,
                    $( Self::$var => Errno::$e as u16, )*
                    Self::Other(n) => n.get(),
                }
            }
        }

        const _: () = assert!(size_of::<Result<(), $name>>() == 4);
        const _: () = assert!(size_of::<Result<Cap<targets::File>, $name>>() <= 8);
    };
}

family! {
    /// The capability-table calls: lookup, derive, revoke, info.
    TableError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The caller's row grants no such right (`ENOENT`).
        NotFound = ENOENT,
        /// The deadline a derive asked for has already passed (`EDEADLINE`).
        Expired = EDEADLINE,
    }
}

family! {
    /// Starting a task (`SYS_SPAWN_EX`).
    SpawnError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The image, its row or a receive the request needs is not granted (`EACCES`).
        NoGrant = EACCES,
        /// No image by that name (`ENOENT`).
        NoImage = ENOENT,
        /// The image could not be read (`EIO`).
        Unreadable = EIO,
        /// No task slot is free (`EBUSY`).
        Busy = EBUSY,
    }
}

family! {
    /// Stopping a task (`SYS_ALERT`).
    StopError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// No live task of the caller's subtree by that name (`ESRCH`).
        NoTask = ESRCH,
    }
}

family! {
    /// Waiting for a task to end (`DOMAIN_WAIT`).
    WaitError {
        /// The task has not ended yet (`-1`).
        Pending = EPERM,
        /// Not a child of the caller, or already reaped (`ECHILD`).
        NotHeld = ECHILD,
        /// A stop request ended the wait (`EINTR`).
        Interrupted = EINTR,
    }
}

family! {
    /// Sleeping until a deadline (`SYS_SLEEP_UNTIL`).
    SleepError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
    }
}

family! {
    /// Scheduling a task (`SYS_SCHEDCTL`, `qos_hint`).
    SchedError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The class or band is held and cannot change now (`EBUSY`).
        Busy = EBUSY,
        /// The reservation does not fit what is admitted (`EADMIT`).
        Admission = EADMIT,
    }
}

family! {
    /// Mapping and protecting memory, shared memory objects.
    MemError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The mapping asks for more than the object allows: writable and executable, or past its rights (`EACCES`).
        Denied = EACCES,
        /// The range or object is in use (`EBUSY`).
        Busy = EBUSY,
        /// The caller's memory quota is spent (`EQUOTA`).
        Quota = EQUOTA,
        /// A volatile object lost its frames to memory pressure (`EPURGED`).
        Purged = EPURGED,
    }
}

family! {
    /// Opening and changing the tree: open, mkdir, unlink, rmdir, rename,
    /// truncate, stat.
    FsError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// No entry by that name (`ENOENT`).
        NotFound = ENOENT,
        /// The name already exists (`EEXIST`).
        Exists = EEXIST,
        /// A component of the path is not a directory (`ENOTDIR`).
        NotDir = ENOTDIR,
        /// The name is a directory (`EISDIR`).
        IsDir = EISDIR,
        /// Not beneath the directory the call is rooted at, or not with the rights asked (`EACCES`).
        Denied = EACCES,
        /// The filesystem is read-only (`EROFS`).
        ReadOnly = EROFS,
        /// The filesystem is full (`ENOSPC`).
        NoSpace = ENOSPC,
        /// A name is longer than the filesystem takes (`ENAMETOOLONG`).
        NameTooLong = ENAMETOOLONG,
        /// The directory is not empty (`ENOTEMPTY`).
        NotEmpty = ENOTEMPTY,
        /// The object is in use (`EBUSY`).
        Busy = EBUSY,
        /// The device failed (`EIO`).
        Io = EIO,
    }
}

family! {
    /// Reading, writing, seeking and syncing an open file, a pipe or the console.
    IoError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The end of the stream (`EEOF`).
        Eof = EEOF,
        /// A stop request ended the wait (`EINTR`).
        Interrupted = EINTR,
        /// Degraded mode contains the write, or nothing is ready yet (`EAGAIN`).
        Again = EAGAIN,
        /// The device failed (`EIO`).
        Io = EIO,
        /// The filesystem is full (`ENOSPC`).
        NoSpace = ENOSPC,
        /// The filesystem is read-only (`EROFS`).
        ReadOnly = EROFS,
        /// Every read end of the pipe is closed (`EPIPE`).
        BrokenPipe = EPIPE,
        /// A linked ring entry before this one failed (`ECANCELED`).
        Canceled = ECANCELED,
        /// The end was given up or never opened (`EBADF`).
        BadHandle = EBADF,
    }
}

family! {
    /// Sockets and the encrypted links over them.
    NetError {
        /// Refused without a more specific word: the stack's bare `-1`.
        Refused = EPERM,
        /// The connection has ended and nothing is left to read (`EEOF`).
        Eof = EEOF,
        /// Nothing is ready yet, or degraded mode contains the send (`EAGAIN`).
        WouldBlock = EAGAIN,
        /// The wait ran out (`ETIMEDOUT`).
        Timeout = ETIMEDOUT,
        /// The address or port is taken (`EBUSY`).
        Busy = EBUSY,
        /// The socket is not the caller's (`ENOTOWNER`).
        NotOwner = ENOTOWNER,
        /// Not granted (`EACCES`).
        Denied = EACCES,
        /// A link frame failed authentication (`EAUTH`).
        Auth = EAUTH,
        /// A link frame was replayed (`EREPLAY`).
        Replay = EREPLAY,
    }
}

family! {
    /// Fast IPC: call, accept, reply, delegate.
    IpcError {
        /// Refused without a more specific word: the fast-IPC bare `-1`.
        Refused = EPERM,
        /// The serving task died during the call (`EPEERDIED`).
        PeerDied = EPEERDIED,
        /// The endpoint was destroyed during the call (`EREVOKED`).
        Revoked = EREVOKED,
        /// No sender capability is left on the endpoint (`ENOSENDERS`).
        NoSenders = ENOSENDERS,
        /// A descriptor-form call met a register-form accept (`EMSGFORM`).
        Form = EMSGFORM,
        /// The call's deadline had passed before it was queued (`EDEADLINE`).
        Deadline = EDEADLINE,
        /// The server cannot meet the call's deadline (`EADMIT`).
        Admission = EADMIT,
        /// A real-time task called a remote endpoint (`ERTPROXY`).
        RtProxy = ERTPROXY,
        /// The lent budget ran out (`ETIMEDOUT`).
        Timeout = ETIMEDOUT,
        /// The caller withdrew the call (`ECANCELED`).
        Canceled = ECANCELED,
        /// The endpoint or the reply slot is taken (`EBUSY`).
        Busy = EBUSY,
        /// Nothing to accept yet (`EAGAIN`).
        Again = EAGAIN,
        /// The program was built for another ABI (`EABIVERSION`).
        Abi = EABIVERSION,
        /// A shared region named in the message lost its frames (`EPURGED`).
        Purged = EPURGED,
    }
}

family! {
    /// io_rings: setup, enter, register, destroy.
    RingError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The ring is in use, or its completion queue is full (`EBUSY`).
        Busy = EBUSY,
        /// Nothing to complete yet (`EAGAIN`).
        Again = EAGAIN,
        /// Not granted (`EACCES`).
        Denied = EACCES,
        /// The device behind an entry failed (`EIO`).
        Io = EIO,
    }
}

family! {
    /// Event ports: create, bind, wait.
    PortError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// The port has waiters, or the source is bound elsewhere (`EBUSY`).
        Busy = EBUSY,
        /// No event is pending (`EAGAIN`).
        Empty = EAGAIN,
        /// The wait ran out (`ETIMEDOUT`).
        Timeout = ETIMEDOUT,
        /// A stop request ended the wait (`EINTR`).
        Interrupted = EINTR,
        /// No such source (`ENOENT`).
        NoSource = ENOENT,
    }
}

family! {
    /// Devices: interrupt lines, DMA, I/O ports, register windows, NIC queues.
    DeviceError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// No such device (`ENODEV`).
        NoDevice = ENODEV,
        /// Another holder has it (`EBUSY`).
        Taken = EBUSY,
        /// No such line, queue or window (`ENOENT`).
        NotFound = ENOENT,
        /// The caller does not own the device (`ENOTOWNER`).
        NotOwner = ENOTOWNER,
        /// Not granted (`EACCES`).
        Denied = EACCES,
        /// The device failed (`EIO`).
        Io = EIO,
        /// A safety policy refused it, and recorded why (`ESAFETY`).
        Safety = ESAFETY,
        /// The signed topology does not allow it (`ETOPOLOGY`).
        Topology = ETOPOLOGY,
    }
}

family! {
    /// Loadable modules: verify and map.
    ModuleError {
        /// Refused without a more specific word (`-1`).
        Refused = EPERM,
        /// A module is already mapped there (`EEXIST`).
        Exists = EEXIST,
        /// The signature does not verify (`EOTASIG`).
        Signature = EOTASIG,
        /// The version is older than the anti-rollback counter (`EROLLBACK`).
        Rollback = EROLLBACK,
    }
}
