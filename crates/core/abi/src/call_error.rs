// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The typed errors of the native calls, one enum per call family.
//!
//! The wire does not change: a failing call answers `-(Status)`. The wrapper
//! decodes that word once, with its family's `from_word`, a compare chain on
//! the error path only. Every family has the same frame:
//!
//! * `Cap(CapError)`: the capability table refused the handle the call named
//!   (`CapStale`, `CapKind`, `CapPerms`, `TableFull` for a table with no
//!   free slot, and `Contained` for a use containment holds back).
//!   `CapError::Revoked`, `CapError::Spent` and `CapError::OverQuota` never come
//!   out of a word: the kernel answers them as `CapStale` and `Quota`.
//! * `Invalid`, `Fault`, `NoMemory` and `Unsupported`. `Unsupported` is an op
//!   or a class this kernel was built without; a syscall number it was built
//!   without answers `-1`.
//! * The statuses the family's calls answer, by name. `-1` (`Refused`) is the
//!   generic refusal of many handlers and of the fast-IPC calls, so every
//!   family names it.
//! * `Other(n)`: a status the family does not name (a kernel ahead of this
//!   crate), never a documented outcome of a call. A word that is not a
//!   negative status at all decodes to `Other(NOT_A_STATUS)`.
//!
//! An error is a `u8` tag and at most a `u16`, so `Result<(), E>` is one
//! 32-bit word and `Result<Cap<T>, E>` two, returned in registers on the three
//! ISAs; the asserts after each family pin it.

use core::mem::size_of;
use core::num::NonZeroU16;
use core::ptr::NonNull;

use crate::cap::{targets, Cap, CapError, CapRef, CapTarget};
use crate::error::Status;

/// The `Other` payload of a word that is not a negative status (zero, a
/// success value, or one past `u16`): no `Status` has this number.
pub const NOT_A_STATUS: NonZeroU16 = NonZeroU16::MAX;

const INVALID: u16 = Status::Invalid as u16;
const FAULT: u16 = Status::Fault as u16;
const NO_MEMORY: u16 = Status::NoMemory as u16;
const UNSUPPORTED: u16 = Status::Unsupported as u16;
const CAP_STALE: u16 = Status::CapStale as u16;
const CAP_KIND: u16 = Status::CapKind as u16;
const CAP_PERMS: u16 = Status::CapPerms as u16;
const TABLE_FULL: u16 = Status::TableFull as u16;
const TOO_DEEP: u16 = Status::TooDeep as u16;
const CONTAINED: u16 = Status::Contained as u16;

/// Is the word a call answered a failure: a negative status,
/// `-1..=-`[`Status::RESERVED_MAX`] (`-4095`)? Anything else is the call's value.
/// No status is numbered past `RESERVED_MAX`, so a wider window would shadow
/// values and name no failure. A handle or an address is a value even
/// where it reads as negative: on a 32-bit ISA a handle of a type numbered 32
/// or more, or an address in the upper half, has its top bit set.
#[inline(always)]
pub const fn is_error_word(w: isize) -> bool {
    status_of(w).is_some()
}

#[inline(always)]
const fn status_of(w: isize) -> Option<NonZeroU16> {
    if w >= 0 || w < -(Status::RESERVED_MAX as isize) {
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
        TOO_DEEP => Some(CapError::TooDeep),
        CONTAINED => Some(CapError::Contained),
        _ => None,
    }
}

// The kernel's own mapping (`crates/core/syscall/src/handlers.rs`).
#[inline(always)]
const fn cap_status(c: CapError) -> u16 {
    match c {
        CapError::Stale | CapError::Revoked => CAP_STALE,
        CapError::WrongKind => CAP_KIND,
        CapError::MissingPerms => CAP_PERMS,
        CapError::NoSpace => TABLE_FULL,
        CapError::TooDeep => TOO_DEEP,
        CapError::Contained => CONTAINED,
        CapError::Spent | CapError::OverQuota => Status::Quota as u16,
    }
}

/// A value a call answers as one word.
pub trait AnswerWord {
    /// Convert this value to the native word returned by a successful call.
    fn answer_word(self) -> isize;
}

impl AnswerWord for () {
    #[inline(always)]
    fn answer_word(self) -> isize {
        0
    }
}

impl AnswerWord for usize {
    #[inline(always)]
    fn answer_word(self) -> isize {
        self as isize
    }
}

impl AnswerWord for u32 {
    #[inline(always)]
    fn answer_word(self) -> isize {
        self as isize
    }
}

impl AnswerWord for u64 {
    #[inline(always)]
    fn answer_word(self) -> isize {
        self as isize
    }
}

impl<T> AnswerWord for NonNull<T> {
    #[inline(always)]
    fn answer_word(self) -> isize {
        self.as_ptr() as isize
    }
}

impl<T: CapTarget> AnswerWord for Cap<T> {
    /// The handle's word, which stays open.
    #[inline(always)]
    fn answer_word(self) -> isize {
        self.into_raw() as isize
    }
}

impl<T: CapTarget> AnswerWord for CapRef<'_, T> {
    #[inline(always)]
    fn answer_word(self) -> isize {
        self.raw() as isize
    }
}

/// The word the kernel answered for a typed result: the value, or the negative status. For a layer that still hands words on,
/// and for a program that judges the kernel's own answer.
#[inline(always)]
pub fn word_of<T: AnswerWord, E: Into<Status>>(r: Result<T, E>) -> isize {
    match r {
        Ok(v) => v.answer_word(),
        Err(e) => {
            let s: Status = e.into();
            s.to_syscall_ret() as isize
        }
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
            /// An argument is out of its range or malformed (`Invalid`).
            Invalid,
            /// A pointer argument names memory the caller cannot reach (`Fault`).
            Fault,
            /// The kernel had no memory for the call (`NoMemory`).
            NoMemory,
            /// The op or class is not in this kernel, or not served for this object (`Unsupported`).
            Unsupported,
            $(#[$fdoc])* $first,
            $( $(#[$vdoc])* $var, )*
            /// A status this family does not name: never a documented outcome.
            Other(NonZeroU16),
        }

        impl $name {
            /// Decodes the word of a failed call (negative).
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

            /// The status number the wire carried for this error.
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

            /// The failing word the wire carried for this error (the negative
            /// status), as [`from_word`](Self::from_word) takes it: what a
            /// layer that still answers in words hands on.
            #[inline(always)]
            pub const fn word(self) -> isize {
                -(self.code() as isize)
            }
        }

        impl From<$name> for Status {
            /// The status the wire carried, `Io` for a number this ABI does not name.
            #[inline(always)]
            fn from(e: $name) -> Status {
                Status::from_code(e.code() as u64).unwrap_or(Status::Io)
            }
        }

        const _: () = assert!(size_of::<Result<(), $name>>() == 4);
        const _: () = assert!(size_of::<Result<Cap<targets::File>, $name>>() <= 2 * size_of::<usize>());
    };
}

family! {
    /// The capability-table calls: lookup, derive, revoke, info, close.
    TableError {
        /// Refused without a more specific word (`-1`: a close the kernel has no file server for).
        Refused = Refused,
        /// The caller's row grants no such right (`NotFound`).
        NotFound = NotFound,
        /// The deadline a derive asked for has already passed (`Deadline`).
        Expired = Deadline,
        /// The Domain's pledge does not cover the call (`Denied`).
        Denied = Denied,
        /// The region or ring behind the handle was already given up (`BadHandle`).
        Closed = BadHandle,
    }
}

family! {
    /// The caller's own Domain: pledge, filter, exit counters, subreaper mark.
    DomainError {
        /// A filter is already in force (`-1`).
        Refused = Refused,
        /// No filter profile by that number (`NotFound`).
        NoProfile = NotFound,
        /// A pledge wider than the one in force, or one the pledge does not cover (`Denied`).
        Denied = Denied,
    }
}

family! {
    /// Starting a thread of the caller's process (`SYS_THREAD_CREATE`).
    ThreadError {
        /// The task has no user address space (`-1`).
        Refused = Refused,
        /// The process has its most threads, the multi-thread processes are
        /// at their most, the task pool is full, or the process is ending (`Again`).
        Again = Again,
    }
}

family! {
    /// Swapping on and off the area of a `[swap.NAME]` row (`NODE_SWAP_ON`, `NODE_SWAP_OFF`). `Invalid`: no area of that row is attached.
    SwapError {
        /// The volume gives no fixed extents, or the area was refused (`-1`).
        Refused = Refused,
        /// The topology has no such row or volume any more (`NotFound`).
        NotFound = NotFound,
        /// Another call runs, or an area is already attached (`Busy`).
        Busy = Busy,
        /// A page still lives on the area; swap stays attached (`Again`).
        Again = Again,
    }
}

family! {
    /// Starting a task (`SYS_SPAWN_EX`).
    SpawnError {
        /// The image could not be found, read or loaded (`-1`).
        Refused = Refused,
        /// The image, its row, a receive the request needs or the pledge does not allow it (`Denied`).
        NoGrant = Denied,
        /// Loading the image would exceed its topology row's frame budget.
        OverBudget = Quota,
        /// The image's real-time row does not fit what is admitted now (`Busy`).
        Busy = Busy,
        /// The image was built for an ABI this kernel does not serve: another
        /// major, a newer minor, or before the freeze (`AbiVersion`).
        Abi = AbiVersion,
        /// The image was compiled for ISA features this machine does not give
        /// ring 3: floats in registers on a hart without F and D (`IsaFeature`).
        Isa = IsaFeature,
    }
}

family! {
    /// Stopping a task (`SYS_STOP`).
    StopError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// The Domain has no live task left to stop (`NoTask`).
        NoTask = NoTask,
        /// The Domain's pledge does not cover the call (`Denied`).
        Denied = Denied,
    }
}

family! {
    /// Waiting for a task to end (`DOMAIN_WAIT`).
    WaitError {
        /// The task has not ended yet, or not before the deadline (`TimedOut`).
        Pending = TimedOut,
        /// The handle's Domain holds no child of the caller, or it was reaped (`NotChild`).
        NotHeld = NotChild,
        /// A stop request ended the wait (`Interrupted`).
        Interrupted = Interrupted,
        /// The Domain's pledge does not cover the call (`Denied`).
        Denied = Denied,
    }
}

family! {
    /// Sleeping until a deadline (`SYS_SLEEP_UNTIL`).
    SleepError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// The Domain's pledge does not cover the call (`Denied`).
        Denied = Denied,
    }
}

family! {
    /// Scheduling a task (`SYS_SCHEDCTL`, `qos_hint`).
    SchedError {
        /// The handle names another task than the caller (`-1`).
        Refused = Refused,
        /// The class is held and cannot change now, or the reservation does not fit what is admitted (`Busy`).
        Busy = Busy,
        /// The reservation is outside the caller's envelope, or the pledge does not cover the call (`Denied`).
        Denied = Denied,
    }
}

family! {
    /// Mapping and protecting memory, shared memory objects.
    MemError {
        /// Refused without a more specific word (`-1`: no room, a kernel task).
        Refused = Refused,
        /// The mapping asks for more than the object allows, writable and executable, the range is one the loader sealed, or the pledge does not cover it (`Denied`).
        Denied = Denied,
        /// The range or object is in use (`Busy`).
        Busy = Busy,
        /// A volatile object lost its frames to memory pressure (`Purged`).
        Purged = Purged,
        /// A fixed mapping would overlap one already there (`Exists`).
        Exists = Exists,
        /// The region was given up, or has no room for another holder (`BadHandle`).
        Closed = BadHandle,
        /// The Domain has its share of memory objects, or its page budget or its kernel memory has no room for this object or mapping (`Quota`).
        Quota = Quota,
    }
}

family! {
    /// Opening and changing the tree: open, mkdir, unlink, rmdir, rename,
    /// truncate, stat.
    FsError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// No entry by that name (`NotFound`).
        NotFound = NotFound,
        /// The name already exists (`Exists`).
        Exists = Exists,
        /// A component of the path is not a directory (`NotDir`).
        NotDir = NotDir,
        /// The name is a directory (`IsDir`).
        IsDir = IsDir,
        /// Not beneath the directory the call is rooted at, or not with the rights asked (`Denied`).
        Denied = Denied,
        /// The filesystem is read-only (`ReadOnly`).
        ReadOnly = ReadOnly,
        /// The filesystem is full (`NoSpace`).
        NoSpace = NoSpace,
        /// A name is longer than the filesystem takes (`NameTooLong`).
        NameTooLong = NameTooLong,
        /// The directory is not empty (`NotEmpty`).
        NotEmpty = NotEmpty,
        /// The object is in use (`Busy`).
        Busy = Busy,
        /// The device failed (`Io`).
        Io = Io,
        /// The medium could not be read (`Medium`).
        Medium = Medium,
        /// What was read does not check (`DataCheck`).
        Damaged = DataCheck,
        /// The two names are on different volumes: copy instead (`CrossDevice`).
        CrossDevice = CrossDevice,
        /// The file would pass the largest size (`FileTooLarge`).
        FileTooLarge = FileTooLarge,
        /// The path goes through too many symbolic links (`LinkLoop`).
        LinkLoop = LinkLoop,
    }
}

family! {
    /// Reading, writing, seeking and syncing an open file, a pipe or the console.
    IoError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// The end of the stream (`Eof`).
        Eof = Eof,
        /// A stop request ended the wait (`Interrupted`).
        Interrupted = Interrupted,
        /// Nothing is ready yet (`Again`).
        Again = Again,
        /// The device failed (`Io`).
        Io = Io,
        /// The filesystem is full (`NoSpace`).
        NoSpace = NoSpace,
        /// The filesystem is read-only (`ReadOnly`).
        ReadOnly = ReadOnly,
        /// The medium could not be read (`Medium`). Never 0 bytes or [`Eof`](Self::Eof).
        Medium = Medium,
        /// What was read does not check (`DataCheck`). Never 0 bytes or [`Eof`](Self::Eof).
        Damaged = DataCheck,
        /// The write would pass the largest size of the file (`FileTooLarge`).
        FileTooLarge = FileTooLarge,
        /// Every read end of the pipe is closed (`BrokenPipe`).
        BrokenPipe = BrokenPipe,
        /// A linked ring entry before this one failed (`Canceled`).
        Canceled = Canceled,
        /// The end was given up or never opened (`BadHandle`).
        BadHandle = BadHandle,
    }
}

family! {
    /// Sockets and the encrypted links over them.
    NetError {
        /// Refused without a more specific word: the stack's bare `-1`.
        Refused = Refused,
        /// The connection has ended and nothing is left to read (`Eof`).
        Eof = Eof,
        /// Nothing is ready yet (`Again`).
        WouldBlock = Again,
        /// The wait ran out (`TimedOut`).
        Timeout = TimedOut,
        /// The address or port is taken (`Busy`).
        Busy = Busy,
        /// Retired: whoever holds a socket's capability may use it, so no socket op answers this. Never reused.
        NotOwner = NotOwner,
        /// Not granted (`Denied`).
        Denied = Denied,
        /// A link frame failed authentication (`Auth`).
        Auth = Auth,
        /// A link frame was replayed (`Replay`).
        Replay = Replay,
        /// The socket has joined as many multicast groups as it may (`Quota`).
        Quota = Quota,
        /// The peer reset the connection (`PeerReset`).
        Reset = PeerReset,
        /// The peer stopped answering and the connection was given up (`PeerLost`).
        Lost = PeerLost,
        /// There is no route to the destination (`Unreachable`).
        Unreachable = Unreachable,
    }
}

family! {
    /// Fast IPC: call, accept, reply, delegate.
    IpcError {
        /// Refused without a more specific word: the fast-IPC bare `-1`.
        Refused = Refused,
        /// The serving task died during the call (`PeerDied`).
        PeerDied = PeerDied,
        /// The endpoint was destroyed during the call (`Revoked`).
        Revoked = Revoked,
        /// No sender capability is left on the endpoint (`NoSenders`).
        NoSenders = NoSenders,
        /// A descriptor-form call met a register-form accept (`MsgForm`).
        Form = MsgForm,
        /// The call's deadline had passed before it was queued (`Deadline`).
        Deadline = Deadline,
        /// The server cannot meet the call's deadline (`Admission`).
        Admission = Admission,
        /// A real-time task called a remote endpoint (`RtProxy`).
        RtProxy = RtProxy,
        /// The lent budget ran out (`TimedOut`).
        Timeout = TimedOut,
        /// The caller withdrew the call (`Canceled`).
        Canceled = Canceled,
        /// The endpoint or the reply slot is taken (`Busy`).
        Busy = Busy,
        /// Nothing to accept yet (`Again`).
        Again = Again,
        /// The program was built for another ABI (`AbiVersion`).
        Abi = AbiVersion,
        /// A shared region named in the message lost its frames (`Purged`).
        Purged = Purged,
        /// The call is over: answered, abandoned, or its record reused
        /// (`Over`).
        Over = Over,
        /// The caller does not hold the call's reply warrant (`NotOwner`).
        NotHolder = NotOwner,
        /// Not granted (`Denied`).
        Denied = Denied,
        /// The call lends the caller to its server, and that wait would close
        /// a cycle of owners or put it behind more than the build's
        /// `PI_MAX_DEPTH` of them (`Deadlock`).
        Deadlock = Deadlock,
        /// The message is longer than the endpoint takes (`MessageTooLong`).
        TooLong = MessageTooLong,
        /// The endpoint capability's budget for this window is spent (`Quota`).
        Quota = Quota,
    }
}

family! {
    /// io_rings: setup, enter, destroy.
    RingError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// The completion queue had no room for a pending entry: nothing ran;
        /// take completions and enter again (`Busy`).
        Full = Busy,
        /// Not granted (`Denied`).
        Denied = Denied,
        /// The submission failed as a whole (`Io`).
        Io = Io,
        /// The ring was already destroyed (`BadHandle`).
        Closed = BadHandle,
        /// The ring page carries another layout than the one this program was
        /// built for (`AbiVersion`; ring 3 decides it, the kernel never answers it).
        Abi = AbiVersion,
    }
}

family! {
    /// Event ports: create, bind, unbind, poll, wait, destroy.
    PortError {
        /// The caller does not serve the endpoint it bound (`Refused`).
        NotServer = Refused,
        /// The source reports to another port, or the scheduler refused to
        /// block the wait (`Busy`).
        Busy = Busy,
        /// No source of that type was bound with the key (`NotFound`).
        NoSource = NotFound,
        /// The port was destroyed (`BadHandle`).
        Closed = BadHandle,
        /// The interrupt controller cannot deliver the line (`NoDevice`).
        NoDevice = NoDevice,
        /// Not granted (`Denied`).
        Denied = Denied,
    }
}

family! {
    /// Devices: interrupt lines, DMA, I/O ports, register windows, NIC queues.
    DeviceError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// No such device (`NoDevice`).
        NoDevice = NoDevice,
        /// Another holder has it (`Busy`).
        Taken = Busy,
        /// No such line, queue or window (`NotFound`).
        NotFound = NotFound,
        /// The caller does not own the device (`NotOwner`).
        NotOwner = NotOwner,
        /// Not granted (`Denied`).
        Denied = Denied,
        /// The device failed (`Io`).
        Io = Io,
        /// A safety policy refused it, and recorded why (`Safety`).
        Safety = Safety,
        /// The signed topology does not allow it (`Topology`).
        Topology = Topology,
    }
}

family! {
    /// Loadable modules: verify and map.
    ModuleError {
        /// Refused without a more specific word (`-1`).
        Refused = Refused,
        /// A module is already mapped there (`Exists`).
        Exists = Exists,
        /// The signature does not verify (`Signature`).
        Signature = Signature,
        /// The version is older than the anti-rollback counter (`Rollback`).
        Rollback = Rollback,
    }
}
