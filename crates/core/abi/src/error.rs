// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native result codes: what a failing call answers, by name.
//!
//! A failing call returns `-(status as i64)`; `libsys` decodes the word into
//! its call family's typed error (`call_error`). No native program spells an
//! errno: the Linux personality (`azos_linux_abi`) and relibc translate these
//! codes into Linux's numbers for the programs built against them.
//!
//! The numbering is the native ABI's own, versioned by [`STATUS_VERSION`]:
//! `Refused` is 1, the generic refusal (`-1`), and every other code is in
//! `FIRST..=LAST`, apart from Linux's errno range, so a native word that leaks
//! into a Linux program unmapped is never a plausible errno. A new code takes
//! the next number after `LAST`; a number is never reused or moved without a
//! version bump.

use core::fmt;

/// The version of this numbering. It changes only when a code is renumbered
/// or removed; adding a code after [`Status::LAST`] does not change it.
pub const STATUS_VERSION: u32 = 1;

/// A native result code. Returned as `-(status as i64)` from a failing
/// syscall.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i64)]
#[non_exhaustive]
pub enum Status {
    /// Refused, without a more specific reason: the generic refusal (`-1`).
    Refused = 1,

    // ── call shape and waits ──────────────────────────────────────────────
    /// Invalid argument.
    Invalid = 256,
    /// Bad address.
    Fault = 257,
    /// Function not implemented.
    Unsupported = 258,
    /// Out of memory.
    NoMemory = 259,
    /// Resource temporarily unavailable.
    Again = 260,
    /// Device or resource busy.
    Busy = 261,
    /// Interrupted wait. A blocking call
    /// (`LOG_CONSOLE_WAIT`, a pipe read or write) was ended by a stop request
    /// from an ancestor (`SYS_ALERT`), or `LOG_CONSOLE_WAIT` has a child's
    /// exit notice pending for the caller.
    Interrupted = 262,
    /// A wait ran out: the futex wait, and the code of a
    /// `PORT_EVENT_CALL_NOTICE` whose caller's lent budget ran out.
    TimedOut = 263,
    /// Operation canceled: an io_ring entry linked
    /// (`SQE_F_LINK`) to one that failed or did not complete in its pass,
    /// and the code of a `PORT_EVENT_CALL_NOTICE` whose caller withdrew.
    Canceled = 264,
    /// A v2 call's deadline (`MsgDesc::deadline`) had already passed when the
    /// kernel read it: the call was refused before it was queued, nothing
    /// moved. Not `TimedOut`: that is a wait that ran out; this one never
    /// started.
    Deadline = 265,
    /// A wait would close a cycle of owners (a PI lock its holder asks for
    /// again, or a block on the wait graph that would deadlock): refused,
    /// nothing waits.
    Deadlock = 266,
    /// Resource quota exceeded.
    Quota = 267,
    /// ABI version mismatch.
    AbiVersion = 268,

    // ── handles and authority ─────────────────────────────────────────────
    /// Bad file descriptor / handle.
    BadHandle = 269,
    /// Capability handle has wrong kind.
    CapKind = 270,
    /// Capability missing required permission.
    CapPerms = 271,
    /// Capability generation stale (handle was revoked / freed).
    CapStale = 272,
    /// A fast call completed without an answer because its endpoint was
    /// destroyed while the call was queued or in service.
    Revoked = 273,
    /// Too many open files (handle table full).
    TableFull = 274,
    /// Permission denied.
    Denied = 275,
    /// Not the object's owner, or not otherwise authorized for this call:
    /// the TID-authority gates that are not a capability-table lookup
    /// (driver ownership, `socket_access_ok`), which `CapPerms` would
    /// misdescribe, and the holder of a call's reply warrant. Distinct from
    /// `Refused` on purpose: the caller learns it is the wrong task.
    NotOwner = 276,

    // ── names and storage ─────────────────────────────────────────────────
    /// No such file or directory.
    NotFound = 277,
    /// File exists.
    Exists = 278,
    /// Not a directory.
    NotDir = 279,
    /// Is a directory.
    IsDir = 280,
    /// Directory not empty (`NODE_UNLINKAT` with `UNLINK_DIR`).
    NotEmpty = 281,
    /// File name too long for the filesystem.
    NameTooLong = 282,
    /// No space left on device.
    NoSpace = 283,
    /// Read-only filesystem.
    ReadOnly = 284,
    /// I/O error.
    Io = 285,
    /// No such device.
    NoDevice = 286,

    // ── streams and memory objects ────────────────────────────────────────
    /// Broken pipe: a write to a pipe whose read
    /// ends are all closed. A native writer sees this; the Linux personality
    /// also raises `SIGPIPE`.
    BrokenPipe = 287,
    /// The connection of a stream socket has ended and nothing is left to read:
    /// `NODE_RECV` and `NODE_RECVFROM` answer it for a TCP socket where they
    /// answer a bare `-1` for every other refusal (a buffer the caller does
    /// not own, a socket that is not connected, an unbound datagram socket).
    /// It is the end of the stream, not a failure: a reader that gets it reports
    /// a clean end of file. The stack does not record whether the peer closed
    /// or reset, so both read as this.
    Eof = 288,
    /// A memory object created volatile (`SHM_ATTR_VOLATILE`) lost its frames
    /// to memory pressure and has nothing left to map or copy: `SYS_MO_MAP`
    /// and a clone answer it. The contents are gone for good (nothing was
    /// written anywhere); the owner makes a new object. Linux has no
    /// equivalent (`MADV_FREE` pages read back as zeros).
    Purged = 289,

    // ── tasks and IPC ─────────────────────────────────────────────────────
    /// No live task by that TID. Not `NotFound`: "no such task" and "no
    /// such resource" are different fixes for the caller.
    NoTask = 290,
    /// No child to wait for: [`DOMAIN_WAIT`](crate::invoke::DOMAIN_WAIT) says
    /// "that TID is not a child of yours, or you already reaped it"
    /// distinctly from "-1, not finished yet": the first never becomes true
    /// however long the caller polls. Not `NoTask`: a child of another parent
    /// is alive and still not yours.
    NotChild = 291,
    /// A fast call completed without an answer because the task serving its
    /// endpoint died while the call was queued or in service.
    PeerDied = 292,
    /// Reserved: an endpoint with no sender capability left (Mach's
    /// no-senders notice). Not returned yet.
    NoSenders = 293,
    /// The call is over: answered, abandoned, or its record reused. A reply,
    /// a reply-accept or a delegation of a warrant that no longer names a
    /// call answers it.
    Over = 294,
    /// A descriptor-form call (`SYS_IPC_CALL` with a `MsgDesc`) refused because
    /// its server took it with a register-form accept (`SYS_IPC_ACCEPT` with
    /// `a0 == 0`, or the accept half of `SYS_IPC_REPLY_ACCEPT`), which names
    /// only four words and one capability, and the call carried more (or a
    /// deadline, or a label of its own). The server never saw the call, and
    /// every capability it carried went back to the caller. Linux has no equivalent (its IPC has
    /// no message form).
    MsgForm = 295,
    /// A real-time task called a proxy endpoint (the local face of a service
    /// on another node): the call is refused before it is queued. A call over
    /// a link takes as long as the link does, which a reservation cannot
    /// promise. Linux has no equivalent.
    RtProxy = 296,
    /// A v2 call's server could not admit the call's remaining deadline
    /// against its scheduling context (its reservation's relative deadline is
    /// longer than the time left, or its per-call budget does not fit the
    /// time or the budget the caller lends): the call was refused before it
    /// was queued, nothing moved, and the kernel wrote the counter-offer (the
    /// refusal's receipt and the nearest admissible deadline or budget) into
    /// the caller's descriptor. Linux has no equivalent (`sched_setattr`
    /// answers `Busy` with no alternative).
    Admission = 297,

    // ── policy and integrity ──────────────────────────────────────────────
    /// Topology violation: action not allowed by signed CAPS.TOML.
    Topology = 298,
    /// Safety policy violation (geofence, max-speed, ESTOP).
    Safety = 299,
    /// Authentication failure on an encrypted link (HMAC mismatch).
    Auth = 300,
    /// Replay detected on an encrypted link (counter regressed).
    Replay = 301,
    /// OTA signature verification failed.
    Signature = 302,
    /// Anti-rollback counter would regress.
    Rollback = 303,
}

impl Status {
    /// Every code, in code order. A new code grows the length, which is
    /// written out so that the table cannot silently keep the old set.
    pub const ALL: [Status; 49] = [
        Status::Refused,
        Status::Invalid,
        Status::Fault,
        Status::Unsupported,
        Status::NoMemory,
        Status::Again,
        Status::Busy,
        Status::Interrupted,
        Status::TimedOut,
        Status::Canceled,
        Status::Deadline,
        Status::Deadlock,
        Status::Quota,
        Status::AbiVersion,
        Status::BadHandle,
        Status::CapKind,
        Status::CapPerms,
        Status::CapStale,
        Status::Revoked,
        Status::TableFull,
        Status::Denied,
        Status::NotOwner,
        Status::NotFound,
        Status::Exists,
        Status::NotDir,
        Status::IsDir,
        Status::NotEmpty,
        Status::NameTooLong,
        Status::NoSpace,
        Status::ReadOnly,
        Status::Io,
        Status::NoDevice,
        Status::BrokenPipe,
        Status::Eof,
        Status::Purged,
        Status::NoTask,
        Status::NotChild,
        Status::PeerDied,
        Status::NoSenders,
        Status::Over,
        Status::MsgForm,
        Status::RtProxy,
        Status::Admission,
        Status::Topology,
        Status::Safety,
        Status::Auth,
        Status::Replay,
        Status::Signature,
        Status::Rollback,
    ];

    /// The first code after `Refused`.
    pub const FIRST: u16 = 256;
    /// The last code.
    pub const LAST: u16 = Status::FIRST + Status::ALL.len() as u16 - 2;

    /// The code, the positive number a failing call negates.
    #[inline]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The position of this status in [`Status::ALL`]: a dense index for
    /// the tables that translate statuses.
    #[inline]
    pub const fn index(self) -> usize {
        match self {
            Status::Refused => 0,
            s => (s as u16 - Status::FIRST) as usize + 1,
        }
    }

    /// The status a code names, if any.
    #[inline]
    pub const fn from_code(code: u64) -> Option<Self> {
        if code == Status::Refused as u64 {
            return Some(Status::Refused);
        }
        if code < Status::FIRST as u64 || code > Status::LAST as u64 {
            return None;
        }
        Some(Status::ALL[(code - Status::FIRST as u64) as usize + 1])
    }

    /// Returns the negative `i64` syscall return value for this error.
    #[inline]
    pub const fn to_syscall_ret(self) -> i64 {
        -(self as i64)
    }

    /// The status of a syscall return value. Positive values and `0` are
    /// not errors, and a negative word that names no status is `None`.
    #[inline]
    pub const fn from_syscall_ret(ret: i64) -> Option<Self> {
        if ret >= 0 {
            return None;
        }
        Status::from_code(ret.unsigned_abs())
    }
}

// `ALL` is in code order with no gap, which `from_code` and `index` rely on.
const _: () = {
    let mut i = 1;
    while i < Status::ALL.len() {
        assert!(Status::ALL[i] as u16 == Status::FIRST + i as u16 - 1);
        i += 1;
    }
    assert!(Status::ALL[0] as u16 == 1);
};

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Status::Refused => "operation not permitted",
            Status::NotFound => "no such file or directory",
            Status::NoTask => "no such task",
            Status::Interrupted => "interrupted",
            Status::NotChild => "no such child of this task",
            Status::Io => "I/O error",
            Status::BadHandle => "bad file descriptor",
            Status::Again => "resource temporarily unavailable",
            Status::NoMemory => "out of memory",
            Status::Denied => "permission denied",
            Status::Fault => "bad address",
            Status::Busy => "device or resource busy",
            Status::Exists => "file exists",
            Status::NoDevice => "no such device",
            Status::NotDir => "not a directory",
            Status::IsDir => "is a directory",
            Status::Invalid => "invalid argument",
            Status::TableFull => "too many open handles",
            Status::NoSpace => "no space left on device",
            Status::ReadOnly => "read-only filesystem",
            Status::BrokenPipe => "broken pipe",
            Status::Unsupported => "function not implemented",
            Status::NameTooLong => "file name too long",
            Status::NotEmpty => "directory not empty",
            Status::TimedOut => "timed out",
            Status::Canceled => "operation canceled",
            Status::NotOwner => "not the object's owner, or not otherwise authorized",
            Status::CapKind => "capability has wrong kind",
            Status::CapPerms => "capability missing required permission",
            Status::CapStale => "capability generation stale",
            Status::Topology => "topology violation",
            Status::Safety => "safety policy violation",
            Status::Auth => "authentication failure",
            Status::Replay => "replay detected",
            Status::Signature => "OTA signature verification failed",
            Status::Rollback => "anti-rollback counter would regress",
            Status::Quota => "quota exceeded",
            Status::AbiVersion => "ABI version mismatch",
            Status::PeerDied => "the serving task died during the call",
            Status::Revoked => "the endpoint was destroyed during the call",
            Status::NoSenders => "no sender left on the endpoint",
            Status::MsgForm => "descriptor-form call refused by a register-form accept",
            Status::Deadline => "deadline already passed",
            Status::RtProxy => "a real-time task may not call a remote endpoint",
            Status::Eof => "end of stream",
            Status::Purged => "volatile memory object was purged",
            Status::Admission => "the server cannot meet the call's deadline",
            Status::Deadlock => "the wait would deadlock",
            Status::Over => "the call is over",
        };
        f.write_str(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_known() {
        for (i, e) in Status::ALL.into_iter().enumerate() {
            let ret = e.to_syscall_ret();
            assert!(ret < 0);
            assert_eq!(Status::from_syscall_ret(ret), Some(e));
            assert_eq!(e.index(), i);
        }
    }

    #[test]
    fn no_status_is_a_linux_errno_but_refused() {
        // A native word that reaches a Linux program unmapped must not read
        // as a plausible errno (Linux's run to 133).
        for n in 2..=133 {
            assert_eq!(Status::from_code(n), None, "{n}");
        }
        assert_eq!(Status::from_code(Status::FIRST as u64 - 1), None);
        assert_eq!(Status::from_code(Status::LAST as u64 + 1), None);
        assert_eq!(Status::from_code(0), None);
    }

    #[test]
    fn non_negative_is_not_error() {
        assert_eq!(Status::from_syscall_ret(0), None);
        assert_eq!(Status::from_syscall_ret(42), None);
    }
}
