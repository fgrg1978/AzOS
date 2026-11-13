// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native result codes: what a failing call answers, by name.
//!
//! A failing call returns `-(status as i64)`; `libsys` decodes the word into
//! its call family's typed error (`call_error`). No native program spells an
//! errno: the Linux personality (`azos_linux_abi`) and relibc translate these
//! codes into Linux's numbers for the programs built against them.
//!
//! The numbers of the common codes still equal Linux's; the codes with no
//! Linux counterpart start at 200.

use core::fmt;

/// A native result code. Returned as `-(status as i64)` from a failing
/// syscall.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i64)]
#[non_exhaustive]
pub enum Status {
    // ── POSIX-aligned (1..=99) ────────────────────────────────────────────
    /// Operation not permitted.
    Refused = 1,
    /// No such file or directory.
    NotFound = 2,
    /// No such process/task. Added for `SYS_CAP_GRANT`:
    /// "no live task by that TID" and "no such resource" are
    /// different fixes for the caller, so they get different numbers. POSIX
    /// value 3. `SYS_CAP_GRANT` itself was removed (boot-only
    /// caps), but the code is a standard POSIX errno kept for the
    /// next syscall that needs "no such task" — it is not retired with it.
    NoTask = 3,
    /// Interrupted wait. A blocking call
    /// (`LOG_CONSOLE_WAIT`, a pipe read or write) was ended by a stop request
    /// from an ancestor (`SYS_ALERT`), or `LOG_CONSOLE_WAIT` has a child's
    /// exit notice pending for the caller. POSIX value 4.
    Interrupted = 4,
    /// I/O error.
    Io = 5,
    /// Bad file descriptor / handle.
    BadHandle = 9,
    /// Resource temporarily unavailable.
    /// No child process to wait for. Added for [`DOMAIN_WAIT`](crate::invoke::DOMAIN_WAIT)
    /// (`crates/core/abi/src/syscall_nr.rs`), which needs to say "that TID is not
    /// a child of yours, or you already reaped it" distinctly from "-1, not
    /// finished yet" — the first never becomes true however long the caller
    /// polls, and collapsing them makes a poll spin to its own bound.
    ///
    /// POSIX number, and 10 was free. NOT `ESRCH`: that is "no live task by
    /// that TID", which is a different fact — a child of another parent is
    /// alive and still not yours.
    NotChild = 10,
    /// Resource temporarily unavailable.
    Again = 11,
    /// Out of memory.
    NoMemory = 12,
    /// Permission denied.
    Denied = 13,
    /// Bad address.
    Fault = 14,
    /// Device or resource busy.
    Busy = 16,
    /// File exists.
    Exists = 17,
    /// No such device.
    NoDevice = 19,
    /// Not a directory.
    NotDir = 20,
    /// Is a directory.
    IsDir = 21,
    /// Invalid argument.
    Invalid = 22,
    /// Too many open files (handle table full).
    TableFull = 24,
    /// No space left on device.
    NoSpace = 28,
    /// Read-only filesystem.
    ReadOnly = 30,
    /// Broken pipe: a write to a pipe whose read
    /// ends are all closed. A native writer sees this; the Linux personality
    /// also raises `SIGPIPE`.
    /// POSIX value 32.
    BrokenPipe = 32,
    /// Function not implemented.
    Unsupported = 38,
    /// File name too long for the filesystem (Linux's value).
    NameTooLong = 36,
    /// Directory not empty (`NODE_UNLINKAT` with `UNLINK_DIR`; Linux's value).
    NotEmpty = 39,
    /// A wait ran out (Linux's value): the futex wait, and the code of a
    /// `PORT_EVENT_CALL_NOTICE` whose caller's lent budget ran out.
    TimedOut = 110,
    /// Operation canceled (Linux's value): an io_ring entry linked
    /// (`SQE_F_LINK`) to one that failed or did not complete in its pass,
    /// and the code of a `PORT_EVENT_CALL_NOTICE` whose caller withdrew.
    Canceled = 125,
    /// Not the object's owner, or not otherwise authorized for this call —
    /// `-99`, the value `crates/core/syscall`'s handlers have returned as their
    /// own `E_PERM` since before this table existed (`handlers.rs::E_PERM`,
    /// 30 call sites: driver-ownership checks, `socket_access_ok`, and
    /// similar TID-authority gates that are not a capability-table lookup,
    /// so `CapPerms` would misdescribe them).
    ///
    /// Folded in here so
    /// `Status::from_syscall_ret(-99)` resolves instead of `None`, closing
    /// the gap between this table's claim to be the single source of truth
    /// for error codes (`abi/src/lib.rs`'s module doc) and the fact that it
    /// did not, until now, include a value `crates/core/syscall` has returned
    /// all along. Additive only: no call site's return value changes, this
    /// only makes an existing one nameable. It is numerically distinct
    /// from `Refused.to_syscall_ret()` (`-1`) by construction — that
    /// distinction is `handlers.rs::E_PERM`'s whole reason to exist,
    /// separate from `dispatch.rs`'s own, differently-valued `E_PERM`
    /// (`-1`, the generic failure range, and — before V1.8 — the seccomp
    /// filter's denial too).
    NotOwner = 99,

    // ── AZOS-specific (200..=299) ──────────────────────────────────────
    /// Capability handle has wrong kind.
    CapKind = 200,
    /// Capability missing required permission.
    CapPerms = 201,
    /// Capability generation stale (handle was revoked / freed).
    CapStale = 202,
    /// Topology violation: action not allowed by signed CAPS.TOML.
    Topology = 203,
    /// Safety policy violation (geofence, max-speed, ESTOP).
    Safety = 204,
    /// Authentication failure on an encrypted link (HMAC mismatch).
    Auth = 205,
    /// Replay detected on an encrypted link (counter regressed).
    Replay = 206,
    /// OTA signature verification failed.
    Signature = 207,
    /// Anti-rollback counter would regress.
    Rollback = 208,
    /// Resource quota exceeded.
    Quota = 209,
    /// ABI version mismatch.
    AbiVersion = 210,
    /// A fast call completed without an answer because the task serving its
    /// endpoint died while the call was queued or in service.
    PeerDied = 211,
    /// A fast call completed without an answer because its endpoint was
    /// destroyed while the call was queued or in service.
    Revoked = 212,
    /// Reserved: an endpoint with no sender capability left (Mach's
    /// no-senders notice). Not returned yet.
    NoSenders = 213,
    /// A descriptor-form call (`SYS_IPC_CALL` with a `MsgDesc`) refused because
    /// its server took it with a register-form accept (`SYS_IPC_ACCEPT` with
    /// `a0 == 0`, or the accept half of `SYS_IPC_REPLY_ACCEPT`), which names
    /// only four words and one capability, and the call carried more (or a
    /// deadline, or a label of its own). The server never saw the call, and
    /// every capability it carried went back to the caller. Linux has no equivalent (its IPC has
    /// no message form).
    MsgForm = 215,
    /// A v2 call's deadline (`MsgDesc::deadline`) had already passed when the
    /// kernel read it: the call was refused before it was queued, nothing
    /// moved. Linux has no equivalent (`ETIMEDOUT` is a wait that ran out;
    /// this one never started).
    Deadline = 216,
    /// A real-time task called a proxy endpoint (the local face of a service
    /// on another node): the call is refused before it is queued. A call over
    /// a link takes as long as the link does, which a reservation cannot
    /// promise. Linux has no equivalent.
    RtProxy = 217,
    /// The connection of a stream socket has ended and nothing is left to read:
    /// `NODE_RECV` and `NODE_RECVFROM` answer it for a TCP socket where they
    /// answer a bare `-1` for every other refusal (a buffer the caller does
    /// not own, a socket that is not connected, an unbound datagram socket).
    /// It is the end of the stream, not a failure: a reader that gets it reports
    /// a clean end of file. The stack does not record whether the peer closed
    /// or reset, so both read as this.
    Eof = 218,
    /// A memory object created volatile (`SHM_ATTR_VOLATILE`) lost its frames
    /// to memory pressure and has nothing left to map or copy: `SYS_MO_MAP`
    /// and a clone answer it. The contents are gone for good (nothing was
    /// written anywhere); the owner makes a new object. Linux has no
    /// equivalent (`MADV_FREE` pages read back as zeros).
    Purged = 219,
    /// A v2 call's server could not admit the call's remaining deadline
    /// against its scheduling context (its reservation's relative deadline is
    /// longer than the time left, or its per-call budget does not fit the
    /// time or the budget the caller lends): the call was refused before it
    /// was queued, nothing moved, and the kernel wrote the counter-offer (the
    /// refusal's receipt and the nearest admissible deadline or budget) into
    /// the caller's descriptor. Linux has no equivalent (`sched_setattr`
    /// answers `Busy` with no alternative).
    Admission = 220,
}

impl Status {
    /// Every code, in declaration order. A new code grows the length, which is
    /// written out so that the table cannot silently keep the old set.
    pub const ALL: [Status; 47] = [
        Status::Refused,
        Status::NotFound,
        Status::NoTask,
        Status::Interrupted,
        Status::Io,
        Status::BadHandle,
        Status::NotChild,
        Status::Again,
        Status::NoMemory,
        Status::Denied,
        Status::Fault,
        Status::Busy,
        Status::Exists,
        Status::NoDevice,
        Status::NotDir,
        Status::IsDir,
        Status::Invalid,
        Status::TableFull,
        Status::NoSpace,
        Status::ReadOnly,
        Status::BrokenPipe,
        Status::Unsupported,
        Status::NameTooLong,
        Status::NotEmpty,
        Status::TimedOut,
        Status::Canceled,
        Status::NotOwner,
        Status::CapKind,
        Status::CapPerms,
        Status::CapStale,
        Status::Topology,
        Status::Safety,
        Status::Auth,
        Status::Replay,
        Status::Signature,
        Status::Rollback,
        Status::Quota,
        Status::AbiVersion,
        Status::PeerDied,
        Status::Revoked,
        Status::NoSenders,
        Status::MsgForm,
        Status::Deadline,
        Status::RtProxy,
        Status::Eof,
        Status::Purged,
        Status::Admission,
    ];

    /// Returns the negative `i64` syscall return value for this error.
    #[inline]
    pub const fn to_syscall_ret(self) -> i64 {
        -(self as i64)
    }

    /// Tries to interpret a syscall return value as an `Status`. Positive
    /// values and `0` are not errors and return `None`.
    #[inline]
    pub const fn from_syscall_ret(ret: i64) -> Option<Self> {
        if ret >= 0 {
            return None;
        }
        let raw = -ret;
        // Only return `Some` for values that map; otherwise fall through to
        // a safe default (caller treats an unknown code as `Io`).
        match raw {
            1 => Some(Status::Refused),
            2 => Some(Status::NotFound),
            3 => Some(Status::NoTask),
            4 => Some(Status::Interrupted),
            10 => Some(Status::NotChild),
            5 => Some(Status::Io),
            9 => Some(Status::BadHandle),
            11 => Some(Status::Again),
            12 => Some(Status::NoMemory),
            13 => Some(Status::Denied),
            14 => Some(Status::Fault),
            16 => Some(Status::Busy),
            17 => Some(Status::Exists),
            19 => Some(Status::NoDevice),
            20 => Some(Status::NotDir),
            21 => Some(Status::IsDir),
            22 => Some(Status::Invalid),
            24 => Some(Status::TableFull),
            28 => Some(Status::NoSpace),
            30 => Some(Status::ReadOnly),
            32 => Some(Status::BrokenPipe),
            36 => Some(Status::NameTooLong),
            38 => Some(Status::Unsupported),
            39 => Some(Status::NotEmpty),
            110 => Some(Status::TimedOut),
            125 => Some(Status::Canceled),
            99 => Some(Status::NotOwner),
            200 => Some(Status::CapKind),
            201 => Some(Status::CapPerms),
            202 => Some(Status::CapStale),
            203 => Some(Status::Topology),
            204 => Some(Status::Safety),
            205 => Some(Status::Auth),
            206 => Some(Status::Replay),
            207 => Some(Status::Signature),
            208 => Some(Status::Rollback),
            209 => Some(Status::Quota),
            210 => Some(Status::AbiVersion),
            211 => Some(Status::PeerDied),
            212 => Some(Status::Revoked),
            213 => Some(Status::NoSenders),
            215 => Some(Status::MsgForm),
            216 => Some(Status::Deadline),
            217 => Some(Status::RtProxy),
            218 => Some(Status::Eof),
            219 => Some(Status::Purged),
            220 => Some(Status::Admission),
            _ => None,
        }
    }
}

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
        };
        f.write_str(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_known() {
        let cases = [
            Status::Refused,
            Status::NotFound,
            Status::Io,
            Status::BadHandle,
            Status::NotOwner,
            Status::CapKind,
            Status::CapPerms,
            Status::CapStale,
            Status::Topology,
            Status::Safety,
            Status::Auth,
            Status::AbiVersion,
            Status::PeerDied,
            Status::Revoked,
            Status::NoSenders,
            Status::MsgForm,
            Status::Deadline,
            Status::RtProxy,
            Status::Eof,
            Status::Purged,
            Status::Admission,
            Status::TimedOut,
        ];
        for e in cases {
            let ret = e.to_syscall_ret();
            assert!(ret < 0);
            assert_eq!(Status::from_syscall_ret(ret), Some(e));
        }
    }

    #[test]
    fn non_negative_is_not_error() {
        assert_eq!(Status::from_syscall_ret(0), None);
        assert_eq!(Status::from_syscall_ret(42), None);
    }
}
