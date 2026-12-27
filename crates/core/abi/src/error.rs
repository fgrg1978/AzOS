// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native result codes: what a failing call answers, by name.
//!
//! A failing call returns `-(status as i64)`; `libsys` decodes the word into
//! its call family's typed error (`call_error`). No native program spells an
//! errno: the Linux personality (`azos_linux_abi`) translates these codes into
//! Linux's numbers for the programs it runs.
//!
//! The numbering is the native ABI's own. `Refused` is 1, the generic refusal
//! (`-1`); every other status follows it densely up to [`Status::LAST`], in
//! groups, small enough for the shortest immediate of each ISA. Statuses live
//! in `1..=`[`Status::RESERVED_MAX`]: a number past `LAST` in that range is
//! reserved for a status not named yet, and a negative word outside it is
//! never a status. A number is never renumbered or reused; a new status takes
//! `LAST + 1`, so `LAST` tells which statuses a kernel names.
//!
//! The numbers overlap Linux's errnos and mean other things, so a word never
//! reaches a Linux program untranslated: the personality's table maps every
//! status, and anything else is `EIO`.
//!
//! A read the storage fails answers `Io`, `Medium` or `DataCheck`. One that already
//! delivered bytes answers their count, and the call that starts at the bad place
//! the error: never 0, never data that was not read, and the position never past
//! the bytes delivered. Only `Eof` or 0 bytes is the end of the object.
//!
//! The enum, [`Status::ALL`] and the [`Display`](fmt::Display) text come from
//! one list (`statuses!` below), so a status cannot exist without its row in
//! `ALL`, and the translation tables, sized by `ALL`, do not build without
//! theirs.

use core::fmt;

/// The version of the errors surface, which it versions alone (`ABI` versions
/// the syscall surface). A status is only added, at `LAST + 1`, and so are a
/// family's member and a fault kind, with the minor raised; a renumbering or a
/// removal is not allowed.
pub const STATUS_VERSION: crate::version::Version = crate::version::Version::new(1, 9);

macro_rules! statuses {
    ($( $(#[$doc:meta])* $name:ident = $code:literal, $text:literal; )*) => {
        /// A native result code. Returned as `-(status as i64)` from a failing
        /// syscall.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(i64)]
        #[non_exhaustive]
        pub enum Status {
            $( $(#[$doc])* $name = $code, )*
        }

        impl Status {
            /// Every status, in code order: the same list as the enum.
            pub const ALL: [Status; [$(stringify!($name)),*].len()] = [$(Status::$name),*];

            /// What the status says, in the native vocabulary.
            pub const fn text(self) -> &'static str {
                match self {
                    $( Status::$name => $text, )*
                }
            }
        }
    };
}

statuses! {
    /// Refused, without a more specific reason: the generic refusal (`-1`).
    Refused = 1, "refused";

    // ── call shape and waits ──────────────────────────────────────────────
    /// The request is malformed: an argument the call does not take.
    Invalid = 2, "invalid request";
    /// An address the call reads or writes is not mapped for it.
    Fault = 3, "address not mapped for the call";
    /// The call, or the op or class it names, is not built into this kernel.
    Unsupported = 4, "not built into this kernel";
    /// No memory for what the call needs.
    NoMemory = 5, "out of memory";
    /// Not now: nothing is ready, and the same call may succeed later. Never the
    /// answer of containment ([`Contained`](Self::Contained)), so a loop that
    /// waits on it waits for something that comes.
    Again = 6, "try again";
    /// The object is held by another use.
    Busy = 7, "busy";
    /// Interrupted wait. A blocking call
    /// (`LOG_CONSOLE_WAIT`, a pipe read or write) was ended by a stop request
    /// from an ancestor (`SYS_STOP`), or `LOG_CONSOLE_WAIT` has a child's
    /// exit notice pending for the caller.
    Interrupted = 8, "interrupted";
    /// A wait ran out: the futex wait, and the code of a
    /// `PORT_EVENT_CALL_NOTICE` whose caller's lent budget ran out.
    TimedOut = 9, "timed out";
    /// Canceled: an io_ring entry linked
    /// (`SQE_F_LINK`) to one that failed or did not complete in its pass,
    /// and the code of a `PORT_EVENT_CALL_NOTICE` whose caller withdrew.
    Canceled = 10, "canceled";
    /// A v2 call's deadline (`MsgDesc::deadline`) had already passed when the
    /// kernel read it: the call was refused before it was queued, nothing
    /// moved. Not `TimedOut`: that is a wait that ran out; this one never
    /// started.
    Deadline = 11, "deadline already passed";
    /// A wait would close a cycle of owners (a PI lock its holder asks for
    /// again, or a block on the wait graph that would deadlock), or put the
    /// caller behind more owners than the build's `PI_MAX_DEPTH`: refused,
    /// nothing waits.
    Deadlock = 12, "the wait would deadlock";
    /// A quota of the caller's row or Domain is spent, or a capability's budget
    /// for the current window.
    Quota = 13, "quota spent";
    /// The program was built for another ABI.
    AbiVersion = 14, "built for another ABI";

    // ── handles and authority ─────────────────────────────────────────────
    /// The handle names nothing open in the caller's table.
    BadHandle = 15, "handle not open";
    /// The capability is of another kind than the call takes.
    CapKind = 16, "capability of the wrong kind";
    /// The capability lacks a right the call needs.
    CapPerms = 17, "capability lacks the right";
    /// The capability's generation is stale (revoked or freed, including calls on a removed device).
    CapStale = 18, "capability stale";
    /// A fast call completed without an answer because its endpoint was
    /// destroyed while the call was queued or in service.
    Revoked = 19, "the endpoint was destroyed during the call";
    /// A table has no free slot: the caller's handles, or the kernel's table of
    /// what the call makes (memory objects, ports, bindings).
    TableFull = 20, "table full";
    /// The caller's row or the tree it holds does not grant this.
    Denied = 21, "denied";
    /// Not the object's owner, or not otherwise authorized for this call:
    /// the TID-authority gates that are not a capability-table lookup
    /// (driver ownership), which `CapPerms` would
    /// misdescribe, and the holder of a call's reply warrant. Distinct from
    /// `Refused` on purpose: the caller learns it is the wrong task.
    NotOwner = 22, "not the owner";

    // ── names and storage ─────────────────────────────────────────────────
    /// No entry by that name.
    NotFound = 23, "not found";
    /// An entry by that name already exists.
    Exists = 24, "already exists";
    /// A component of the name is not a directory.
    NotDir = 25, "not a directory";
    /// The name is a directory where the call needs a file.
    IsDir = 26, "is a directory";
    /// The directory is not empty (`NODE_UNLINKAT` with `UNLINK_DIR`).
    NotEmpty = 27, "directory not empty";
    /// The name is too long for the filesystem.
    NameTooLong = 28, "name too long";
    /// The volume has no space left.
    NoSpace = 29, "no space left";
    /// The volume is read-only.
    ReadOnly = 30, "read-only volume";
    /// An I/O transfer failed.
    Io = 31, "I/O failed";
    /// No such device, also the status in a device removal notice.
    NoDevice = 32, "no such device";

    // ── streams and memory objects ────────────────────────────────────────
    /// A write to a pipe whose read ends are all closed. A native writer sees
    /// this; the Linux personality also raises `SIGPIPE`.
    BrokenPipe = 33, "no reader left";
    /// The connection of a stream socket has ended and nothing is left to read:
    /// `NODE_RECV` and `NODE_RECVFROM` answer it for a TCP socket where they
    /// answer a bare `-1` for a socket that is not connected or not bound, and
    /// `Fault` for a buffer the caller does not own.
    /// It is the end of the stream, not a failure: a reader that gets it reports
    /// a clean end of file. The stack does not record whether the peer closed
    /// or reset, so both read as this.
    Eof = 34, "end of stream";
    /// A memory object created volatile (`SHM_ATTR_VOLATILE`) lost its frames
    /// to memory pressure and has nothing left to map or copy: `SYS_MO_MAP`
    /// and a clone answer it. The contents are gone for good (nothing was
    /// written anywhere); the owner makes a new object. Linux has no
    /// equivalent (`MADV_FREE` pages read back as zeros).
    Purged = 35, "volatile memory object was purged";

    // ── tasks and IPC ─────────────────────────────────────────────────────
    /// No live task by that TID. Not `NotFound`: "no such task" and "no
    /// such resource" are different fixes for the caller.
    NoTask = 36, "no such task";
    /// No child to wait for: [`DOMAIN_WAIT`](crate::invoke::DOMAIN_WAIT) says
    /// "that Domain holds no child of yours, or you already reaped it"
    /// distinctly from "-1, not finished yet": the first never becomes true
    /// however long the caller polls. Not `NoTask`: a child of another parent
    /// is alive and still not yours.
    NotChild = 37, "not a child of this task";
    /// A fast call completed without an answer because the task serving its
    /// endpoint died while the call was queued or in service.
    PeerDied = 38, "the serving task died during the call";
    /// An endpoint has no sender capability left: the code of a
    /// `PORT_EVENT_NO_SENDERS` notice (Kconfig `IPC_PORT_NOTICES`). No call
    /// answers it.
    NoSenders = 39, "no sender left on the endpoint";
    /// The call is over: answered, abandoned, or its record reused. A reply,
    /// a reply-accept or a delegation of a warrant that no longer names a
    /// call answers it.
    Over = 40, "the call is over";
    /// A descriptor-form call (`SYS_IPC_CALL` with a `MsgDesc`) refused because
    /// its server took it with a register-form accept (`SYS_IPC_ACCEPT` with
    /// `a0 == 0`, or the accept half of `SYS_IPC_REPLY_ACCEPT`), which names
    /// only four words and one capability, and the call carried more (or a
    /// deadline, or a label of its own), or because it moves more capabilities
    /// than the server's accept declared. The server never saw the call, and
    /// every capability it carried went back to the caller.
    MsgForm = 41, "the server's accept does not take this message";
    /// A real-time task called a proxy endpoint (the local face of a service
    /// on another node): the call is refused before it is queued. A call over
    /// a link takes as long as the link does, which a reservation cannot
    /// promise. Its socket ops are refused with it too: the network is fair class.
    RtProxy = 42, "a real-time task may not call a remote endpoint";
    /// A v2 call's server could not admit the call's remaining deadline
    /// against its scheduling context (its reservation's relative deadline is
    /// longer than the time left, or its per-call budget does not fit the
    /// time or the budget the caller lends): the call was refused before it
    /// was queued, nothing moved, and the kernel wrote the counter-offer (the
    /// refusal's receipt and the nearest admissible deadline or budget) into
    /// the caller's descriptor.
    Admission = 43, "the server cannot meet the call's deadline";

    // ── policy and integrity ──────────────────────────────────────────────
    /// The signed topology does not allow the action.
    Topology = 44, "not allowed by the topology";
    /// A safety policy refuses it (geofence, speed limit, emergency stop).
    Safety = 45, "refused by a safety policy";
    /// An encrypted link's authentication failed (MAC mismatch).
    Auth = 46, "authentication failed";
    /// An encrypted link's counter went back: a replay.
    Replay = 47, "replay detected";
    /// An update's signature does not verify.
    Signature = 48, "signature does not verify";
    /// The anti-rollback counter would go back.
    Rollback = 49, "would roll back";

    /// A message is longer than the call, the port or the endpoint takes. It
    /// names the native condition, not an errno: the personality maps it.
    MessageTooLong = 50, "message too long";
    /// The storage medium could not complete the request.
    Medium = 51, "medium error";
    /// A data integrity check failed.
    DataCheck = 52, "data check failed";
    /// The requested ISA feature is unavailable.
    IsaFeature = 53, "ISA feature unavailable";
    /// Containment is armed and the use writes or acts: the capability is good
    /// and held back until the containment ends, which no retry hastens.
    Contained = 54, "held back while the system is contained";
    /// The two names of a rename or a link are on different volumes: the
    /// caller copies instead. No kernel answers it yet, nor `FileTooLarge`, `LinkLoop` or `Unreachable`.
    CrossDevice = 55, "names on different volumes";
    /// The file would pass the largest size its volume or its limit takes.
    FileTooLarge = 56, "file too large";
    /// The path goes through more symbolic links than a lookup follows.
    LinkLoop = 57, "too many symbolic links";
    /// The peer reset the connection: a stream send answers it once the stack took the reset. A peer that refuses one is
    /// `Refused`.
    PeerReset = 58, "connection reset by the peer";
    /// There is no route to the destination.
    Unreachable = 59, "no route to the destination";
    /// The capability is already as many links from its root as a chain may
    /// have (Kconfig `WARRANT_DEPTH_MAX`): nothing more is made through it or
    /// lent on from it. No table is full: a handle nearer the root still serves.
    /// From a [`WAIT_SUBTREE`](crate::invoke::WAIT_SUBTREE) wait: more generations of
    /// processes than the kernel remembers, so it cannot tell whether all ended.
    TooDeep = 60, "too many links from the root capability";
    /// The owner of a native PI word ended holding it, and the next owner let
    /// it go without saying that what the lock guards is whole again. The word
    /// answers this to every lock for good: the program starts over with a new
    /// one. `CapStale` is a word that names a thread the process never had.
    NotRecoverable = 61, "the lock's state was left broken";
    /// The peer of a stream stopped answering and the stack gave the connection up: its retransmissions, keep-alive or
    /// window probes went unanswered. A stream send answers it; nothing more goes on that connection. Not `TimedOut`:
    /// no wait of the caller ran out.
    PeerLost = 62, "the peer stopped answering the connection";
}

impl Status {
    /// The last code: the statuses this ABI names are `1..=LAST`.
    pub const LAST: u16 = Status::ALL.len() as u16;
    /// The last number a status may ever take: `LAST + 1..=RESERVED_MAX` is
    /// reserved for statuses not named yet.
    pub const RESERVED_MAX: u16 = 4095;

    /// The code, the positive number a failing call negates.
    #[inline]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The position of this status in [`Status::ALL`]: a dense index for
    /// the tables that translate statuses.
    #[inline]
    pub const fn index(self) -> usize {
        self as usize - 1
    }

    /// The status a code names, if any.
    #[inline]
    pub const fn from_code(code: u64) -> Option<Self> {
        if code == 0 || code > Status::LAST as u64 {
            return None;
        }
        Some(Status::ALL[code as usize - 1])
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

// `ALL` is in code order from 1 with no gap, which `from_code` and `index`
// rely on, and inside the reserved range.
const _: () = {
    assert!(Status::MessageTooLong as u32 == 50);
    let mut i = 0;
    while i < Status::ALL.len() {
        assert!(Status::ALL[i] as usize == i + 1);
        i += 1;
    }
    assert!(Status::LAST <= Status::RESERVED_MAX);
};

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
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
    fn the_codes_are_dense_from_refused() {
        for n in 1..=Status::LAST as u64 {
            assert!(Status::from_code(n).is_some(), "{n}");
        }
        assert_eq!(Status::from_code(Status::LAST as u64 + 1), None);
        assert_eq!(Status::from_code(0), None);
        assert_eq!(Status::from_code(u64::MAX), None);
    }

    #[test]
    fn non_negative_is_not_error() {
        assert_eq!(Status::from_syscall_ret(0), None);
        assert_eq!(Status::from_syscall_ret(42), None);
    }
}
