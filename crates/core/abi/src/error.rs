// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A failing call returns `-(status as i64)`. Codes are `1..=LAST`, never reused. They overlap Linux errnos and mean other things, so a Linux program only sees them translated.

use core::fmt;

/// Added only, at `LAST + 1`, with the minor raised. A renumbering is not this version.
pub const STATUS_VERSION: crate::version::Version = crate::version::Version::new(1, 0);

macro_rules! statuses {
    ($( $(#[$doc:meta])* $name:ident = $code:literal, $text:literal; )*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(i64)]
        #[non_exhaustive]
        pub enum Status {
            $( $(#[$doc])* $name = $code, )*
        }

        impl Status {
            pub const ALL: [Status; [$(stringify!($name)),*].len()] = [$(Status::$name),*];

            pub const fn text(self) -> &'static str {
                match self {
                    $( Status::$name => $text, )*
                }
            }
        }
    };
}

statuses! {
    Refused = 1, "refused";

    Invalid = 2, "invalid request";
    Fault = 3, "address not mapped for the call";
    Unsupported = 4, "not built into this kernel";
    NoMemory = 5, "out of memory";
    /// Also the answer of a write-class op while containment is armed.
    Again = 6, "try again";
    Busy = 7, "busy";
    /// `LOG_CONSOLE_WAIT`, or a pipe read or write, ended by `SYS_STOP`. `LOG_CONSOLE_WAIT` also when a child's exit is pending.
    Interrupted = 8, "interrupted";
    /// Futex wait, and a `PORT_EVENT_CALL_NOTICE` whose lent budget ran out.
    TimedOut = 9, "timed out";
    /// An io_ring entry linked (`SQE_F_LINK`) to one that failed, and a `PORT_EVENT_CALL_NOTICE` whose caller withdrew.
    Canceled = 10, "canceled";
    /// The deadline had already passed. Nothing was queued. Not [`TimedOut`].
    Deadline = 11, "deadline already passed";
    /// A wait cycle, or more owners than `PI_MAX_DEPTH`. Nothing waits.
    Deadlock = 12, "the wait would deadlock";
    Quota = 13, "quota spent";
    AbiVersion = 14, "built for another ABI";

    BadHandle = 15, "handle not open";
    CapKind = 16, "capability of the wrong kind";
    CapPerms = 17, "capability lacks the right";
    CapStale = 18, "capability stale";
    Revoked = 19, "the endpoint was destroyed during the call";
    TableFull = 20, "handle table full";
    Denied = 21, "denied";
    /// TID-authority gates that are not a capability-table lookup, and the holder of a reply warrant.
    NotOwner = 22, "not the owner";

    NotFound = 23, "not found";
    Exists = 24, "already exists";
    NotDir = 25, "not a directory";
    IsDir = 26, "is a directory";
    /// `NODE_UNLINKAT` with `UNLINK_DIR`.
    NotEmpty = 27, "directory not empty";
    NameTooLong = 28, "name too long";
    NoSpace = 29, "no space left";
    ReadOnly = 30, "read-only volume";
    Io = 31, "I/O failed";
    NoDevice = 32, "no such device";

    /// The Linux personality also raises `SIGPIPE`.
    BrokenPipe = 33, "no reader left";
    /// End of the stream, not a failure. Close and reset both read as this.
    Eof = 34, "end of stream";
    /// Frames are gone. `SYS_MO_MAP` and a clone answer it. Linux has no equivalent.
    Purged = 35, "volatile memory object was purged";

    /// Not [`NotFound`]: no such task, not no such resource.
    NoTask = 36, "no such task";
    /// Not [`NoTask`]: a child of another parent is alive and still not yours.
    NotChild = 37, "not a child of this task";
    PeerDied = 38, "the serving task died during the call";
    /// Code of a `PORT_EVENT_NO_SENDERS` notice. No call answers it.
    NoSenders = 39, "no sender left on the endpoint";
    /// A reply, reply-accept, or warrant delegation that no longer names a call.
    Over = 40, "the call is over";
    /// The server accepted in register form. It never saw the call, and every capability went back.
    MsgForm = 41, "descriptor-form call refused by a register-form accept";
    /// Refused before it is queued. A link's delay is not a reservation.
    RtProxy = 42, "a real-time task may not call a remote endpoint";
    /// Refused before it was queued. The counter-offer was written into the caller's descriptor.
    Admission = 43, "the server cannot meet the call's deadline";

    Topology = 44, "not allowed by the topology";
    Safety = 45, "refused by a safety policy";
    Auth = 46, "authentication failed";
    Replay = 47, "replay detected";
    Signature = 48, "signature does not verify";
    Rollback = 49, "would roll back";
}

impl Status {
    pub const LAST: u16 = Status::ALL.len() as u16;
    /// `LAST + 1..=RESERVED_MAX` is reserved for statuses not named yet.
    pub const RESERVED_MAX: u16 = 4095;

    #[inline]
    pub const fn code(self) -> u16 {
        self as u16
    }

    #[inline]
    pub const fn index(self) -> usize {
        self as usize - 1
    }

    #[inline]
    pub const fn from_code(code: u64) -> Option<Self> {
        if code == 0 || code > Status::LAST as u64 {
            return None;
        }
        Some(Status::ALL[code as usize - 1])
    }

    #[inline]
    pub const fn to_syscall_ret(self) -> i64 {
        -(self as i64)
    }

    #[inline]
    pub const fn from_syscall_ret(ret: i64) -> Option<Self> {
        if ret >= 0 {
            return None;
        }
        Status::from_code(ret.unsigned_abs())
    }
}

// `from_code` and `index` index `ALL` as code 1 with no gap.
const _: () = {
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
