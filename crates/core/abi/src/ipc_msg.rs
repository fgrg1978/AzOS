// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One `repr(C)` layout for a v2 call and its reply. Counts above the Kconfig limits are refused. The badge is not written by the caller. The kernel fills it from the endpoint capability.

use crate::version::{check, Header};

pub const MSG_MAJOR: u16 = 1;
pub const MSG_MINOR: u16 = 1;
/// The kernel reads the whole struct, so a shorter minor 0 is refused.
pub const MSG_MIN_MINOR: u16 = 1;
pub const MSG_MIN_SIZE: usize = core::mem::size_of::<MsgDesc>();
pub const MSG_VERSION: Header = Header::new(MSG_MAJOR, MSG_MINOR, core::mem::size_of::<MsgDesc>());
pub const MSG_WORDS_MAX: usize = 8;
pub const MSG_CAPS_MAX: usize = 8;

pub const CAP_MODE_MOVE: u8 = 1;
pub const CAP_MODE_DUP: u8 = 2;

/// A refusal leaves MOVE entries in place. Without it they are revoked.
pub const MSG_KEEP: u32 = 1 << 0;
pub const MSG_BADGED: u32 = 1 << 31;
/// Kernel-set on accept: another call is already queued.
pub const MSG_MORE: u32 = 1 << 30;
/// Sooner of the op's `deadline_ns` (0 = none declared) and `left_ns` (`None` = the call has none). `Some(0)` is held to 1 ns. The effect gate reads 0 as undeclared.
pub const fn effect_deadline_ns(op_deadline_ns: u64, left_ns: Option<u64>) -> u64 {
    match left_ns {
        None => op_deadline_ns,
        Some(_) if cfg!(feature = "chain-deadline-canary") => op_deadline_ns,
        Some(l) => {
            let l = if l == 0 { 1 } else { l };
            if op_deadline_ns == 0 || l < op_deadline_ns { l } else { op_deadline_ns }
        }
    }
}

/// Kernel-set when the answer missed the deadline the kernel held the call to. A sender may set only [`MSG_KEEP`].
pub const MSG_LATE: u32 = 1 << 29;

pub const LABEL_SYSTEM: u32 = 1 << 0;
pub const LABEL_SERVICE: u32 = 1 << 1;
pub const LABEL_USER: u32 = 1 << 2;
pub const LABEL_AGENT: u32 = 1 << 3;
/// Crossed a node. Not a principal: [`principal_bit`] never answers it, and a child never inherits it alone.
pub const LABEL_REMOTE: u32 = 1 << 4;
/// Any other bit is `Invalid`, so a later kind is not read as nothing.
pub const LABEL_KNOWN: u32 = LABEL_SYSTEM | LABEL_SERVICE | LABEL_USER | LABEL_AGENT | LABEL_REMOTE;

pub const fn principal_bit(kind: u8) -> u32 {
    if kind < 4 { 1 << kind } else { 0 }
}

/// Most restrictive of Agent, User, Service. `None` for System or no principal.
pub const fn inherited_principal(bits: u32) -> Option<u8> {
    if bits & LABEL_AGENT != 0 {
        Some(3)
    } else if bits & LABEL_USER != 0 {
        Some(2)
    } else if bits & LABEL_SERVICE != 0 {
        Some(1)
    } else {
        None
    }
}

pub const fn send_label(label: u32, sender: u32) -> u32 {
    label | sender
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapDesc {
    pub handle: u32,
    /// [`CAP_MODE_MOVE`] needs `TRANSFER`. [`CAP_MODE_DUP`] needs `TRANSFER` and `DUP`.
    pub mode: u8,
    pub _pad: u8,
    pub rights: u16,
    /// Absolute ns on MONO. 0 means the sender's own. The kernel keeps the earlier of the two. A non-zero value already past is `Deadline` and nothing moves. Receivers read 0.
    pub expiry_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgDesc {
    pub version: Header,
    pub n_words: u8,
    pub n_caps: u8,
    pub reserved: u16,
    /// [`MSG_KEEP`] on send. [`MSG_BADGED`], [`MSG_MORE`] and [`MSG_LATE`] on receive.
    pub flags: u32,
    /// Kernel-set from the caller's endpoint capability.
    pub badge: u64,
    pub words: [u64; MSG_WORDS_MAX],
    pub caps: [CapDesc; MSG_CAPS_MAX],
    /// Absolute ns on `clock_id`. 0 = none. Already past is `Deadline` before the call is queued.
    pub deadline: u64,
    /// `ClockId` raw value. 0 = `MONO`. Any other clock is refused.
    pub clock_id: u32,
    /// Bits outside [`LABEL_KNOWN`] are reserved. The kernel ORs the sender's principal.
    pub label: u32,
    pub origin: u64,
    pub label_wide: u64,
}

const _: () = assert!(core::mem::size_of::<CapDesc>() == 16);
const _: () = assert!(core::mem::offset_of!(MsgDesc, n_words) == 8);
const _: () = assert!(core::mem::offset_of!(MsgDesc, badge) == 16);
const _: () = assert!(core::mem::offset_of!(MsgDesc, label) == 228);
const _: () = assert!(core::mem::offset_of!(MsgDesc, origin) == 232);
const _: () = assert!(core::mem::offset_of!(MsgDesc, label_wide) == 240);
const _: () = assert!(core::mem::size_of::<MsgDesc>() == 24 + 8 * MSG_WORDS_MAX + core::mem::size_of::<CapDesc>() * MSG_CAPS_MAX + 16 + 16);
const _: () = assert!(core::mem::align_of::<MsgDesc>() == 8);

impl MsgDesc {
    pub const fn well_formed(&self) -> bool {
        self.version_ok()
            && self.reserved == 0
            && (self.n_words as usize) <= MSG_WORDS_MAX
            && (self.n_caps as usize) <= MSG_CAPS_MAX
            && self.label & !(if cfg!(feature = "label-remote-unknown-canary") { LABEL_KNOWN & !LABEL_REMOTE } else { LABEL_KNOWN }) == 0
            && self.tail_zero()
    }

    /// `msg-tail-ignored-canary`: any value passes.
    #[inline(always)]
    pub const fn tail_zero(&self) -> bool {
        (self.origin | self.label_wide) == 0 || cfg!(feature = "msg-tail-ignored-canary")
    }

    /// Never past the size the caller declared.
    #[inline(always)]
    pub const fn write_back_len(declared: Header) -> usize {
        let own = core::mem::size_of::<MsgDesc>();
        if (declared.size as usize) < own && !cfg!(feature = "msg-write-back-whole-canary") {
            declared.size as usize
        } else {
            own
        }
    }

    /// A newer minor's tail past [`MSG_MIN_SIZE`] is not read.
    #[inline(always)]
    pub const fn version_ok(&self) -> bool {
        check(self.version, MSG_MAJOR, MSG_MIN_MINOR, MSG_MIN_SIZE).is_ok()
    }
}
