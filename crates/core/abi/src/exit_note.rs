// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How a task ended, as one 32-bit word: the same in `DOMAIN_WAIT`'s status,
//! in a Domain's death notice (`source_id`) and in the exit record.
//!
//! ```text
//! bits 28..32  kind    0 Exited · 1 Stopped · 2 Faulted · 3 Breach · 4 Limit
//! bit  27      forced  (Stopped)
//! bits 16..27  detail  Stopped: the reason's tag; Faulted: FaultKind;
//!                      Breach: BreachKind; Limit: LimitKind
//! bits  0..16  code    Exited: the exit code; Stopped: the reason;
//!                      Breach: the refused number; Faulted: zero
//! ```
//!
//! `Exited(0)` is the word 0, so every reader that takes 0 for success stays
//! right. A word this ABI does not name (a kind, a detail or a stop reason a
//! later kernel adds) decodes as [`ExitNote::Other`], the word kept whole: a
//! reaped child's note is never lost to the decoder, and the enums are
//! `#[non_exhaustive]` so a variant can be added without a source break. A native exit code is 16 bits (`SYS_EXIT` masks it). The Linux
//! personality's `128 + n` and wait statuses are built from a note in
//! `azos_linux_abi::exit_status`, and nowhere else.

use crate::ushell::StopReason;

/// What a user fault was.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum FaultKind {
    /// An access the task is not permitted to make.
    Access = 1,
    /// An undefined or privileged instruction.
    Instruction = 2,
    /// An unhandled debug exception (breakpoint or single-step).
    Debug = 3,
    /// A misaligned program counter, stack pointer or access.
    Alignment = 4,
    /// The kernel failed while serving the task and contained it there.
    Kernel = 5,
    /// An integer division or a floating-point operation the hardware traps.
    Arithmetic = FAULT_KIND_ARITHMETIC,
    /// An indirect branch landed on no landing pad.
    LandingPad = FAULT_KIND_LANDING_PAD,
    /// A return address and the shadow stack disagree.
    ShadowStack = FAULT_KIND_SHADOW_STACK,
    /// A signed pointer did not authenticate, on a CPU that traps it at once.
    PointerAuth = FAULT_KIND_POINTER_AUTH,
    /// An access whose pointer tag is not the memory's.
    TagCheck = FAULT_KIND_TAG_CHECK,
    /// The hardware reported an error in what the task was using: not the task's doing.
    HardwareError = FAULT_KIND_HARDWARE_ERROR,
}

/// Class of the raw fault detail, including kinds this ABI does not name yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FaultClass {
    /// 1..=63: the task's own instruction stream or access.
    Program,
    /// 64..=127: a control-flow or data-integrity check the hardware enforces.
    Integrity,
    /// 128..=191: a hardware error not caused by the task.
    Hardware,
    /// 0 and 192..=255: never emitted.
    Reserved,
}

/// Read the class from the detail byte of a Faulted word, even if it decodes
/// as [`ExitNote::Other`]. Zero and 192..=255 must not be emitted as faults.
pub const fn fault_class(detail: u8) -> FaultClass {
    match detail {
        1..=63 => FaultClass::Program,
        64..=127 => FaultClass::Integrity,
        128..=191 => FaultClass::Hardware,
        _ => FaultClass::Reserved,
    }
}

/// Arithmetic exception.
pub const FAULT_KIND_ARITHMETIC: u8 = 6;
/// Indirect branch to a non-landing-pad.
pub const FAULT_KIND_LANDING_PAD: u8 = 64;
/// Shadow-stack mismatch.
pub const FAULT_KIND_SHADOW_STACK: u8 = 65;
/// Pointer authentication failure.
pub const FAULT_KIND_POINTER_AUTH: u8 = 66;
/// Memory tag check failure.
pub const FAULT_KIND_TAG_CHECK: u8 = 67;
/// Uncorrectable hardware error.
pub const FAULT_KIND_HARDWARE_ERROR: u8 = 128;

/// What a breach broke: the image's profile did not list it.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BreachKind {
    /// A syscall number.
    Syscall = 1,
    /// An endpoint interface (its host key).
    Iface = 2,
    /// An invoke op.
    Op = 3,
}

/// Which limit ended the task.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum LimitKind {
    /// Its Domain's page limit: a page's first touch needed memory it refused.
    Pages = 1,
}

/// How a task ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ExitNote {
    /// It called `SYS_EXIT` with this code.
    Exited(u16),
    /// It was stopped (`SYS_STOP`, or the kernel on a supervisor's or its
    /// parent's behalf): `forced`, or it ended on being asked.
    Stopped {
        /// The stop forced it, rather than its own end on being asked.
        forced: bool,
        /// Why, as the stop recorded it.
        reason: StopReason,
    },
    /// A user fault ended it.
    Faulted(FaultKind),
    /// It asked for something its profile does not list: `what` is the number.
    Breach {
        /// What kind of number it was.
        kind: BreachKind,
        /// The number (its low 16 bits).
        what: u16,
    },
    /// A limit of its Domain ended it.
    Limit(LimitKind),
    /// A note this ABI does not name: the word, kept whole.
    Other(u32),
}

/// The `SYS_EXIT` code of a program that cannot read its startup block and so
/// does not run. Above the codes a program returns; its low byte is 122.
pub const EXIT_STARTUP_REFUSED: u16 = 0x017a;

const KIND_SHIFT: u32 = 28;
const FORCED: u32 = 1 << 27;
const DETAIL_SHIFT: u32 = 16;
const DETAIL_MASK: u32 = (1 << 11) - 1;

impl ExitNote {
    /// The note of `SYS_EXIT(code)`: the low 16 bits.
    #[inline(always)]
    pub const fn exited(code: u64) -> Self {
        Self::Exited(code as u16)
    }

    /// The word.
    pub const fn word(self) -> u32 {
        match self {
            Self::Exited(c) => c as u32,
            Self::Stopped { forced, reason } => {
                1 << KIND_SHIFT
                    | if forced { FORCED } else { 0 }
                    | (reason.tag() as u32) << DETAIL_SHIFT
                    | reason.code() as u32
            }
            Self::Faulted(k) if cfg!(feature = "faulted-reads-as-exited-canary") => k as u32,
            Self::Faulted(k) => 2 << KIND_SHIFT | (k as u32) << DETAIL_SHIFT,
            Self::Breach { kind, what } => 3 << KIND_SHIFT | (kind as u32) << DETAIL_SHIFT | what as u32,
            Self::Limit(k) => 4 << KIND_SHIFT | (k as u32) << DETAIL_SHIFT,
            Self::Other(w) => w,
        }
    }

    /// The word as the `i32` the exit paths and `DOMAIN_WAIT`'s status carry.
    #[inline(always)]
    pub const fn code(self) -> i32 {
        self.word() as i32
    }

    /// The note a word names: every word decodes, one this ABI does not name
    /// as [`Other`](Self::Other). Canary `exit-note-unknown-none-canary`: such
    /// a word reads as an exit with its low 16 bits, the note lost.
    pub const fn from_word(w: u32) -> Self {
        match Self::named(w) {
            Some(n) => n,
            None if cfg!(feature = "exit-note-unknown-none-canary") => Self::Exited(w as u16),
            None => Self::Other(w),
        }
    }

    /// The note of a word this ABI names, `None` for any other.
    const fn named(w: u32) -> Option<Self> {
        let detail = (w >> DETAIL_SHIFT) & DETAIL_MASK;
        let low = w & 0xffff;
        let forced = w & FORCED != 0;
        match w >> KIND_SHIFT {
            0 if w >> DETAIL_SHIFT == 0 => Some(Self::Exited(low as u16)),
            1 if detail <= 0xff => match StopReason::from_word((detail << DETAIL_SHIFT | low) as u64) {
                Some(reason) => Some(Self::Stopped { forced, reason }),
                None => None,
            },
            2 if !forced && low == 0 => match detail {
                1 => Some(Self::Faulted(FaultKind::Access)),
                2 => Some(Self::Faulted(FaultKind::Instruction)),
                3 => Some(Self::Faulted(FaultKind::Debug)),
                4 => Some(Self::Faulted(FaultKind::Alignment)),
                5 => Some(Self::Faulted(FaultKind::Kernel)),
                6 => Some(Self::Faulted(FaultKind::Arithmetic)),
                64 => Some(Self::Faulted(FaultKind::LandingPad)),
                65 => Some(Self::Faulted(FaultKind::ShadowStack)),
                66 => Some(Self::Faulted(FaultKind::PointerAuth)),
                67 => Some(Self::Faulted(FaultKind::TagCheck)),
                128 => Some(Self::Faulted(FaultKind::HardwareError)),
                _ => None,
            },
            3 if !forced => {
                let kind = match detail {
                    1 => BreachKind::Syscall,
                    2 => BreachKind::Iface,
                    3 => BreachKind::Op,
                    _ => return None,
                };
                Some(Self::Breach { kind, what: low as u16 })
            }
            4 if !forced && low == 0 && detail == LimitKind::Pages as u32 => Some(Self::Limit(LimitKind::Pages)),
            _ => None,
        }
    }

    /// [`from_word`](Self::from_word) of the `i32` an exit path carries.
    #[inline(always)]
    pub const fn from_code(c: i32) -> Self {
        Self::from_word(c as u32)
    }

    /// Did the task end by its own `SYS_EXIT(0)`?
    #[inline(always)]
    pub const fn is_success(self) -> bool {
        self.word() == 0
    }
}

/// The notes the kernel's fault and limit paths end a task with, as the `i32`
/// those paths carry.
pub mod code {
    use super::{ExitNote, FaultKind, LimitKind};
    /// [`FaultKind::Access`].
    pub const FAULT_ACCESS: i32 = ExitNote::Faulted(FaultKind::Access).code();
    /// [`FaultKind::Instruction`].
    pub const FAULT_INSTRUCTION: i32 = ExitNote::Faulted(FaultKind::Instruction).code();
    /// [`FaultKind::Debug`].
    pub const FAULT_DEBUG: i32 = ExitNote::Faulted(FaultKind::Debug).code();
    /// [`FaultKind::Alignment`].
    pub const FAULT_ALIGNMENT: i32 = ExitNote::Faulted(FaultKind::Alignment).code();
    /// [`FaultKind::Kernel`].
    pub const FAULT_KERNEL: i32 = ExitNote::Faulted(FaultKind::Kernel).code();
    /// [`LimitKind::Pages`].
    pub const LIMIT_PAGES: i32 = ExitNote::Limit(LimitKind::Pages).code();
}
