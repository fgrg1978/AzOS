// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-ABI family's work at the return to user mode
//! (`azos_abi::foreign`, Kconfig PERSONALITY_FOREIGN), written once for every
//! ISA.
//!
//! A syscall's dispatch may leave one request for the thread: a trap taken in
//! foreign mode is *reflected* (its registers go on the user stack and the
//! thread enters the runtime's entry with the frame's address in its first
//! argument register and its stack pointer), and a `SYS_FOREIGN_RESUME`
//! *resumes* the thread into the frame it names. Either is finished here,
//! after the syscall's result is in the frame. The kernel's state of the
//! family is behind [`ForeignServices`]; an ISA only says where its
//! registers go in a [`ForeignFrame`] ([`ForeignRegs`]).

use azos_abi::foreign::{ForeignFrame, REG_FIRST_ARG, REG_NUMBER};

/// What a syscall's dispatch left for the thread's return to user mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    /// A trap taken in foreign mode: its call number and the value the first
    /// argument register held at the trap (the result has replaced it since).
    Reflect { num: u64, arg0: u64 },
    /// A `SYS_FOREIGN_RESUME`: the user address of the frame to restore.
    Resume { frame: u64 },
}

/// An ISA's trap frame as a [`ForeignFrame`]: which register goes where. The
/// layout is `ForeignFrame`'s documented one; what a frame may change of the
/// privileged state (`FLAGS_USER_MASK`) is the ISA's to keep.
pub trait ForeignRegs {
    /// Every register the trap saved, the program counter (already past the
    /// trap instruction) and the user flags, into `f`.
    fn save(&self, f: &mut ForeignFrame);
    /// Restore the registers, program counter and user flags of `f`, for a
    /// return to user mode at `f.pc`.
    fn load(&mut self, f: &ForeignFrame);
    /// Return into the runtime: at `entry`, with `base` (the reflected
    /// frame's address) as the stack pointer and the first argument.
    fn enter_runtime(&mut self, entry: u64, base: u64);
}

/// What the return work asks of the kernel: the family's per-thread state.
pub trait ForeignServices {
    /// Take the current thread's pending request, if any.
    fn take_pending() -> Option<Pending>;
    /// Push `f` on the thread's stack and put it in runtime mode: the entry
    /// and the frame's address, `None` when the stack cannot take it.
    fn reflect(f: &ForeignFrame) -> Option<(u64, u64)>;
    /// The frame at user address `at`, validated and with its flags reduced,
    /// the thread put in foreign mode; `None` when it cannot be read or names
    /// a program counter outside user space.
    fn resume(at: u64) -> Option<ForeignFrame>;
    /// End the thread as a fault would: a request that cannot be finished.
    fn kill_fault() -> !;
}

/// Finish the current thread's pending reflect or resume on `frame`.
/// `false`: nothing was pending.
#[inline(never)]
pub fn foreign_return<S: ForeignServices, R: ForeignRegs>(frame: &mut R) -> bool {
    match S::take_pending() {
        None => false,
        Some(Pending::Reflect { num, arg0 }) => {
            let mut f = ForeignFrame::ZERO;
            frame.save(&mut f);
            f.gpr[REG_FIRST_ARG] = arg0;
            f.gpr[REG_NUMBER] = num;
            match S::reflect(&f) {
                Some((entry, base)) => frame.enter_runtime(entry, base),
                None => S::kill_fault(),
            }
            true
        }
        Some(Pending::Resume { frame: at }) => {
            match S::resume(at) {
                Some(f) if !cfg!(feature = "foreign-resume-skips-load-canary") => frame.load(&f),
                Some(_) => {}
                None => S::kill_fault(),
            }
            true
        }
    }
}
