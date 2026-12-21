// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Finish a foreign-ABI reflect or resume on return to user mode, once for
//! every ISA, after the syscall result is in the frame. A foreign-mode trap is
//! reflected onto the user stack and into the runtime; `SYS_FOREIGN_RESUME`
//! restores the named frame. [`ForeignServices`] is the kernel's per-thread
//! state; [`ForeignRegs`] places an ISA's registers in a [`ForeignFrame`].

use azos_abi::foreign::{ForeignFrame, REG_FIRST_ARG, REG_NUMBER};

/// What a syscall's dispatch left for the thread's return to user mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    /// Call number and first argument saved before dispatch writes the result.
    /// The result register aliases one of these, depending on the ISA.
    Reflect { num: u64, arg0: u64 },
    /// A `SYS_FOREIGN_RESUME`: the user address of the frame to restore.
    Resume { frame: u64 },
}

/// Which register of an ISA's trap frame goes where in a [`ForeignFrame`].
/// On resume, only flags in [`azos_abi::foreign::FLAGS_USER_MASK`] come from
/// the user frame. Each ISA preserves its privileged return state.
pub trait ForeignRegs {
    /// Copy the saved registers, the program counter (already past the trap) and the user flags into `f`.
    fn save(&self, f: &mut ForeignFrame);
    /// Restore `f`'s registers, program counter and user flags, returning to user mode at `f.pc`.
    fn load(&mut self, f: &ForeignFrame);
    /// Enter the runtime at `entry`, with `base` (the reflected frame's address)
    /// as both the stack pointer and the first argument.
    fn enter_runtime(&mut self, entry: u64, base: u64);
}

/// What the return work asks of the kernel: the family's per-thread state.
pub trait ForeignServices {
    /// Take the current thread's pending request, if any.
    fn take_pending() -> Option<Pending>;
    /// Push `f` and enter runtime mode. Returns the entry and frame address, or `None` if the stack cannot take it.
    fn reflect(f: &ForeignFrame) -> Option<(u64, u64)>;
    /// The frame at `at`, validated and with its flags reduced, and the thread put in foreign mode.
    /// `None` when it cannot be read or its program counter is outside user space.
    fn resume(at: u64) -> Option<ForeignFrame>;
    /// End the thread as a fault would: a request that cannot be finished.
    fn kill_fault() -> !;
}

/// Finish the thread's pending reflect or resume on `frame`. `false` if nothing was pending.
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
