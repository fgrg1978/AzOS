// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Extra syscall return registers. The trap's `reg_snapshot` is a copy (`frame.regs[10]` is overwritten before a forked child reads it), so `a1`..`a6` travel in [`SyscallOut`] and the handler copies them into the real `TrapFrame`.

/// Extra returns in `a1`..`a6`, beside the `i64` in `a0`.
/// `written` gates the copy-back. `a1`..`a5` are `in` operands, and clobbering them on every syscall is undefined behaviour in ring 3. Only [`SyscallOut::set`] copies them, and only that arm's wrappers declare them `lateout`.
#[derive(Clone, Copy)]
pub struct SyscallOut {
    /// Values for `a1`..`a6`, in that order.
    pub regs: [u64; SYSCALL_OUT_REGS],
    /// Set when an arm filled `regs` and the trap handler must copy them into the frame.
    pub written: bool,
}

/// `a6` when no capability moved. A handle is generation-tagged and never zero, so `0` means none.
pub const NO_CAP_MOVED: u64 = 0;

/// Extra return registers: `a1`..`a6`. `a6` is the handle a moved capability took in the receiver's table; `0` means none. `a7` (`regs[17]`) is the syscall number and is never written back.
pub const SYSCALL_OUT_REGS: usize = 6;

impl SyscallOut {
    pub const fn new() -> Self {
        Self { regs: [0; SYSCALL_OUT_REGS], written: false }
    }

    #[inline]
    pub fn set(&mut self, values: [u64; SYSCALL_OUT_REGS]) {
        self.regs = values;
        self.written = true;
    }

    /// [`set`](Self::set) with [`NO_CAP_MOVED`] in `a6`, so a bare `0` is not read as another message word.
    #[inline]
    pub fn set_no_cap(&mut self, values: [u64; SYSCALL_OUT_REGS - 1]) {
        let mut regs = [NO_CAP_MOVED; SYSCALL_OUT_REGS];
        regs[..SYSCALL_OUT_REGS - 1].copy_from_slice(&values);
        self.regs = regs;
        self.written = true;
    }
}

impl SyscallOut {
    /// The answer of a register-form call: `words` in `a1`..`a4`, and the 0 its `a0` takes. The status has a register
    /// of its own, so no word a server sends reads as a refusal of the kernel's.
    #[inline(always)]
    pub fn answer(&mut self, words: [u64; 4]) -> i64 {
        self.set_no_cap([words[0], words[1], words[2], words[3], 0]);
        0
    }
}

impl Default for SyscallOut {
    fn default() -> Self { Self::new() }
}
