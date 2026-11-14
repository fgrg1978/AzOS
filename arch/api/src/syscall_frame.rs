// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a system call reads from and writes to the frame its trap saved: the
//! narrow view a personality is given, so it never sees an ISA's frame type or
//! the kernel's trap classes.

/// A saved user frame, as far as a system call is concerned.
pub trait SyscallFrame {
    /// The call number the task passed (`a7` / `x8` / `rax`).
    fn syscall_number(&self) -> u64;

    /// Argument `n` (0..=5).
    fn syscall_arg(&self, n: usize) -> u64;

    /// Set the result register.
    fn set_syscall_return(&mut self, v: i64);

    /// Step over the trap instruction when the ISA leaves the PC at it
    /// (riscv64's `ecall`); nothing where the hardware already did.
    fn skip_syscall(&mut self);

    /// The program counter of the trapped instruction.
    fn pc(&self) -> u64;

    /// Resume at `pc` after the trap.
    fn set_pc(&mut self, pc: u64);
}
