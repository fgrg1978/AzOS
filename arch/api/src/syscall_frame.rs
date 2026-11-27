// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub trait SyscallFrame {
    fn syscall_number(&self) -> u64;

    fn syscall_arg(&self, n: usize) -> u64;

    fn set_syscall_return(&mut self, v: i64);

    fn skip_syscall(&mut self);

    fn pc(&self) -> u64;

    fn set_pc(&mut self, pc: u64);
}
