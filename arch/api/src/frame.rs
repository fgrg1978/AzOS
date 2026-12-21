// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decode of one ISA's trap frame, which the generic trap policy reads.

use crate::SyscallFrame;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapClass {
    Interrupt,
    Syscall,
    PageFault,
    OtherException,
}

pub trait Frame: SyscallFrame {
    const ISA: &'static str;

    fn class(&self) -> TrapClass;

    fn came_from_user(&self) -> bool;

    fn fault_cause(&self) -> u32;

    fn fault_addr(&self) -> u64;

    fn fault_is_write(&self) -> bool;

    fn fault_is_fetch(&self) -> bool;

    /// `None` is fatal even from user mode (#DF, #MC, SError, FIQ).
    fn user_kill_status(&self) -> Option<i32>;
}
