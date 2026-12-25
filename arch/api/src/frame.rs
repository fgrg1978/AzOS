// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decode of one ISA's trap frame, which the generic trap policy reads.

use crate::SyscallFrame;
pub use azos_abi::exit_note::FaultKind;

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

    /// The hardware error this exception reports, if it is one: asked before anything else about the exception.
    fn hw_error(&self) -> Option<crate::ras::HwError>;

    /// The kind the task's exit note carries. `None`: not the task's, fatal even from user mode (#DF, #MC, a machine's SError, FIQ).
    fn user_kill_status(&self) -> Option<FaultKind>;
}
