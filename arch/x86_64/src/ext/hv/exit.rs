// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SVM `#VMEXIT`: exit code plus `EXITINFO1` and `EXITINFO2`.

use super::svm::code;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NestedFault {
    pub gpa: u64,
    pub write: bool,
    pub exec: bool,
    /// Present: a permission fault. Clear: the page was absent.
    pub present: bool,
    /// The final GPA, not a guest page-table page on the way.
    pub final_translation: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IoAccess {
    pub port: u16,
    /// `out`/`outs`: the guest writes the device.
    pub write: bool,
    /// Bytes: 1, 2 or 4.
    pub size: u8,
    pub string: bool,
    pub rep: bool,
    /// `EXITINFO2`: RIP after the instruction.
    pub next_rip: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    NestedFault(NestedFault),
    Io(IoAccess),
    Cpuid,
    Msr { write: bool },
    Halt,
    /// `XCR0` is the guest's, not the host's.
    Xsetbv,
    /// The guest can take the virtual interrupt that asked for this (`INT_CTL.V_IRQ`).
    IntWindow,
    /// A physical interrupt arrived. The host takes it once interrupts are back on.
    Interrupt,
    Nmi,
    Hypercall,
    /// Triple fault.
    Shutdown,
    /// `VMEXIT_INVALID`: the control block failed the hardware's checks.
    InvalidState,
    Other(u64),
}

pub fn svm(exit_code: u64, info1: u64, info2: u64) -> Exit {
    match exit_code {
        code::NPF => Exit::NestedFault(NestedFault {
            gpa: info2,
            present: info1 & 1 != 0,
            write: info1 & (1 << 1) != 0,
            exec: info1 & (1 << 4) != 0,
            final_translation: info1 & (1 << 32) != 0,
        }),
        code::IOIO => Exit::Io(IoAccess {
            port: (info1 >> 16) as u16,
            write: info1 & 1 == 0,
            size: if info1 & (1 << 4) != 0 {
                1
            } else if info1 & (1 << 5) != 0 {
                2
            } else {
                4
            },
            string: info1 & (1 << 2) != 0,
            rep: info1 & (1 << 3) != 0,
            next_rip: info2,
        }),
        code::CPUID => Exit::Cpuid,
        code::MSR => Exit::Msr { write: info1 & 1 != 0 },
        code::HLT => Exit::Halt,
        code::XSETBV => Exit::Xsetbv,
        code::VINTR => Exit::IntWindow,
        code::INTR => Exit::Interrupt,
        code::NMI => Exit::Nmi,
        code::VMMCALL => Exit::Hypercall,
        code::SHUTDOWN => Exit::Shutdown,
        code::INVALID => Exit::InvalidState,
        other => Exit::Other(other),
    }
}
