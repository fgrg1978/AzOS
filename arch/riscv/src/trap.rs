// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// `trap_entry.S` saves a `TrapFrame`, calls `trap_handler`, then `sret`s.

pub type RegVal = u64;

pub const TRAP_INSTR_MISALIGNED: usize = 0;
pub const TRAP_INSTR_ACCESS_FAULT: usize = 1;
pub const TRAP_ILLEGAL_INSTR: usize = 2;
pub const TRAP_BREAKPOINT: usize = 3;
pub const TRAP_LOAD_MISALIGNED: usize = 4;
pub const TRAP_LOAD_ACCESS_FAULT: usize = 5;
pub const TRAP_STORE_MISALIGNED: usize = 6;
pub const TRAP_STORE_ACCESS_FAULT: usize = 7;
pub const TRAP_ECALL_FROM_U: usize = 8;
pub const TRAP_ECALL_FROM_S: usize = 9;
pub const TRAP_ECALL_FROM_M: usize = 11;
pub const TRAP_INSTR_PAGE_FAULT: usize = 12;
pub const TRAP_LOAD_PAGE_FAULT: usize = 13;
pub const TRAP_STORE_PAGE_FAULT: usize = 15;
pub const TRAP_SOFTWARE_CHECK: usize = 18;
pub const TRAP_HARDWARE_ERROR: usize = 19;
/// `stval` of a software-check exception: what failed.
pub const SWCHECK_LANDING_PAD: u64 = 2;
pub const SWCHECK_SHADOW_STACK: u64 = 3;

pub const INTERRUPT_BIT: usize = 1 << 63;

pub const INT_SOFTWARE_S: usize = 1;
pub const INT_TIMER_S: usize = 5;
pub const INT_EXTERNAL_S: usize = 9;
/// H: a guest interrupt file has an identity pending (`hgeip & hgeie`).
pub const INT_GUEST_EXTERNAL_S: usize = 12;
/// Sscofpmf: a counter's overflow (LCOFI), the profiler's sampling counter.
pub const INT_LCOF_S: usize = 13;

/// Layout `trap_entry*.S` shares. 32 regs + 4 CSRs.
#[repr(C)]
pub struct TrapFrame {
    pub regs: [RegVal; 32], // x0 is never saved; the slot holds the frame tag
    pub sepc: RegVal,
    pub sstatus: RegVal,
    pub scause: RegVal,
    pub stval: RegVal,
}

/// Native image entry uses x2 (sp), x11 (a1) and x12 (a2).
#[inline]
pub(crate) fn set_spawn_regs(regs: &mut [RegVal; 32], user_sp: u64, startup: u64, seed_word: u64) {
    regs[2] = user_sp;
    regs[11] = startup;
    regs[12] = seed_word;
}

impl azos_arch_api::SyscallFrame for TrapFrame {
    #[inline]
    fn pc(&self) -> u64 {
        self.sepc as u64
    }

    #[inline]
    fn set_pc(&mut self, pc: u64) {
        self.sepc = pc as _;
    }

    /// `a7`.
    #[inline]
    fn syscall_number(&self) -> u64 {
        self.regs[17] as u64
    }

    /// `a0..a5`.
    #[inline]
    fn syscall_arg(&self, n: usize) -> u64 {
        self.regs[10 + n] as u64
    }

    /// `a0`.
    #[inline]
    fn set_syscall_return(&mut self, v: i64) {
        self.regs[10] = v as _;
    }

    /// `sepc` stays on the `ecall`. Nothing is mapped in the top 4 bytes, so wrap cannot hide one.
    #[inline]
    fn skip_syscall(&mut self) {
        self.sepc = self.sepc.wrapping_add(4);
    }
}

impl azos_arch_api::Frame for TrapFrame {
    const ISA: &'static str = "riscv64";

    #[inline]
    fn class(&self) -> azos_arch_api::TrapClass {
        use azos_arch_api::TrapClass;
        let cause = self.scause as usize;
        if cause & INTERRUPT_BIT != 0 {
            TrapClass::Interrupt
        } else {
            match cause {
                TRAP_ECALL_FROM_U | TRAP_ECALL_FROM_S => TrapClass::Syscall,
                TRAP_INSTR_PAGE_FAULT | TRAP_LOAD_PAGE_FAULT | TRAP_STORE_PAGE_FAULT => TrapClass::PageFault,
                _ => TrapClass::OtherException,
            }
        }
    }

    #[inline]
    fn came_from_user(&self) -> bool {
        // SPP bit: 0 = came from U-mode, 1 = came from S-mode.
        (self.sstatus as usize) & super::cpu::SSTATUS_SPP == 0
    }

    #[inline]
    fn fault_cause(&self) -> u32 {
        self.scause as u32
    }

    #[inline]
    fn fault_addr(&self) -> u64 {
        self.stval as u64
    }

    #[inline]
    fn fault_is_write(&self) -> bool {
        self.scause as usize == TRAP_STORE_PAGE_FAULT
    }

    #[inline]
    fn fault_is_fetch(&self) -> bool {
        self.scause as usize == TRAP_INSTR_PAGE_FAULT
    }

    /// Cause 19: the hart was about to use corrupted data. `stval` is the address when the hart gives one.
    fn hw_error(&self) -> Option<azos_arch_api::ras::HwError> {
        use azos_arch_api::ras::{BadAddr, Context, HwError, Severity};
        (self.scause == 19).then(|| HwError {
            severity: Severity::Recoverable,
            context: if self.came_from_user() { Context::User } else { Context::Kernel },
            addr: match self.stval as u64 {
                0 => BadAddr::Unknown,
                va if self.came_from_user() => BadAddr::User(va),
                va => BadAddr::Kernel(va),
            },
            syndrome: self.scause as u64,
        })
    }

    fn user_kill_status(&self) -> Option<azos_arch_api::FaultKind> {
        Some(fault_kind_of(self.scause as usize, self.stval))
    }
}

/// The kind of an exception from U-mode that no page-table update resolves.
/// `stval` only tells the software checks apart and goes no further.
pub const fn fault_kind_of(scause: usize, stval: u64) -> azos_arch_api::FaultKind {
    use azos_arch_api::FaultKind;
    match scause {
        TRAP_INSTR_MISALIGNED | TRAP_LOAD_MISALIGNED | TRAP_STORE_MISALIGNED => FaultKind::Alignment,
        TRAP_INSTR_ACCESS_FAULT | TRAP_LOAD_ACCESS_FAULT | TRAP_STORE_ACCESS_FAULT => FaultKind::Access,
        TRAP_BREAKPOINT => FaultKind::Debug,
        TRAP_SOFTWARE_CHECK => match stval {
            SWCHECK_LANDING_PAD => FaultKind::LandingPad,
            SWCHECK_SHADOW_STACK => FaultKind::ShadowStack,
            _ => FaultKind::Instruction,
        },
        TRAP_HARDWARE_ERROR => FaultKind::HardwareError,
        _ => FaultKind::Instruction,
    }
}

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 288);

// `trap_entry.S` derives TF_SP as offset of `regs` plus 16, so `regs` must lead.
const _: () = assert!(core::mem::offset_of!(TrapFrame, regs) == 0);

/// Tag in `regs[0]`. `trap_entry.S` takes the lean path only when `scause` equals this.
pub const FRAME_TAG_NATIVE: u64 = TRAP_ECALL_FROM_U as u64;
/// Linux-personality tag: no cause equals it, so every trap does a full save.
pub const FRAME_TAG_FULL: u64 = 0;
/// `regs[]` indices the native path leaves zero: t0–t2, a7, t3–t6.
pub const SYSCALL_CLOBBERED: [usize; 8] = [5, 6, 7, 17, 28, 29, 30, 31];

pub fn cause_str(cause: usize) -> &'static str {
    if cause & INTERRUPT_BIT != 0 {
        match cause & !INTERRUPT_BIT {
            1 => "Supervisor software interrupt",
            5 => "Supervisor timer interrupt",
            9 => "Supervisor external interrupt",
            _ => "Unknown interrupt",
        }
    } else {
        match cause {
            TRAP_INSTR_MISALIGNED => "Instruction address misaligned",
            TRAP_INSTR_ACCESS_FAULT => "Instruction access fault",
            TRAP_ILLEGAL_INSTR => "Illegal instruction",
            TRAP_BREAKPOINT => "Breakpoint",
            TRAP_LOAD_MISALIGNED => "Load address misaligned",
            TRAP_LOAD_ACCESS_FAULT => "Load access fault",
            TRAP_STORE_MISALIGNED => "Store/AMO address misaligned",
            TRAP_STORE_ACCESS_FAULT => "Store/AMO access fault",
            TRAP_ECALL_FROM_U => "Environment call from U-mode",
            TRAP_ECALL_FROM_S => "Environment call from S-mode",
            TRAP_ECALL_FROM_M => "Environment call from M-mode",
            TRAP_INSTR_PAGE_FAULT => "Instruction page fault",
            TRAP_LOAD_PAGE_FAULT => "Load page fault",
            TRAP_STORE_PAGE_FAULT => "Store/AMO page fault",
            TRAP_SOFTWARE_CHECK => "Software check",
            TRAP_HARDWARE_ERROR => "Hardware error",
            _ => "Unknown exception",
        }
    }
}
