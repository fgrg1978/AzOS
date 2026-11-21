// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Trap frame, cause codes, and dispatch.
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

pub const INTERRUPT_BIT: usize = 1 << 63;

pub const INT_SOFTWARE_S: usize = 1;
pub const INT_TIMER_S: usize = 5;
pub const INT_EXTERNAL_S: usize = 9;
/// H: a guest interrupt file has an identity pending (`hgeip & hgeie`).
pub const INT_GUEST_EXTERNAL_S: usize = 12;
/// Sscofpmf: a counter's overflow (LCOFI), the profiler's sampling counter.
pub const INT_LCOF_S: usize = 13;

/// Must match `trap_entry*.S`. 32 regs + 4 CSRs = 288 bytes.
#[repr(C)]
pub struct TrapFrame {
    pub regs: [RegVal; 32], // x0 is never saved; the slot holds the frame tag
    pub sepc: RegVal,
    pub sstatus: RegVal,
    pub scause: RegVal,
    pub stval: RegVal,
}

/// What a system call reads from and writes to the frame.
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

    /// `sepc` is left at the `ecall`. Nothing is mapped in the top 4 bytes,
    /// so wrapping past the end cannot hide a real `ecall`.
    #[inline]
    fn skip_syscall(&mut self) {
        self.sepc = self.sepc.wrapping_add(4);
    }
}

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 288);

// `trap_entry.S` derives TF_SP as the offset of `regs` plus 2 * 8. That holds
// only if `regs` starts the struct; the other offsets are injected from here.
const _: () = assert!(core::mem::offset_of!(TrapFrame, regs) == 0);

/// Native U-mode tag in `regs[0]` (x0 is never saved). `trap_entry.S` takes
/// the lean path only when `scause` equals this, the ecall-from-U cause.
pub const FRAME_TAG_NATIVE: u64 = TRAP_ECALL_FROM_U as u64;
/// Linux-personality tag: no cause equals it, so every trap does a full save.
pub const FRAME_TAG_FULL: u64 = 0;
/// `regs[]` indices the native path leaves zero: t0–t2, a7, t3–t6.
pub const SYSCALL_CLOBBERED: [usize; 8] = [5, 6, 7, 17, 28, 29, 30, 31];

/// Human-readable name of a trap cause.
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
            _ => "Unknown exception",
        }
    }
}
