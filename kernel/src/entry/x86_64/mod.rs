// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The dispatcher returns the CR3 to install. 0 keeps the current one. The only nonzero case is an `exec` on this syscall.
//! Asm offsets come from `offset_of!` on [`TrapFrame`].

#![cfg(target_arch = "x86_64")]

mod asm;
pub(crate) mod ext;
pub(crate) mod fp;

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch::fork_regs::gpr;
use azos_arch::cpu;
use azos_arch::trap::{gdt, idt};

pub(crate) const USER_CS: u64 = gdt::USER_CS as u64;
pub(crate) const USER_DS: u64 = gdt::USER_DS as u64;

pub mod irq;
pub(crate) mod resume;
pub(crate) mod seam;
pub(crate) mod smp;
pub(crate) mod trap;

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    /// Written before anything enables interrupts. 0 for every other vector.
    pub cr2: u64,
    pub gs_saved: u64,
    pub regs: [u64; gpr::COUNT],
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

// The hardware frame is the tail: the CPU pushed it, so nothing may follow.
const _: () = assert!(core::mem::size_of::<TrapFrame>() == 192);
const _: () = assert!(core::mem::size_of::<TrapFrame>() % 16 == 0,
    "the frame starts 16-byte aligned (the CPU aligns RSP before pushing) so the asm can call Rust");
const _: () = assert!(core::mem::offset_of!(TrapFrame, ss) == core::mem::size_of::<TrapFrame>() - 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, rip) == core::mem::size_of::<TrapFrame>() - 40);
const _: () = assert!(core::mem::offset_of!(TrapFrame, error_code) + 8 == core::mem::offset_of!(TrapFrame, rip));
const _: () = assert!(core::mem::offset_of!(TrapFrame, vector) + 8 == core::mem::offset_of!(TrapFrame, error_code));
const _: () = assert!(
    core::mem::offset_of!(TrapFrame, regs) + 8 * gpr::COUNT == core::mem::offset_of!(TrapFrame, vector));

// The asm indexes these per-CPU tables by `%gs:0`, which `init_cpu` bounds by `MAX_HARTS`.
const _: () = assert!(
    crate::MAX_HARTS == azos_arch::tlb::TLB_MAX_HARTS && crate::MAX_HARTS == azos_arch_api::tlb_gen::HARTS,
    "AZOS_IRQ_STACK_BASE, AZOS_HART_CR3 and AZOS_TLB_SWITCH_FLUSH must have one length");

pub const fn tf_reg(r: usize) -> usize {
    core::mem::offset_of!(TrapFrame, regs) + 8 * r
}

/// `syscall` itself takes rcx and r11, so the arguments are rdi, rsi, rdx, r10, r8, r9.
const SYSCALL_ARGS: [usize; 6] = [gpr::RDI, gpr::RSI, gpr::RDX, gpr::R10, gpr::R8, gpr::R9];
/// What `syscall` preserves besides rax, rdx first (the SysV second return).
const SYSCALL_OUT: [usize; 6] = [gpr::RDX, gpr::RSI, gpr::RDI, gpr::R8, gpr::R9, gpr::R10];

/// Not [`idt::SYSCALL_VECTOR`], so the return takes `iretq` and restores rcx and r11. Above 255: no hardware vector.
pub(crate) const REBUILT_VECTOR: u64 = idt::SYSCALL_VECTOR + 1;
const _: () = assert!(REBUILT_VECTOR > 255 && REBUILT_VECTOR != idt::SYSCALL_VECTOR);

impl TrapFrame {
    /// Every general register is zero. No kernel value reaches ring 3.
    pub const fn user(rip: u64, rsp: u64) -> Self {
        TrapFrame {
            cr2: 0,
            gs_saved: 0,
            regs: [0; gpr::COUNT],
            vector: REBUILT_VECTOR,
            error_code: 0,
            rip,
            cs: gdt::USER_CS as u64,
            rflags: cpu::USER_RFLAGS_INIT,
            rsp,
            ss: gdt::USER_DS as u64,
        }
    }
}
