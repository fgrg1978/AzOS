// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::arch::global_asm;
use crate::*;

#[cfg(target_arch = "aarch64")]
global_asm!(
    include_str!("asm/boot.S"),
    max_harts = const MAX_HARTS,
    // Rust, this asm, and the linker's ASSERT. A drift fails to link.
    kernel_va_offset = const azos_arch::mmu::KERNEL_VA_OFFSET,
    page_size = const azos_arch::PAGE_SIZE,
    // Kconfig `A64_PAN` not `n`: boot.S may set PSTATE.PAN (when the ID register says the core has it). The canary drops that probe.
    pan_allowed = const azos_arch_api::isa::aarch64::PAN.allowed() as u8,
    pan_unprobed = const cfg!(feature = "a64-pan-unprobed-canary") as u8,
    // The SCTLR_EL1 word both entry paths write (SPAN set; boot.S clears it where PAN is in use). The canary skips the write: the firmware's word.
    sctlr_lo = const entry::aarch64::SCTLR_BOOT_LO,
    sctlr_hi = const entry::aarch64::SCTLR_BOOT_HI,
    sctlr_canary = const cfg!(feature = "el0-state-canary") as u8,
    // Position-independent. boot.S relocates before the jump to the upper half.
    kaslr = const azos_arch::mmu::kaslr::ENABLED as u8,
    r_relative = const azos_arch_api::kaslr::R_AARCH64_RELATIVE,
    // boot.S rounds the image down to this DRAM gigabyte.
    boot_window_shift = const azos_arch::mmu::BOOT_WINDOW.trailing_zeros(),
    // The split monitor holds TCR2_EL1. The hypervisor stub leaves it alone.
    hyp_mon = const cfg!(feature = "hyp-monitor") as u8,
    hv = const cfg!(feature = "hv") as u8,
    early_uart = const if azos_drv_base::ON_QEMU { azos_drv_base::platform::hw::UART_BASE } else { 0 },
    // The early trap's permanent canary: a `brk` inside its window.
    early_trap_canary = const cfg!(feature = "a64-early-trap-canary") as u8,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    include_str!("asm/trap_entry.S"),
    trap_frame_size = const core::mem::size_of::<entry::aarch64::TrapFrame>(),
    tf_off_elr      = const core::mem::offset_of!(entry::aarch64::TrapFrame, elr_el1),
    tf_off_spsr     = const core::mem::offset_of!(entry::aarch64::TrapFrame, spsr_el1),
    tf_off_sp_el0   = const core::mem::offset_of!(entry::aarch64::TrapFrame, sp_el0),
    tf_off_far      = const core::mem::offset_of!(entry::aarch64::TrapFrame, far_el1),
    tf_off_esr      = const core::mem::offset_of!(entry::aarch64::TrapFrame, esr_el1),
    tf_off_vector   = const core::mem::offset_of!(entry::aarch64::TrapFrame, vector),
    vec_sync_cur    = const entry::aarch64::VEC_SYNC_CURRENT_EL_SP0,
    vec_irq_cur     = const entry::aarch64::VEC_IRQ_CURRENT_EL_SP0,
    vec_sync_lo     = const entry::aarch64::VEC_SYNC_LOWER_EL,
    vec_irq_lo      = const entry::aarch64::VEC_IRQ_LOWER_EL,
    vec_serr_cur    = const entry::aarch64::VEC_SERROR_CURRENT_EL_SPX,
    vec_serr_lo     = const entry::aarch64::VEC_SERROR_LOWER_EL,
    max_harts       = const MAX_HARTS,
    baddr_mask      = const azos_arch::tlb::BADDR_MASK,
    irq_stack_size  = const IRQ_STACK_SIZE,
    // the frame tag it tests, and its canary.
    syscall_lean    = const azos_limits::SYSCALL_LEAN_ENTRY as u32,
    tf_off_tag      = const core::mem::offset_of!(entry::aarch64::TrapFrame, syscall_tag),
    syscall_abi_canary = const cfg!(feature = "syscall-abi-canary") as u32,
    udf_lean_canary = const cfg!(feature = "udf-lean-canary") as u32,
    syscall_abi_canary_a1_lo = const azos_abi::syscall_nr::SYSCALL_ABI_CANARY_A1 & 0xffff,
    syscall_abi_canary_a1_hi = const (azos_abi::syscall_nr::SYSCALL_ABI_CANARY_A1 >> 16) & 0xffff,
    task_reap_off   = const core::mem::offset_of!(azos_sched::task::Task, reap_on_resume),
    resume_exit_call = const azos_sched::scheduler::IPC_FAST_EXIT_CALL as u32,
    ipc_fast_entry  = const IPC_FAST_ENTRY as u32,
    ipc_fast_lo     = const IPC_FAST_LO,
    // Kconfig A64_PAUTH_PROC_KEYS: the per-process key swap at the EL0 boundary.
    pac_user        = const azos_limits::A64_PAUTH_PROC_KEYS as u32,
    kstack_bit      = const azos_mm::kstack::OVERFLOW_BIT,
    kstack_wshift   = const azos_mm::kstack::WINDOW_SHIFT,
    kstack_ntag_hi  = const azos_mm::kstack::WINDOW_NEG_TAG >> 12,
    kstack_ntag_lo  = const azos_mm::kstack::WINDOW_NEG_TAG & 0xfff,
);
// `add #imm, lsl #12` takes 12 bits of the tag's upper half.
#[cfg(target_arch = "aarch64")]
const _: () = assert!(azos_mm::kstack::WINDOW_NEG_TAG < 1 << 24);

// The aarch64 switch context: ra, sp, x19..x29, pc, tp (15 words), no FP.
#[cfg(target_arch = "aarch64")]
const _: () = assert!(core::mem::size_of::<azos_sched::task::TaskContext>() == 120);

#[cfg(target_arch = "aarch64")]
global_asm!(
    include_str!("asm/context_switch.S"),
    tlb_max_harts = const azos_arch_api::tlb_gen::HARTS,
    baddr_mask = const azos_arch::tlb::BADDR_MASK,
    ctx_ra  = const core::mem::offset_of!(azos_sched::task::TaskContext, ra),
    ctx_sp  = const core::mem::offset_of!(azos_sched::task::TaskContext, sp),
    ctx_x19 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.x19),
    ctx_x21 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.x21),
    ctx_x23 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.x23),
    ctx_x25 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.x25),
    ctx_x27 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.x27),
    ctx_x29 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.x29),
    ctx_pc  = const core::mem::offset_of!(azos_sched::task::TaskContext, pc),
    ctx_tp  = const core::mem::offset_of!(azos_sched::task::TaskContext, tp),
    task_satp_off = const core::mem::offset_of!(azos_sched::task::Task, task_satp),
    context_saving_off = const core::mem::offset_of!(azos_sched::task::Task, context_saving),
);
