// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::arch::global_asm;
use crate::*;

// arch-only: x86_64's own asm files and level; each ISA includes its own.
#[cfg(target_arch = "x86_64")]
global_asm!(
    include_str!("asm/boot.S"),
    x86_level = const X86_64_LEVEL,
    // 1 assembles `_limine_start` too.
    x86_limine = const cfg!(feature = "x86-limine") as u32,
    x86_efi = const cfg!(feature = "x86-efi") as u32,
    // Rust, this asm, and linker-x86_64.ld's ASSERT. A drift fails to link.
    kva = const azos_arch::mmu::KERNEL_VA_OFFSET,
    image_max = const (azos_limits::X86_IMAGE_MAX_MIB as u64) << 20,
    // boot.S maps RAM and the page tables from here.
    dmb = const azos_arch::mmu::DIRECT_MAP_BASE,
    // One page directory per GiB.
    boot_gib = const azos_arch::mmu::BOOT_MAP_GIB,
    // Position-independent. `long_entry` relocates before it jumps.
    kaslr = const azos_arch::mmu::kaslr::ENABLED as u8,
    r_relative = const azos_arch_api::kaslr::R_X86_64_RELATIVE,
    com1 = const azos_arch::cpu::COM1,
    // Cargo feature x86-early-trap-canary: the early IDT's first load faults.
    early_trap_canary = const cfg!(feature = "x86-early-trap-canary") as u32,
    options(att_syntax),
);
#[cfg(target_arch = "x86_64")]
global_asm!(
    include_str!("asm/trap_entry.S"),
    include_str!("ext/isolate_entry.S"),
    tf_size        = const core::mem::size_of::<entry::x86_64::TrapFrame>(),
    tf_cr2         = const core::mem::offset_of!(entry::x86_64::TrapFrame, cr2),
    tf_gs_saved    = const core::mem::offset_of!(entry::x86_64::TrapFrame, gs_saved),
    tf_vector      = const core::mem::offset_of!(entry::x86_64::TrapFrame, vector),
    tf_rip         = const core::mem::offset_of!(entry::x86_64::TrapFrame, rip),
    tf_cs          = const core::mem::offset_of!(entry::x86_64::TrapFrame, cs),
    tf_rflags      = const core::mem::offset_of!(entry::x86_64::TrapFrame, rflags),
    tf_rsp         = const core::mem::offset_of!(entry::x86_64::TrapFrame, rsp),
    r_rax          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RAX),
    r_rbx          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RBX),
    r_rcx          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RCX),
    r_rdx          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RDX),
    r_rsi          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RSI),
    r_rdi          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RDI),
    r_rbp          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::RBP),
    r_r8           = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R8),
    r_r9           = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R9),
    r_r10          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R10),
    r_r11          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R11),
    r_r12          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R12),
    r_r13          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R13),
    r_r14          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R14),
    r_r15          = const entry::x86_64::tf_reg(azos_arch::fork_regs::gpr::R15),
    pc_kernel_rsp  = const azos_arch::cpu::PERCPU_KERNEL_RSP,
    pc_user_rsp    = const azos_arch::cpu::PERCPU_USER_RSP,
    pc_fp_live     = const azos_arch::cpu::PERCPU_FP_LIVE,
    pc_tss_rsp0    = const azos_arch::cpu::PERCPU_TSS_RSP0,
    isolate        = const azos_arch::mmu::isolate::BUILT as u32,
    pc_cr3_flip    = const azos_arch::cpu::PERCPU_CR3_FLIP,
    pc_self        = const azos_arch::cpu::PERCPU_SELF,
    pc_ist         = const azos_arch::cpu::PERCPU_IST,
    pc_entry_flip  = const azos_arch::cpu::PERCPU_ENTRY_FLIP,
    pc_entry_rsp   = const azos_arch::cpu::PERCPU_ENTRY_RSP,
    pc_entry_end   = const azos_arch::cpu::entry_stack_end(0),
    cr3_user_root  = const azos_arch::mmu::isolate::USER_ROOT,
    user_pcid      = const azos_arch::mmu::isolate::USER_PCID,
    syscall_vector = const azos_arch::trap::idt::SYSCALL_VECTOR,
    gp_vector      = const azos_arch::trap::idt::GP,
    first_interrupt = const azos_arch::trap::idt::FIRST_INTERRUPT,
    user_cs        = const azos_arch::trap::gdt::USER_CS,
    user_ds        = const azos_arch::trap::gdt::USER_DS,
    irq_handler_stack = const entry::x86_64::ext::cpu_init::IRQ_HANDLER_STACK,
    rflags_tf_rf   = const azos_arch::cpu::RFLAGS_TF | azos_arch::cpu::RFLAGS_RF,
    use_sysret     = const azos_limits::X86_SYSRET as u32,
    smap_clac      = const azos_arch_api::isa::x86_64::SMAP.allowed() as u32,
    mit_verw       = const (azos_arch_api::isa::x86_64::MIT_MDS_TAA.allowed()
                            || azos_arch_api::isa::x86_64::MIT_RFDS.allowed()) as u32,
    mit_bhb        = const azos_arch_api::isa::x86_64::MIT_BHI.allowed() as u32,
    kernel_ds      = const azos_arch::trap::gdt::KERNEL_DS,
    // The `swapgs` fence.
    mit_swapgs     = const azos_limits::MITIGATION_SPECTRE_V1_INDEX as u32,
    // and its canary.
    syscall_lean   = const azos_limits::SYSCALL_LEAN_ENTRY as u32,
    syscall_abi_canary = const cfg!(feature = "syscall-abi-canary") as u32,
    syscall_abi_canary_a1 = const azos_abi::syscall_nr::SYSCALL_ABI_CANARY_A1,
    task_reap_off  = const core::mem::offset_of!(azos_sched::task::Task, reap_on_resume),
    resume_exit_call = const azos_sched::scheduler::IPC_FAST_EXIT_CALL as u32,
    ipc_fast_entry = const IPC_FAST_ENTRY as u32,
    ipc_fast_lo    = const IPC_FAST_LO,
    options(att_syntax),
);
#[cfg(target_arch = "x86_64")]
global_asm!(
    include_str!("asm/context_switch.S"),
    ctx_ra  = const core::mem::offset_of!(azos_sched::task::TaskContext, ra),
    ctx_sp  = const core::mem::offset_of!(azos_sched::task::TaskContext, sp),
    ctx_rbx = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.rbx),
    ctx_rbp = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.rbp),
    ctx_r12 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.r12),
    ctx_r13 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.r13),
    ctx_r14 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.r14),
    ctx_r15 = const core::mem::offset_of!(azos_sched::task::TaskContext, callee.r15),
    ctx_pc  = const core::mem::offset_of!(azos_sched::task::TaskContext, pc),
    task_satp_off = const core::mem::offset_of!(azos_sched::task::Task, task_satp),
    context_saving_off = const core::mem::offset_of!(azos_sched::task::Task, context_saving),
    pc_fp_live = const azos_arch::cpu::PERCPU_FP_LIVE,
    // 1 when the kernel is built with the external indirect-branch thunk (X86_MIT_SPECTRE_V2 = probe).
    mit_thunk = const matches!(azos_arch_api::isa::x86_64::MIT_SPECTRE_V2, azos_arch_api::isa::ExtPolicy::Probe) as u32,
    // 1 when the kernel is built with ENDBR64 pads (Kconfig X86_CET_IBT not n): the resume may not be an indirect jump then.
    cet_ibt = const azos_arch_api::isa::x86_64::CET_IBT.allowed() as u32,
    isolate = const azos_arch::mmu::isolate::BUILT as u32,
    options(att_syntax),
);
