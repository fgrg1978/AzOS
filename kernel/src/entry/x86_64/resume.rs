// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A CPU taken offline keeps its context, halts, and returns through `_secondary_start`. HLT, MWAIT and C6 keep architectural state, so there is no deep-idle save.

use azos_arch::smp::SaveArea;
use core::mem::offset_of;

/// A build without `CPU_HOTPLUG` never asks for a slot and links no slot table.
pub(super) const WANTED: bool = azos_limits::CPU_HOTPLUG;

/// One slot per possible CPU. Referenced only from [`install`], so not linked when [`WANTED`] is false.
static mut CPU_SAVE: [SaveArea; crate::MAX_HARTS] = [const { SaveArea::EMPTY }; crate::MAX_HARTS];

core::arch::global_asm!(
    r#"
.pushsection .text.azos_cpu_resume, "ax"
.code64
.globl azos_cpu_save_run
azos_cpu_save_run:                       // %rdi = area, %rsi = finisher, %rdx = arg
    endbr64
    movq %rbx, {rbx}(%rdi)
    movq %rbp, {rbp}(%rdi)
    movq %r12, {r12}(%rdi)
    movq %r13, {r13}(%rdi)
    movq %r14, {r14}(%rdi)
    movq %r15, {r15}(%rdi)
    movq %rsp, {rsp}(%rdi)
    movq %cr3, %rax
    movq %rax, {cr3}(%rdi)
    mfence
    subq $8, %rsp                        // 16-byte aligned at the call
    movq %rdx, %rdi
    callq *%rsi                          // finisher(arg): does not return
    addq $8, %rsp
    ret

.globl azos_cpu_resume_restore
azos_cpu_resume_restore:                 // %rdi = area; the AP's own tables are live
    movq {cpu}(%rdi), %rcx
    movq {cr3}(%rdi), %rax
    cmpq ${max_harts}, %rcx
    jae 1f
    leaq AZOS_HART_CR3(%rip), %rdx       // publish before the write (tlb.rs)
    movq %rax, (%rdx,%rcx,8)
    mfence
1:  movq %rax, %cr3
    movq {rbx}(%rdi), %rbx
    movq {rbp}(%rdi), %rbp
    movq {r12}(%rdi), %r12
    movq {r13}(%rdi), %r13
    movq {r14}(%rdi), %r14
    movq {r15}(%rdi), %r15
    movq {rsp}(%rdi), %rsp
    movabsq $0x7fffffffffffffff, %rax    // RESUMED = isize::MAX
    ret
.popsection
"#,
    cpu = const offset_of!(SaveArea, cpu),
    rbx = const offset_of!(SaveArea, rbx),
    rbp = const offset_of!(SaveArea, rbp),
    r12 = const offset_of!(SaveArea, r12),
    r13 = const offset_of!(SaveArea, r13),
    r14 = const offset_of!(SaveArea, r14),
    r15 = const offset_of!(SaveArea, r15),
    rsp = const offset_of!(SaveArea, rsp),
    cr3 = const offset_of!(SaveArea, cr3),
    max_harts = const crate::MAX_HARTS,
    options(att_syntax)
);

// `RESUMED` is built in the asm as `isize::MAX`.
const _: () = assert!(azos_arch::smp::RESUMED == isize::MAX);

unsafe extern "C" {
    /// Restore `area` and return `RESUMED` from the `azos_cpu_save_run` that saved it: it does not return here.
    pub(super) fn azos_cpu_resume_restore(area: *mut SaveArea) -> !;
}

fn resume_hook(cpu: usize) {
    crate::boot::smp::secondary_hw_init(cpu);
}

/// Boot CPU, before a CPU can be taken offline.
pub(crate) fn install() {
    if !WANTED {
        return;
    }
    // SAFETY: the table is ours for the life of the kernel and only the arch crate and the asm above touch it.
    unsafe { azos_arch::smp::set_resume(resume_hook, &raw mut CPU_SAVE as *mut SaveArea, crate::MAX_HARTS) };
}
