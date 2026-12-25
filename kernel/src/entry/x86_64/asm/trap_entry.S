// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The CPU aligns RSP to 16 before the iretq frame. The frame is 192 bytes, so Rust is called with RSP = frame.
// Ring 3 (CS.RPL = 3) does `swapgs`. Ring 0 does not. NMI, #MC and #DF can land in `syscall_entry` before `swapgs`, so `ist_common` reloads PerCpu from the word above its IST stack and never trusts GS.
// #DB can too, and after `mov ss` + `int3` it lands on a vector stub with the user GS live. `off_ist_entry` sends a ring-0 #DB or #MC to `ist_common` and moves a ring-3 one to the task's stack, where the task may be killed or switched.
// #MC has two IST slices and its handler points the TSS at the free one (`ext::mca::started`). A nested NMI on its slice is not handled. An exception inside the NMI handler would `iretq`,
// unmask NMIs and let a second NMI overwrite the frame, so the NMI handler counts and returns before any guard.
// `sysretq` only when the frame is still what `syscall` saved (RIP = RCX, RFLAGS = R11, canonical, no TF/RF). A rebuilt frame (vector no longer SYSCALL_VEC) takes `iretq`.

.equ TF_SIZE,       {tf_size}
.equ TF_CR2,        {tf_cr2}
.equ TF_GS_SAVED,   {tf_gs_saved}
.equ TF_VECTOR,     {tf_vector}
.equ TF_RIP,        {tf_rip}
.equ TF_CS,         {tf_cs}
.equ TF_RFLAGS,     {tf_rflags}
.equ TF_RSP,        {tf_rsp}
.equ TF_SS,         TF_RSP + 8
.equ R_RAX,         {r_rax}
.equ R_RBX,         {r_rbx}
.equ R_RCX,         {r_rcx}
.equ R_RDX,         {r_rdx}
.equ R_RSI,         {r_rsi}
.equ R_RDI,         {r_rdi}
.equ R_RBP,         {r_rbp}
.equ R_R8,          {r_r8}
.equ R_R9,          {r_r9}
.equ R_R10,         {r_r10}
.equ R_R11,         {r_r11}
.equ R_R12,         {r_r12}
.equ R_R13,         {r_r13}
.equ R_R14,         {r_r14}
.equ R_R15,         {r_r15}
.equ PC_KERNEL_RSP, {pc_kernel_rsp}
.equ PC_USER_RSP,   {pc_user_rsp}
.equ PC_FP_LIVE,    {pc_fp_live}
.equ PC_TSS_RSP0,   {pc_tss_rsp0}
.equ PC_CR3_FLIP,   {pc_cr3_flip}
// 1 assembles isolate_entry.S: on a CPU whose PC_CR3_FLIP is not 0, ring 3 runs on a root without the kernel.
.equ ISOLATE,       {isolate}
.equ SYSCALL_VEC,   {syscall_vector}
.equ GP_VEC,        {gp_vector}
.equ FIRST_IRQ_VEC, {first_interrupt}
.equ USER_CS,       {user_cs}
.equ USER_DS,       {user_ds}
.equ IRQ_HANDLER_STACK, {irq_handler_stack}
.equ RFLAGS_TF_RF,  {rflags_tf_rf}
.equ USE_SYSRET,    {use_sysret}
.equ SMAP_CLAC,     {smap_clac}
.equ MIT_VERW,      {mit_verw}
.equ MIT_BHB,       {mit_bhb}
.equ MIT_SWAPGS,    {mit_swapgs}
.equ KERNEL_DS,     {kernel_ds}
// canary (`syscall-abi-canary`: the exit flips bit 0 of rbx when the call's rsi was SYSCALL_ABI_CANARY_A1).
.equ SYSCALL_LEAN,  {syscall_lean}
.equ TASK_REAP_OFFSET, {task_reap_off}  // Task::reap_on_resume
.equ RESUME_EXIT_CALL, {resume_exit_call}  // azos_sched::scheduler::IPC_FAST_EXIT_CALL
// SYS_IPC_REPLY_ACCEPT is IPC_FAST_LO. SYS_IPC_CALL is IPC_FAST_LO + 4.
.equ IPC_FAST_ENTRY,  {ipc_fast_entry}
.equ IPC_FAST_LO,     {ipc_fast_lo}
.equ SYSCALL_ABI_CANARY, {syscall_abi_canary}
.equ SYSCALL_ABI_CANARY_A1, {syscall_abi_canary_a1}
.equ IA32_GS_BASE,  0xC0000101
.equ STUB_ALIGN,    16

// Gates do not clear RFLAGS.AC. `clac` first once SMAP is on: `clac` is #UD on a CPU without SMAP. `iretq` restores AC. `syscall` needs none: FMASK clears AC.
.macro CLAC_IF_SMAP
.if SMAP_CLAC
    cmpb $0, X86_64_SMAP_ON(%rip)
    je 77f
    clac
77:
.endif
.endm

// `verw` last before ring 3, when bit 0 of X86_USER_MIT is set. A memory operand clears the buffers. Only flags change.
.macro VERW_ON_EXIT
.if MIT_VERW
    testb $1, X86_USER_MIT(%rip)
    je 78f
    verw x86_verw_sel(%rip)
78:
.endif
.endm

// The BHB-clearing loop, when bytes 1-2 of X86_USER_MIT hold its counts. rax waits in r11: both are in the frame already (rax by SAVE_REGS*, r11 as the pushed RFLAGS).
.macro BHB_CLEAR
.if MIT_BHB
    cmpw $0, X86_USER_MIT+1(%rip)
    je 79f
    movq %rax, %r11
    call x86_bhb_clear_loop
    movq %r11, %rax
79:
.endif
.endm

// Every GPR is in the frame: no ring-3 value stays in a register the kernel's speculation can use. rdi holds the frame.
.macro CLEAR_REGS
    xorl %eax, %eax
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    xorl %esi, %esi
    xorl %ebp, %ebp
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    xorl %r11d, %r11d
    xorl %r12d, %r12d
    xorl %r13d, %r13d
    xorl %r14d, %r14d
    xorl %r15d, %r15d
.endm

.macro SAVE_REGS
    movq %rax, R_RAX(%rsp)
    movq %rbx, R_RBX(%rsp)
    movq %rcx, R_RCX(%rsp)
    movq %rdx, R_RDX(%rsp)
    movq %rsi, R_RSI(%rsp)
    movq %rdi, R_RDI(%rsp)
    movq %rbp, R_RBP(%rsp)
    movq %r8,  R_R8(%rsp)
    movq %r9,  R_R9(%rsp)
    movq %r10, R_R10(%rsp)
    movq %r11, R_R11(%rsp)
    movq %r12, R_R12(%rsp)
    movq %r13, R_R13(%rsp)
    movq %r14, R_R14(%rsp)
    movq %r15, R_R15(%rsp)
    movq $0, TF_CR2(%rsp)
    movq $0, TF_GS_SAVED(%rsp)
.endm

// Every GPR but rcx and r11: `syscall` overwrote them with RIP and RFLAGS, and the contract clobbers them.
.macro SAVE_REGS_SYSCALL
    movq %rax, R_RAX(%rsp)
    movq %rbx, R_RBX(%rsp)
    movq %rdx, R_RDX(%rsp)
    movq %rsi, R_RSI(%rsp)
    movq %rdi, R_RDI(%rsp)
    movq %rbp, R_RBP(%rsp)
    movq %r8,  R_R8(%rsp)
    movq %r9,  R_R9(%rsp)
    movq %r10, R_R10(%rsp)
    movq %r12, R_R12(%rsp)
    movq %r13, R_R13(%rsp)
    movq %r14, R_R14(%rsp)
    movq %r15, R_R15(%rsp)
    movq $0, TF_CR2(%rsp)
    movq $0, TF_GS_SAVED(%rsp)
.endm

.macro RESTORE_REGS_SYSCALL
    movq R_RAX(%rsp), %rax
    movq R_RBX(%rsp), %rbx
    movq R_RDX(%rsp), %rdx
    movq R_RSI(%rsp), %rsi
    movq R_RDI(%rsp), %rdi
    movq R_RBP(%rsp), %rbp
    movq R_R8(%rsp),  %r8
    movq R_R9(%rsp),  %r9
    movq R_R10(%rsp), %r10
    movq R_R12(%rsp), %r12
    movq R_R13(%rsp), %r13
    movq R_R14(%rsp), %r14
    movq R_R15(%rsp), %r15
.if SYSCALL_ABI_CANARY
    cmpq $SYSCALL_ABI_CANARY_A1, %rsi
    jne 78f
    xorq $1, %rbx                    // the canary: one callee-saved bit lost
78:
.endif
.endm

.macro RESTORE_REGS
    movq R_RAX(%rsp), %rax
    movq R_RBX(%rsp), %rbx
    movq R_RCX(%rsp), %rcx
    movq R_RDX(%rsp), %rdx
    movq R_RSI(%rsp), %rsi
    movq R_RDI(%rsp), %rdi
    movq R_RBP(%rsp), %rbp
    movq R_R8(%rsp),  %r8
    movq R_R9(%rsp),  %r9
    movq R_R10(%rsp), %r10
    movq R_R11(%rsp), %r11
    movq R_R12(%rsp), %r12
    movq R_R13(%rsp), %r13
    movq R_R14(%rsp), %r14
    movq R_R15(%rsp), %r15
.endm

.section .text
.globl syscall_entry
.globl x86_64_ret_to_user

// Push a 0 error code when the CPU does not (not vectors 8, 10-14, 17, 21, 29, 30), then the vector. #DF and NMI go to ist_common, #DB and #MC to off_ist_entry.
.balign STUB_ALIGN
x86_64_vector_entry:
.set vec, 0
.rept 256
    .balign STUB_ALIGN
    .set stub_start, .
    endbr64                          // CFI landing pad (Kconfig X86_CET_IBT)
.if (vec == 8) || ((vec >= 10) && (vec <= 14)) || (vec == 17) || (vec == 21) || (vec == 29) || (vec == 30)
.else
    pushq $0
.endif
    pushq $vec
.if (vec == 2) || (vec == 8)
    jmp ist_common
.elseif (vec == 1) || (vec == 18)
    jmp off_ist_entry
.else
    jmp trap_common
.endif
    // `.org` pads to STUB_ALIGN and errors if the stub outgrew the slot.
    .org stub_start + STUB_ALIGN, 0xcc
.set vec, vec + 1
.endr

trap_common:
    CLAC_IF_SMAP
    testb $3, 24(%rsp)               // the pushed CS: from ring 3?
    jnz 2f
    cmpq $GP_VEC, (%rsp)
    jne 1f
    pushq %rax
    leaq iret_user_site(%rip), %rax
    cmpq %rax, 24(%rsp)              // the #GP's RIP, one push down
    popq %rax
    jne 1f
    // The user `iretq` faulted in ring 0 with the user GS live. Its five-word frame is still above this one: it becomes the frame of a ring-3 #GP.
    movq 40(%rsp), %rsp
    pushq $0
    pushq $GP_VEC
2:  swapgs
1:
.if MIT_SWAPGS
    // CVE-2019-1125: a mispredicted branch would issue the `%gs:` loads below on the wrong GS. `lfence` where the arms meet.
    lfence
.endif
trap_framed:
    subq $TF_VECTOR, %rsp
    SAVE_REGS
    cld                              // the C ABI's DF = 0
    movq %rsp, %rdi
    CLEAR_REGS
    cmpq $FIRST_IRQ_VEC, TF_VECTOR(%rsp)
    jb trap_call_here                // an exception: stay on this stack

    // This CPU's interrupt stack, unless already on it (unsigned rsp - base < IRQ_HANDLER_STACK).
    movq %gs:0, %rax
    leaq AZOS_IRQ_STACK_BASE(%rip), %rcx
    movq (%rcx,%rax,8), %rcx
    testq %rcx, %rcx
    jz trap_irq_here                 // none armed: stay
    movq %rsp, %rdx
    subq %rcx, %rdx
    cmpq $IRQ_HANDLER_STACK, %rdx
    jb trap_irq_here                 // nested: keep the outer handler's
    leaq IRQ_HANDLER_STACK(%rcx), %rsp
    pushq %rdi                       // the frame, twice: RSP stays 16-aligned
    pushq %rdi
    call x86_64_trap_entry
    movq 8(%rsp), %rsp               // back onto the frame
    jmp trap_irq_out
trap_irq_here:
    call x86_64_trap_entry
trap_irq_out:
    movq %rax, %rbx                  // CR3 word (callee-saved across resched)
    // A timer or IPI only raises a flag. It is spent here, on the task's own stack, where a switch can save it.
    movq %rsp, %rdi
    call x86_64_trap_resched
    jmp trap_return

trap_call_here:
    call x86_64_trap_entry
    movq %rax, %rbx
    // fall through

trap_return:
    cli
    testq %rbx, %rbx
    jz 1f
    // Publish AZOS_HART_CR3 before the write, as tlb::publish orders it.
    movq %gs:0, %rcx
    leaq AZOS_HART_CR3(%rip), %rdx
    movq %rbx, (%rdx,%rcx,8)
    movq %rbx, %cr3
.if ISOLATE
    call x86_64_drop_user_pcid
.endif
1:  testb $3, TF_CS(%rsp)
    jz ret_kernel

    // Back to ring 3. The FP state first, if no task's is live here.
    cmpq $0, %gs:PC_FP_LIVE
    jne 2f
    call x86_64_fp_restore
2:  leaq TF_SIZE(%rsp), %rax         // this task's kernel stack top
    movq %rax, %gs:PC_KERNEL_RSP
.if ISOLATE
    cmpq $0, %gs:PC_CR3_FLIP
    jne iso_return                   // RSP0 stays the entry stack
.endif
    movq %rax, %gs:PC_TSS_RSP0
.if USE_SYSRET
    cmpq $SYSCALL_VEC, TF_VECTOR(%rsp)
    jne iret_user
    movq TF_RIP(%rsp), %rcx
    cmpq R_RCX(%rsp), %rcx           // RIP still what syscall left in RCX
    jne iret_user
    movq TF_RFLAGS(%rsp), %r11
    cmpq R_R11(%rsp), %r11           // RFLAGS still what syscall left in R11
    jne iret_user
    testq $RFLAGS_TF_RF, %r11
    jnz iret_user
    shrq $47, %rcx                   // canonical user RIP (CVE-2012-0217)
    jnz iret_user
    RESTORE_REGS                     // rcx = RIP, r11 = RFLAGS (checked)
    movq TF_RSP(%rsp), %rsp
    VERW_ON_EXIT
    swapgs
    sysretq
.endif
iret_user:
    RESTORE_REGS
    addq $TF_RIP, %rsp
iret_user_tail:
    VERW_ON_EXIT
    swapgs
iret_user_site:
    iretq

ret_kernel:
    RESTORE_REGS
    addq $TF_RIP, %rsp
    iretq

off_ist_entry:
    testb $3, 24(%rsp)               // the pushed CS: from ring 3?
    jz ist_common
    CLAC_IF_SMAP
    swapgs
.if MIT_SWAPGS
    lfence                           // CVE-2019-1125, as in trap_common
.endif
    pushq %rax
    movq %rsp, %rax                  // 0 rax, 8 vector, 16 error code, 24-56 the CPU's five words
    movq %gs:PC_TSS_RSP0, %rsp       // where the CPU would have pushed them without an IST
    pushq 56(%rax)
    pushq 48(%rax)
    pushq 40(%rax)
    pushq 32(%rax)
    pushq 24(%rax)
    pushq 16(%rax)
    pushq 8(%rax)
    movq (%rax), %rax
    jmp trap_framed

ist_common:
    CLAC_IF_SMAP
    subq $TF_VECTOR, %rsp
    SAVE_REGS
    cld
    movl $IA32_GS_BASE, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, TF_GS_SAVED(%rsp)
    movq TF_SIZE(%rsp), %rax         // this CPU's PerCpu, above the IST top
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr
    movq %rsp, %rdi
    CLEAR_REGS
    call x86_64_trap_entry
    movl $IA32_GS_BASE, %ecx
    movq TF_GS_SAVED(%rsp), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr
.if ISOLATE
    cmpq $0, TF_SIZE+8(%rsp)         // the word above PerCpu: a CR3 to go back to
    je 1f
    jmp iso_ist_return
1:
.endif
    RESTORE_REGS
    addq $TF_RIP, %rsp
    VERW_ON_EXIT
    iretq

// `syscall` left RIP in RCX and RFLAGS in R11, cleared IF via FMASK, and did not switch stacks.
syscall_entry:
    endbr64                          // CFI landing pad (Kconfig X86_CET_IBT)
    swapgs
.if ISOLATE
syscall_on_kernel_root:              // from `x86_iso_syscall_entry` too
.endif
    movq %rsp, %gs:PC_USER_RSP
    movq %gs:PC_KERNEL_RSP, %rsp
    pushq $USER_DS                   // ss
    pushq %gs:PC_USER_RSP            // rsp
    pushq %r11                       // rflags
    pushq $USER_CS                   // cs
    pushq %rcx                       // rip
    pushq $0                         // error code
    pushq $SYSCALL_VEC               // vector: outside 0..255
    subq $TF_VECTOR, %rsp
.if SYSCALL_LEAN
    SAVE_REGS_SYSCALL
    BHB_CLEAR
    movq %rsp, %rdi
    // Only a `syscall` reaches here, so there is no `x86_64_trap_entry` decode.
.if IPC_FAST_ENTRY
    // rax is IPC_FAST_LO or IPC_FAST_LO + 4 when (rax - IPC_FAST_LO) & ~4 is 0. rcx is free: the return RIP is already in the frame.
    leaq -IPC_FAST_LO(%rax), %rcx
    testq $-5, %rcx
    jz .Lsyscall_fast_ipc
.endif
    CLEAR_REGS
    call x86_64_native_syscall
    movq %rax, %rbx
    // fall through to syscall_return
.else
    SAVE_REGS
    BHB_CLEAR
    movq %rsp, %rdi
    CLEAR_REGS
    call x86_64_trap_entry
    movq %rax, %rbx
    jmp trap_return
.endif

.if SYSCALL_LEAN
// Ring 3 may rely on rbx, rbp, r12-r15 and rsp. rcx and r11 are clobbered, so this path neither stores nor compares them.
// A rebuilt frame leaves vector != SYSCALL_VEC and goes to `trap_return`, whose `iretq` restores every register. No CS test: only ring 3 reaches here.
syscall_return:
    cli
    cmpq $SYSCALL_VEC, TF_VECTOR(%rsp)
    jne trap_return                  // rebuilt: every register from the frame
    testq %rbx, %rbx
    jz 1f
    movq %gs:0, %rcx
    leaq AZOS_HART_CR3(%rip), %rdx
    movq %rbx, (%rdx,%rcx,8)
    movq %rbx, %cr3
.if ISOLATE
    call x86_64_drop_user_pcid
.endif
1:  cmpq $0, %gs:PC_FP_LIVE
    jne 2f
    call x86_64_fp_restore
2:  leaq TF_SIZE(%rsp), %rax         // this task's kernel stack top
    movq %rax, %gs:PC_KERNEL_RSP
.if ISOLATE
    cmpq $0, %gs:PC_CR3_FLIP
    jne iso_syscall_return
.endif
    movq %rax, %gs:PC_TSS_RSP0
    movq TF_RIP(%rsp), %rcx
    movq TF_RFLAGS(%rsp), %r11
.if USE_SYSRET
    testq $RFLAGS_TF_RF, %r11
    jnz 3f
    movq %rcx, %rax
    shrq $47, %rax                   // canonical user RIP (CVE-2012-0217)
    jnz 3f
    RESTORE_REGS_SYSCALL             // rcx = RIP, r11 = RFLAGS
    movq TF_RSP(%rsp), %rsp
    VERW_ON_EXIT
    swapgs
    sysretq
3:
.endif
    // `iretq`: rcx/r11 keep the RIP/RFLAGS just loaded, not a kernel value.
    RESTORE_REGS_SYSCALL
    addq $TF_RIP, %rsp
    jmp iret_user_tail

.if IPC_FAST_ENTRY
.Lsyscall_fast_ipc:
    CLEAR_REGS
    call x86_64_fast_ipc_syscall
    movq %rax, %rbx
    jmp syscall_return
.endif
.endif

// Resume point of a task that blocked in the fast path. `context_switch` arrives with rsp = that frame, rsi = this task, interrupts off, kernel GS installed. rbx = 0: no CR3 write.
.globl x86_64_ipc_resume_stub
x86_64_ipc_resume_stub:
    endbr64                          // CFI landing pad: its address is a resume PC, context_switch returns to it
.if RESUME_EXIT_CALL
    call azos_ipc_fast_exit
.else
    cmpq $0, TASK_REAP_OFFSET(%rsi)
    je 1f
    call azos_ipc_fast_exit
1:
.endif
    xorl %ebx, %ebx
.if SYSCALL_LEAN
    jmp syscall_return
.else
    jmp trap_return
.endif
.size x86_64_ipc_resume_stub, . - x86_64_ipc_resume_stub

.if MIT_BHB
// Intel's BHB-clearing sequence as Linux's clear_bhb_loop, with the boot's counts: 5 outer and 5 inner before Alder Lake, 12 and 7 from Alder Lake on and under a hypervisor. Clobbers eax and ecx; the calls and returns match.
// The RETs sit in the upper half of a 64-byte line and the loop is calls and returns so the loop stream detector does not take it over.
.balign 64, 0xcc
.global x86_bhb_clear_loop
.type x86_bhb_clear_loop, @function
x86_bhb_clear_loop:
    movzbl X86_USER_MIT+2(%rip), %ecx
    call .Lbhb_outer
    jmp .Lbhb_done
    .balign 64, 0xcc
    .skip 32 - 5, 0xcc
.Lbhb_outer:
    call .Lbhb_inner
.Lbhb_ret1:
    ret
    .balign 64, 0xcc
    .skip 32 - 20, 0xcc
.Lbhb_inner:
    movzbl X86_USER_MIT+1(%rip), %eax
.Lbhb_spin:
    jmp .Lbhb_next
    nop
.Lbhb_next:
    subl $1, %eax
    jnz .Lbhb_spin
    subl $1, %ecx
    jnz .Lbhb_outer
.Lbhb_ret2:
    ret
.Lbhb_done:
    lfence
    ret
.size x86_bhb_clear_loop, . - x86_bhb_clear_loop
.endif

x86_64_ret_to_user:
    endbr64                          // CFI landing pad (Kconfig X86_CET_IBT)
    cli
    movq %rsi, %rbx
    movq %rdi, %rsp
    jmp trap_return

.section .rodata
.balign 8
.globl x86_64_vector_stubs
x86_64_vector_stubs:
.set vec, 0
.rept 256
    .quad x86_64_vector_entry + vec * STUB_ALIGN
.set vec, vec + 1
.endr

// The selector `verw` names: the kernel data segment, readable and writable.
.section .rodata
.balign 2
x86_verw_sel:
    .word KERNEL_DS
