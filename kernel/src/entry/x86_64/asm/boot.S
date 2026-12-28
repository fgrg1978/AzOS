// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// PVH: 32-bit protected mode, paging off, interrupts off, %ebx = hvm_start_info (magic 0x336ec578).
// Symbols are `*_pa`. A position-independent link refuses `sym - KVA`.
// Early IDT prints `[EARLY-TRAP]` and parks, before KASLR. FPU/SSE stay off (soft-float `x86_64-unknown-none`).

.equ X86_LEVEL, {x86_level}
.equ X86_LIMINE, {x86_limine}
.equ X86_EFI, {x86_efi}
.equ COM1, {com1}
.equ DEBUG_EXIT, 0xF4
.equ KVA, {kva}
.equ R_RELATIVE, {r_relative}
.equ DMB, {dmb}
.equ BOOT_GIB, {boot_gib}
.equ DMB_ROOT_SLOT, ((DMB >> 39) & 511)
.if (DMB >> 30) & 511
.error "DIRECT_MAP_BASE must be 512 GiB-aligned: its slot reuses the 1:1 PDPT"
.endif
.if ((DMB >> 48) & 511) - ((KVA >> 48) & 511)
.error "DIRECT_MAP_BASE and KERNEL_VA_OFFSET must share their PML5 slot (one PML4 under LA57)"
.endif
// linker-x86_64.ld ASSERTs its literal against this: a drift fails to link.
.globl _kernel_va_offset_check
.set _kernel_va_offset_check, {kva}
// The linker scripts refuse an image the other CPUs' start tables cannot map.
.globl _x86_image_max_check
.set _x86_image_max_check, {image_max}
.equ KVA_ROOT_SLOT, ((KVA >> 39) & 511)
.equ KVA_LA57_SLOT, ((KVA >> 48) & 511)
.equ KVA_PDPT_SLOT, ((KVA >> 30) & 511)
.equ KVA_GIBS, ((~KVA + 1) >> 30)
.if KVA_GIBS > BOOT_GIB
.error "KERNEL_VA_OFFSET maps more than the GiBs boot.S's identity PDs cover"
.endif
.if KVA_PDPT_SLOT + KVA_GIBS > 512
.error "KERNEL_VA_OFFSET's map runs past the end of its PDPT"
.endif

// COM1 8N1 at 115200. Same bytes in 32-bit and 64-bit code. %al and %dx are scratch.
.macro COM1_INIT
    movw $(COM1 + 3), %dx
    movb $0x80, %al
    outb %al, %dx
    movw $COM1, %dx
    movb $1, %al
    outb %al, %dx
    movw $(COM1 + 1), %dx
    xorb %al, %al
    outb %al, %dx
    movw $(COM1 + 3), %dx
    movb $0x03, %al
    outb %al, %dx
.endm
.macro COM1_PUTC
    movw $(COM1 + 5), %dx
19: inb %dx, %al
    testb $0x20, %al
    jz 19b
    movw $COM1, %dx
    movb %bl, %al
    outb %al, %dx
.endm

.section .note.Xen, "a", @note
    .balign 4
    .long 4
    .long 4
    .long 18
    .asciz "Xen"
    .balign 4
    .long _start_pa
    .balign 4

.section .text.boot, "ax"
.code32
.globl _start
_start:
    cli
    cld
    movl $_stack_end_pa, %esp
    movl %ebx, pvh_start_info_pa

.if X86_LEVEL >= 2
    movl $1, %eax
    cpuid
    andl $0x00982201, %ecx
    cmpl $0x00982201, %ecx
    jne refuse_baseline
    movl $0x80000001, %eax
    cpuid
    testl $1, %ecx
    jz refuse_baseline
.endif
.if X86_LEVEL >= 3
    // XSAVE, not OSXSAVE: OSXSAVE mirrors CR4.OSXSAVE, still clear, so the test refused every CPU.
    movl $1, %eax
    cpuid
    andl $0x34401000, %ecx
    cmpl $0x34401000, %ecx
    jne refuse_baseline
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    andl $0x00000128, %ebx
    cmpl $0x00000128, %ebx
    jne refuse_baseline
    movl $0x80000001, %eax
    cpuid
    testl $0x20, %ecx
    jz refuse_baseline
.endif
.if X86_LEVEL >= 4
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    andl $0xD0030000, %ebx
    cmpl $0xD0030000, %ebx
    jne refuse_baseline
.endif

    movl $_bss_start_pa, %edi
    movl $_bss_end_pa, %ecx
    subl %edi, %ecx
    xorl %eax, %eax
    rep stosb

    // PML4[0] is the 1:1 map. DMB reuses that PDPT. KVA hangs its own. Leaves are 2 MiB.
    movl $boot_pml4_pa, %ebp
    movl $boot_pdpt_pa, %eax
    orl $0x3, %eax
    movl %eax, (%ebp)
    movl $boot_pdpt_hi_pa, %eax
    orl $0x3, %eax
    movl %eax, (KVA_ROOT_SLOT * 8)(%ebp)
    movl $boot_pdpt_pa, %eax
    orl $0x3, %eax
    movl %eax, (DMB_ROOT_SLOT * 8)(%ebp)
    movl $boot_pdpt_pa, %ebp
    movl $(boot_pdpt_hi_pa + KVA_PDPT_SLOT * 8), %edi
    xorl %esi, %esi
1:  movl %esi, %eax
    shll $12, %eax
    addl $boot_pd_pa, %eax
    orl $0x3, %eax
    movl %eax, (%ebp,%esi,8)
    cmpl $KVA_GIBS, %esi
    jae 3f
    movl %eax, (%edi,%esi,8)
3:  incl %esi
    cmpl $4, %esi
    jne 1b
    movl $boot_pd_pa, %ebp
    xorl %esi, %esi
2:  movl %esi, %eax
    shll $21, %eax
    orl $0x83, %eax                  // P | RW | PS
    movl %esi, %edx
    shrl $11, %edx                   // bits 32..33 of the 2 MiB frame
    movl %eax, (%ebp,%esi,8)
    movl %edx, 4(%ebp,%esi,8)
    incl %esi
    cmpl $(BOOT_GIB * 512), %esi
    jne 2b

    // CR4.LA57 can change only with long mode off. Both PML5 slots name this PML4.
    movl $boot_pml4_pa, %edi        // the root CR3 gets
    cmpl $0, AZOS_X86_LA57_POLICY_pa
    je la57_done
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    testl $(1 << 16), %ecx           // CPUID.(7,0):ECX.LA57
    jz la57_done
    movl $boot_pml4_pa, %eax
    orl $0x3, %eax
    movl $boot_pml5_pa, %ebp
    movl %eax, (%ebp)
    movl %eax, (KVA_LA57_SLOT * 8)(%ebp)
    movl %cr4, %eax
    orl $(1 << 12), %eax             // LA57
    movl %eax, %cr4
    movl %ebp, %edi
la57_done:

    movl %cr4, %eax
    orl $(1 << 5), %eax              // PAE
    movl %eax, %cr4
    movl %edi, %cr3
    movl $0xC0000080, %ecx           // EFER
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax   // LME | NXE
    wrmsr
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16) | 1), %eax   // PG | WP | PE
    movl %eax, %cr0
    lgdt gdt64_ptr_pa
    ljmp $0x08, $long_entry_pa

refuse_baseline:
    COM1_INIT
    movl $refuse_msg_pa, %esi
3:  movb (%esi), %bl
    testb %bl, %bl
    jz 5f
    COM1_PUTC
    incl %esi
    jmp 3b
5:  movw $DEBUG_EXIT, %dx
    movl $0x1, %eax                  // QEMU exit status (1 << 1) | 1 = 3
    outl %eax, %dx
6:  cli
    hlt
    jmp 6b

.code64
.globl long_entry
long_entry:
    call early_idt_load
.if {kaslr}
    // The linker leaves every relocated word zero. Each gets its link address, which the boot map already reaches, so Rust that
    // runs before the slide may load one. Still on the 1:1 map, RIP-relative.
    leaq __rela_start(%rip), %rax
    leaq __rela_end(%rip), %rcx
    leaq _text_start(%rip), %rdx     // image (physical)
    leaq _kernel_end(%rip), %rsi
    movabsq $KVA, %rdi
relocate_in_place:
    cmpq %rcx, %rax
    jae relocated_in_place
    movq (%rax), %r8                 // r_offset
    subq %rdi, %r8
    cmpq %rdx, %r8                   // a word outside the image is left for the walk to refuse
    jb 1f
    cmpq %rsi, %r8
    jae 1f
    cmpq $R_RELATIVE, 8(%rax)        // r_info; any other kind too
    jne 1f
    movq 16(%rax), %r9               // r_addend
    movq %r9, (%r8)
1:  addq $24, %rax
    jmp relocate_in_place
relocated_in_place:
    leaq _text_start(%rip), %rdi
    leaq _kernel_end(%rip), %rsi
    leaq __rela_start(%rip), %rdx
    leaq __rela_end(%rip), %rcx
    leaq boot_pdpt_hi(%rip), %r8
    leaq boot_pd_img(%rip), %r9
    call x86_64_early_kaslr
.endif
// Leave the 1:1 half. GDTR must name the high GDT before the kernel tables drop it.
    movabsq $long_entry_high, %rax
    jmpq *%rax
long_entry_high:
    call early_idt_load
    lgdt gdt64_ptr_high(%rip)
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %fs
    movw %ax, %gs
    // "STAKSTAK" so a later report can see how deep kernel_main went. The 32-bit pushes are dead.
    movabsq $_stack_redzone, %rdi
    movabsq $_stack_end, %rcx
    subq %rdi, %rcx
    shrq $3, %rcx
    movabsq $0x5354414B5354414B, %rax
    cld
    rep stosq
    movabsq $_stack_end, %rax
    movq %rax, %rsp
    // `%gs:0` is the boot CPU id.
    movabsq $X86_64_PERCPU, %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000101, %ecx
    wrmsr

    xorl %edi, %edi                  // hart_id
    movl pvh_start_info(%rip), %esi  // fw_table: the PVH start_info
    call kernel_main
8:  cli
    hlt
    jmp 8b

// Gates are RIP-relative: a slid image's absolute words are not relocated yet. Needs our GDT.
early_idt_load:
    leaq boot_idt(%rip), %rdi
    leaq exc_stub_table(%rip), %rsi
    leaq exc_0(%rip), %r8
    xorl %ecx, %ecx
7:  movslq (%rsi,%rcx,4), %rax
    addq %r8, %rax
    movw %ax, (%rdi)                 // offset 15:0
    movw $0x08, 2(%rdi)              // kernel code selector
    movw $0x8E00, 4(%rdi)            // present, DPL0, 64-bit interrupt gate
    shrq $16, %rax
    movw %ax, 6(%rdi)                // offset 31:16
    shrq $16, %rax
    movl %eax, 8(%rdi)               // offset 63:32
    movl $0, 12(%rdi)
    addq $16, %rdi
    incl %ecx
    cmpl $32, %ecx
    jne 7b
    movw $(32 * 16 - 1), x86_early_idtr(%rip)
    leaq boot_idt(%rip), %rax
    movq %rax, x86_early_idtr+2(%rip)
    lidt x86_early_idtr(%rip)
.if {early_trap_canary}
    // x86-early-trap-canary: write the unmapped top user page on the first load. #PF with an error code and CR2, before KASLR.
    movabsq $0x00007ffffffff000, %rax
    movq %rax, (%rax)
.endif
    ret

// Vectors that push an error code share one path. The others do not.
.macro EXC_NOERR n
exc_\n:
    movl $\n, %eax
    jmp early_trap_noerr
.endm
.macro EXC_ERR n
exc_\n:
    movl $\n, %eax
    jmp early_trap_err
.endm
EXC_NOERR 0
EXC_NOERR 1
EXC_NOERR 2
EXC_NOERR 3
EXC_NOERR 4
EXC_NOERR 5
EXC_NOERR 6
EXC_NOERR 7
EXC_ERR 8
EXC_NOERR 9
EXC_ERR 10
EXC_ERR 11
EXC_ERR 12
EXC_ERR 13
EXC_ERR 14
EXC_NOERR 15
EXC_NOERR 16
EXC_ERR 17
EXC_NOERR 18
EXC_NOERR 19
EXC_NOERR 20
EXC_ERR 21
EXC_NOERR 22
EXC_NOERR 23
EXC_NOERR 24
EXC_NOERR 25
EXC_NOERR 26
EXC_NOERR 27
EXC_NOERR 28
EXC_ERR 29
EXC_ERR 30
EXC_NOERR 31

// COM1 by polling. cause is vector with the error code in the high half. One line at a time if several CPUs trap.
early_trap_err:
    movq (%rsp), %rdx
    shlq $32, %rdx
    orq %rdx, %rax
    movq 8(%rsp), %r9
    jmp 1f
early_trap_noerr:
    movq (%rsp), %r9
1:  movq %rax, %r8
    movq %cr2, %r10
    leaq early_trap_lock(%rip), %r11
2:  lock btsl $0, (%r11)
    jnc 3f
    pause
    jmp 2b
3:  COM1_INIT
    leaq early_trap_msg(%rip), %rsi
4:  movb (%rsi), %bl
    incq %rsi
    testb %bl, %bl
    jz 8f
    cmpb $'%', %bl
    je 5f
    COM1_PUTC
    jmp 4b
5:  movl $60, %ecx
6:  movq %r8, %rbx
    shrq %cl, %rbx
    andb $15, %bl
    addb $'0', %bl
    cmpb $'9', %bl
    jbe 7f
    addb $('a' - '9' - 1), %bl
7:  COM1_PUTC
    subl $4, %ecx
    jns 6b
    movq %r9, %r8
    movq %r10, %r9
    jmp 4b
8:  movl $0, (%r11)
9:  cli
    hlt
    jmp 9b

.section .rodata
.balign 8
// Offsets from exc_0: no relocation, valid at any address the image runs at.
exc_stub_table:
    .long exc_0 - exc_0, exc_1 - exc_0, exc_2 - exc_0, exc_3 - exc_0
    .long exc_4 - exc_0, exc_5 - exc_0, exc_6 - exc_0, exc_7 - exc_0
    .long exc_8 - exc_0, exc_9 - exc_0, exc_10 - exc_0, exc_11 - exc_0
    .long exc_12 - exc_0, exc_13 - exc_0, exc_14 - exc_0, exc_15 - exc_0
    .long exc_16 - exc_0, exc_17 - exc_0, exc_18 - exc_0, exc_19 - exc_0
    .long exc_20 - exc_0, exc_21 - exc_0, exc_22 - exc_0, exc_23 - exc_0
    .long exc_24 - exc_0, exc_25 - exc_0, exc_26 - exc_0, exc_27 - exc_0
    .long exc_28 - exc_0, exc_29 - exc_0, exc_30 - exc_0, exc_31 - exc_0
early_trap_msg:
    .asciz "\r\n[EARLY-TRAP] cause=0x% pc=0x% addr=0x%: trap before the kernel's vector, cpu parked\r\n"
.globl refuse_msg
refuse_msg:
    .asciz "\r\n[X86] CPU below the configured baseline (Kconfig X86_64_LEVEL): refusing to boot\r\n"

.balign 8
.globl gdt64, gdt64_ptr
gdt64:
    .quad 0
    .quad 0x00209A0000000000         // 0x08: 64-bit code, DPL0
    .quad 0x0000920000000000         // 0x10: data
gdt64_ptr:
    .word gdt64_ptr - gdt64 - 1
    .long gdt64_pa
.balign 8
gdt64_ptr_high:
    .word gdt64_ptr - gdt64 - 1
    .quad gdt64

.if {kaslr}
.extern x86_64_early_kaslr
.extern __rela_start
.extern __rela_end
.endif

.section .data
.balign 4
// Limine's Rust half fills this the same way the PVH stage does.
.globl pvh_start_info
pvh_start_info:
    .long 0

.section .bss
.balign 4096
.globl boot_pml5
boot_pml5:
    .skip 4096
.globl boot_pml4, boot_pdpt, boot_pdpt_hi, boot_pd
boot_pml4:
    .skip 4096
boot_pdpt:
    .skip 4096
boot_pdpt_hi:
    .skip 4096
boot_pd:
    .skip 4096 * BOOT_GIB
.if {kaslr}
// 2 MiB leaves for a slid image, hung from boot_pdpt_hi.
.globl boot_pd_img
boot_pd_img:
    .skip 4096
.endif
boot_idt:
    .skip 32 * 16
// An AP loads this too. The lock keeps each CPU's line whole.
.globl x86_early_idtr
.balign 8
x86_early_idtr:
    .skip 16
early_trap_lock:
    .skip 4

// Limine's GDT selector is not ours: far return reloads CS. PGE off around CR3 flushes the loader's global pages.
// Static stack: the loader's stack is only in its own tables.
.if X86_LIMINE
.section .text.boot, "ax"
.code64
.globl _limine_start
_limine_start:
    endbr64                          // CFI landing pad (Kconfig X86_CET_IBT)
    cli
    cld
    leaq limine_stack_end(%rip), %rsp
    xorl %ebp, %ebp
    lgdt gdt64_ptr_high(%rip)
    pushq $0x08
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:  call early_idt_load
    call limine_prepare
    movq %rax, %r8                   // CR3
    movl $0xC0000080, %ecx           // EFER
    rdmsr
    orl $(1 << 11), %eax             // NXE
    wrmsr
    movq %cr4, %rdx
    movq %rdx, %rcx
    andq $-129, %rcx                 // ~(1 << 7): PGE off, flushes global entries
    movq %rcx, %cr4
    movq %r8, %cr3
    movq %rdx, %cr4
    jmp long_entry_high

.section .bss
.balign 16
// 16 KiB overflowed into boot_idt and boot_pd. The live snapshot came back as page-table entries.
limine_stack:
    .skip 65536
limine_stack_end:
.endif

// UEFI x64 has already exited boot services. Enter the existing PVH CPU
// setup with its own GDT, a low stack and no inherited paging policy.
.if X86_EFI
.section .text.boot, "ax"
.code64
.globl _efi_start
_efi_start:
    endbr64
    cli
    cld
    movl %edi, %ebx                 // PVH-shaped handoff, below 1 GiB
    movl $_stack_end_pa, %esp
    movq %cr3, %rcx
    andq $-4096, %rcx
    movq %rcx, %cr3
    movq %cr4, %rax
    andq $~((1 << 17) | (1 << 23) | (1 << 7)), %rax // PCIDE, CET, PGE
    movq %rax, %cr4
    leaq efi_gdt(%rip), %rax
    subq $16, %rsp
    movw $(efi_gdt_end - efi_gdt - 1), (%rsp)
    movq %rax, 2(%rsp)
    lgdt (%rsp)
    addq $16, %rsp
    pushq $0x08
    leaq efi_compat(%rip), %rax
    pushq %rax
    lretq
.code32
efi_compat:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    movl %cr0, %eax
    andl $0x7fffffff, %eax           // leave IA-32e paging before changing LA57
    movl %eax, %cr0
    movl $0xc0000080, %ecx
    rdmsr
    andl $~(1 << 8), %eax            // LME
    wrmsr
    xorl %eax, %eax
    movl %eax, %cr4
    jmp _start
.balign 8
efi_gdt:
    .quad 0
    .quad 0x00cf9b000000ffff        // flat 32-bit code
    .quad 0x00cf93000000ffff        // flat 32-bit data
efi_gdt_end:
.code64                        // the following global_asm is 64-bit
.endif
