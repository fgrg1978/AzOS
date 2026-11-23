// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//
// x86_64 boot entry (AT&T syntax; `global_asm!(.., options(att_syntax))`).
//
// Entered through PVH (QEMU `-kernel` on `-M microvm`, qboot): the ELF note
// below names the 32-bit physical entry `_start`. The CPU arrives in 32-bit
// protected mode, flat segments, paging off, interrupts off, %ebx = the
// physical address of the `hvm_start_info` (magic 0x336ec578).
//
// Exports:
//   _start                 boot CPU entry (the PVH note's target)
//   (the AP entry `_secondary_start` is entry/x86_64/asm/ap_entry.S, reached
//    through arch/x86_64/src/ext/ap_trampoline.S)
//   _limine_start          boot CPU entry of the Limine build (Kconfig
//                          X86_BOOT_LIMINE; linker-x86_64-limine.ld ENTRY);
//                          the end of this file
// Calls:
//   kernel_main(hart_id = 0, fw_table = start_info)
//
// The image is LINKED at KVA (= `azos_arch::mmu::KERNEL_VA_OFFSET`, the top
// 2 GiB) above the physical address PVH loaded it at (linker-x86_64.ld), and
// the 32-bit stage runs with paging off: every symbol it names is written
// `<sym>_pa`, its physical address, an absolute symbol the linker script
// defines (arch/x86_64/boot/boot-pa-x86_64.ld: `sym - KVA` would be an absolute
// relocation a position-independent link, Kconfig KASLR, refuses).
//
// Boot CPU, in order:
//   1. 32-bit stack; save start_info.
//   2. The Kconfig BASELINE (X86_64_LEVEL), from CPUID, before any code
//      compiled for it runs; below it, print why on COM1 and stop (exit
//      through isa-debug-exit when QEMU has one, then halt).
//   3. Clear .bss; page tables in 2 MiB pages: 0..BOOT_GIB GiB 1:1 (PML4[0]: the
//      code running now, the firmware tables `firmware::platform::discover`
//      reads by physical address, the LAPIC/IOAPIC/HPET windows); the same
//      PDPT again at DMB, the direct map (PML4[273]: the frames the PMM and
//      `vmm::init` touch before the kernel's tables are live); and PA
//      0..2 GiB at KVA (PML4[511], PDPT[510..511] -> the first two identity
//      PDs: the kernel image, where Rust runs).
//      With Kconfig X86_LA57 allowing it and CPUID reporting it, a PML5
//      above that PML4 (slots 0 and 511 both name it) and CR4.LA57
//      (5-level paging; mmu.rs reads CR4).
//   4. CR4.PAE, CR3, EFER.LME|NXE, CR0.PG|WP, the 64-bit GDT, far jump.
//   5. 64-bit, still at the physical address: the early IDT (every
//      exception vector prints `[EARLY-TRAP]` on COM1 and parks the CPU: no
//      triple fault), before KASLR; jump to the link address, load it again
//      there, reload GDTR with the GDT's high address. The 1:1 half stays
//      until `vmm::enable_paging` installs the kernel's own tables, whose
//      low half holds device windows only (`restrict_low_half` reads that
//      back); the APs start on tables of their own (smp.rs).
//      Then data segments, stack, GS base = the boot CPU's PerCpu
//      (Cpu::hart_id reads id 0 from it). The early IDT stays until trap_init
//      loads the real one (entry/x86_64/ext/cpu_init.rs); an AP loads it first
//      too (arch/x86_64/src/ext/ap_trampoline.S), until it takes the real one.
//   6. call kernel_main; halt if it returns.
// The FPU/SSE state is not enabled here: the kernel is soft-float
// (x86_64-unknown-none). trap_init enables it for ring 3 (fpu.rs).

.equ X86_LEVEL, {x86_level}
.equ X86_LIMINE, {x86_limine}
.equ COM1, {com1}
.equ DEBUG_EXIT, 0xF4
.equ KVA, {kva}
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
// The PML4 (and PML5) slot and the first PDPT slot of KVA, and the GiBs of
// physical memory mapped there (one identity PD each, BOOT_GIB below).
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

// COM1 to 8N1, 115200, and one byte (%bl) out by polling; %al and %dx are
// scratch. The same encoding in 32- and 64-bit code.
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

// ── PVH ELF note: XEN_ELFNOTE_PHYS32_ENTRY (18) ─────────────────────────────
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

    // ── 2. baseline: CPUID bits of the configured level ─────────────────
.if X86_LEVEL >= 2
    // v2: CPUID.1:ECX SSE3(0) SSSE3(9) CX16(13) SSE4.1(19) SSE4.2(20) POPCNT(23)
    movl $1, %eax
    cpuid
    andl $0x00982201, %ecx
    cmpl $0x00982201, %ecx
    jne refuse_baseline
    // CPUID.80000001:ECX LAHF/SAHF(0)
    movl $0x80000001, %eax
    cpuid
    testl $1, %ecx
    jz refuse_baseline
.endif
.if X86_LEVEL >= 3
    // v3: CPUID.1:ECX FMA(12) MOVBE(22) XSAVE(26) AVX(28) F16C(29).
    // XSAVE, not OSXSAVE(27): OSXSAVE mirrors CR4.OSXSAVE, which nothing
    // has set yet, so testing it refused every CPU. The XCR0 YMM state is
    // checked from Rust (features::check_baseline, CPUID 0xD).
    movl $1, %eax
    cpuid
    andl $0x34401000, %ecx
    cmpl $0x34401000, %ecx
    jne refuse_baseline
    // CPUID.7.0:EBX BMI1(3) AVX2(5) BMI2(8)
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    andl $0x00000128, %ebx
    cmpl $0x00000128, %ebx
    jne refuse_baseline
    // CPUID.80000001:ECX LZCNT(5)
    movl $0x80000001, %eax
    cpuid
    testl $0x20, %ecx
    jz refuse_baseline
.endif
.if X86_LEVEL >= 4
    // v4: CPUID.7.0:EBX AVX512F(16) AVX512DQ(17) AVX512CD(28) AVX512BW(30) AVX512VL(31)
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    andl $0xD0030000, %ebx
    cmpl $0xD0030000, %ebx
    jne refuse_baseline
.endif

    // ── 3. clear .bss, build the 1:1 and the high map ───────────────────
    movl $_bss_start_pa, %edi
    movl $_bss_end_pa, %ecx
    subl %edi, %ecx
    xorl %eax, %eax
    rep stosb

    // PML4[0] -> PDPT; PDPT[0..BOOT_GIB) -> PD0..; PDn[j] = 2 MiB leaf
    movl $boot_pml4_pa, %ebp
    movl $boot_pdpt_pa, %eax
    orl $0x3, %eax
    movl %eax, (%ebp)
    // PML4[KVA_ROOT_SLOT] -> PDPT_HI; PDPT_HI[KVA_PDPT_SLOT + k] -> PDk
    movl $boot_pdpt_hi_pa, %eax
    orl $0x3, %eax
    movl %eax, (KVA_ROOT_SLOT * 8)(%ebp)
    // PML4[DMB_ROOT_SLOT] -> the 1:1 PDPT: PA 0..BOOT_GIB GiB at DMB too.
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

    // LA57 (Kconfig X86_LA57, AZOS_X86_LA57_POLICY: 0 n, 1 probe,
    // 2 require): CR4.LA57 can change only with long mode off, so the
    // depth is chosen here. PML5[0] -> the PML4 above; CR3 names the PML5.
    // A `require` on a CPU without it is refused by the mmu_enabled hook.
    // PML5[0] (the 1:1 half) and PML5[KVA_LA57_SLOT] (KVA) both name the
    // PML4: its slots 0 and KVA_ROOT_SLOT are the two halves.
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

    // ── 4. long mode ────────────────────────────────────────────────────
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

// Below the baseline: say why on COM1 (8N1, 115200) and stop.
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
    // ── Virtual KASLR (Kconfig KASLR not n) ─────────────────────────────
    //
    // The image is linked position-independent at KVA + its physical place.
    // Here, still at the physical address (the 1:1 half, RIP-relative), the
    // boot CPU picks a random base for it in the first GiB of the top 2 GiB,
    // applies the image's R_X86_64_RELATIVE relocations (the delta is 0 when
    // no seed was found under `probe`; the walk still runs, because the
    // linker leaves a RELA target zero) and, when it slid the image, hangs a
    // page directory for it from the top-2-GiB PDPT and records the slide
    // (mmu::set_image_slide). Every operand is a RIP-relative physical
    // address, so nothing here reads a pointer the relocations have not
    // fixed. rsp is the physical boot stack the 32-bit stage set. A
    // `require` that cannot be met stops inside, on COM1.
    leaq _text_start(%rip), %rdi     // image (physical)
    leaq _kernel_end(%rip), %rsi
    leaq __rela_start(%rip), %rdx
    leaq __rela_end(%rip), %rcx
    leaq boot_pdpt_hi(%rip), %r8
    leaq boot_pd_img(%rip), %r9
    call x86_64_early_kaslr
.endif
    // Still at the physical address (the 1:1 half): go to the link address
    // (the slid one, once the relocation above has applied to this operand),
    // then point GDTR at the GDT's own high address, so nothing the boot
    // CPU holds names the 1:1 half once the kernel's tables replace it.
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
    // Paint the boot stack and the red zone under it (BOOT_STACK_PAINT,
    // "STAKSTAK") before anything runs on it in long mode, so
    // `boot_stack_report` (kernel/src/boot/stacks.rs) can read back how deep
    // kernel_main went; nothing pushed by the 32-bit path is used again.
    movabsq $_stack_redzone, %rdi
    movabsq $_stack_end, %rcx
    subq %rdi, %rcx
    shrq $3, %rcx
    movabsq $0x5354414B5354414B, %rax
    cld
    rep stosq
    movabsq $_stack_end, %rax
    movq %rax, %rsp
    // GS base = the boot CPU's PerCpu (X86_64_PERCPU[0], ext/cpu_init.rs): its
    // first word, the CPU id 0, is Cpu::hart_id / percpu_base (`%gs:0`), as
    // tp is on riscv64 and TPIDR_EL1 on aarch64.
    movabsq $X86_64_PERCPU, %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000101, %ecx
    wrmsr

    // ── 6. Rust ─────────────────────────────────────────────────────────
    xorl %edi, %edi                  // hart_id
    movl pvh_start_info(%rip), %esi  // fw_table: the PVH start_info
    call kernel_main
8:  cli
    hlt
    jmp 8b

// ── the early IDT: vectors 0..31 print [EARLY-TRAP] and park ────────────
//
// Its 32 gates name the stubs at the address this runs at (RIP-relative: the
// physical one before the jump to the link address, the slid link one after,
// and a slid image's absolute words are not relocated yet the first time),
// in the kernel code selector, so it runs only after our GDT is live.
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
    // Cargo feature x86-early-trap-canary: a write to the top user page,
    // which no boot table maps, on the first load: a #PF with an error code
    // and CR2, on PVH before KASLR and on Limine before limine_prepare.
    movabsq $0x00007ffffffff000, %rax
    movq %rax, (%rax)
.endif
    ret

// A stub puts its vector in %eax; the vectors with an error code take the
// common path that reads it.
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

// Nothing beyond the frame the CPU pushed is assumed of the stack, nor any
// console of the kernel's: the line goes out on COM1 by polling, with
// cause = vector | error code << 32, pc = the faulting RIP, addr = CR2. CPUs
// that trap together print one line each, in turn.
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
    cmpb $'%', %bl                   // the next value, as 16 hex digits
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
// Global: the Limine entry's Rust half (ext/limine.rs) fills the tables below and
// this word, exactly as the PVH stage above does.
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
// The slid image's page directory (Kconfig KASLR): 2 MiB blocks of the image
// at its new base, hung from boot_pdpt_hi by `x86_64_early_kaslr`.
.globl boot_pd_img
boot_pd_img:
    .skip 4096
.endif
boot_idt:
    .skip 32 * 16
// The early IDT's descriptor, which an AP loads too, and the lock that keeps
// each CPU's [EARLY-TRAP] line whole.
.globl x86_early_idtr
.balign 8
x86_early_idtr:
    .skip 16
early_trap_lock:
    .skip 4

// ── Limine entry (Kconfig X86_BOOT_LIMINE) ──────────────────────────────────
//
// Limine enters in 64-bit mode, paging on (ITS higher-half map of the image
// at the physical address it chose, plus its HHDM), IF clear, its own GDT,
// IDT and stack, rdi/rsi unspecified. The image is linked for the top 2 GiB
// at a fixed virtual address and runs wherever the loader put it:
// `limine_prepare` (kernel/src/entry/x86_64/ext/limine.rs) reads the responses,
// records the slide between that place and the one the link address implies
// (`azos_arch::mmu::image_phys`), builds the image map, fills boot_pml4..
// and pvh_start_info, and returns the CR3 value. Nothing is copied. Here:
//   1. a static stack (the loader's is in memory its tables alone map);
//   2. our GDT and a far return to reload CS (the loader's selector index
//      is not in it), then the early IDT, so a fault in limine_prepare is
//      reported; both are in the image, at the address our map gives it too;
//   3. limine_prepare;
//   4. EFER.NXE (our tables carry no NX bit, but the kernel's will), CR4.PGE
//      off around the CR3 write (the loader may have used global pages: only
//      this flushes them), CR3. The next instruction is fetched from the
//      same virtual address, now through our image map;
//   5. the PVH path's 64-bit tail (`long_entry_high`: early IDT, segments,
//      painted stack, GS base, kernel_main). Nothing read off the stack is
//      relied on between the CR3 write and that tail: the static stack is in
//      the image, mapped the same way.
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
// 64 KiB: limine_prepare holds the loader-answer Snapshot (several KiB: the
// memory map array) by value more than once; 16 KiB overflowed downward into
// boot_idt and boot_pd, the page-table rows build_tables then wrote over the
// live Snapshot, and the PVH-shaped record came out as page-table entries.
limine_stack:
    .skip 65536
limine_stack_end:
.endif
