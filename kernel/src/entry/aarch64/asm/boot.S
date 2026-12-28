// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// x0 is the FDT for an Image boot (Documentation/arch/arm64/booting.rst). An ELF `-kernel` leaves x0 = 0.
// An ELF boot has no device tree and no command line (`init=`, `canary=`). Boot the Image.
// Only the boot CPU enters `_start`. A secondary enters `_aarch64_secondary_entry` with `context_id` = hart id.

.equ MAX_HARTS, {max_harts}
.equ CURRENTEL_EL2, 2 << 2

// `_early_vectors` until the image runs at its link address. `_vectors` reads absolute addresses that are not mapped yet. Clobbers x9, x10.
.macro azos_early_vectors
    adrp    x9, _early_vectors
    add     x9, x9, :lo12:_early_vectors
    msr     VBAR_EL1, x9
    mrs     x10, CurrentEL
    cmp     x10, #CURRENTEL_EL2
    b.ne    8f
    msr     VBAR_EL2, x9
8:
    isb
.endm

// TCR2_EL1 is UNKNOWN at reset. PIE, POE and D128 change the identity map. Skip when the hv stub or the split monitor owns it. Clobbers x9, x10.
.macro azos_tcr2_zero
.if !{hyp_mon}
    mrs     x9, S3_0_C0_C7_3         // ID_AA64MMFR3_EL1
    ubfx    x9, x9, #0, #4           // TCRX
    cbz     x9, 9f
.if {hv}
    adrp    x10, azos_hv_state
    ldrb    w10, [x10, :lo12:azos_hv_state]
    cbnz    w10, 9f
.endif
    msr     S3_0_C2_C0_3, xzr        // TCR2_EL1
    isb
9:
.endif
.endm

.section .text.boot
.globl _start
_start:
    // Magic at 0x38 is what makes the loader pass the FDT in x0. `code0` is executed, so it branches past the header.
    b       _entry_after_header      // code0: skip the header
    .long   0                        // code1: reserved
    .quad   _text_offset             // 0x08: image load offset from _dram_base
    .quad   _image_size              // 0x10: effective image size (bss/stack included)
    .quad   0x2                      // 0x18: flags — LE (bit0=0), placement=1 (bit1)
    .quad   0                        // 0x20: res2
    .quad   0                        // 0x28: res3
    .quad   0                        // 0x30: res4
    .byte   0x41, 0x52, 0x4d, 0x64   // 0x38: magic "ARM\x64" (little-endian 0x644d5241)
    .long   0                        // 0x3c: res5 (PE/COFF offset — unused, no PE header)

_entry_after_header:
    azos_early_vectors
    // x19 is callee-saved. The drop trampoline clobbers x10-x12.
    mov     x19, x0

    // One-gigabyte identity window. Base is the PC rounded down. `text_offset` is ignored: Pi firmware loads at its own address.
    adrp    x22, _start
    add     x22, x22, :lo12:_start
    lsr     x23, x22, #{boot_window_shift}
    lsl     x23, x23, #{boot_window_shift}

    // The platform PL011 is no early console where it may be RAM: at or above the image's RAM base (a Raspberry Pi's RAM starts at 0).
    adrp    x9, AZOS_EARLY_UART
    ldr     x10, [x9, :lo12:AZOS_EARLY_UART]
    cmp     x10, x23
    b.lo    1f
    str     xzr, [x9, :lo12:AZOS_EARLY_UART]
1:

    // No MPIDR test and no election: exclusives are IMPLEMENTATION DEFINED with the MMU off.
    // Logical CPU 0, not the affinity. An affinity indexes every per-CPU table out of range.
    mov     x20, #0

    // x19 and x20 survive the drop (callee-saved).
    mrs     x9, CurrentEL
    lsr     x9, x9, #2
    mov     w21, #0
    cmp     x9, #2
    b.ne    1f
    mov     w21, #1
    bl      _azos_drop_to_el1
    azos_early_vectors               // entered with HCR_EL2.E2H=1, VBAR_EL1 named VBAR_EL2
1:
    adrp    x0, boot_entry_el
    add     x0, x0, :lo12:boot_entry_el
    strb    w21, [x0]

    // After the drop. At EL2 with HCR_EL2.E2H=1 the EL1 names alias EL2, so TPIDR_EL1 would keep its UNKNOWN reset value.
    msr     TPIDR_EL1, x20

    // CPACR_EL1.FPEN = 0b01 (bits [21:20]): EL1 may use FP/SIMD, EL0 traps (EC 0x07). ZEN [17:16] and SMEN [25:24] stay 0.
    // a canary that forced a stack fill vectorised it to NEON and trapped (EC 0x07) when this write was missing on the EL1 path.
    movz    x9, #0x10, lsl #16
    msr     CPACR_EL1, x9
    isb

    // FEAT_PAN is Armv8.1: `MSR PAN` is UNDEFINED on Cortex-A53/A72. ID_AA64MMFR1_EL1.PAN [23:20] must be non-zero.
    // `pan_unprobed` is the canary
    // (`a64-pan-unprobed-canary`): the instruction back without the probe.
    // SCTLR_EL1.SPAN = 0 so an exception from EL0 sets PSTATE.PAN. The EL1 entry path otherwise keeps the firmware word.
    // The canary (`el0-state-canary`) skips the write.
    movz    x9, #{sctlr_lo}
    movk    x9, #{sctlr_hi}, lsl #16
.if {pan_allowed}
.if {pan_unprobed} == 0
    mrs     x10, ID_AA64MMFR1_EL1
    ubfx    x10, x10, #20, #4
    cbz     x10, 1f
.endif
    .arch_extension pan
    msr     PAN, #1
    bic     x9, x9, #(1 << 23)       // SCTLR_EL1.SPAN = 0
1:
.endif
.if {sctlr_canary} == 0
    msr     SCTLR_EL1, x9
    isb
.endif


    adrp    x0, _stack_end
    add     x0, x0, :lo12:_stack_end
    mov     sp, x0

    // Paint before anything runs here (0x5354414B5354414B, "STAKSTAK").
    adrp    x0, _stack_redzone
    add     x0, x0, :lo12:_stack_redzone
    adrp    x1, _stack_end
    add     x1, x1, :lo12:_stack_end
    movz    x2, #0x5354, lsl #48
    movk    x2, #0x414b, lsl #32
    movk    x2, #0x5354, lsl #16
    movk    x2, #0x414b
paint_stack:
    cmp     x0, x1
    b.hs    paint_stack_done
    str     x2, [x0], #8
    b       paint_stack
paint_stack_done:

    // `. = ALIGN(8)` before `_bss_end` makes the last 8-byte store land on the boundary.
    adrp    x0, _bss_start
    add     x0, x0, :lo12:_bss_start
    adrp    x1, _bss_end
    add     x1, x1, :lo12:_bss_end
clear_bss:
    cmp     x0, x1
    b.hs    clear_bss_done
    str     xzr, [x0], #8
    b       clear_bss
clear_bss_done:

    // Exclusives to Device-nGnRnE are CONSTRAINED UNPREDICTABLE (ARM ARM). The first Rust lock needs Normal memory.
    azos_tcr2_zero
    mov     x0, x23                  // DRAM base
    mov     x1, #0
    bl      aarch64_early_mmu_init
.if {early_trap_canary}
    brk     #0                       // a trap in the early window, MMU on, image not yet relocated
.endif

.if {kaslr}
    // The linker leaves every relocated word zero. Each gets its address where the image runs now, so Rust that runs before the slide may load one.
    // Not before the MMU: a stale cache line could hide a word written uncached. `aarch64_early_mmu_init` loads none (tools/gate/early_boot.py).
    adrp    x0, __rela_start
    add     x0, x0, :lo12:__rela_start
    adrp    x1, __rela_end
    add     x1, x1, :lo12:__rela_end
    adrp    x3, _kernel_end
    add     x3, x3, :lo12:_kernel_end
    ldr     x2, _kernel_link_pa_word
    movz    x4, #(({kernel_va_offset} >> 48) & 0xffff), lsl #48
    movk    x4, #(({kernel_va_offset} >> 32) & 0xffff), lsl #32
    orr     x2, x2, x4
    sub     x2, x22, x2              // run address minus link address
    mov     x4, #{r_relative}
relocate_in_place:
    cmp     x0, x1
    b.hs    relocated_in_place
    ldp     x5, x6, [x0], #16        // r_offset, r_info
    ldr     x7, [x0], #8             // r_addend
    cmp     x6, x4
    b.ne    relocate_in_place        // left for the walk to refuse, as a word outside the image
    add     x5, x5, x2
    cmp     x5, x22
    b.lo    relocate_in_place
    cmp     x5, x3
    b.hs    relocate_in_place
    add     x7, x7, x2
    str     x7, [x5]
    b       relocate_in_place
relocated_in_place:
    // Operands stay physical `adrp`/`add`.
    mov     x0, x19                  // device tree (physical, 0 = none)
    adrp    x1, _start
    add     x1, x1, :lo12:_start     // image start
    adrp    x2, _kernel_end
    add     x2, x2, :lo12:_kernel_end
    adrp    x3, __rela_start
    add     x3, x3, :lo12:__rela_start
    adrp    x4, __rela_end
    add     x4, x4, :lo12:__rela_end
    ldr     x5, _kernel_link_pa_word // where the image was linked to load
    mov     x6, x23                  // DRAM base
    bl      aarch64_early_kaslr
.else
    // Without KASLR the image runs only where it was linked. A different load address is refused on the PL011.
    ldr     x9, _kernel_link_pa_word
    cmp     x9, x22
    b.ne    aarch64_early_misplaced
.endif

    // Primary only. Secondaries attach TTBR1 themselves. The slid image needs its physical extent.
    adrp    x0, _start
    add     x0, x0, :lo12:_start
    adrp    x1, _kernel_end
    add     x1, x1, :lo12:_kernel_end
    mov     x2, x23                  // DRAM base
    bl      aarch64_early_ttbr1_alias

    // Linked high. `br` on an absolute address: a relative `b` would land back in the low alias.
    .globl  _kernel_va_offset_check
    .set    _kernel_va_offset_check, {kernel_va_offset}
    .globl  _azos_page_size_check
    .set    _azos_page_size_check, {page_size}
.if {kaslr}
    // Run VA minus PA. The stack is in the image, so the same bias moves the PC and SP.
    adrp    x10, AZOS_IMAGE_BIAS
    ldr     x10, [x10, :lo12:AZOS_IMAGE_BIAS]
.else
    movz    x10, #(({kernel_va_offset} >> 48) & 0xffff), lsl #48
    movk    x10, #(({kernel_va_offset} >> 32) & 0xffff), lsl #32
.endif
    adr     x9, 1f
    add     x9, x9, x10
    br      x9
1:
    hint    #36                      // bti j: the `br` above is an indirect branch
    // `adrp` from here is the upper-half address. The vector, then the stack, before anything pushes.
    adrp    x9, _vectors
    add     x9, x9, :lo12:_vectors
    msr     VBAR_EL1, x9
    isb
    mov     x9, sp
    add     x9, x9, x10
    mov     sp, x9

    // Last point with no signed frame. The EnIA flip is its own leaf: it must not return through a frame that signed.
    mov     x0, #1                   // the boot CPU
    bl      azos_spec_apply          // PSTATE.SSBS = 0 where FEAT_SSBS (A64_MIT_SSB)
    mov     x0, #1                   // the boot CPU makes the key
    bl      azos_cfi_prepare
    cbz     x0, 1f
    bl      _azos_cfi_enable
1:
    bl      azos_bti_enable          // SCTLR_EL1.BT1 where A64_BTI_ENFORCE asks (nothing is guarded yet)

    mov     x0, x20
    mov     x1, x19
    bl      kernel_main

    // `kernel_main` is `-> !`. A return parks here.
halt:
    wfi
    b       halt

// Out-of-range hart id, and the other refusals. A PE that never gets `CPU_ON` stays in firmware.
_secondary_park:
    wfe
    b       _secondary_park

// `_kernel_link_pa` is absolute, so no relocation touches the word.
.balign 8
_kernel_link_pa_word:
    .quad   _kernel_link_pa

.size _start, . - _start

// `x0` is `context_id` = hart id, not the FDT. `CPU_ON` starts the PE at the primary's exception level.
.globl _aarch64_secondary_entry
.align 2
_aarch64_secondary_entry:
    // `bti jc` (HINT #38) is a no-op without FEAT_BTI.
    hint    #38                      // bti jc
    azos_early_vectors
    mov     x20, x0

    // Before any index: an out-of-range id points past the table into the next `.bss`.
    mov     x9, #MAX_HARTS
    cmp     x20, x9
    b.hs    _secondary_park


    mrs     x9, CurrentEL
    lsr     x9, x9, #2
    cmp     x9, #2
    b.ne    1f
    bl      _azos_drop_to_el1
    azos_early_vectors               // as the boot CPU's, after its drop
1:
    // TPIDR_EL1 is UNKNOWN after `CPU_ON` (0 on QEMU, where a missing write makes this PE act as hart 0 until `secondary_main`).
    msr     TPIDR_EL1, x20

    // CPACR_EL1 is banked. The primary's write does not reach this PE.
    movz    x9, #0x10, lsl #16
    msr     CPACR_EL1, x9
    isb

    // PAN and SCTLR_EL1 are banked too. Armv8.0 has no FEAT_PAN.
    movz    x9, #{sctlr_lo}
    movk    x9, #{sctlr_hi}, lsl #16
.if {pan_allowed}
.if {pan_unprobed} == 0
    mrs     x10, ID_AA64MMFR1_EL1
    ubfx    x10, x10, #20, #4
    cbz     x10, 1f
.endif
    .arch_extension pan
    msr     PAN, #1
    bic     x9, x9, #(1 << 23)       // SCTLR_EL1.SPAN = 0
1:
.endif
.if {sctlr_canary} == 0
    msr     SCTLR_EL1, x9
    isb
.endif

    // Physical top, cleaned to PoC: this load is MMU-off. 0 parks. An address in `context_id` could not be checked.
    adrp    x0, AZOS_SECONDARY_SP
    add     x0, x0, :lo12:AZOS_SECONDARY_SP
    ldr     x0, [x0, x20, lsl #3]
    cbz     x0, _secondary_park
    mov     sp, x0

    // The boot CPU's identity map while the PC is still low, walked, never written. TTBR1 is banked, so the high half does not exist until this PE writes it. TTBR0 moves only after the jump.
    mov     x1, #1
    azos_tcr2_zero
    bl      aarch64_early_mmu_init
    bl      aarch64_secondary_ttbr1_attach
    cbz     x0, _secondary_park           // no TTBR1 to attach: never run on the boot alias

    movz    x10, #(({kernel_va_offset} >> 48) & 0xffff), lsl #48
    movk    x10, #(({kernel_va_offset} >> 32) & 0xffff), lsl #32
.if {kaslr}
    // x10 is the linear-map offset (the stack is a physical top). x11 is the image bias, read with the MMU on.
    adrp    x11, AZOS_IMAGE_BIAS
    ldr     x11, [x11, :lo12:AZOS_IMAGE_BIAS]
.else
    mov     x11, x10
.endif
    adr     x9, 2f
    add     x9, x9, x11
    br      x9
2:
    hint    #36                      // bti j: the `br` above is an indirect branch
    adrp    x9, _vectors             // the kernel's vector, as the boot CPU's
    add     x9, x9, :lo12:_vectors
    msr     VBAR_EL1, x9
    isb
    mov     x9, sp
    add     x9, x9, x10
    mov     sp, x9

    bl      aarch64_secondary_mmu_init

    mov     x0, #0                   // a secondary: also the firmware workaround and the refusal
    bl      azos_spec_apply
    mov     x0, #0
    bl      azos_cfi_prepare
    cbz     x0, 1f
    bl      _azos_cfi_enable
1:
    bl      azos_bti_enable          // BT1: the boot CPU has guarded the text by now
    bl      aarch64_secondary_stage1 // A64_POE pool lock and A64_S1PIE, as the boot CPU: before any other work

    // A power-down CPU_SUSPEND or a hotplug stop leaves one slot. A first start has none.
    mov     x0, x20
    bl      azos_cpu_resume_check
    cbz     x0, 1f
    b       azos_cpu_resume_restore
1:
    mov     x0, x20
    bl      secondary_main

    // `secondary_main` is `-> !`. A return parks.
    b       _secondary_park

.size _aarch64_secondary_entry, . - _aarch64_secondary_entry

// Spin-table release (`enable-method = "spin-table"`): MMU off, no argument. Bit 63 set means the slot's affinity key is live. Device-type loads see the cleaned line.
.globl _aarch64_spin_pen
.align 2
_aarch64_spin_pen:
    hint    #38                      // bti jc: the firmware's `br`
    azos_early_vectors
    // Aff2:Aff1:Aff0 from MPIDR_EL1[23:0], Aff3 ([39:32]) at [31:24].
    mrs     x9, MPIDR_EL1
    and     x1, x9, #0xffffff
    ubfx    x9, x9, #32, #8
    orr     x1, x1, x9, lsl #24
    adrp    x2, AZOS_SPIN_GO
    add     x2, x2, :lo12:AZOS_SPIN_GO
1:
    mov     x0, #0
2:
    ldr     x3, [x2, x0, lsl #3]
    tbz     x3, #63, 3f
    cmp     w3, w1
    b.eq    _aarch64_secondary_entry
3:
    add     x0, x0, #1
    cmp     x0, #MAX_HARTS
    b.lo    2b
    wfe
    b       1b

.size _aarch64_spin_pen, . - _aarch64_spin_pen

// No stack. Parks when the console is 0 or the trap is in this code. No lock: exclusives are IMPLEMENTATION DEFINED with the MMU off.
.equ PL011_DR, 0x000
.equ PL011_FR, 0x018
.equ PL011_FR_TXFF, 5                // bit: transmit FIFO full

.section .text.vectors, "ax"
.balign 2048
_early_vectors:
.rept 16
    b       _early_trap
    .balign 0x80
.endr

_early_trap:
    mrs     x9, CurrentEL
    cmp     x9, #CURRENTEL_EL2
    b.eq    1f
    mrs     x0, ESR_EL1
    mrs     x1, ELR_EL1
    mrs     x2, FAR_EL1
    b       2f
1:  mrs     x0, ESR_EL2
    mrs     x1, ELR_EL2
    mrs     x2, FAR_EL2
2:  adr     x9, _early_vectors
    adr     x10, _early_trap_end
    cmp     x1, x9
    b.lo    3f
    cmp     x1, x10
    b.lo    _early_park
3:  adrp    x3, AZOS_EARLY_UART
    ldr     x3, [x3, :lo12:AZOS_EARLY_UART]
    cbz     x3, _early_park
    adr     x4, _early_trap_msg
4:  ldrb    w5, [x4], #1
    cbz     w5, _early_park
    cmp     w5, #'%'
    b.eq    5f
    bl      _early_putc
    b       4b
5:  mov     x6, #60                  // '%': the next register, 16 hex digits
6:  lsr     x5, x0, x6
    and     x5, x5, #0xf
    add     x5, x5, #'0'
    cmp     x5, #'9'
    b.ls    7f
    add     x5, x5, #('a' - '9' - 1)
7:  bl      _early_putc
    subs    x6, x6, #4
    b.ge    6b
    mov     x0, x1
    mov     x1, x2
    b       4b

_early_park:
    wfe
    b       _early_park


_early_putc:
    ldr     w7, [x3, #PL011_FR]
    tbnz    w7, #PL011_FR_TXFF, _early_putc
    str     w5, [x3, #PL011_DR]
    ret

// `x0` = msg, `x1` = len. Nothing when no console is known.
.globl azos_early_print
azos_early_print:
    hint    #34                      // bti c
    mov     x8, x30
    adrp    x3, AZOS_EARLY_UART
    ldr     x3, [x3, :lo12:AZOS_EARLY_UART]
    cbz     x3, 2f
    add     x4, x0, x1
1:  cmp     x0, x4
    b.hs    2f
    ldrb    w5, [x0], #1
    bl      _early_putc
    b       1b
2:  ret     x8

_early_trap_msg:
    .asciz  "\r\n[EARLY-TRAP] cause=0x% pc=0x% addr=0x%: trap before the kernel's vector, cpu parked\r\n"
_early_trap_end:

// 1 if the boot took the EL2 trampoline, 0 if entry was already EL1.
.section .data
.align 3
.globl boot_entry_el
boot_entry_el:
    .byte 0

// Physical address. 0 means no early console: before the tree is read, only a QEMU build knows one.
.balign 8
.globl AZOS_EARLY_UART
AZOS_EARLY_UART:
    .quad {early_uart}

.extern _azos_drop_to_el1
.extern _vectors
.extern kernel_main
.extern aarch64_early_mmu_init
.extern azos_spec_apply
.extern azos_cfi_prepare
.extern _azos_cfi_enable
.extern azos_bti_enable
.extern aarch64_secondary_stage1
.extern aarch64_early_ttbr1_alias
.if {kaslr}
.extern aarch64_early_kaslr
.else
.extern aarch64_early_misplaced
.extern AZOS_IMAGE_BIAS
.extern __rela_start
.extern __rela_end
.endif
.extern aarch64_secondary_mmu_init
.extern secondary_main
.extern AZOS_SECONDARY_SP
.extern AZOS_SPIN_GO
