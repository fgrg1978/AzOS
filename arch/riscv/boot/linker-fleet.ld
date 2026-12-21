/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* Fleet (`HWCLASS_SERVER`): 1022M from 0x80200000. OpenSBI owns 0x80000000-0x801FFFFF.
 * The 256 MiB heap is taken after `_kernel_end`, so RAM must cover the image and that heap. */

OUTPUT_ARCH(riscv)
ENTRY(_start)

/* BOOT_STACK_SIZE and BOOT_STACK_REDZONE, one definition. */
INCLUDE kernel/linker-common.ld

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80200000, LENGTH = 1022M
}

SECTIONS
{
    . = 0x80200000;

    _text_start = .;
    .text.boot : ALIGN(4K)
    {
        *(.text.boot)
    } > RAM

    .text : ALIGN(4K)
    {
        *(.text .text.*)
    } > RAM
    /* RX, inside `_text_start.._text_end`, so W^X covers it. Zero-filled: a stray jump traps. */
    .text.patch_pool : ALIGN(4K)
    {
        __patch_pool_start = .;
        KEEP(*(.patch_pool_anchor))
        FILL(0)
        . += DEFINED(__patch_pool_bytes) ? __patch_pool_bytes : 0;
        __patch_pool_end = .;
    } > RAM
    _text_end = .;

    _rodata_start = .;
    .rodata : ALIGN(4K)
    {
        *(.rodata .rodata.*)
        /* KEEP: nothing references an entry. Read-only, never executable. */
        . = ALIGN(8);
        __azos_keys_start = .;
        KEEP(*(.azos_keys))
        __azos_keys_end = .;
        /* KEEP: nothing references an entry. Empty when KTEST is off. */
        __start_azos_ktest = .;
        KEEP(*(azos_ktest))
        __stop_azos_ktest = .;
        /* Named here so lld cannot orphan it outside the W^X read-only range. */
        . = ALIGN(8);
        KEEP(*(.secure_boot_pubkey))
    } > RAM
    .azos_image_id : { QUAD(0) QUAD(0) QUAD(0) QUAD(0) } > RAM
    /* KEEP: nothing references an entry. Empty with the hook off. */
    .azos_patch : ALIGN(8)
    {
        __azos_patch_start = .;
        KEEP(*(.azos_patch))
        KEEP(*(__patchable_function_entries))
        __azos_patch_end = .;
    } > RAM
    /* Relocation table. Empty when KASLR is off. */
    INCLUDE arch/riscv/boot/reloc-riscv64.ld
    _rodata_end = .;

    _data_start = .;
    /* Before `.data`: that glob would take the input section. Page-aligned so the later RO seal does not touch a neighbour. */
    .data.ro_after_init : ALIGN(4K)
    {
        __ro_after_init_start = .;
        *(.data.ro_after_init)
        . = ALIGN(4K);
        __ro_after_init_end = .;
    } > RAM
    .data : ALIGN(4K)
    {
        *(.data .data.*)
        *(.sdata .sdata.*)
    } > RAM
    .dynamic : ALIGN(8) { *(.dynamic) } > RAM
    _data_end = .;

    .bss : ALIGN(4K)
    {
        _bss_start = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
        _bss_end = .;
    } > RAM

    /* Inside the image, below `_kernel_end`. */
    .stack (NOLOAD) : ALIGN(4K)
    {
        _stack_redzone = .;
        . += BOOT_STACK_REDZONE;
        _stack_start = .;
        . += BOOT_STACK_SIZE;
        _stack_end = .;
    } > RAM

    . = ALIGN(4K);
    _kernel_end = .;

    /DISCARD/ :
    {
        *(.comment)
        *(.eh_frame)
        *(.note*)
    }
}

ASSERT(_stack_end <= _kernel_end, "Boot stack must lie inside the kernel image")
ASSERT(!DEFINED(SECURE_BOOT_PUBKEY) || (SECURE_BOOT_PUBKEY >= _rodata_start && SECURE_BOOT_PUBKEY < _rodata_end),
       "SECURE_BOOT_PUBKEY must lie inside [_rodata_start, _rodata_end), which W^X maps read-only")

/* Below OpenSBI: the Image header's text_offset. */
_dram_base = 0x80000000;
INCLUDE arch/riscv/boot/image-header-riscv64.ld
