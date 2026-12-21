/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* OpenSBI owns 0x80000000 for 2 MiB. The kernel image starts at 0x80200000.
 * RAM is 14 MiB so one binary links for 16 and 64 MiB boards. The PMM sizes RAM from the device tree.
 * EMBEDDED_IMAGE_BUDGET bounds [0x80200000, _kernel_end), not the kernel heap. */

OUTPUT_ARCH(riscv)
ENTRY(_start)

INCLUDE kernel/linker-common.ld

EMBEDDED_IMAGE_BUDGET = 8M;

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80200000, LENGTH = 14M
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
    /* RX inside [_text_start, _text_end) so W^X covers it. Zero-filled: a stray jump traps. */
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
        /* Static-key sites. Read-only, never executable. KEEP: nothing references an entry. */
        . = ALIGN(8);
        __azos_keys_start = .;
        KEEP(*(.azos_keys))
        __azos_keys_end = .;
        /* Test entries, after the key table so `.` stays 8-aligned. KEEP: nothing references an entry. */
        __start_azos_ktest = .;
        KEEP(*(azos_ktest))
        __stop_azos_ktest = .;
        /* Named, not an orphan: inside [_rodata_start, _rodata_end) the W^X sweep maps it read-only. */
        . = ALIGN(8);
        KEEP(*(.secure_boot_pubkey))
    } > RAM
    .azos_image_id : { QUAD(0) QUAD(0) QUAD(0) QUAD(0) } > RAM
    /* Patch sites. KEEP: nothing references an entry. */
    .azos_patch : ALIGN(8)
    {
        __azos_patch_start = .;
        KEEP(*(.azos_patch))
        KEEP(*(__patchable_function_entries))
        __azos_patch_end = .;
    } > RAM
    _rodata_end = .;

    _data_start = .;
    /* Before the `.data` glob, which would take it. Page-aligned at both ends: W^X maps it RW while hooks are installed, then the boot seals it read-only. */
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
    _data_end = .;

    .bss : ALIGN(4K)
    {
        _bss_start = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);           /* ensure _bss_end is 8-byte aligned for sd-based clear */
        _bss_end = .;
    } > RAM

    /* Boot stack inside the image, below `_kernel_end`, so the image budget covers it. */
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

/* RAM base below OpenSBI: the Image header's text_offset. */
_dram_base = 0x80000000;
INCLUDE arch/riscv/boot/image-header-riscv64.ld
ASSERT(_kernel_end - 0x80200000 <= EMBEDDED_IMAGE_BUDGET,
       "embedded image exceeds EMBEDDED_IMAGE_BUDGET (arch/riscv/boot/linker-embedded.ld)")
