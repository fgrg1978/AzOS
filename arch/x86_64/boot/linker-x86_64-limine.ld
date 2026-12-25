/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* Limine relocatable. Requests stay writable: the loader writes the responses. */
/* Boot stack is its own NOBITS section so the loader allocates it. */
/* Every section has AT(ADDR - offset): an orphan keeps LMA = VMA. Top 2 GiB, mcmodel=kernel. */
/* From `_text_start` to `_rodata_end` padding goes inside a section: between two it belongs to none, and the loader chooses its bytes. `elf_page_perms.py --covered` checks it. */

OUTPUT_ARCH(i386:x86-64)
ENTRY(_limine_start)

INCLUDE kernel/linker-common.ld

/* 2 MiB, so large pages agree modulo 2 MiB. The physical place is the loader's. */
IMAGE_LINK_BASE = 0x200000;
KERNEL_VA_OFFSET_LITERAL = 0xFFFFFFFF80000000;

SECTIONS
{
    . = IMAGE_LINK_BASE + KERNEL_VA_OFFSET_LITERAL;

    /* PVH entry note is for QEMU's -kernel. */
    /DISCARD/ : { *(.note.Xen) }
    /* CET property note: nothing reads it, and an orphan would keep LMA = VMA. */
    /DISCARD/ : { *(.note.gnu.property) }

    . = ALIGN(4K);
    _text_start = .;
    .text : AT(ADDR(.text) - KERNEL_VA_OFFSET_LITERAL) { KEEP(*(.text.boot)) *(.text .text.*) . = ALIGN(4K); }
    /* Inside the text range so W^X covers it. */
    . = ALIGN(4K);
    .text.patch_pool : AT(ADDR(.text.patch_pool) - KERNEL_VA_OFFSET_LITERAL)
    {
        __patch_pool_start = .;
        KEEP(*(.patch_pool_anchor))
        FILL(0)
        . += DEFINED(__patch_pool_bytes) ? __patch_pool_bytes : 0;
        __patch_pool_end = .;
        . = ALIGN(4K);
    }
    _text_end = .;

    . = ALIGN(4K);
    _rodata_start = .;
    .rodata : AT(ADDR(.rodata) - KERNEL_VA_OFFSET_LITERAL)
    {
        *(.rodata .rodata.*)
        . = ALIGN(8);
        KEEP(*(.secure_boot_pubkey))
    }
    .azos_image_id : AT(ADDR(.azos_image_id) - KERNEL_VA_OFFSET_LITERAL) { QUAD(0) QUAD(0) QUAD(0) QUAD(0) }
    .eh_frame_hdr : AT(ADDR(.eh_frame_hdr) - KERNEL_VA_OFFSET_LITERAL) { *(.eh_frame_hdr) . = ALIGN(8); }
    .eh_frame : AT(ADDR(.eh_frame) - KERNEL_VA_OFFSET_LITERAL) { KEEP(*(.eh_frame)) . = ALIGN(4K); }
    . = ALIGN(4K);
    __azos_keys_start = .;
    .azos_keys : AT(ADDR(.azos_keys) - KERNEL_VA_OFFSET_LITERAL) { KEEP(*(.azos_keys)) __azos_keys_end = .; . = ALIGN(8); }
    . = ALIGN(8);
    .azos_patch : AT(ADDR(.azos_patch) - KERNEL_VA_OFFSET_LITERAL)
    {
        __azos_patch_start = .;
        KEEP(*(.azos_patch))
        KEEP(*(__patchable_function_entries))
        __azos_patch_end = .;
        . = ALIGN(4K);
    }
    /* Relocatable entries carry SHF_WRITE. Put them on their own pages within the boot's RO range. */
    .azos_ktest : AT(ADDR(.azos_ktest) - KERNEL_VA_OFFSET_LITERAL) ALIGN(4K) {
        __start_azos_ktest = .; KEEP(*(azos_ktest)) __stop_azos_ktest = .;
    }
    _rodata_end = .;

    . = ALIGN(4K);
    _data_start = .;
    /* Page-aligned both ends: seal_ro_after_init must not touch a neighbour. */
    .data.ro_after_init : AT(ADDR(.data.ro_after_init) - KERNEL_VA_OFFSET_LITERAL) ALIGN(4K)
    {
        __ro_after_init_start = .;
        *(.data.ro_after_init)
        . = ALIGN(4K);
        __ro_after_init_end = .;
    }
    .got : AT(ADDR(.got) - KERNEL_VA_OFFSET_LITERAL) { *(.got .got.*) }
    .data : AT(ADDR(.data) - KERNEL_VA_OFFSET_LITERAL) { *(.data .data.*) }
    /* Writable: the loader writes the responses. */
    . = ALIGN(8);
    .limine_requests : AT(ADDR(.limine_requests) - KERNEL_VA_OFFSET_LITERAL)
    {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    }
    _data_end = .;

    . = ALIGN(4K);
    _bss_start = .;
    .bss : AT(ADDR(.bss) - KERNEL_VA_OFFSET_LITERAL) { *(.bss .bss.*) *(COMMON) }
    _bss_end = .;

    /* Own NOBITS section: the loader reserves the stack with the image. */
    . = ALIGN(4K);
    .boot_stack (NOLOAD) : AT(ADDR(.boot_stack) - KERNEL_VA_OFFSET_LITERAL)
    {
        _stack_redzone = .;
        . += BOOT_STACK_REDZONE;
        _stack_start = .;
        . += BOOT_STACK_SIZE;
        _stack_end = .;
    }

    _kernel_end = .;

    INCLUDE arch/x86_64/boot/boot-pa-x86_64.ld
}

ASSERT(_kernel_va_offset_check == KERNEL_VA_OFFSET_LITERAL,
    "linker-x86_64.ld's KERNEL_VA_OFFSET_LITERAL disagrees with arch-x86_64::mmu::KERNEL_VA_OFFSET")
ASSERT(_kernel_end - _text_start <= _x86_image_max_check,
    "the x86_64 kernel image, .bss included, is larger than Kconfig X86_IMAGE_MAX_MIB: raise it, or only the boot CPU would run")
ASSERT(_kernel_end - KERNEL_VA_OFFSET_LITERAL <= 0x40000000,
    "the x86_64 image must end in the first GiB: the AP start tables (smp.rs) map that GiB only")
ASSERT(!DEFINED(SECURE_BOOT_PUBKEY) || (SECURE_BOOT_PUBKEY >= _rodata_start && SECURE_BOOT_PUBKEY < _rodata_end),
    "SECURE_BOOT_PUBKEY must lie inside [_rodata_start, _rodata_end), which W^X maps read-only")
ASSERT(SIZEOF(.boot_stack) == BOOT_STACK_REDZONE + BOOT_STACK_SIZE,
    "the x86_64 Limine boot stack section is empty or mis-sized: the loader would not reserve the stack")
ASSERT(_stack_redzone == ADDR(.boot_stack) && _stack_end == ADDR(.boot_stack) + SIZEOF(.boot_stack) && _stack_end == _kernel_end,
    "the x86_64 Limine boot stack must be the last bytes of the image, inside the .boot_stack section")
