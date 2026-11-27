/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* `__ram_base`, the lengths and `__pmp_grain` come from the .config via --defsym. */
/* [__code_start, __code_end) is one PMP region, RX for every U-mode task, so both ends are multiples of `__pmp_grain`. */
ENTRY(_start)

SECTIONS
{
    . = __ram_base;
    ASSERT(__ram_base % __pmp_grain == 0, "AzOS-micro: MICRO_RAM_BASE is not a multiple of the PMP granularity")
    __code_start = .;
    .text : {
        KEEP(*(.text.init))
        *(.text .text.*)
    }
    .rodata : ALIGN(4) {
        *(.srodata .srodata.*)
        *(.rodata .rodata.*)
    }
    . = ALIGN(__pmp_grain);
    __code_end = .;

    .data : ALIGN(16) {
        __data_start = .;
        /* gp-relative relaxation reaches +-2 KiB around this. */
        __global_pointer$ = . + 0x800;
        *(.sdata .sdata.*)
        *(.data .data.*)
        __data_end = .;
    }
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    .kstack (NOLOAD) : ALIGN(16) {
        __kstack_bottom = .;
        . += __kstack_len;
        . = ALIGN(16);
        __kstack_top = .;
    }
    .pool (NOLOAD) : ALIGN(16) {
        __pool_start = .;
        . += __pool_len;
        __pool_end = .;
    }
    /* The kernel aligns each power-of-two carve, so the pool itself only needs page alignment. */
    .contig (NOLOAD) : ALIGN(4096) {
        __contig_start = .;
        . += __contig_len;
        __contig_end = .;
    }
    __image_end = .;
    ASSERT(__image_end <= __ram_base + __ram_len, "AzOS-micro: the image and its pools do not fit MICRO_RAM_KIB")

    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
}
