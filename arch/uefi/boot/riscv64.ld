/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* The riscv64 UEFI application as a static-pie ELF: one page-aligned segment per permission, which boot/elf_to_pe.py
 * turns into PE sections. Page 0 is the PE headers'. */
OUTPUT_ARCH(riscv)
ENTRY(efi_main)
PHDRS
{
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS
{
    . = 0x1000;
    .text : ALIGN(0x1000) { __image_start = .; *(.text .text.*) } :text
    .rodata : ALIGN(0x1000) { *(.rodata .rodata.* .srodata .srodata.*) } :rodata
    .rela.dyn : { *(.rela.dyn .rela.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash : { *(.hash) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .dynamic : { *(.dynamic) } :rodata :dynamic
    .data : ALIGN(0x1000) { *(.data .data.* .sdata .sdata.* .got .got.*) } :data
    .bss : { *(.sbss .sbss.* .bss .bss.* COMMON) . = ALIGN(0x1000); __image_end = .; } :data
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes .interp) }
}
