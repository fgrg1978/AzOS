/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
    .rela.dyn : ALIGN(8)
    {
        __rela_start = .;
        *(.rela.dyn)
        __rela_end = .;
    } > RAM
    .dynsym   : ALIGN(8) { *(.dynsym) }   > RAM
    .gnu.hash : ALIGN(8) { *(.gnu.hash) } > RAM
    .hash     : ALIGN(8) { *(.hash) }     > RAM
    .dynstr   : ALIGN(8) { *(.dynstr) }   > RAM
    .dynamic  : ALIGN(8) { *(.dynamic) }  > RAM
