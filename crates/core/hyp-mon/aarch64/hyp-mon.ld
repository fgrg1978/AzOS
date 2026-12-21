/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
ENTRY(_hyp_entry)

PAGE = 0x1000;

SECTIONS
{
    /* Built with relocation-model=pic, so addresses are PC-relative and this base is not a load constraint. EL2 stage-1 is a 1:1 identity map, the running VA equals that PA, and those addresses stay valid once the MMU is on. The kernel's `.hyp` section decides the physical address and the monitor discovers it from the PC. */
    . = 0;
    _hyp_image_start = .;

    .text : ALIGN(PAGE) {
        KEEP(*(.text.entry))
        *(.text .text.*)
    }

    .rodata : ALIGN(8) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(8) {
        *(.data .data.*)
        *(.got .got.*)
    }

    /* .bss stays in the loaded image and is zero-filled by objcopy (--set-section-flags .bss=...,contents), so there is no runtime clear and the kernel's `.hyp` hole is a single contiguous extent. */
    .bss : ALIGN(PAGE) {
        _hyp_bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(PAGE);
        _hyp_bss_end = .;
    }

    . = ALIGN(PAGE);
    _hyp_image_end = .;

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame .eh_frame_hdr) *(.rela .rela.*) }
}

ASSERT(_hyp_bss_end - _hyp_image_start < 0x140000, "monitor image over 1.25 MiB")
