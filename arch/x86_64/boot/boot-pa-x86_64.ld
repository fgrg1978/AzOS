/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* Each `*_pa` is ABSOLUTE(`sym - KVA`): `-pie` refuses a 32-bit `sym - KVA` reloc, and lld stays section-relative unless ABSOLUTE wraps the whole difference. */
    _start_pa                = ABSOLUTE(_start - KERNEL_VA_OFFSET_LITERAL);
    _stack_end_pa            = ABSOLUTE(_stack_end - KERNEL_VA_OFFSET_LITERAL);
    _bss_start_pa            = ABSOLUTE(_bss_start - KERNEL_VA_OFFSET_LITERAL);
    _bss_end_pa              = ABSOLUTE(_bss_end - KERNEL_VA_OFFSET_LITERAL);
    pvh_start_info_pa        = ABSOLUTE(pvh_start_info - KERNEL_VA_OFFSET_LITERAL);
    boot_pml4_pa             = ABSOLUTE(boot_pml4 - KERNEL_VA_OFFSET_LITERAL);
    boot_pml5_pa             = ABSOLUTE(boot_pml5 - KERNEL_VA_OFFSET_LITERAL);
    boot_pdpt_pa             = ABSOLUTE(boot_pdpt - KERNEL_VA_OFFSET_LITERAL);
    boot_pdpt_hi_pa          = ABSOLUTE(boot_pdpt_hi - KERNEL_VA_OFFSET_LITERAL);
    boot_pd_pa               = ABSOLUTE(boot_pd - KERNEL_VA_OFFSET_LITERAL);
    AZOS_X86_LA57_POLICY_pa  = ABSOLUTE(AZOS_X86_LA57_POLICY - KERNEL_VA_OFFSET_LITERAL);
    gdt64_pa                 = ABSOLUTE(gdt64 - KERNEL_VA_OFFSET_LITERAL);
    gdt64_ptr_pa             = ABSOLUTE(gdt64_ptr - KERNEL_VA_OFFSET_LITERAL);
    long_entry_pa            = ABSOLUTE(long_entry - KERNEL_VA_OFFSET_LITERAL);
    refuse_msg_pa            = ABSOLUTE(refuse_msg - KERNEL_VA_OFFSET_LITERAL);
