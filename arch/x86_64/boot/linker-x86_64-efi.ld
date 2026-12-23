/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* Leave room for firmware allocations above the legacy 1 MiB boundary. */
EFI_KERNEL_PHYS = 0x1000000;
INCLUDE arch/x86_64/boot/linker-x86_64.ld
ENTRY(_efi_start)
