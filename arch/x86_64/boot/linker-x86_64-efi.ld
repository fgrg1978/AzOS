/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* Above what the firmware keeps for itself until it hands over: OVMF's own drivers fill 9 MiB to 23.5 MiB. */
EFI_KERNEL_PHYS = 0x2000000;
/* Before the shared script: the linker keeps the first entry it reads. */
ENTRY(_efi_start)
INCLUDE arch/x86_64/boot/linker-x86_64.ld
