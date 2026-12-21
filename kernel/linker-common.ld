/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
/* kernel_main peaks near 85 KiB; the red zone is what the gate fails on. */
BOOT_STACK_SIZE = 256K;
BOOT_STACK_REDZONE = 16K;
PROVIDE_HIDDEN(__azos_image_id = ADDR(.azos_image_id));
