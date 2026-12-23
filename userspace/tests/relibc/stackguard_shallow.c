/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */

// The canary of stackguard.c: half the stack, so nothing faults and it says so.
#define DESCENT (AZOS_USER_STACK_BYTES / 2)
#include "stackguard.c"
