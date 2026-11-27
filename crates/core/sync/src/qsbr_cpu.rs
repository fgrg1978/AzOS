// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Logical id from `Cpu::hart_id`, the same index as every other per-CPU table. Hardware ids stay at the SBI/PLIC/IPI boundary.

use azos_arch::{Cpu as _, ARCH};

#[inline(always)]
pub fn this_cpu() -> usize {
    ARCH.hart_id()
}
