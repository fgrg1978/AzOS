// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `irq_grant_cap` range-checks a PLIC line against `MAX_IRQS`. 128 is the QEMU/VF2 count, not K1.

pub mod plic {
    pub const MAX_IRQS: u32 = 128;
}
