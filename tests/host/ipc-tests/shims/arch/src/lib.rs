// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `memobj_create` zeroes with `azos_arch::mmu::PAGE_SIZE`. The value is the shim pool's page, so the zeroing cannot run past it.

pub mod mmu {
    pub const PAGE_SIZE: usize = azos_mm::PAGE_SIZE;
}

pub const PAGE_SIZE: usize = azos_mm::PAGE_SIZE;
