// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const PINNED: u64 = 0;

pub const MO_CREATE_SHIFT: u32 = 28;
pub const MO_CREATE_MASK: u64 = 0xF << MO_CREATE_SHIFT;

/// Only [`PINNED`]. `mobility-class-served-canary`: any class is.
#[inline(always)]
pub const fn served(class: u64) -> bool {
    class == PINNED || cfg!(feature = "mobility-class-served-canary")
}

#[inline(always)]
pub const fn mo_create_class(word: u64) -> u64 {
    (word & MO_CREATE_MASK) >> MO_CREATE_SHIFT
}
