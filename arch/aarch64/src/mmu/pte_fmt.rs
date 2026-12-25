// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stage-1 descriptor bits (Arm ARM D8.3).

/// Of the tables the resident monitor checks: Kconfig keeps it apart from `A64_VA_48`.
pub const LEVELS: usize = 3;

pub const VALID: u64 = 1 << 0;
/// Bit 1: table when level > 0, page at level 0. Clear is a block.
pub const TYPE_TABLE_OR_PAGE: u64 = 1 << 1;
/// AP\[1\] (bit 6): 1 means EL0 may access.
pub const AP_EL0: u64 = 1 << 6;
/// AP\[2\] (bit 7): 1 means read-only.
pub const AP_RO: u64 = 1 << 7;
pub const AF: u64 = 1 << 10;
pub const OA_MASK: u64 = 0x0000_FFFF_FFFF_F000;
/// DBM (bit 51): set by software. With `TCR_EL1.HD` a write clears AP\[2\] instead of faulting; HD is never set here.
pub const DBM: u64 = 1 << 51;
/// CONT (bit 52): the TLB may cache a run of descriptors as one.
pub const CONT: u64 = 1 << 52;
pub const PXN: u64 = 1 << 53;
pub const UXN: u64 = 1 << 54;

#[inline]
pub const fn empty() -> u64 { 0 }

#[inline]
pub const fn is_valid(word: u64) -> bool { word & VALID != 0 }

#[inline]
pub const fn is_table(word: u64, level: usize) -> bool {
    level > 0 && is_valid(word) && (word & TYPE_TABLE_OR_PAGE != 0)
}

#[inline]
pub const fn is_leaf(word: u64, level: usize) -> bool {
    if !is_valid(word) { return false; }
    if level == 0 {
        word & TYPE_TABLE_OR_PAGE != 0
    } else {
        word & TYPE_TABLE_OR_PAGE == 0
    }
}

#[inline]
pub const fn phys_addr(word: u64) -> usize {
    (word & OA_MASK) as usize
}

#[inline]
pub const fn make_table(pa: usize) -> u64 {
    ((pa as u64) & OA_MASK) | VALID | TYPE_TABLE_OR_PAGE
}

#[inline]
pub const fn el1_writable(word: u64) -> bool { word & AP_RO == 0 }

#[inline]
pub const fn el1_executable(word: u64) -> bool { word & PXN == 0 }
