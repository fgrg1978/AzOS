// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Addresses a task with no user page table may name.

/// K1 (riscv64, RAM at 0) keeps floor 0: its identity map owns the low addresses. x86_64 reports RAM base 0 and links the kernel high, so its floor is the user ceiling.
pub const fn floor(ram_base: usize, user_ceiling: usize, kernel_below_ceiling: bool) -> usize {
    if ram_base == 0 && kernel_below_ceiling { 0 } else { user_ceiling }
}

/// `addr` is the first byte. The caller has already refused a range that wraps.
pub const fn addr_ok(addr: usize, floor: usize) -> bool {
    addr >= floor
}
