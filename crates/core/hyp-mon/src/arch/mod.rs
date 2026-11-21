// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 low level: EL2 entry and vectors, the stage-1 identity map, host
//! stage-2, and the PSCI/SMC filter.

pub mod entry;
pub mod its;
pub mod kdf;
pub mod keys;
pub mod mmu;
pub mod pin;
pub mod pt;
pub mod ptcheck;
pub mod s2;
pub mod smmu;
pub mod sync;
pub mod sysreg;

pub mod psci;

/// Per-PE pool ceiling, not a detected count. A hart id at or above it is
/// parked instead of given a stack. Sized to the kernel's default `NR_CPUS`.
pub const MAX_PES: usize = 8;

/// 64 KiB EL2 stack per PE.
pub const STACK_SIZE: usize = 64 * 1024;

extern "C" {
    static _hyp_image_start: u8;
    static _hyp_image_end: u8;
}

/// Monitor image `(start, len)` and the top of permissive host stage-2.
/// Identity-mapped, so a PC-relative address is the PA. Until the kernel locks
/// the ranges, the whole 40-bit IPA space is mapped with this one hole.
pub fn s2_hole() -> (u64, u64, u64) {
    let start = core::ptr::addr_of!(_hyp_image_start) as u64;
    let end = core::ptr::addr_of!(_hyp_image_end) as u64;
    (start, end - start, 1u64 << 40)
}
