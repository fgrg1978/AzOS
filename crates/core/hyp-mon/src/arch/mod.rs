// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod entry;
pub mod its;
pub mod kdf;
pub mod keys;
pub mod mmu;
pub mod ops;
pub mod pin;
pub mod pt;
pub mod ptcheck;
pub mod s2;
pub mod smmu;
pub mod sync;
pub mod sysreg;

pub mod psci;

/// Ceiling, not a detected count. Matches the kernel's default `NR_CPUS`. A hart id at or above it is parked and gets no stack.
pub const MAX_PES: usize = 8;

pub const STACK_SIZE: usize = 64 * 1024;

/// Device gigabytes (`CONFIG_HYP_MON_DEVICE_GIBS`). The monitor's own gigabyte must not be one: exclusives need Normal memory.
pub const DEVICE_GIBS: u64 = azos_hyp_api::parse_gib_mask(env!("AZOS_HYP_MON_DEVICE_GIBS"));

extern "C" {
    static _hyp_image_start: u8;
    static _hyp_image_end: u8;
}

/// Monitor image `(start, len)` and the permissive stage-2 top. Identity-mapped, so a PC-relative address is the PA. Until the kernel locks ranges, this is the only hole in the 40-bit IPA space.
pub fn s2_hole() -> (u64, u64, u64) {
    let start = core::ptr::addr_of!(_hyp_image_start) as u64;
    let end = core::ptr::addr_of!(_hyp_image_end) as u64;
    (start, end - start, 1u64 << 40)
}
