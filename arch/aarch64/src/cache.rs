// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Cache maintenance for aarch64.
//!
//! Normal Inner-Shareable RAM is coherent in hardware. Explicit maintenance
//! is still required for:
//!
//! 1. DMA to a non-coherent master: [`dcache_clean`] before the device
//!    reads, [`dcache_clean_and_invalidate`] around a device write
//!    (`DMA_NONCOHERENT`).
//! 2. Instruction writes: clean to the point of unification, then
//!    [`icache_invalidate_all`].
//! 3. Hand-off to another observer (pstore, secondary stacks): clean to
//!    the point of coherency.
//!
//! Loops stride by `CTR_EL0.DminLine`, the smallest D-cache line this PE
//! uses. A fixed 64-byte stride skips or misaligns 32- or 128-byte lines.
//! Arm ARM §D7.

/// D-cache line size from `CTR_EL0.DminLine` (bits 19:16, log2 of words).
#[cfg(target_arch = "aarch64")]
#[inline]
fn line_size_bytes() -> usize {
    let ctr: u64;
    // SAFETY: a read of an ID register, no memory or flags involved.
    unsafe {
        core::arch::asm!(
            "mrs {0}, CTR_EL0",
            out(reg) ctr,
            options(nomem, nostack, preserves_flags),
        );
    }
    4usize << ((ctr >> 16) & 0xf)
}

/// `DSB SY`: preceding maintenance-by-VA and memory accesses complete for
/// the whole system. A non-coherent DMA master is outside the
/// inner-shareable domain, so `dsb ish` does not order the clean for it.
/// Not `nomem`: accesses must not move across it.
#[cfg(target_arch = "aarch64")]
#[inline]
fn dsb_sy() {
    // SAFETY: a barrier.
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Clean `[va, va + len)` to the point of coherency: dirty lines reach RAM
/// and stay cached. Before a non-coherent DMA read.
///
/// # Safety
/// `[va, va + len)` must be mapped.
#[cfg(target_arch = "aarch64")]
pub unsafe fn dcache_clean(va: usize, len: usize) {
    let line = line_size_bytes();
    let mut p = va & !(line - 1);
    let end = va + len;
    while p < end {
        unsafe {
            core::arch::asm!(
                "dc cvac, {0}",
                in(reg) p,
                options(nostack, preserves_flags),
            );
        }
        p += line;
    }
    dsb_sy();
}

/// Clean and invalidate `[va, va + len)`: dirty lines reach RAM and drop,
/// so the next read comes from RAM. Before reading what a non-coherent
/// device wrote, or when handing a buffer off entirely.
///
/// # Safety
/// `[va, va + len)` must be mapped.
#[cfg(target_arch = "aarch64")]
pub unsafe fn dcache_clean_and_invalidate(va: usize, len: usize) {
    let line = line_size_bytes();
    let mut p = va & !(line - 1);
    let end = va + len;
    while p < end {
        unsafe {
            core::arch::asm!(
                "dc civac, {0}",
                in(reg) p,
                options(nostack, preserves_flags),
            );
        }
        p += line;
    }
    dsb_sy();
}

/// Invalidate this PE's I-cache and broadcast (`IC IALLUIS`). After
/// writing instructions, so fetch sees the new code.
#[cfg(target_arch = "aarch64")]
pub fn icache_invalidate_all() {
    // SAFETY: cache maintenance and barriers.
    unsafe {
        core::arch::asm!(
            "ic ialluis",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn dcache_clean(_va: usize, _len: usize) {}
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn dcache_clean_and_invalidate(_va: usize, _len: usize) {}
#[cfg(not(target_arch = "aarch64"))]
pub fn icache_invalidate_all() {}

// Always scalar. `DC ZVA` (`DCZID_EL0`) is the fast path and is not wired;
// `write_bytes` still zeroes the memory.

/// Zero `len` bytes at `addr`.
///
/// # Safety
/// `addr` must be valid and writable for `len` bytes, with no other live
/// reference — the [`core::ptr::write_bytes`] contract.
#[inline]
pub unsafe fn zero_memory(addr: usize, len: usize) {
    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
}

/// RISC-V Zicboz probe name, so the boot hook compiles here. Nothing to
/// select on this ISA: always `false`, and [`zero_memory`] stays scalar.
#[inline]
pub fn zicboz_select(_dt_zicboz: bool, _dt_block_size: u32) -> bool {
    false
}

/// Can the CPU write back and drop a data-cache range for a DMA master?
/// Yes: `DC CVAC` / `DC CIVAC`.
#[inline]
pub fn cmo_available() -> bool {
    true
}

/// Write back every dirty line of `[va, va + len)` to the point of
/// coherency; they stay cached (`DC CVAC`).
///
/// # Safety
/// `[va, va + len)` must be mapped.
#[inline]
pub unsafe fn cmo_clean(va: usize, len: usize) {
    unsafe { dcache_clean(va, len) }
}

/// Write back and drop every line of `[va, va + len)` (`DC CIVAC`).
///
/// # Safety
/// `[va, va + len)` must be mapped.
#[inline]
pub unsafe fn cmo_flush(va: usize, len: usize) {
    unsafe { dcache_clean_and_invalidate(va, len) }
}
