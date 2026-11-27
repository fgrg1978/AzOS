// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Inner-Shareable RAM is coherent. Loops stride by `CTR_EL0.DminLine` (Arm ARM §D7): a fixed 64-byte stride skips 32- or 128-byte lines.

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

/// `dsb sy`, not `ish`: a non-coherent DMA master sits outside the inner-shareable domain. Not `nomem`: accesses must not move across it.
#[cfg(target_arch = "aarch64")]
#[inline]
fn dsb_sy() {
    // SAFETY: a barrier.
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Clean to the point of coherency before a non-coherent DMA read.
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

/// Clean and invalidate so the next read comes from RAM.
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

/// Invalidate the I-cache of every PE in the Inner Shareable domain (`IC IALLUIS`) after writing instructions.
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

// Always scalar: `DC ZVA` (`DCZID_EL0`) is not wired.

/// Zero `len` bytes at `addr`.
///
/// # Safety
/// `addr` must be valid and writable for `len` bytes, with no other live
/// reference — the [`core::ptr::write_bytes`] contract.
#[inline]
pub unsafe fn zero_memory(addr: usize, len: usize) {
    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
}

/// RISC-V Zicboz probe name so the boot hook compiles. Always `false` on this ISA.
#[inline]
pub fn zicboz_select(_dt_zicboz: bool, _dt_block_size: u32) -> bool {
    false
}

#[inline]
pub fn cmo_available() -> bool {
    true
}

/// `DC CVAC` over the range.
///
/// # Safety
/// `[va, va + len)` must be mapped.
#[inline]
pub unsafe fn cmo_clean(va: usize, len: usize) {
    unsafe { dcache_clean(va, len) }
}

/// `DC CIVAC` over the range.
///
/// # Safety
/// `[va, va + len)` must be mapped.
#[inline]
pub unsafe fn cmo_flush(va: usize, len: usize) {
    unsafe { dcache_clean_and_invalidate(va, len) }
}
