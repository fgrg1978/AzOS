// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Order writes a device will read (a ring, a descriptor, a command block) before the MMIO doorbell.
//! `fence(Release)` is `fence rw,w` on riscv64 and `dmb ish` on aarch64. It orders
//! memory against memory as other harts see it, not a memory write before a device write.
//! There is no `o` bit, and the inner-shareable domain stops short of the device,
//! so the doorbell can be seen while the ring is still stale.
//! riscv64 uses `fence w,o` and aarch64 `dmb oshst` (Linux `writel`).
//! x86_64 needs no instruction: stores retire in order, and an uncached
//! register write does not pass an earlier write-back store.
//! An `sfence` would matter only for non-temporal or write-combining stores, and no ring here is mapped that way.
//! The compiler is still kept from moving the ring writes past the doorbell.

/// Order every earlier memory write before the next MMIO write. Call it immediately before a doorbell.
#[inline(always)]
pub fn io_wmb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `fence w, o` only orders. No operands, and it does not change architectural state.
    // Not `nomem`: adding that option would let the compiler sink the ring stores under the doorbell.
    unsafe {
        core::arch::asm!("fence w, o", options(nostack, preserves_flags))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb oshst` orders stores in the outer shareable domain, which is where the device sits. No operands.
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags))
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Order every earlier memory write before every later one, as a device reading that memory sees them.
/// A descriptor's body stays before the word that publishes it (ownership, cycle, or valid bit).
/// [`io_wmb`] is the doorbell barrier. This one is not.
/// On riscv64, `fence w,w` orders the two stores to descriptor memory.
/// On aarch64 both are `dmb oshst`. `fence(Release)` is `dmb ish` and stops at the inner-shareable domain.
/// A device observes from the outer one. x86_64 retires stores in order.
/// The compiler is still kept from moving them.
#[inline(always)]
pub fn dma_wmb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `fence w, w` keeps the descriptor body ahead of the word that publishes it. No operands.
    unsafe {
        core::arch::asm!("fence w, w", options(nostack, preserves_flags))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb oshst` is the store barrier a device can see. `dmb ish` stops at inner-shareable and misses it.
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags))
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Order the read of the word the device wrote last before later reads of the descriptor and its buffer.
/// That word is an ownership, done, or phase bit. Call this after the check that says the device is done.
/// Without it the CPU can read the buffer first and see bytes from before the device wrote them.
/// riscv64 uses `fence r,r`. aarch64 uses `dmb oshld` (Linux `dma_rmb`). `fence(Acquire)` is `dmb ishld`.
/// That covers only the inner-shareable domain. x86_64 does not reorder a load with an older load.
/// The compiler is still kept from doing it.
#[inline(always)]
pub fn dma_rmb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `fence r, r` keeps the ownership load ahead of later loads of the buffer it describes. No operands.
    unsafe {
        core::arch::asm!("fence r, r", options(nostack, preserves_flags))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb oshld` orders outer-shareable loads so the buffer is not read before the word that says it is ready.
    unsafe {
        core::arch::asm!("dmb oshld", options(nostack, preserves_flags))
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
