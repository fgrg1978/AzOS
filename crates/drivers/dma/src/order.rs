// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ordering of writes into memory a device reads (a ring, a descriptor, a
//! command block) before the MMIO write that tells the device to read it (a
//! doorbell).
//!
//! The portable fences do not give this. `fence(Release)` is `fence rw,w` on
//! riscv64 and `dmb ish` on aarch64. Both order memory against memory as other
//! harts see it. Neither orders a memory write before a device write. There
//! is no `o` bit, and the inner-shareable domain stops short of the device.
//! The device can observe the doorbell and still read a stale ring. Linux
//! puts the barrier in `writel`: `fence w,o` on riscv64 (`__io_bw`), `dmb
//! oshst` on arm64 (`__iowmb`).
//!
//! x86_64 needs no instruction. Stores retire in order (TSO), and an uncached
//! register write does not pass an earlier write-back store, so Linux's
//! `writel` is a plain `mov`. An `sfence` would matter only for non-temporal
//! or write-combining stores into the ring, and no ring here is mapped that
//! way. The compiler is still kept from moving the ring writes past the
//! doorbell.

/// Order every earlier memory write before the next MMIO write. Call it
/// immediately before a doorbell.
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

/// Order every earlier memory write before every later memory write, as a
/// device reading that memory sees them. A descriptor's body before the word
/// that publishes it (an ownership bit, a cycle bit, a valid bit). [`io_wmb`]
/// is the doorbell barrier. This one is not.
///
/// On riscv64 `fence w,o` does not order a memory write before another memory
/// write, so this is `fence w,w` (Linux `dma_wmb`). On aarch64 both jobs are
/// `dmb oshst`. `fence(Release)` is `dmb ish` and covers only the
/// inner-shareable domain, while a device observes from the outer one.
/// x86_64 retires stores in order. The compiler is still kept from moving them.
#[inline(always)]
pub fn dma_wmb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `fence w, w` keeps the descriptor body ahead of the word that publishes it. The instruction has no operands.
    unsafe {
        core::arch::asm!("fence w, w", options(nostack, preserves_flags))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb oshst` is the store barrier a device can see. `dmb ish` would stop at the inner-shareable domain and miss it.
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags))
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Order the read of a word the device wrote last (an ownership, done, or
/// phase bit) before every later memory read of the descriptor and the buffer
/// it describes. Call it after the check that says the device is done.
///
/// Without it the CPU can read the buffer before the word that says the
/// buffer is ready, and observe the bytes from before the device wrote them.
/// riscv64 uses `fence r,r`. aarch64 uses `dmb oshld` (Linux `dma_rmb`).
/// `fence(Acquire)` is `dmb ishld`, which covers only the inner-shareable
/// domain. x86_64 does not reorder a load with an older load. The compiler is
/// still kept from doing it.
#[inline(always)]
pub fn dma_rmb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `fence r, r` keeps the ownership load ahead of later loads of the buffer it describes. No operands.
    unsafe {
        core::arch::asm!("fence r, r", options(nostack, preserves_flags))
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb oshld` orders loads for an outer-shareable observer, so the buffer is not read before the word that says it is ready.
    unsafe {
        core::arch::asm!("dmb oshld", options(nostack, preserves_flags))
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
