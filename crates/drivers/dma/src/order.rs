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
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    trace::ran(trace::Barrier::IoWmb);
    azos_common::order_insn!("fence w, o", "dmb oshst", core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst));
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
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    trace::ran(trace::Barrier::DmaWmb);
    azos_common::order_insn!("fence w, w", "dmb oshst", core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst));
}

/// Order the read of the word the device wrote last before later reads of the descriptor and its buffer.
/// That word is an ownership, done, or phase bit. Call this after the check that says the device is done.
/// Without it the CPU can read the buffer first and see bytes from before the device wrote them.
/// riscv64 uses `fence r,r`. aarch64 uses `dmb oshld` (Linux `dma_rmb`). `fence(Acquire)` is `dmb ishld`.
/// That covers only the inner-shareable domain. x86_64 does not reorder a load with an older load.
/// The compiler is still kept from doing it.
#[inline(always)]
pub fn dma_rmb() {
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    trace::ran(trace::Barrier::DmaRmb);
    azos_common::order_insn!("fence r, r", "dmb oshld", core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst));
}

/// Order the register read that saw the device finish before the CPU reads what it wrote to memory. `fence(Acquire)` is `fence r,rw` on
/// riscv64: a device read is not in it. aarch64 `dsb ld`; x86_64 does not reorder a load with an older one.
#[inline(always)]
pub fn io_rmb() {
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    trace::ran(trace::Barrier::IoRmb);
    azos_common::order_insn!("fence i, r", "dsb ld", core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst));
}

/// Order an interrupt acknowledge (a register write) before the CPU looks at the ring in memory again. Without it the look can miss an entry
/// whose interrupt the late acknowledge then clears. x86_64 lets a load pass an older store, so it needs the full fence too.
#[inline(always)]
pub fn ack_mb() {
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    trace::ran(trace::Barrier::AckMb);
    azos_common::order_insn!("fence o, rw", "dmb osh", core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst));
}

/// Host suites: how many of each barrier the calling thread ran.
#[cfg(not(any(target_os = "none", target_os = "azos")))]
pub mod trace {
    extern crate std;
    use core::cell::Cell;

    #[derive(Clone, Copy, Debug)]
    pub enum Barrier {
        IoWmb,
        DmaWmb,
        DmaRmb,
        IoRmb,
        AckMb,
    }

    std::thread_local! {
        static RAN: Cell<[u32; 5]> = const { Cell::new([0; 5]) };
    }

    pub(super) fn ran(b: Barrier) {
        RAN.with(|r| {
            let mut n = r.get();
            n[b as usize] += 1;
            r.set(n);
        });
    }

    pub fn count(b: Barrier) -> u32 {
        RAN.with(|r| r.get()[b as usize])
    }
}
