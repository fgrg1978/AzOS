// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Published `TTBR0_EL1` bases for the page-table free check
//! (`Mmu::root_holders`). A PE that still names a root walks frames the
//! allocator is about to reissue. Each PE stores its base in
//! [`AZOS_HART_TTBR0`] before the register write:
//!
//! ```text
//!   freer:    stores that moved every user off the table;  fence;  load AZOS_HART_TTBR0[h]
//!   switcher: store AZOS_HART_TTBR0[h];  dsb ish;  msr TTBR0_EL1;  isb;  release the old task
//! ```
//!
//! Between its store and its `isb` a PE still walks the root it is leaving,
//! which it no longer names. Nobody can free that root yet: the old task is
//! released (`context_saving`) after the `isb`, and an exiting task installs
//! the kernel root before its space goes. Writers: [`publish`], and by symbol
//! `context_switch.S`, `trap_entry.S` and `resume.rs`.

use core::sync::atomic::{fence, AtomicUsize, Ordering};

/// Length of [`AZOS_HART_TTBR0`]: Kconfig `NR_CPUS`. Assembly takes it as
/// `{tlb_max_harts}` and skips a PE at or above it.
pub const TLB_MAX_HARTS: usize = azos_arch_api::tlb_gen::HARTS;

/// `TTBR0_EL1` BADDR (bits 47:1). ASID (63:48) and CnP are not identity.
pub const BADDR_MASK: usize = 0x0000_ffff_ffff_fffe;

/// Base each PE has installed or is about to. Owning PE writes; [`holders`]
/// reads. Zero means never published and matches no root.
#[no_mangle]
pub static AZOS_HART_TTBR0: [AtomicUsize; TLB_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; TLB_MAX_HARTS];

/// PEs among the first `harts` (cut to the set's `N`) whose published base
/// is `root_phys`. `published(h)` is what PE `h` published.
pub fn mask_of<const W: usize, const N: usize>(
    published: impl Fn(usize) -> usize,
    harts: usize,
    root_phys: usize,
) -> azos_percpu::CpuSet<W, N> {
    let mut mask = azos_percpu::CpuSet::<W, N>::EMPTY;
    let want = root_phys & BADDR_MASK;
    if want == 0 {
        return mask;
    }
    for h in 0..harts.min(N) {
        if published(h) & BADDR_MASK == want {
            mask.set(h);
        }
    }
    mask
}

/// PEs, this one included, whose published base names `root_phys`.
/// A page-table free checks this first (empty = nobody can walk it).
pub fn holders(root_phys: usize) -> azos_percpu::CpuMask {
    // The caller's stores that moved every user off the table, before the
    // loads of the published roots.
    fence(Ordering::SeqCst);
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        if azos_limits::CANARY_RUNTIME && CANARY_HOLDERS_SELF.load(Ordering::Relaxed) {
            let me = crate::cpu::hart_id();
            return mask_of(|h| if h == me { AZOS_HART_TTBR0[h].load(Ordering::Relaxed) } else { 0 }, TLB_MAX_HARTS, root_phys);
        }
    }
    mask_of(|h| AZOS_HART_TTBR0[h].load(Ordering::Relaxed), TLB_MAX_HARTS, root_phys)
}

/// Runtime canary `ttbr0-holders-self` (`kernel/src/canary_rt.rs`): [`holders`]
/// sees only the executing PE's base (ktest `tlb_shootdown_cross_cpu`).
static CANARY_HOLDERS_SELF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// See [`CANARY_HOLDERS_SELF`].
pub fn canary_holders_self() {
    CANARY_HOLDERS_SELF.store(true, Ordering::Relaxed);
}

/// Publish `word` (`TTBR0_EL1`; ASID and CnP dropped) as `hart`'s root,
/// before the register write, but after it on the way out of a root that ends. DSB: a DMB does not order the store before the
/// table walks of the new root.
#[inline(always)]
pub fn publish(hart: usize, word: usize) {
    if hart < TLB_MAX_HARTS {
        AZOS_HART_TTBR0[hart].store(word & BADDR_MASK, Ordering::Relaxed);
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        // SAFETY: a barrier; it touches no register or memory.
        unsafe {
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed width: the meaning must not follow the build's NR_CPUS.
    type Set = azos_percpu::CpuSet<1, 64>;

    fn ids(m: Set) -> Vec<usize> {
        m.iter().collect()
    }

    #[test]
    fn the_mask_names_every_pe_on_the_root_and_no_other() {
        let pub_ = [0x8000_0000usize | (7 << 48), 0x9000_0000, 0x8000_0001, 0];
        let m: Set = mask_of(|h| pub_[h], 4, 0x8000_0000);
        assert_eq!(ids(m), [0, 2], "ASID and CnP bits do not tell roots apart");
        let none: Set = mask_of(|h| pub_[h], 4, 0xa000_0000);
        assert!(none.is_empty());
        let zero: Set = mask_of(|h| pub_[h], 4, 0);
        assert!(zero.is_empty(), "root 0 matches the never-published slots");
    }

    #[test]
    fn the_scan_stops_at_the_bound() {
        let m: Set = mask_of(|_| 0x8000_0000, 2, 0x8000_0000);
        assert_eq!(ids(m), [0, 1]);
        let cut: azos_percpu::CpuSet<1, 3> = mask_of(|_| 0x8000_0000, 8, 0x8000_0000);
        assert_eq!(cut.iter().collect::<Vec<_>>(), [0, 1, 2], "harts past N are not scanned");
    }
}
