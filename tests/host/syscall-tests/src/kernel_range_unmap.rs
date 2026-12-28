// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `vmm::unmap_kernel_range` on the real vmm: straddled blocks split, covered blocks cleared whole, one final flush.
// Canary: drop the whole-block arm of `unmap_inner`: `l1_slot_is_empty` and the (3, 0) flush count go red.
// Canary: drop the final `flush_tlb_all` of `unmap_kernel_range`: the flush count goes red.
// Canary: a `flush_tlb_page` in the `Deferred` arm of `flush`: the page flush count goes red.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::PagePerms;

const MEGA: usize = 2 * 1024 * 1024;
const VA: usize = 0x20_0000_0000;
const PA: usize = 0x2_0000_0000;

#[test]
fn unmap_splits_straddlers_flushes_once() {
    let _g = serial();
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    let kpt = azos_mm::vmm::kernel_pagetable();

    for i in 0..3 {
        assert!(azos_mm::vmm::l1_slot_is_empty(kpt, VA + i * MEGA), "block {i} already mapped");
        azos_mm::vmm::map_mega(kpt, VA + i * MEGA, PA + i * MEGA, PagePerms::KERNEL_RW).unwrap();
    }

    let s = VA + MEGA - 3 * PAGE_SIZE;
    let e = VA + 2 * MEGA + 5 * PAGE_SIZE;
    let (all0, page0) = azos_arch::cpu::tlb_flushes();
    azos_mm::vmm::unmap_kernel_range(kpt, s, e);
    let (all1, page1) = azos_arch::cpu::tlb_flushes();

    for va in (VA..VA + 3 * MEGA).step_by(PAGE_SIZE) {
        let want = if (s..e).contains(&va) { None } else { Some(PA + (va - VA)) };
        assert_eq!(azos_mm::vmm::translate(kpt, va), want, "va {va:#x}");
    }
    assert_eq!(azos_mm::vmm::leaf_level(kpt, VA), Some(0), "block 0 was not split");
    assert_eq!(azos_mm::vmm::leaf_level(kpt, e), Some(0), "block 2 was not split");
    assert!(azos_mm::vmm::l1_slot_is_empty(kpt, VA + MEGA), "the covered block was split, not cleared");
    assert_eq!((all1 - all0, page1 - page0), (3, 0), "two splits and one final flush, no page flush");
}

#[test]
fn gigapages_split_at_holes() {
    use azos_mm::vmm;
    let _g = serial();
    let gib = 1 << 30;
    vmm::init(PA, 4 * gib + PAGE_SIZE, PA..PA + PAGE_SIZE).unwrap();
    let root = vmm::kernel_pagetable();
    assert_eq!(vmm::leaf_level(root, PA), Some(1));
    let (level, word) = vmm::leaf(root, PA + gib).expect("a direct-map block");
    assert_eq!(level, 2);
    assert!(!azos_arch_api::Mmu::pte_perms(&azos_arch::ARCH, word).exec);
    assert_eq!(vmm::leaf_level(root, PA + 4 * gib), Some(0));
    let cut = PA + 2 * gib - PAGE_SIZE;
    vmm::unmap_kernel_range(root, cut, PA + 3 * gib);
    assert_eq!(vmm::translate(root, cut - 1), Some(cut - 1));
    assert_eq!(vmm::translate(root, cut), None);
    assert_eq!(vmm::translate(root, PA + 3 * gib - 1), None);
    let pool = PA + 3 * gib + MEGA;
    assert_eq!(vmm::split_mega_range(pool, pool + PAGE_SIZE), 0);
    assert_eq!(vmm::leaf_level(root, pool), Some(0));
    assert_eq!(vmm::leaf_level(root, pool - 1), Some(1));
    assert_eq!(vmm::translate(root, pool), Some(pool));
}

#[test]
fn unavailable_gigapages_use_megapages() {
    use azos_mm::vmm;
    use core::sync::atomic::Ordering::Relaxed;
    let _g = serial();
    azos_arch::NO_GIGAPAGES.store(true, Relaxed);
    let result = vmm::init(PA, 1 << 30, 0..0);
    azos_arch::NO_GIGAPAGES.store(false, Relaxed);
    result.unwrap();
    let root = vmm::kernel_pagetable();
    assert_eq!(vmm::leaf_level(root, PA), Some(1));
    assert_eq!(vmm::translate(root, PA + (1 << 30) - 1), Some(PA + (1 << 30) - 1));
}
