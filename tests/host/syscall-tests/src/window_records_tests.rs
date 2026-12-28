// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Two callers of `vmm::map_mmio_region` for one device window, the second in the middle of the first's map.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_common::error::KernelError;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const BLOCK: usize = 0x20_0000;
const RACED: usize = 0x35_0000_0000;
static CAME: AtomicBool = AtomicBool::new(false);
/// Pages of the window the second caller finds once it was answered: `usize::MAX`, it was refused.
static SEEN: AtomicUsize = AtomicUsize::new(0);

fn kernel_root() -> usize {
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    azos_mm::vmm::kernel_pagetable()
}

/// Asks for the window of the caller that is about to map its second page.
fn second_caller(pa: usize, _level: usize) {
    if pa != RACED + PAGE_SIZE || CAME.swap(true, SeqCst) {
        return;
    }
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = None;
    let kpt = azos_mm::vmm::kernel_pagetable();
    let seen = match azos_mm::vmm::map_mmio_region(RACED, 4 * PAGE_SIZE) {
        Ok(()) => (0..4).filter(|i| azos_mm::vmm::translate(kpt, RACED + i * PAGE_SIZE).is_some()).count(),
        Err(_) => usize::MAX,
    };
    SEEN.store(seen, SeqCst);
}

/// **Whoever is told a window is mapped can use all of it**, also while the first who asked is still mapping it.
#[test]
fn second_caller_gets_whole_window() {
    let _g = serial();
    let kpt = kernel_root();
    SEEN.store(0, SeqCst);
    CAME.store(false, SeqCst);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = Some(second_caller);
    let first = azos_mm::vmm::map_mmio_region(RACED, 4 * PAGE_SIZE);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = None;
    assert!(CAME.load(SeqCst), "the second caller never came");
    assert_eq!(first, Ok(()));
    assert_eq!(SEEN.load(SeqCst), 4, "told it was mapped before it was");
    assert!((0..4).all(|i| azos_mm::vmm::translate(kpt, RACED + i * PAGE_SIZE) == Some(RACED + i * PAGE_SIZE)));
}

/// One window keeps one record, whoever maps it and however often: a machine has Kconfig MAX_MMIO_REGIONS of them.
#[test]
fn raced_window_keeps_one_record() {
    let _g = serial();
    kernel_root();
    CAME.store(false, SeqCst);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = Some(second_caller);
    assert_eq!(azos_mm::vmm::map_mmio_region(RACED, 4 * PAGE_SIZE), Ok(()));
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = None;
    assert_eq!(azos_mm::vmm::map_mmio_region(RACED + PAGE_SIZE, PAGE_SIZE), Ok(()), "inside it");
    let others = (1..azos_limits::MAX_MMIO_REGIONS).filter(|i| azos_mm::vmm::map_mmio_region(RACED + i * BLOCK, PAGE_SIZE).is_ok());
    assert_eq!(others.count(), azos_limits::MAX_MMIO_REGIONS - 1, "the raced window holds more than one");
    assert_eq!(azos_mm::vmm::map_mmio_region(RACED - BLOCK, PAGE_SIZE), Err(KernelError::CapacityFull));
    kernel_root();
}

#[test]
fn devices_spare_moved_images() {
    use azos_mm::vmm;
    let _g = serial();
    kernel_root();
    let band = 34 << 20;
    let end = 64 << 20;
    let window = band + 2 * BLOCK;
    assert_eq!(vmm::map_mmio_region(window + PAGE_SIZE, PAGE_SIZE), Ok(()));
    assert_eq!(vmm::device_free_tail(band, end), window + BLOCK);
    let root = vmm::create_pagetable().unwrap();
    assert!(!vmm::claim_image(root, window, window + PAGE_SIZE));
    vmm::destroy_user_pagetable(root);
    let root = vmm::create_pagetable().unwrap();
    let image = end - BLOCK;
    assert!(vmm::claim_image(root, image, end));
    let child = vmm::fork_cow(root).expect("fork");
    vmm::destroy_user_pagetable(root);
    azos_arch::LIVE_ROOT.store(child, SeqCst);
    let held = vmm::destroy_user_pagetable(child);
    azos_arch::LIVE_ROOT.store(0, SeqCst);
    assert!(!held.is_empty());
    assert_eq!(vmm::map_mmio_region(image, PAGE_SIZE), Err(KernelError::PermissionDenied));
    vmm::destroy_user_pagetable(child);
    assert_eq!(vmm::map_mmio_region(image, PAGE_SIZE), Ok(()));
}
