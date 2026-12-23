// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#[test]
fn refused_dma_free_is_reported() {
    use azos_dma::PageSource;
    let pa = crate::dma_pages::Pmm.alloc(4096).expect("no run");
    crate::dma_pages::Pmm.free(pa, 4096);
    assert!(!azos_mm::pmm::reported_bad_frees().contains(&(pa as usize, 1)), "a free the allocator took is no bad free");
    crate::dma_pages::Pmm.free(pa, 0);
    assert_eq!(azos_mm::pmm::reported_bad_frees().last(), Some(&(pa as usize, 0)), "a refused free taints the next crash entry");
}

/// A refused run is not offered again: by then the frames may be another owner's.
#[test]
fn refused_run_is_offered_once() {
    use azos_dma::PageSource;
    let pa = crate::dma_pages::Pmm.alloc(4096).expect("no run");
    let before = azos_mm::pmm::free_tries();
    crate::dma_pages::Pmm.free(pa, 0);
    assert_eq!(azos_mm::pmm::free_tries() - before, 1);
    crate::dma_pages::Pmm.free(pa, 4096);
}
