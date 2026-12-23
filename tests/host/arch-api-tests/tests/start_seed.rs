// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::ushell::{START_SEED_BYTES, START_SEED_STRONG};
use azos_arch_api::PagePerms;
use azos_mm::{pmm, uaccess, vmm};
const USER_STACK_TOP: usize = 0x8000_0000;

#[path = "../../../../crates/core/sched/src/start_seed.rs"]
mod start_seed;

#[test]
fn private_seed_per_image() {
    azos_mm::shim_reset();
    let top = USER_STACK_TOP;
    let page = top - azos_arch_api::PAGE_SIZE;
    let roots = [(); 3].map(|_| pmm::alloc_page().unwrap().as_usize());
    let mut seeds = [[0u8; START_SEED_BYTES]; 3];
    for (i, (&root, seed)) in roots.iter().zip(&mut seeds).enumerate() {
        let pa = pmm::alloc_page().unwrap().as_usize();
        vmm::map(root, page, pa, PagePerms::USER_RW).unwrap();
        if i == 1 {
            let input = [0x51; azos_crypto::entropy::SEED_BYTES];
            azos_crypto::entropy::mix(&input, input.len());
        }
        let word = start_seed::write_start_seed(root, top).expect("writable stack") as usize;
        assert_eq!(word & START_SEED_STRONG, usize::from(i != 0));
        let va = word & !START_SEED_STRONG;
        assert_eq!((va % 16, va + seed.len()), (0, top));
        assert!(uaccess::copy_in(root, seed.as_mut_ptr(), va, seed.len()));
        assert!(*seed != [0; START_SEED_BYTES]);
    }
    assert!(seeds[0] != seeds[1] && seeds[0] != seeds[2] && seeds[1] != seeds[2]);
    assert_eq!(vmm::protect_user_range(roots[0], page, top, false), 1);
    assert_eq!(start_seed::write_start_seed(roots[0], top), None);

    // A stack that ends lower has its seed below its own top. Mutation: write under the fixed top, where nothing is mapped.
    let moved = top - 3 * azos_arch_api::PAGE_SIZE;
    let root = pmm::alloc_page().unwrap().as_usize();
    let pa = pmm::alloc_page().unwrap().as_usize();
    vmm::map(root, moved - azos_arch_api::PAGE_SIZE, pa, PagePerms::USER_RW).unwrap();
    let word = start_seed::write_start_seed(root, moved).expect("the moved stack is mapped") as usize;
    assert_eq!(word & !START_SEED_STRONG, moved - START_SEED_BYTES);
    assert_eq!(start_seed::write_start_seed(root, top), None);
}
