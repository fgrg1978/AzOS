// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel heap's page count follows the frames the allocator accepted.

use super::{init, refused, serial};
use crate::{kheap_pages as heap, pmm::{self, Pfn}};

/// Canary `kheap-refused-give-canary`: a refused free still returns its pages to the count.
#[test]
fn refused_kheap_free_keeps_budget() {
    let _g = serial();
    init(4);
    heap::set_ceiling(1024);
    assert!(heap::take(1));
    let p = pmm::alloc_page().unwrap();
    heap::release_block(Pfn::from_phys(p.as_usize()), 0);
    let held = heap::held();
    refused(|| heap::release_block(Pfn::from_phys(p.as_usize()), 0));
    assert_eq!(heap::held(), held, "a double free of a block");

    assert!(heap::take(3));
    let run = pmm::alloc_contiguous(3).unwrap();
    heap::release_run(run, 3);
    let held = heap::held();
    refused(|| heap::release_run(run, 3));
    assert_eq!(heap::held(), held, "a double free of a run");
}
