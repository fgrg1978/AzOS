// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The reclaimer's age table takes its records from the page allocator, sized from the RAM, and gives them back when it is dropped.

use super::harness::serial;
use azos_mm::pager::Ages;

#[test]
fn table_takes_frames_from_ram() {
    if azos_mm::aging::CEILING == 0 {
        eprintln!("NOT RUN: MM_RECLAIM_COMPRESS is off in this cell");
        return;
    }
    let _g = serial();
    let before = azos_mm::pmm::free_pages();
    {
        let mut ages = Ages::new();
        assert_eq!(ages.capacity(), 0, "no records before the first pass");
        ages.begin(1);
        let want = azos_mm::aging::chunks_for(azos_mm::pmm::total_pages(), azos_mm::aging::CEILING);
        assert!(ages.capacity() > 0 && ages.capacity() <= want, "a table of {} for a want of {want}", ages.capacity());
        assert!(azos_mm::pmm::free_pages() < before, "the records are frames");
    }
    assert_eq!(azos_mm::pmm::free_pages(), before, "the frames came back");
}
