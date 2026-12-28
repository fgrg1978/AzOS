// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Superpage rows on the real pager, vmm, cow and resv. With MM_THP_RESV a filled block becomes one leaf. Without it nothing is reserved.
// What each row pins, and its canary:
// Canary: `promote_user_block` skipping the CAS leaves `leaf_level` at 0.
// Canary: `user_page` without its `promoted_leaf` arm answers `Other` and `fill_promotes...` / `mprotect...` go red.
// Canary: `release_megas` removed: the frames leak and `munmap_of_the_whole...` goes red.
// Canary: drop `break_range` from `pager::protect_range`: `mprotect_of_a_part_of_a_reservation...` goes red.
// Canaries: `promote_user_block` storing the leaf before the shootdown, or skipping the park: `the_shootdown_of_a_promotion_finds_the_slot_parked` goes red; `translate` reading the slot with `read_volatile` instead of `l1_read`, or `l1_slot_is_empty` likewise: `a_walker_that_meets_the_park_waits_for_the_leaf` goes red.
// Canary: drop the call from `vmm::handle_demand_fault`: `a_fault_on_a_word_a_run_break_has_parked_waits_for_the_plain_leaf` goes red.
// Canary: drop the promoted arm of `destroy_user_pagetable`.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
const RO: u64 = 1;
const BRK: u64 = 0x10_0000;
const MEGA: usize = 2 * 1024 * 1024;
/// 6 MiB from `BRK` = [1 MiB, 7 MiB): the blocks [2, 4) and [4, 6) MiB lie
/// wholly inside one region, [0, 2) and [6, 8) do not.
const REGION_PAGES: usize = 3 * MEGA / PAGE_SIZE;
const BLOCK_A: usize = 0x20_0000;
const BLOCK_B: usize = 0x40_0000;
const PAGES: usize = MEGA / PAGE_SIZE;
/// The chunk of slot words the mapping's object takes on the first touch of a
/// page past its inline slots (`anon_obj.rs`): kernel memory of the mapping,
/// charged as a table is.
const SLOT_CHUNK: usize = 1;

fn on() -> bool {
    azos_mm::resv::ENABLED
}

fn space() -> usize {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(BRK);
    pt
}

fn region(prot: u64) -> usize {
    let r = sys_mmap(0, (REGION_PAGES * PAGE_SIZE) as u64, prot, 0, ANON, 0);
    assert_eq!(r, BRK as i64, "mmap failed: {r}");
    r as usize
}

fn touch(pt: usize, va: usize) {
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), va).is_ok(), "fault at {va:#x}");
}

fn fill(pt: usize, block: usize, n: usize) {
    for i in 0..n {
        touch(pt, block + i * PAGE_SIZE);
    }
}

fn level(pt: usize, va: usize) -> Option<usize> {
    azos_mm::vmm::leaf_level(pt, va)
}

fn writable(pt: usize, va: usize) -> bool {
    azos_mm::vmm::user_write_would_be_permitted(pt, va)
}

fn used() -> usize {
    azos_mm::shim_pages_in_use()
}

fn pa(pt: usize, va: usize) -> usize {
    azos_mm::vmm::translate(pt, va).expect("mapped")
}

fn page_bytes(pa: usize) -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(pa) as *mut u8, PAGE_SIZE) }
}

#[test]
fn the_first_fault_takes_an_aligned_run_and_the_pages_come_from_it_in_order() {
    let _g = serial();
    let pt = space();
    region(RW);
    let before = used();
    touch(pt, BLOCK_A + 5 * PAGE_SIZE);
    if !on() {
        assert!(used() - before < 8, "one page and its tables; no run");
        return;
    }
    // The run is out of the allocator whole; the page asked for is installed.
    assert!(used() - before >= PAGES, "512 frames reserved");
    let run = pa(pt, BLOCK_A + 5 * PAGE_SIZE) - 5 * PAGE_SIZE;
    assert_eq!(run % MEGA, 0, "a level-1 leaf needs the run aligned to its size");
    for k in [0usize, 1, 7, 300, 511] {
        touch(pt, BLOCK_A + k * PAGE_SIZE);
        assert_eq!(pa(pt, BLOCK_A + k * PAGE_SIZE), run + k * PAGE_SIZE, "page {k} is frame {k} of the run");
        assert!(page_bytes(run + k * PAGE_SIZE).iter().all(|&b| b == 0), "handed out zeroed");
    }
    assert_eq!(level(pt, BLOCK_A), Some(0), "still 4 KiB pages");
    // A second block has its own run.
    touch(pt, BLOCK_B);
    assert_eq!(pa(pt, BLOCK_B) % MEGA, 0);
    assert_ne!(pa(pt, BLOCK_B), run);
}

#[test]
fn a_block_outside_one_whole_record_is_not_reserved() {
    let _g = serial();
    let pt = space();
    region(RW);
    let before = used();
    // [0, 2) MiB starts below the region: its first page is the region's, the
    // block is not.
    touch(pt, BRK as usize);
    assert!(used() - before < 8, "a plain page");
    touch(pt, 0x60_0000 + PAGE_SIZE); // block [6, 8) MiB ends past the region
    assert!(used() - before < 16);
    assert_eq!(level(pt, BRK as usize), Some(0));
}

/// **A fault that loses the race to a promotion leaves the block alone.** Two
/// threads fault on the last page of a block; one installs it and promotes the
/// block. The other's next look finds the block's level-1 leaf where the walk
/// stops, and the page's slot naming a frame of the run: the page is resident,
/// and its word is no 4 KiB leaf to replace. Played here in order: the block is
/// promoted, then a fault on one of its pages (the retry of the late thread).
///
/// **Canary** `fault-block-leaf-canary`: the block's word is taken for the
/// page's leaf, and a 4 KiB leaf is written into the level-1 entry.
#[test]
fn a_fault_on_a_promoted_block_leaves_its_leaf_alone() {
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    assert_eq!(level(pt, BLOCK_A), Some(1));
    let block_word = |pt: usize| azos_mm::vmm::leaf_level(pt, BLOCK_A).zip(azos_mm::vmm::translate(pt, BLOCK_A));
    let before = block_word(pt);
    let p1 = pa(pt, BLOCK_A + PAGE_SIZE);
    // Nothing for the pager to resolve: the block maps the page
    // (`AlreadyMapped`, as for any page a leaf maps at the first look).
    for i in [1, PAGES / 2, PAGES - 1] {
        let r = azos_mm::pager::resolve_fault(azos_sched::shim_space(pt), BLOCK_A + i * PAGE_SIZE);
        assert!(r.as_ref().map_or_else(|e| format!("{e:?}") == "AlreadyMapped", |()| true), "{r:?}");
    }
    assert_eq!(block_word(pt), before, "the block's level-1 leaf is as it was");
    assert_eq!(level(pt, BLOCK_A + PAGE_SIZE), Some(1));
    assert_eq!(pa(pt, BLOCK_A + PAGE_SIZE), p1, "and maps the run's frame");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (REGION_PAGES, PAGES), "nothing installed twice");
    // At trap time, the late faulter's fault is spurious: the block allows the
    // access, which retries (canary `spurious-fault-canary`: it is killed).
    let s = azos_sched::shim_space(pt);
    assert_eq!(azos_mm::vmm::handle_user_fault(s, BLOCK_A + PAGE_SIZE, azos_mm::vmm::Access::Write), azos_mm::vmm::UserFault::Spurious);
}

/// The space whose fault is held at its install.
static HOOK_PT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn promote_at_install() {
    let pt = HOOK_PT.load(std::sync::atomic::Ordering::SeqCst);
    // The page's leaf comes back by another fault, the block's last page
    // completes the run: the block is promoted and its level-0 table freed.
    touch(pt, BLOCK_A + 5 * PAGE_SIZE);
    touch(pt, BLOCK_A + (PAGES - 1) * PAGE_SIZE);
    // The next block's first touch takes a level-0 table: the freed one.
    touch(pt, BLOCK_B);
}

/// **An install whose table was promoted away is refused.** A fault walks to
/// a page's level-0 entry, then, before it takes the lock, the block is
/// promoted, its level-0 table freed and taken again as the next block's.
/// The install walks again under the lock and finds the block's leaf, not the
/// entry it had: it writes nothing, and the next look finds the page resident.
/// (The fault is an install of a slot whose leaf was cleared: a fixture, no
/// path makes one inside a live run.)
/// **Canary** `fault-entry-rewalk-canary`: the install trusts its first walk
/// and writes its leaf into the next block's table: that block's page maps a
/// frame of the first block's run.
#[test]
fn an_install_whose_table_was_promoted_away_is_refused() {
    let _g = serial();
    let pt = space();
    region(RW);
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    fill(pt, BLOCK_A, PAGES - 1);
    azos_mm::vmm::unmap(pt, BLOCK_A + 5 * PAGE_SIZE);
    HOOK_PT.store(pt, std::sync::atomic::Ordering::SeqCst);
    azos_mm::pager::shim_set_install_hook(Some(promote_at_install));
    assert!(azos_mm::pager::resolve_fault(azos_sched::shim_space(pt), BLOCK_A + 5 * PAGE_SIZE).is_ok());
    azos_mm::pager::shim_set_install_hook(None);
    assert_eq!(level(pt, BLOCK_A), Some(1), "the block was promoted");
    assert_eq!(azos_mm::vmm::translate(pt, BLOCK_B + 5 * PAGE_SIZE), None, "a leaf went into a table the page no longer has");
}

#[test]
fn filling_a_block_promotes_it_to_one_leaf_and_the_data_survives() {
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES - 1);
    // Data written through the 4 KiB pages before the promotion.
    let p5 = pa(pt, BLOCK_A + 5 * PAGE_SIZE);
    page_bytes(p5)[17] = 0xAB;
    let before_last = used();
    let tables_before = azos_mm::vmm::table_frames(pt);
    touch(pt, BLOCK_A + (PAGES - 1) * PAGE_SIZE);
    if !on() {
        assert_eq!(level(pt, BLOCK_A), Some(0), "off: never a leaf");
        return;
    }
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(level(pt, BLOCK_A + 300 * PAGE_SIZE), Some(1));
    assert_eq!(used() + 1, before_last, "the level-0 table is the only frame that came back");
    assert_eq!(azos_mm::vmm::table_frames(pt) + 1, tables_before);
    // Still a user page for every reader.
    assert_eq!(azos_mm::vmm::user_page(pt, BLOCK_A + 9 * PAGE_SIZE), azos_mm::vmm::UserPage::Leaf { exec: false });
    assert!(writable(pt, BLOCK_A + 9 * PAGE_SIZE));
    assert_eq!(azos_mm::vmm::translate_user(pt, BLOCK_A + 5 * PAGE_SIZE + 17, true), Some(p5 + 17));
    assert_eq!(page_bytes(p5)[17], 0xAB);
    assert_eq!(pa(pt, BLOCK_A + 5 * PAGE_SIZE), p5, "the same frames, not copies");
    // Both the pager's books and the charge are unchanged by the swap.
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (REGION_PAGES, PAGES));
    // The neighbour block is untouched and still 4 KiB.
    assert_eq!(level(pt, BLOCK_B), None);
}

#[test]
fn a_cut_region_is_never_promoted() {
    let _g = serial();
    let pt = space();
    region(RW);
    // mprotect two pages in the middle of block A before anything is touched:
    // the record is cut, the block is two permissions.
    assert_eq!(sys_mprotect((BLOCK_A + 10 * PAGE_SIZE) as u64, (2 * PAGE_SIZE) as u64, RO), 0);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(0));
    assert!(!writable(pt, BLOCK_A + 10 * PAGE_SIZE));
    assert!(writable(pt, BLOCK_A + 12 * PAGE_SIZE));
    // The block next to it is whole in its record and promotes.
    fill(pt, BLOCK_B, PAGES);
    assert_eq!(level(pt, BLOCK_B), if on() { Some(1) } else { Some(0) });
}

#[test]
fn munmap_of_a_part_of_a_reservation_returns_its_unused_frames() {
    let _g = serial();
    let pt = space();
    region(RW);
    let base_used = used();
    let base_tables = azos_mm::vmm::table_frames(pt);
    fill(pt, BLOCK_A, 3);
    assert_eq!(sys_munmap((BLOCK_A + PAGE_SIZE) as u64, PAGE_SIZE as u64), 0);
    // The cut broke the reservation: of the run only the two pages still
    // mapped stay out, and the one unmapped came back with the sweep.
    let tables = azos_mm::vmm::table_frames(pt) - base_tables;
    assert_eq!(used() - base_used, 2 + tables + SLOT_CHUNK, "two mapped pages, the tables and the slots; everything else is back");
    // Pages faulted after the cut are plain: not promoted ever, any frame.
    touch(pt, BLOCK_A + 100 * PAGE_SIZE);
    assert_eq!(level(pt, BLOCK_A), Some(0));
}

#[test]
fn mprotect_of_a_part_of_a_reservation_returns_its_unused_frames() {
    let _g = serial();
    let pt = space();
    region(RW);
    let base_used = used();
    let base_tables = azos_mm::vmm::table_frames(pt);
    touch(pt, BLOCK_A);
    assert_eq!(sys_mprotect((BLOCK_A + 10 * PAGE_SIZE) as u64, (2 * PAGE_SIZE) as u64, RO), 0);
    let tables = azos_mm::vmm::table_frames(pt) - base_tables;
    assert_eq!(used() - base_used, 1 + tables + SLOT_CHUNK, "the one page, the tables and the slots; the rest of the run is back");
}

#[test]
fn munmap_of_the_whole_promoted_block_frees_all_its_frames() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let base_used = used();
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(azos_sched::shim_user_pages(), REGION_PAGES as u32);
    assert_eq!(sys_munmap(BLOCK_A as u64, MEGA as u64), 0);
    assert_eq!(level(pt, BLOCK_A), None, "the leaf is gone");
    // Frames: only the tables the walk made remain (level 1; the level-0 table
    // went with the promotion).
    assert!(used() - base_used <= 2, "512 frames freed, got {} still out", used() - base_used);
    assert_eq!(azos_sched::shim_user_pages(), (REGION_PAGES - PAGES) as u32, "512 pages discharged");
    // The range is a hole now: a fault there is not resolved.
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), BLOCK_A + PAGE_SIZE).is_err());
}

#[test]
fn munmap_of_part_of_a_promoted_block_splits_it_first() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    let run = pa(pt, BLOCK_A);
    let before = used();
    assert_eq!(sys_munmap((BLOCK_A + 7 * PAGE_SIZE) as u64, (2 * PAGE_SIZE) as u64), 0);
    assert_eq!(level(pt, BLOCK_A), Some(0), "4 KiB pages again");
    assert_eq!(azos_mm::vmm::user_page(pt, BLOCK_A + 7 * PAGE_SIZE), azos_mm::vmm::UserPage::Missing);
    assert_eq!(azos_mm::vmm::user_page(pt, BLOCK_A + 9 * PAGE_SIZE), azos_mm::vmm::UserPage::Leaf { exec: false });
    assert_eq!(pa(pt, BLOCK_A + 9 * PAGE_SIZE), run + 9 * PAGE_SIZE, "the others are the same frames");
    // A table came (the split), two frames went.
    assert_eq!(used() + 2, before + 1);
    assert_eq!(azos_sched::shim_user_pages(), (REGION_PAGES - 2) as u32);
}

#[test]
fn mprotect_rewrites_a_whole_promoted_block_and_splits_for_a_part() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    fill(pt, BLOCK_B, PAGES);
    assert!(writable(pt, BLOCK_A + 3 * PAGE_SIZE));
    // The whole block, read-only: the leaf stays one leaf.
    assert_eq!(sys_mprotect(BLOCK_A as u64, MEGA as u64, RO), 0);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert!(!writable(pt, BLOCK_A + 3 * PAGE_SIZE));
    assert!(azos_mm::vmm::translate_user(pt, BLOCK_A + 3 * PAGE_SIZE, true).is_none(), "a store is refused");
    assert!(azos_mm::vmm::translate_user(pt, BLOCK_A + 3 * PAGE_SIZE, false).is_some());
    // And back.
    assert_eq!(sys_mprotect(BLOCK_A as u64, MEGA as u64, RW), 0);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert!(writable(pt, BLOCK_A + 3 * PAGE_SIZE));
    // A part of the other block: split, and only those pages change.
    assert_eq!(sys_mprotect((BLOCK_B + 20 * PAGE_SIZE) as u64, (3 * PAGE_SIZE) as u64, RO), 0);
    assert_eq!(level(pt, BLOCK_B), Some(0));
    assert!(!writable(pt, BLOCK_B + 21 * PAGE_SIZE));
    assert!(writable(pt, BLOCK_B + 19 * PAGE_SIZE));
    assert!(writable(pt, BLOCK_B + 23 * PAGE_SIZE));
}

#[test]
fn a_protect_takes_write_from_a_promoted_block() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    let changed = azos_mm::vmm::set_user_range_write(pt, BLOCK_A, BLOCK_A + MEGA, false);
    assert!(changed >= 1);
    assert!(!writable(pt, BLOCK_A + PAGE_SIZE));
    assert_eq!(level(pt, BLOCK_A), Some(1));
    azos_mm::vmm::set_user_range_write(pt, BLOCK_A, BLOCK_A + MEGA, true);
    assert!(writable(pt, BLOCK_A + PAGE_SIZE));
}

/// Fork `pt` as the kernel does: the walk, then the clone of the mappings. The child's root.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_child(pt: usize) -> usize {
    let (child, hold) =
        azos_mm::cow::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2), "the clone of the mapping");
    drop(hold);
    child
}

/// A store by the kernel for `pt`, or by the task: the page it reaches is `pt`'s alone.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn store(pt: usize, va: usize, byte: u8) -> usize {
    let pa = azos_mm::vmm::translate_user(pt, va, true).expect("a store the mapping allows");
    page_bytes(pa & !(PAGE_SIZE - 1))[va % PAGE_SIZE] = byte;
    pa
}

/// **Canary** `fork-demotes-canary`: the parent's block goes back to pages.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_keeps_the_parents_block() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    // A block still being filled: its reservation is the fork's to break.
    fill(pt, BLOCK_B, 10);
    let p5 = pa(pt, BLOCK_A + 5 * PAGE_SIZE);
    page_bytes(p5)[3] = 0x77;
    let child = fork_child(pt);
    assert_eq!((level(pt, BLOCK_A), level(child, BLOCK_A)), (Some(1), Some(1)), "one leaf in each");
    assert_eq!((level(pt, BLOCK_B), level(child, BLOCK_B)), (Some(0), Some(0)));
    for k in [0usize, 5, 300, PAGES - 1] {
        assert_eq!(pa(child, BLOCK_A + k * PAGE_SIZE), pa(pt, BLOCK_A + k * PAGE_SIZE), "page {k}: the parent's frame");
    }
    assert_eq!(page_bytes(pa(child, BLOCK_A + 5 * PAGE_SIZE))[3], 0x77);
    // The parent's half-filled block lost its reservation: a later fault is a
    // plain page from anywhere.
    touch(pt, BLOCK_B + 200 * PAGE_SIZE);
    assert_eq!(level(pt, BLOCK_B), Some(0));
}

/// A store splits the block of the space that stores, copies one page, and the other space keeps its bytes and its leaf.
///
/// **Canary** `mega-cow-no-split-canary`: the store lands in the frame both map.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn store_splits_only_the_writer() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    let va = BLOCK_A + 7 * PAGE_SIZE + 9;
    let was = store(pt, va, 0x11);
    let child = fork_child(pt);
    let now = store(child, va, 0x22);
    assert_ne!(now, was, "the child wrote the parent's frame");
    assert_eq!((level(child, BLOCK_A), level(pt, BLOCK_A)), (Some(0), Some(1)));
    assert_eq!(page_bytes(was & !(PAGE_SIZE - 1))[9], 0x11);
    assert_eq!(pa(child, BLOCK_A + 8 * PAGE_SIZE), pa(pt, BLOCK_A + 8 * PAGE_SIZE), "the next page is still shared");
    // The parent stores to a page the child still shares, then to the one it alone holds.
    assert_ne!(store(pt, va + PAGE_SIZE, 0x33), pa(child, va + PAGE_SIZE));
    assert_eq!(level(pt, BLOCK_A), Some(0));
    assert_eq!(store(pt, va, 0x44), was, "the last holder of a page writes it in place");
    // A page made read-only and writable again is still the child's too.
    let p20 = BLOCK_A + 20 * PAGE_SIZE;
    azos_mm::vmm::set_user_range_write(pt, p20, p20 + PAGE_SIZE, false);
    azos_mm::vmm::set_user_range_write(pt, p20, p20 + PAGE_SIZE, true);
    assert_ne!(store(pt, p20, 1), pa(child, p20));
}

/// A whole shared block that loses write and gets it back is still copy-on-write.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn protect_keeps_a_block_shared() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    let child = fork_child(pt);
    azos_mm::vmm::set_user_range_write(pt, BLOCK_A, BLOCK_A + MEGA, false);
    assert!(azos_mm::vmm::translate_user(pt, BLOCK_A, true).is_none(), "read-only: a store is refused, not copied");
    azos_mm::vmm::set_user_range_write(pt, BLOCK_A, BLOCK_A + MEGA, true);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_ne!(store(pt, BLOCK_A, 5), pa(child, BLOCK_A), "the store reached the child");
}

/// The child ends: the parent's next store gets the whole block back, with no copy. Either side's end frees what it alone held.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn last_holder_gets_block_back() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let before_space = used();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    let (before, was) = (used(), pa(pt, BLOCK_A + 3 * PAGE_SIZE));
    let child = fork_child(pt);
    azos_sched::shim_end_space(child);
    assert_eq!(used(), before, "the child's end gave back its tables and none of the block");
    assert_eq!(store(pt, BLOCK_A + 3 * PAGE_SIZE, 6), was);
    assert_eq!((level(pt, BLOCK_A), used()), (Some(1), before));

    let child = fork_child(pt);
    azos_sched::set_current_user_pt(0);
    azos_sched::shim_end_space(pt);
    assert_eq!(page_bytes(pa(child, BLOCK_A + 3 * PAGE_SIZE))[0], 6, "the parent's end freed what the child maps");
    azos_sched::shim_end_space(child);
    assert_eq!(used(), before_space, "every frame is back");
}

#[test]
fn a_block_filled_while_any_fork_walk_runs_is_not_promoted() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    // Two threads of the space fork at once: the first to finish must not let
    // promotion resume under the second's walk (a leaf the walk passes is a
    // hole in the child). Canary: `Space.forking` back to a bool: the block
    // is promoted after the first `fork_end`.
    assert!(azos_mm::pager::fork_begin(azos_sched::shim_space(pt)));
    assert!(azos_mm::pager::fork_begin(azos_sched::shim_space(pt)));
    azos_mm::pager::fork_end(azos_sched::shim_space(pt));
    fill(pt, BLOCK_B, PAGES);
    assert_eq!(level(pt, BLOCK_B), Some(0), "a walk is still running");
    azos_mm::pager::fork_end(azos_sched::shim_space(pt));
    // Nothing left to wait for: the next block fills and promotes.
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
}

#[test]
fn teardown_frees_a_promoted_block_and_the_run_of_a_half_filled_one() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let before_space = used();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    fill(pt, BLOCK_B, 10);
    assert!(used() - before_space >= 2 * PAGES);
    azos_sched::set_current_user_pt(0);
    // As a task's end: the space's records (the half-filled run's reservation,
    // the mapping's object and its slot chunks), then its tables.
    azos_sched::shim_end_space(pt);
    assert_eq!(used(), before_space, "every frame is back: the leaf's 512, the other run's 502 and 10, the slot chunks, the tables, the root");
}

#[test]
fn under_memory_pressure_a_reservation_is_given_up_for_a_plain_page() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    touch(pt, BLOCK_A); // a run is out for block A, one page installed
    // Take every other frame.
    let mut held = Vec::new();
    while let Ok(p) = azos_mm::pmm::alloc_page() {
        held.push(p);
    }
    assert_eq!(azos_mm::pmm::free_pages(), 0);
    // A fault in a block with no reservation (block B: making one needs free
    // memory, there is none) still finds a frame: block A's run is reclaimed.
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), 0x60_0000 + PAGE_SIZE).is_ok(), "reclaim found a frame");
    assert!(azos_mm::pmm::free_pages() > 0, "the run's unused frames are back");
    // Block A's installed page survives; its next faults are plain.
    assert!(azos_mm::vmm::user_page(pt, BLOCK_A) == azos_mm::vmm::UserPage::Leaf { exec: false });
    touch(pt, BLOCK_A + PAGE_SIZE);
    for p in held {
        azos_mm::pmm::free_page(p);
    }
}

static UNDO_WATCH: AtomicUsize = AtomicUsize::new(0);
static UNDO_FRAME: AtomicUsize = AtomicUsize::new(0);
static UNDO_SHOTS: AtomicUsize = AtomicUsize::new(0);
/// 0: no shootdown yet; else the frame's state when it came, plus one.
static UNDO_STATE: AtomicUsize = AtomicUsize::new(0);

fn watch_undo(root: usize, _va: usize, _len: usize) {
    if root == UNDO_WATCH.load(Ordering::SeqCst) {
        UNDO_SHOTS.fetch_add(1, Ordering::SeqCst);
        let state = azos_mm::pmm::frame_state(UNDO_FRAME.load(Ordering::SeqCst)).map_or(0, |s| s as usize + 1);
        UNDO_STATE.compare_exchange(0, state, Ordering::SeqCst, Ordering::SeqCst).ok();
    }
}

#[test]
fn undone_page_is_shot_first() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    touch(pt, BLOCK_A);
    let frame = pa(pt, BLOCK_A);
    UNDO_WATCH.store(pt, Ordering::SeqCst);
    UNDO_FRAME.store(frame, Ordering::SeqCst);
    UNDO_STATE.store(0, Ordering::SeqCst);
    *SHOOTDOWN_HOOK.lock().unwrap() = Some(watch_undo);
    let r = azos_sched::shim_space(pt);
    let done = azos_mm::pager::shim_undo_after(r, BLOCK_A, &|| {
        // A sibling thread unmaps the page after the lift: the leaf was cleared by the lift, so the unmap flushes nothing.
        assert_eq!(sys_munmap(BLOCK_A as u64, PAGE_SIZE as u64), 0);
        UNDO_SHOTS.store(0, Ordering::SeqCst);
    });
    *SHOOTDOWN_HOOK.lock().unwrap() = None;
    assert!(done);
    assert!(UNDO_SHOTS.load(Ordering::SeqCst) >= 1, "the frame was freed with no shootdown of the page a sibling may still map");
    assert_eq!(UNDO_STATE.load(Ordering::SeqCst), azos_mm::frame::F_ALLOCATED as usize + 1, "the shootdown came before the frame was freed");
}

#[test]
fn collapse_promotes_a_full_block() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert!(azos_mm::vmm::demote_all_user_megas(pt));
    assert_eq!(level(pt, BLOCK_A), Some(0), "a fork's split left four-kilobyte leaves over one aligned run");
    let p5 = pa(pt, BLOCK_A + 5 * PAGE_SIZE);
    page_bytes(p5)[17] = 0xAB;
    let r = azos_sched::shim_space(pt);
    assert_eq!(azos_mm::pager::collapse_pass(&[r], &|_| false, 0), 1, "in place: no copy, no budget");
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(level(pt, BLOCK_B), None, "an untouched block is left alone");
    assert_eq!(pa(pt, BLOCK_A + 5 * PAGE_SIZE), p5, "the same frames, not copies");
    assert_eq!(page_bytes(p5)[17], 0xAB);
}

#[test]
fn collapse_copies_a_scattered_block() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    assert!(azos_mm::vmm::demote_all_user_megas(pt));
    let r = azos_sched::shim_space(pt);
    let p5 = pa(pt, BLOCK_A + 5 * PAGE_SIZE);
    page_bytes(p5)[17] = 0xCD;
    assert!(azos_mm::pager::shim_relocate(r, BLOCK_A + 5 * PAGE_SIZE), "one page leaves the run");
    assert_ne!(pa(pt, BLOCK_A + 5 * PAGE_SIZE), p5);
    assert_eq!(azos_mm::pager::collapse_pass(&[r], &|_| false, PAGES - 1), 0, "a copy that does not fit the budget is not started");
    assert_eq!(level(pt, BLOCK_A), Some(0));
    let before = used();
    assert_eq!(azos_mm::pager::collapse_pass(&[r], &|_| false, PAGES), 1);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(used() + 1, before, "the old frames went back as the new run came: the level-0 table is the one that is left over");
    assert_eq!(azos_mm::vmm::translate_user(pt, BLOCK_A + 5 * PAGE_SIZE + 17, true).map(|p| page_bytes(p & !(PAGE_SIZE - 1))[17]), Some(0xCD));
    assert!(writable(pt, BLOCK_A + 9 * PAGE_SIZE));
}

/// A page alone in a free 2 MiB block is moved out by the compaction pass, its bytes intact, and the block is
/// whole again; while its space is pinned it never moves. Mutants `compact-pass-ignores-pinned`, `compact-pass-no-copy`.
#[test]
fn compaction_moves_unpinned_pages() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    assert!(azos_mm::vmm::demote_all_user_megas(pt));
    let r = azos_sched::shim_space(pt);
    let va = BLOCK_A + 5 * PAGE_SIZE;
    page_bytes(pa(pt, va))[17] = 0x5A;

    let mut held = Vec::new();
    while let Ok(p) = azos_mm::pmm::alloc_page() {
        held.push(p.as_usize());
    }
    let set: std::collections::HashSet<usize> = held.iter().copied().collect();
    let block = held
        .iter()
        .copied()
        .filter(|b| b % azos_mm::resv::BLOCK_SIZE == 0)
        .find(|b| (0..PAGES).all(|i| set.contains(&(b + i * PAGE_SIZE))))
        .expect("the arena holds one free aligned block");
    let inside = |f: usize| f >= block && f < block + azos_mm::resv::BLOCK_SIZE;
    held.retain(|&f| !inside(f));
    for i in 0..PAGES {
        azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(block + i * PAGE_SIZE));
    }
    assert!(azos_mm::pager::shim_relocate(r, va), "the page moves into the free block");
    let lone = pa(pt, va);
    assert!(inside(lone), "the only free frames were the block's");
    assert_eq!(page_bytes(lone)[17], 0x5A);
    // The old frame may become the compaction destination; distinguish its stale bytes.
    page_bytes(lone)[17] = 0xA5;
    for _ in 0..64 {
        azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(held.pop().expect("spare frames")));
    }

    let passes = azos_mm::pmm::managed_range().1 / azos_mm::resv::BLOCK_SIZE + 2;
    for _ in 0..passes {
        azos_mm::pager::compact_pass(&[r], &|_| true, PAGES);
        assert_eq!(pa(pt, va), lone, "a pinned space's page moved");
    }
    let mut done = azos_mm::compact::Report::default();
    for _ in 0..passes {
        let pass = azos_mm::pager::compact_pass(&[r], &|_| false, PAGES);
        done.moved += pass.moved;
        done.blocks += pass.blocks;
        if pa(pt, va) != lone {
            break;
        }
    }
    let now = pa(pt, va);
    assert!(done.moved > 0 && now != lone && !inside(now), "the lone page stayed in its block");
    assert_eq!(done.blocks, 1, "the block is not whole again");
    assert_eq!(page_bytes(now)[17], 0xA5, "the page lost its bytes on the way");
    assert!(writable(pt, va));
    for p in held {
        azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(p));
    }
}

// ── break-before-make ───────────────────────────────────────────────────

use azos_arch::mmu::Pte;
use azos_arch::{NEEDS_BBM, SHOOTDOWN_HOOK};
use azos_arch_api::PTE_BBM_PARK;
use core::sync::atomic::{AtomicUsize, Ordering};

static WATCH: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static LAST_LEN: AtomicUsize = AtomicUsize::new(0);
static SAW_PARK: AtomicUsize = AtomicUsize::new(0);
static SAW_LEAF: AtomicUsize = AtomicUsize::new(0);
static SAW_TABLE: AtomicUsize = AtomicUsize::new(0);
/// A virtual address a thread translates from inside the park window (0: none).
static PROBE: AtomicUsize = AtomicUsize::new(0);
static PROBER: std::sync::Mutex<Option<std::thread::JoinHandle<Option<usize>>>> = std::sync::Mutex::new(None);
static MAP_PROBER: std::sync::Mutex<Option<std::thread::JoinHandle<bool>>> = std::sync::Mutex::new(None);
static EMPTY_PROBER: std::sync::Mutex<Option<std::thread::JoinHandle<bool>>> = std::sync::Mutex::new(None);

/// The level-1 word that maps `va` under `root`, read by hand (never through a
/// reader that would wait for the park).
fn l1_word(root: usize, va: usize) -> u64 {
    let word = |table: usize, i: usize| unsafe {
        *(azos_mm::addr::phys_to_virt(table + i * 8) as *const u64)
    };
    let l2 = Pte(word(root, azos_arch::mmu::vpn2(va)));
    word(l2.phys_addr(), azos_arch::mmu::vpn1(va))
}

fn observe(root: usize, va: usize, len: usize) {
    if root == 0 || WATCH.load(Ordering::SeqCst) != root {
        return;
    }
    CALLS.fetch_add(1, Ordering::SeqCst);
    LAST_LEN.store(len, Ordering::SeqCst);
    let w = l1_word(root, if len == azos_arch_api::TLB_ALL { BLOCK_A } else { va });
    if w == PTE_BBM_PARK {
        SAW_PARK.fetch_add(1, Ordering::SeqCst);
        let probe = PROBE.load(Ordering::SeqCst);
        if probe != 0 {
            // Three readers, each starting inside the window: a walk that
            // translates, the question "is this slot free?", and a mapper
            // that would build a table in a slot it finds empty.
            let started = std::sync::Arc::new(AtomicUsize::new(0));
            let (s1, s2, s3) = (started.clone(), started.clone(), started.clone());
            let t = std::thread::spawn(move || {
                s1.fetch_add(1, Ordering::SeqCst);
                azos_mm::vmm::translate(root, probe)
            });
            let e = std::thread::spawn(move || {
                s2.fetch_add(1, Ordering::SeqCst);
                azos_mm::vmm::l1_slot_is_empty(root, probe)
            });
            let m = std::thread::spawn(move || {
                s3.fetch_add(1, Ordering::SeqCst);
                azos_mm::vmm::map(root, probe & !(PAGE_SIZE - 1), 7 * PAGE_SIZE, azos_arch_api::PagePerms::USER_RW).is_err()
            });
            while started.load(Ordering::SeqCst) < 3 {
                std::thread::yield_now();
            }
            // Long enough for both to be inside their read, on the park.
            std::thread::sleep(std::time::Duration::from_millis(100));
            *PROBER.lock().unwrap() = Some(t);
            *EMPTY_PROBER.lock().unwrap() = Some(e);
            *MAP_PROBER.lock().unwrap() = Some(m);
        }
    } else if Pte(w).is_leaf() {
        SAW_LEAF.fetch_add(1, Ordering::SeqCst);
    } else {
        SAW_TABLE.fetch_add(1, Ordering::SeqCst);
    }
}

/// The shim answers "needs break-before-make" and reports each shootdown of
/// `root` to [`observe`] for as long as this lives.
struct Bbm;

impl Bbm {
    fn arm(root: usize, needs: bool) -> Bbm {
        for c in [&CALLS, &SAW_PARK, &SAW_LEAF, &SAW_TABLE, &PROBE] {
            c.store(0, Ordering::SeqCst);
        }
        WATCH.store(root, Ordering::SeqCst);
        NEEDS_BBM.store(needs, Ordering::SeqCst);
        *SHOOTDOWN_HOOK.lock().unwrap() = Some(observe);
        Bbm
    }
}

impl Drop for Bbm {
    fn drop(&mut self) {
        *SHOOTDOWN_HOOK.lock().unwrap() = None;
        NEEDS_BBM.store(false, Ordering::SeqCst);
        WATCH.store(0, Ordering::SeqCst);
        PROBE.store(0, Ordering::SeqCst);
    }
}

#[test]
fn the_park_word_is_invalid_and_is_not_empty() {
    use azos_arch_api::Mmu;
    assert!(!azos_arch::ARCH.pte_is_valid(PTE_BBM_PARK));
    assert_ne!(PTE_BBM_PARK, azos_arch::ARCH.pte_empty());
}

/// The level-0 slot that maps `va` under `root`, by hand.
fn l0_slot(root: usize, va: usize) -> *mut u64 {
    let word = |table: usize, i: usize| unsafe {
        *(azos_mm::addr::phys_to_virt(table + i * 8) as *const u64)
    };
    let l2 = Pte(word(root, azos_arch::mmu::vpn2(va)));
    let l1 = Pte(word(l2.phys_addr(), azos_arch::mmu::vpn1(va)));
    azos_mm::addr::phys_to_virt(l1.phys_addr() + azos_arch::mmu::vpn0(va) * 8) as *mut u64
}

#[test]
fn a_fault_on_a_word_a_run_break_has_parked_waits_for_the_plain_leaf() {
    let _g = serial();
    let pt = space();
    region(RW);
    let va = BLOCK_A + 3 * PAGE_SIZE;
    touch(pt, va);
    assert_eq!(level(pt, va), Some(0), "one touch maps a 4 KiB leaf");
    let _b = Bbm::arm(pt, true);
    let slot = l0_slot(pt, va);
    let leaf = unsafe { *slot };
    assert!(Pte(leaf).is_valid());
    // The window of `break_contig_run` on another CPU: the word is parked,
    // and the plain leaf lands a moment later.
    unsafe { *slot = PTE_BBM_PARK };
    let addr = slot as usize;
    let maker = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        unsafe { core::ptr::write_volatile(addr as *mut u64, leaf) };
    });
    // The page stays mapped: the fault is waited out and the access retries,
    // not a kill (`NotMapped`) and not a second page.
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), va).is_ok(), "a parked word is no fault to kill for");
    assert_eq!(unsafe { *slot }, leaf, "answered only once the leaf is back");
    maker.join().unwrap();
}

#[test]
fn the_shootdown_of_a_promotion_finds_the_slot_parked() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let _b = Bbm::arm(pt, true);
    fill(pt, BLOCK_A, PAGES - 1);
    assert_eq!(CALLS.load(Ordering::SeqCst), 0, "no shootdown before the block is whole");
    touch(pt, BLOCK_A + (PAGES - 1) * PAGE_SIZE);
    assert_eq!(level(pt, BLOCK_A), Some(1), "the block is promoted");
    assert_eq!(SAW_PARK.load(Ordering::SeqCst), 1, "invalid at the shootdown: broken before made");
    assert_eq!(SAW_LEAF.load(Ordering::SeqCst), 0, "the leaf is stored after it");
    assert_eq!(SAW_TABLE.load(Ordering::SeqCst), 0, "the old table is no longer reachable at it");
    assert_eq!(CALLS.load(Ordering::SeqCst), 1, "one flush: the break's; the finish does not repeat it");
    assert_ne!(l1_word(pt, BLOCK_A), PTE_BBM_PARK, "the park never outlives the call");
}

/// What `f` tells lockdep of the waits for other CPUs, in order (`lockdep_order.rs` makes the orders of it).
fn waits_heard(f: impl FnOnce()) -> Vec<(&'static str, &'static str)> {
    let mut heard = azos_sync::lockdep::heard(f);
    heard.retain(|h| h.0 != "raw");
    heard
}

#[test]
fn lockdep_hears_parked_block() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let _b = Bbm::arm(pt, true);
    fill(pt, BLOCK_A, PAGES - 1);
    let heard = waits_heard(|| touch(pt, BLOCK_A + (PAGES - 1) * PAGE_SIZE));
    assert_eq!(SAW_PARK.load(Ordering::SeqCst), 1, "the block was parked");
    let at = heard.iter().position(|h| *h == ("park", "hold")).expect("the park is held");
    let want = [("park", "hold"), ("shoot", "enter"), ("section", "wait"), ("shoot", "leave"), ("park", "leave")];
    assert_eq!(heard.get(at..at + want.len()), Some(&want[..]), "{heard:?}");
}

/// A copy holds a section throughout. A walk announces its possible park wait before entering its read section.
#[test]
fn lockdep_hears_section_and_walk() {
    let _g = serial();
    let pt = space();
    region(RW);
    let va = BLOCK_A + 3 * PAGE_SIZE;
    touch(pt, va);
    let copy = waits_heard(|| {
        let mut buf = [0u8; 8];
        assert!(azos_mm::uaccess::copy_in(pt, &mut buf, va).is_ok());
    });
    assert_eq!(copy, [("section", "hold"), ("section", "leave")]);
    let walk = waits_heard(|| assert!(azos_mm::vmm::translate_user(pt, va, false).is_some()));
    assert_eq!(walk, [("park", "wait"), ("section", "hold"), ("section", "leave")]);
}

#[test]
fn a_promotion_flushes_the_whole_space_before_its_table_goes() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let _b = Bbm::arm(pt, false);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(LAST_LEN.load(Ordering::SeqCst), azos_arch_api::TLB_ALL, "a ranged flush reaches no walk cache on RISC-V");
}

#[test]
fn without_the_requirement_the_promotion_is_one_swap_and_nothing_is_parked() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let _b = Bbm::arm(pt, false);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(SAW_PARK.load(Ordering::SeqCst), 0);
    assert_eq!(SAW_LEAF.load(Ordering::SeqCst), 1, "the old translations are shot down after the swap");
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
}

#[test]
fn a_split_is_broken_before_made_too() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let _b = Bbm::arm(pt, true);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    let calls = CALLS.load(Ordering::SeqCst);
    // A part of the block goes away: the block is split first.
    assert_eq!(sys_munmap((BLOCK_A + PAGE_SIZE) as u64, PAGE_SIZE as u64), 0);
    assert_eq!(SAW_PARK.load(Ordering::SeqCst), 2, "the split parked the slot at its shootdown too");
    assert!(CALLS.load(Ordering::SeqCst) > calls);
    assert_eq!(level(pt, BLOCK_A), Some(0), "4 KiB pages again");
    assert_eq!(azos_mm::vmm::translate(pt, BLOCK_A + 2 * PAGE_SIZE).map(|p| p % PAGE_SIZE), Some(0));
    assert_eq!(azos_mm::vmm::translate(pt, BLOCK_A + PAGE_SIZE), None, "the page cut out is gone");
}

#[test]
fn a_walker_that_meets_the_park_waits_for_the_leaf() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    let _b = Bbm::arm(pt, true);
    let probe = BLOCK_A + 5 * PAGE_SIZE + 0x123;
    fill(pt, BLOCK_A, PAGES - 1);
    let run = pa(pt, BLOCK_A) & !(MEGA - 1);
    PROBE.store(probe, Ordering::SeqCst);
    touch(pt, BLOCK_A + (PAGES - 1) * PAGE_SIZE);
    assert_eq!(SAW_PARK.load(Ordering::SeqCst), 1);
    let t = PROBER.lock().unwrap().take().expect("the walker thread ran inside the window");
    let e = EMPTY_PROBER.lock().unwrap().take().expect("the reader thread ran inside the window");
    // Not `None` (read as unmapped) and not a fresh table's frame: the block's.
    assert_eq!(t.join().unwrap(), Some(run + 5 * PAGE_SIZE + 0x123));
    assert!(!e.join().unwrap(), "a parked slot is taken, not free for a table or a mapping");
    let m = MAP_PROBER.lock().unwrap().take().expect("the mapper thread ran inside the window");
    assert!(m.join().unwrap(), "a mapper waits for the leaf and finds the page mapped; it builds no table over the run");
    assert_eq!(level(pt, BLOCK_A), Some(1), "still one leaf");
}

/// The level-1 slot of `va` under `root`.
fn l1_slot(root: usize, va: usize) -> &'static core::sync::atomic::AtomicU64 {
    let word = |table: usize, i: usize| unsafe { *(azos_mm::addr::phys_to_virt(table + i * 8) as *const u64) };
    let l2 = Pte(word(root, azos_arch::mmu::vpn2(va)));
    // SAFETY: a word of a live table page of the host arena, which the shim identity-maps.
    unsafe { &*(azos_mm::addr::phys_to_virt(l2.phys_addr() + azos_arch::mmu::vpn1(va) * 8) as *const core::sync::atomic::AtomicU64) }
}

static BLOCK_ROOT: AtomicUsize = AtomicUsize::new(0);
static BLOCK_TOUCHES: AtomicUsize = AtomicUsize::new(0);

/// The first loss is to hardware dirty, the second to aging clearing accessed.
fn the_mmu_touches_the_block(_pa: usize, level: usize) {
    use azos_arch::mmu::PteFlags;
    let left = BLOCK_TOUCHES.load(Ordering::SeqCst);
    if level == 1 && left != 0 {
        BLOCK_TOUCHES.store(left - 1, Ordering::SeqCst);
        let slot = l1_slot(BLOCK_ROOT.load(Ordering::SeqCst), BLOCK_A);
        if left == 2 {
            slot.fetch_or(PteFlags::DIRTY.bits(), Ordering::SeqCst);
        } else {
            slot.fetch_and(!PteFlags::ACCESSED.bits(), Ordering::SeqCst);
        }
    }
}

/// **Taking write from a promoted block holds when the MMU changes the block's word between the load and the swap.** The swap goes again on the word it finds, as often as it loses.
///
/// **Canary.** One compare-and-swap, its failure unreported: the block keeps write and the call counts nothing.
#[test]
fn block_downgrade_survives_the_mmu() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    BLOCK_ROOT.store(pt, Ordering::SeqCst);
    use azos_arch::mmu::PteFlags;
    let slot = l1_slot(pt, BLOCK_A);
    slot.fetch_and(!PteFlags::DIRTY.bits(), Ordering::SeqCst);
    slot.fetch_or(PteFlags::ACCESSED.bits(), Ordering::SeqCst);
    BLOCK_TOUCHES.store(2, Ordering::SeqCst);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = Some(the_mmu_touches_the_block);
    let changed = azos_mm::vmm::set_user_range_write(pt, BLOCK_A, BLOCK_A + MEGA, false);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = None;
    assert!(!writable(pt, BLOCK_A + PAGE_SIZE), "the block lost write");
    let after = slot.load(Ordering::SeqCst);
    assert_eq!(after & PteFlags::WRITE.bits(), 0);
    assert_ne!(after & PteFlags::DIRTY.bits(), 0);
    assert_eq!(after & PteFlags::ACCESSED.bits(), 0);
    assert_eq!(changed, PAGES, "the whole block counts");
    assert_eq!(BLOCK_TOUCHES.load(Ordering::SeqCst), 0, "the MMU's changes were staged");
    assert_eq!(level(pt, BLOCK_A), Some(1));
}

#[test]
fn block_grant_stays_with_frame() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RO);
    fill(pt, BLOCK_A, PAGES);
    fill(pt, BLOCK_B, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    assert_eq!(level(pt, BLOCK_B), Some(1));
    let slot = l1_slot(pt, BLOCK_A);
    let original = slot.load(Ordering::Acquire);
    let other = l1_slot(pt, BLOCK_B).load(Ordering::Acquire);
    assert_ne!(Pte(original).phys_addr(), Pte(other).phys_addr());
    BLOCK_ROOT.store(pt, Ordering::SeqCst);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = Some(|_, level| {
        if level == 1 {
            let pt = BLOCK_ROOT.load(Ordering::SeqCst);
            l1_slot(pt, BLOCK_A).store(l1_slot(pt, BLOCK_B).load(Ordering::Acquire), Ordering::Release);
        }
    });
    let count = azos_mm::vmm::protect_user_range(pt, BLOCK_A, BLOCK_A + MEGA, true);
    *azos_arch::MAKE_LEAF_HOOK.lock().unwrap() = None;
    let after = slot.swap(original, Ordering::AcqRel);
    assert_eq!(after, other);
    assert_eq!(count, 0);
}

// ── a copy that meets a parked word ─────────────────────────────────────

/// How long a walk that must not wait is given. A walk takes microseconds.
const NO_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// **The shootdown of a CPU that parked a word waits for the readers, and a reader that waits for the park never ends its section.**
/// One thread (CPU 1) enters a copy section and walks to `va` in both directions; the other parks `slot`, then waits for the readers as
/// `user_shootdown` does, and stores the leaf back only after. Both must finish: the nofault walks answer `None` at once.
/// **Canary** `parked-walk-waits-canary`: the walks wait for the park, the readers' wait never ends, and the park is only lifted by the watchdog.
fn a_section_does_not_wait_for_the_park(pt: usize, va: usize, slot: *mut u64) {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Arc;
    let leaf = unsafe { *slot };
    assert!(Pte(leaf).is_valid());
    assert!(azos_mm::vmm::translate_user_readable_nofault(pt, va).is_some(), "mapped before the park");
    let addr = slot as usize;
    let parked = Arc::new(AtomicBool::new(false));
    let in_section = Arc::new(AtomicBool::new(false));
    let walked = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicUsize::new(0));
    unsafe { core::ptr::write_volatile(addr as *mut u64, PTE_BBM_PARK) };
    parked.store(true, Ordering::SeqCst);
    let reader = {
        let (in_section, walked, seen) = (in_section.clone(), walked.clone(), seen.clone());
        std::thread::spawn(move || {
            azos_mm::uaccess::shim_set_cpu(1);
            let _s = azos_mm::uaccess::enter();
            in_section.store(true, Ordering::SeqCst);
            let r = azos_mm::vmm::translate_user_readable_nofault(pt, va).is_some();
            let w = azos_mm::vmm::translate_user_writable_nofault(pt, va).is_some();
            seen.store(r as usize + 2 * w as usize, Ordering::SeqCst);
            walked.store(true, Ordering::SeqCst);
        })
    };
    while !in_section.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    let shooter_done = Arc::new(AtomicBool::new(false));
    let shooter = {
        let done = shooter_done.clone();
        std::thread::spawn(move || {
            azos_mm::uaccess::shim_set_cpu(0);
            azos_mm::uaccess::wait_readers();
            done.store(true, Ordering::SeqCst);
        })
    };
    let t = std::time::Instant::now();
    while !shooter_done.load(Ordering::SeqCst) && t.elapsed() < NO_WAIT {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let finished = shooter_done.load(Ordering::SeqCst);
    // The leaf comes back whatever happened, so no thread outlives the test.
    unsafe { core::ptr::write_volatile(addr as *mut u64, leaf) };
    reader.join().unwrap();
    shooter.join().unwrap();
    assert!(finished, "the shootdown waited for a reader that waited for the park");
    assert!(walked.load(Ordering::SeqCst));
    assert_eq!(seen.load(Ordering::SeqCst), 0, "a parked word is not mapped for a walk that may not wait");
    assert!(azos_mm::vmm::translate_user_readable_nofault(pt, va).is_some(), "mapped again once the leaf is back");
}

#[test]
fn section_skips_parked_member() {
    let _g = serial();
    let pt = space();
    region(RW);
    let va = BLOCK_A + 3 * PAGE_SIZE;
    touch(pt, va);
    assert_eq!(level(pt, va), Some(0), "one touch is one 4 KiB leaf");
    a_section_does_not_wait_for_the_park(pt, va, l0_slot(pt, va));
}

#[test]
fn section_skips_parked_block() {
    host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
    let _g = serial();
    let pt = space();
    region(RW);
    fill(pt, BLOCK_A, PAGES);
    assert_eq!(level(pt, BLOCK_A), Some(1));
    a_section_does_not_wait_for_the_park(pt, BLOCK_A + PAGE_SIZE, l1_slot(pt, BLOCK_A).as_ptr());
}

/// A copy that meets the park leaves its section and waits for the plain leaf outside it: the copy succeeds once the leaf is back,
/// and the readers' wait of the CPU that parked it ends meanwhile.
#[test]
fn copy_waits_outside_section() {
    let _g = serial();
    let pt = space();
    region(RW);
    let va = BLOCK_A + 5 * PAGE_SIZE;
    touch(pt, va);
    assert_eq!(level(pt, va), Some(0));
    let slot = l0_slot(pt, va);
    let leaf = unsafe { *slot };
    let addr = slot as usize;
    unsafe { core::ptr::write_volatile(addr as *mut u64, PTE_BBM_PARK) };
    let maker = std::thread::spawn(move || {
        azos_mm::uaccess::shim_set_cpu(0);
        std::thread::sleep(std::time::Duration::from_millis(50));
        azos_mm::uaccess::wait_readers();
        unsafe { core::ptr::write_volatile(addr as *mut u64, leaf) };
    });
    let copier = std::thread::spawn(move || {
        azos_mm::uaccess::shim_set_cpu(1);
        let mut buf = [0u8; 8];
        azos_mm::uaccess::copy_in(pt, &mut buf, va).is_ok()
    });
    let t = std::time::Instant::now();
    while !(maker.is_finished() && copier.is_finished()) && t.elapsed() < NO_WAIT {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let both = maker.is_finished() && copier.is_finished();
    unsafe { core::ptr::write_volatile(addr as *mut u64, leaf) };
    let copied = copier.join().unwrap();
    maker.join().unwrap();
    assert!(both, "the copy and the CPU that parked the word waited for each other");
    assert!(copied, "the copy goes on once the leaf is back");
}

/// A break that takes a page or a block back in place against a fork of the same space, on three threads.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
mod fork_race {
    use super::*;
    use core::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    /// Far over what a fork of one block takes.
    const GRACE: Duration = Duration::from_millis(300);
    const OLD: u8 = 0x11;
    const LATE: u8 = 0x77;

    static ROOT: AtomicUsize = AtomicUsize::new(0);
    static VA: AtomicUsize = AtomicUsize::new(0);
    static DECIDED: AtomicBool = AtomicBool::new(false);
    static FORKED: AtomicBool = AtomicBool::new(false);

    /// In the break. Once it has decided the fork gets its time. Once the entry is written a third thread stores, if the fork is over.
    fn fork_then_store(written: bool) {
        if !written {
            DECIDED.store(true, Ordering::SeqCst);
            let t = Instant::now();
            while !FORKED.load(Ordering::SeqCst) && t.elapsed() < GRACE {
                std::thread::yield_now();
            }
        } else if FORKED.load(Ordering::SeqCst) {
            std::thread::spawn(late_store).join().expect("the third thread");
        }
    }

    /// A store of a CPU that finds the entry writable takes no fault.
    fn late_store() {
        azos_mm::uaccess::shim_set_cpu(2);
        let (pt, va) = (ROOT.load(Ordering::SeqCst), VA.load(Ordering::SeqCst));
        if azos_mm::vmm::user_page_writable(pt, va) {
            page_bytes(pa(pt, va))[0] = LATE;
        }
    }

    /// `pt` holds the page at `va` alone, copy-on-write. CPU 1 breaks it while this thread forks. Neither side sees the other's stores.
    fn fork_meets_break(pt: usize, va: usize) {
        ROOT.store(pt, Ordering::SeqCst);
        VA.store(va, Ordering::SeqCst);
        DECIDED.store(false, Ordering::SeqCst);
        FORKED.store(false, Ordering::SeqCst);
        azos_mm::pager::shim_set_reuse_hook(Some(fork_then_store));
        azos_sched::shim_serial_share(true);
        let child = std::thread::scope(|sc| {
            let breaker = sc.spawn(move || {
                azos_mm::uaccess::shim_set_cpu(1);
                azos_mm::cow::handle_cow_fault(pt, va).is_ok()
            });
            while !DECIDED.load(Ordering::SeqCst) && !breaker.is_finished() {
                std::thread::yield_now();
            }
            let child = fork_child(pt);
            FORKED.store(true, Ordering::SeqCst);
            assert!(breaker.join().expect("the breaker"), "the break");
            child
        });
        azos_sched::shim_serial_share(false);
        azos_mm::pager::shim_set_reuse_hook(None);
        assert!(DECIDED.load(Ordering::SeqCst), "the break did not take the frame back in place");
        assert_eq!(page_bytes(pa(child, va))[0], OLD, "the child sees a store made after the fork");
        assert!(!azos_mm::vmm::user_page_writable(pt, va), "the parent writes a frame the child has");
        store(pt, va, 0x33);
        assert_eq!(page_bytes(pa(child, va))[0], OLD);
        azos_sched::shim_end_space(child);
    }

    /// **Canary** `cow-reuse-unlocked-canary`: the fork counts the page between the look and the write.
    #[test]
    fn page_reuse_excludes_fork() {
        let _g = serial();
        let pt = space();
        region(RW);
        touch(pt, BLOCK_A);
        store(pt, BLOCK_A, OLD);
        azos_sched::shim_end_space(fork_child(pt));
        assert_eq!(level(pt, BLOCK_A), Some(0));
        fork_meets_break(pt, BLOCK_A);
    }

    /// **Canary** `cow-reuse-unlocked-canary`, with `MM_THP_RESV`.
    #[test]
    fn block_reuse_excludes_fork() {
        host_needs!(azos_mm::resv::ENABLED, "CONFIG_MM_THP_RESV=y");
        let _g = serial();
        let pt = space();
        region(RW);
        fill(pt, BLOCK_A, PAGES);
        store(pt, BLOCK_A, OLD);
        azos_sched::shim_end_space(fork_child(pt));
        assert_eq!(level(pt, BLOCK_A), Some(1));
        fork_meets_break(pt, BLOCK_A);
    }
}
