// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host rows for demand-paged `mmap`, against the real
// `handlers.rs`, `vmm.rs`, `pager.rs` and `mapping.rs` on the shim arena.
//
// What each row pins, and its canary:
//
// * The fault entry the trap branches call (`vmm::handle_demand_fault`)
//   commits a region page and nothing outside a region. Canary: feature
//   `demand-region-canary` (the fault path never asks the pagers) turns the
//   commit rows red; the "outside" rows stay green, which is the point of
//   having both.
// * A kernel copy into a reserved page commits it (`translate_user`), so a
//   `read()` into fresh `mmap` memory is not Fault. Same canary.
// * Reserve-time charging: `mmap` charges the whole range, a touch charges
//   nothing more, `munmap` gives back committed and uncommitted pages alike.
// * Pre-commit: `MAP_POPULATE`, a locked task and an RT-class task get every
//   page at map time.
//
// Included into `mod handlers` (see `lib.rs`), so `sys_*` resolve directly.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
const RO: u64 = 1;
const BRK: u64 = 0x10_0000;
/// `Err(KernelError::NotMapped)`: "no region, no marker" — the answer that
/// makes the trap branch kill the task. (This crate does not depend on
/// `azos_common`, so the variant is matched by name.)
fn not_mapped<E: core::fmt::Debug>(r: Result<(), E>) -> bool {
    matches!(r, Err(e) if format!("{e:?}") == "NotMapped")
}

/// A fresh, empty address space with no budget, no lock, best-effort class.
/// The previous test's root leaves the region table first: roots here are
/// never torn down, and a table filled by dead roots would send every later
/// `mmap` down the eager path and make these rows test nothing.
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

fn map(pages: usize, prot: u64, flags: u64) -> usize {
    let r = sys_mmap(0, (pages * PAGE_SIZE) as u64, prot, flags, ANON, 0);
    assert!(r > 0, "mmap failed: {r}");
    r as usize
}

fn committed(pt: usize, va: usize) -> bool {
    matches!(azos_mm::vmm::user_page(pt, va), azos_mm::vmm::UserPage::Leaf { .. })
}

#[test]
fn mmap_reserves_and_commits_nothing() {
    let _g = serial();
    let pt = space();
    let before = azos_mm::shim_pages_in_use();
    let base = map(256, RW, 0); // 1 MiB
    assert_eq!(base, BRK as usize);
    assert_eq!(azos_mm::shim_pages_in_use(), before, "a reservation takes no frame and no table");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (256, 0));
    assert_eq!(azos_sched::update_user_brk(0), BRK + 256 * PAGE_SIZE as u64, "the break moves past it");
    assert_eq!(azos_sched::shim_user_pages(), 256, "charged in full at reserve time");
    assert!(!committed(pt, base));
}

#[test]
fn the_fault_entry_commits_a_region_page_with_its_permissions() {
    let _g = serial();
    let pt = space();
    let rw = map(4, RW, 0);
    let ro = map(4, RO, 0);

    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), rw + PAGE_SIZE + 0x123).is_ok(), "first touch commits");
    assert_eq!(azos_mm::vmm::user_page(pt, rw + PAGE_SIZE), azos_mm::vmm::UserPage::Leaf { exec: false });
    assert!(azos_mm::vmm::user_write_would_be_permitted(pt, rw + PAGE_SIZE));
    assert!(!committed(pt, rw), "one page per fault");

    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), ro).is_ok());
    assert_eq!(azos_mm::vmm::user_page(pt, ro), azos_mm::vmm::UserPage::Leaf { exec: false });
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, ro), "PROT_READ is never writable");
    // A second fault on the committed read-only page (a store to it) is not
    // resolved again: the trap branch kills, as for any read-only page.
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), ro).is_err());

    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (8, 2));
    assert_eq!(azos_sched::shim_user_pages(), 8, "a touch charges nothing more");
}

#[test]
fn locked_memory_is_taken_whole() {
    use azos_mm::pager::{taken_whole, DEMAND_PAGING, PRECOMMIT_RT};
    assert!(taken_whole(true, false) && taken_whole(true, true));
    assert_eq!(taken_whole(false, true), !DEMAND_PAGING || PRECOMMIT_RT);
    assert_eq!(taken_whole(false, false), !DEMAND_PAGING);
}

/// The count a Domain's resident memory is told from: a reserved page no touch took, past a chunk of slots too.
#[test]
fn untouched_pages_are_counted() {
    let _g = serial();
    let pt = space();
    let s = azos_sched::shim_space(pt);
    assert_eq!(azos_mm::pager::untouched_pages(s), 0);
    let base = map(1200, RW, 0);
    assert_eq!(azos_mm::pager::untouched_pages(s), 1200);
    for page in [0, 700, 1199] {
        assert!(azos_mm::vmm::translate_user(pt, base + page * PAGE_SIZE, true).is_some());
    }
    let (_, taken) = azos_mm::pager::space_pages(s);
    assert!(taken >= 3);
    assert_eq!(azos_mm::pager::user_leaves(s, base, base + 1200 * PAGE_SIZE), taken);
    assert_eq!(azos_mm::pager::untouched_pages(s), 1200 - taken);
    assert_eq!(sys_munmap(base as u64, (1200 * PAGE_SIZE) as u64), 0);
    assert_eq!(azos_mm::pager::untouched_pages(s), 0);
}

#[test]
fn a_fault_outside_every_region_is_not_resolved() {
    let _g = serial();
    let pt = space();
    let base = map(4, RW, 0);
    let end = base + 4 * PAGE_SIZE;
    assert!(not_mapped(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), end)));
    assert!(not_mapped(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base - PAGE_SIZE)));
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), 0x10).is_err(), "the null guard holds");
    assert!(!committed(pt, end));
}

#[test]
fn a_kernel_copy_into_fresh_mmap_memory_commits_it() {
    let _g = serial();
    let pt = space();
    let base = map(2, RW, 0);
    assert!(azos_mm::vmm::user_write_would_be_permitted(pt, base + 8), "a reserved RW page is writable");
    assert!(azos_mm::vmm::translate_user(pt, base + 8, true).is_some(), "a kernel copy must not see a fault");
    assert!(committed(pt, base));
    let ro = map(1, RO, 0);
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, ro));
    assert!(azos_mm::vmm::translate_user(pt, ro, true).is_none(), "nor make a PROT_READ page writable");
    assert!(azos_mm::vmm::translate_user(pt, ro, false).is_some());
}

#[test]
fn munmap_frees_committed_pages_and_discharges_the_whole_reservation() {
    let _g = serial();
    let pt = space();
    let base = map(16, RW, 0);
    for i in [0usize, 5, 15] {
        assert!(azos_mm::vmm::translate_user(pt, base + i * PAGE_SIZE, true).is_some());
    }
    let with_three = azos_mm::shim_pages_in_use();
    assert_eq!(sys_munmap(base as u64, (16 * PAGE_SIZE) as u64), 0);
    assert_eq!(azos_mm::shim_pages_in_use(), with_three - 3, "the three committed frames come back");
    assert_eq!(azos_sched::shim_user_pages(), 0, "and all sixteen reserved pages are discharged");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (0, 0));
    assert!(not_mapped(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base + PAGE_SIZE)), "an unmapped reservation faults like any hole");
}

#[test]
fn munmap_in_the_middle_splits_the_region() {
    let _g = serial();
    let pt = space();
    let base = map(8, RW, 0);
    assert!(azos_mm::vmm::translate_user(pt, base + 3 * PAGE_SIZE, true).is_some());
    assert_eq!(sys_munmap((base + 2 * PAGE_SIZE) as u64, (2 * PAGE_SIZE) as u64), 0);
    assert_eq!(azos_sched::shim_user_pages(), 6);
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (6, 0));
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base).is_ok());
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base + 2 * PAGE_SIZE).is_err());
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base + 4 * PAGE_SIZE).is_ok());
}

#[test]
fn mprotect_read_only_holds_for_pages_committed_later() {
    let _g = serial();
    let pt = space();
    let base = map(4, RW, 0);
    assert_eq!(sys_mprotect(base as u64, (4 * PAGE_SIZE) as u64, RO), 0);
    assert_eq!(azos_sched::shim_user_pages(), 4, "reserved pages are not 'missing': no second charge");
    assert!(!committed(pt, base + PAGE_SIZE), "nor committed by mprotect");
    assert!(azos_mm::vmm::translate_user(pt, base + PAGE_SIZE, true).is_none());
    assert!(azos_mm::vmm::translate_user(pt, base + PAGE_SIZE, false).is_some());
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, base + PAGE_SIZE));
    assert_eq!(sys_mprotect(base as u64, (2 * PAGE_SIZE) as u64, RW), 0);
    assert!(azos_mm::vmm::translate_user(pt, base, true).is_some(), "and back to writable");
    assert!(!azos_mm::vmm::user_write_would_be_permitted(pt, base + 2 * PAGE_SIZE));
}

#[test]
fn mprotect_none_drops_the_reservation() {
    let _g = serial();
    let pt = space();
    let base = map(4, RW, 0);
    assert!(azos_mm::vmm::translate_user(pt, base, true).is_some());
    assert_eq!(sys_mprotect(base as u64, (4 * PAGE_SIZE) as u64, 0), 0);
    assert_eq!(azos_sched::shim_user_pages(), 0);
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (0, 0));
    assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), base + PAGE_SIZE).is_err());
    // Below the break and empty again: mprotect maps it eagerly, as before.
    assert_eq!(sys_mprotect(base as u64, (4 * PAGE_SIZE) as u64, RW), 0);
    assert_eq!(azos_sched::shim_user_pages(), 4);
    assert!(committed(pt, base + 3 * PAGE_SIZE));
}

#[test]
fn populate_locked_and_rt_tasks_commit_at_map_time() {
    let _g = serial();
    for how in 0..4 {
        let pt = space();
        let flags = match how {
            0 => MMAP_MAP_POPULATE,
            1 => MMAP_MAP_LOCKED,
            2 => {
                azos_sched::shim_set_mem_locked(true);
                0
            }
            _ => {
                azos_sched::shim_set_sched_class(1); // HardRT
                0
            }
        };
        let before = azos_mm::shim_pages_in_use();
        let base = map(8, RW, flags);
        assert!(azos_mm::shim_pages_in_use() >= before + 8, "case {how}: every page now");
        assert!(committed(pt, base) && committed(pt, base + 7 * PAGE_SIZE), "case {how}");
        assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (0, 0), "case {how}: no region left to fault on");
        assert_eq!(azos_sched::shim_user_pages(), 8, "case {how}");
    }
    // Best-effort again: reserve.
    let pt = space();
    map(8, RW, 0);
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (8, 0));
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_fork_child_inherits_the_reservation_and_is_charged_for_it() {
    let _g = serial();
    let pt = space();
    let base = map(8, RW, 0);
    assert!(azos_mm::vmm::translate_user(pt, base, true).is_some());
    assert!(azos_mm::vmm::translate_user(pt, base + PAGE_SIZE, true).is_some());

    let child = azos_mm::vmm::fork_cow(pt).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (8, 2), "the records, and what the COW fork shares");
    assert_eq!(azos_sched::shim_other_pages(), 6, "charged for the six it may still commit");
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);

    // A child whose budget cannot take it: the fork is refused, no records stay.
    let child = azos_mm::pmm::alloc_page().unwrap().as_usize();
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(3, child, 5);
    assert!(!fork_regions_to_child(&azos_sched::group::mm_lock(), 3));
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (0, 0));
}

#[test]
fn a_break_range_that_is_occupied_goes_in_the_mmap_area() {
    let _g = serial();
    let pt = space();
    let page = azos_mm::pmm::alloc_page().unwrap().as_usize();
    let occupied = BRK as usize + 2 * PAGE_SIZE;
    azos_mm::vmm::map(pt, occupied, page, azos_arch_api::PagePerms::USER_RW).unwrap();
    let at = sys_mmap(0, (4 * PAGE_SIZE) as u64, RW, 0, ANON, 0);
    let (floor, ceiling) = azos_sched::user_mmap_area();
    assert!(at as usize >= floor && at as usize + 4 * PAGE_SIZE <= ceiling, "in the area: {at:#x}");
    assert_eq!(azos_sched::update_user_brk(0), BRK, "the break did not move");
    assert_eq!(azos_sched::shim_user_pages(), 4, "the mapping is charged where it went");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (4, 0));
}

#[test]
fn consecutive_maps_fold_into_one_record() {
    let _g = serial();
    let pt = space();
    for _ in 0..(2 * azos_mm::pager::MAPPINGS_PER_SPACE) {
        map(1, RW, 0);
    }
    // Twice as many maps as records, all reserved: they folded.
    let n = 2 * azos_mm::pager::MAPPINGS_PER_SPACE;
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(pt)), (n, 0));
}

/// The space `pt` with a high area of 8 pages and no room left below it.
fn high_space() -> (usize, azos_mm::aspace::SpaceRef, usize) {
    let pt = space();
    let s = azos_sched::shim_space(pt);
    let end = azos_mm::aspace::HIGH_FLOOR + 8 * PAGE_SIZE;
    s.open_high(end);
    azos_sched::shim_set_brk(azos_sched::user_mmap_area().1 as u64);
    azos_sched::update_user_mmap_low(azos_sched::user_mmap_area().0 as u64);
    (pt, s, end)
}

/// A full low half sends a mapping to the high area, top-down; its cursor and its `munmap` are its own.
// covers: CONFIG_X86_USER_HIGH_AREA test
#[test]
fn full_low_half_maps_high() {
    let _g = serial();
    let (pt, s, end) = high_space();
    let low = azos_sched::update_user_mmap_low(0);
    let map3 = || sys_mmap(0, (3 * PAGE_SIZE) as u64, RW, 0, ANON, 0);
    let (a, b) = (map3() as usize, map3() as usize);
    assert_eq!((a, b), (end - 3 * PAGE_SIZE, end - 6 * PAGE_SIZE));
    assert_eq!(map3(), azos_abi::error::Status::NoMemory.to_syscall_ret(), "two pages are left of it");
    assert_eq!(azos_sched::update_user_mmap_low(0), low, "the low area's cursor stays");
    assert_eq!(sys_mprotect(b as u64, PAGE_SIZE as u64, RO), 0);
    assert_eq!(sys_munmap(b as u64, (7 * PAGE_SIZE) as u64), azos_abi::error::Status::Invalid.to_syscall_ret(), "past the end");
    assert_eq!(sys_munmap(b as u64, (3 * PAGE_SIZE) as u64), 0);
    assert_eq!(s.high_low(), a, "given back next to the cursor");
    assert_eq!(map3() as usize, b);
    assert_eq!(super::user_va_top(s), end);
    let child = azos_sched::shim_space(azos_mm::pmm::alloc_page().unwrap().as_usize());
    child.inherit_high(s);
    assert_eq!((child.high_end(), child.high_low()), (end, b));
    azos_sched::shim_forget_space(child.root());
    // The record is made anew for the root: no area until one is opened.
    azos_sched::shim_forget_space(pt);
    let s = azos_sched::shim_space(pt);
    assert_eq!((s.high_end(), super::user_va_top(s)), (0, USER_VA_TOP));
}

/// 47 bits unless the image and its row said wide, whatever the machine has.
#[test]
fn ceiling_47_unless_wide() {
    use azos_mm::aspace::high_end;
    let five_levels = (1usize << 56) - PAGE_SIZE;
    let four_levels = (1usize << 47) - PAGE_SIZE;
    assert_eq!(high_end(five_levels, false), 1 << 47);
    assert_eq!(high_end(five_levels, true), five_levels);
    assert_eq!([high_end(four_levels, false), high_end(four_levels, true)], [four_levels; 2]);
    assert_eq!([high_end(0, true), high_end(1 << 32, true)], [0, 0], "nothing above the floor");
}
