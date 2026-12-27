// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host rows for a program's stack left to its touches (Kconfig `MM_STACK_ON_DEMAND`), against the real `pager.rs`,
// `aspace.rs` and `ipc_handlers.rs` on the shim arena. Included into `mod handlers` (see `lib.rs`).

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::pager;

/// Eight stack pages under a top page, far from the break.
const TOP: usize = 0x80_0000;
const LO: usize = TOP - 8 * PAGE_SIZE;
const HI: usize = TOP - PAGE_SIZE;

fn space() -> (usize, azos_mm::aspace::SpaceRef) {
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
    (pt, azos_sched::shim_space(pt))
}

fn committed(pt: usize, va: usize) -> bool {
    matches!(azos_mm::vmm::user_page(pt, va), azos_mm::vmm::UserPage::Leaf { .. })
}

fn all_committed(pt: usize) -> bool {
    (LO..HI).step_by(PAGE_SIZE).all(|va| committed(pt, va))
}

// covers: CONFIG_MM_STACK_ON_DEMAND test red
#[test]
fn rt_stack_never_on_demand() {
    use pager::{stack_on_demand, DEMAND_PAGING, STACK_ON_DEMAND};
    assert!(!stack_on_demand(true, false) && !stack_on_demand(false, true) && !stack_on_demand(true, true));
    assert_eq!(stack_on_demand(false, false), STACK_ON_DEMAND && DEMAND_PAGING);
}

// Mutants `stack-record-dropped`, `stack-take-keeps-record`.
#[test]
fn reserved_stack_paged_then_whole() {
    let _g = serial();
    let (pt, s) = space();
    let before = azos_mm::shim_pages_in_use();
    assert!(pager::reserve_stack(s, LO, HI).is_ok());
    assert_eq!(azos_mm::shim_pages_in_use(), before, "a reserved stack takes no frame");
    assert_eq!(s.lazy_stack(), (LO, HI));
    assert!(!committed(pt, LO) && !committed(pt, HI - PAGE_SIZE));

    assert!(azos_mm::vmm::handle_demand_fault(s, HI - PAGE_SIZE + 8).is_ok(), "a push commits its page");
    assert!(committed(pt, HI - PAGE_SIZE) && !committed(pt, HI - 2 * PAGE_SIZE), "one page per touch");

    assert!(pager::take_stack_whole(s).is_ok());
    assert!(all_committed(pt), "the rest is taken whole");
    assert_eq!(s.lazy_stack(), (0, 0), "nothing is left to take");
    assert!(pager::take_stack_whole(s).is_ok(), "a second take is nothing");

    assert!(!committed(pt, LO - PAGE_SIZE), "the guard page stays unmapped");
    assert!(azos_mm::vmm::handle_demand_fault(s, LO - PAGE_SIZE).is_err(), "a touch of the guard is not resolved");
}

// Mutant `stack-take-stops-at-a-page-there`.
#[test]
fn partial_take_keeps_present_pages() {
    let _g = serial();
    let (pt, s) = space();
    assert!(pager::reserve_stack(s, LO, HI).is_ok());
    assert!(azos_mm::vmm::handle_demand_fault(s, LO + PAGE_SIZE).is_ok());
    assert!(pager::take_range(s, LO, LO + 3 * PAGE_SIZE + 1).is_ok(), "a page already there is no failure");
    assert!((0..4).all(|i| committed(pt, LO + i * PAGE_SIZE)), "every page the range touches is taken");
    assert!(!committed(pt, LO + 4 * PAGE_SIZE), "and none past it");
    assert!(pager::take_range(s, HI, TOP + PAGE_SIZE).is_ok(), "an address no reservation holds is left alone");
    assert_eq!(s.lazy_stack(), (LO, HI), "a range take keeps the record");
}

// Mutant `rt-entry-stack-skipped`.
#[test]
fn rt_entry_takes_the_stack() {
    let _g = serial();
    let (pt, s) = space();
    assert!(pager::reserve_stack(s, LO, HI).is_ok());
    assert!(crate::ipc_handlers::restore_before_pinning(1).is_ok());
    assert!(all_committed(pt), "no stack page is left to fault in the class");
    assert_eq!(s.lazy_stack(), (0, 0));
}
