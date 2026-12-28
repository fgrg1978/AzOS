// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The pages of a program's shadow stacks against its budget: the real `ext/shstk.rs` over the real page tables. At every step the
// program is charged for the frames its shadow stacks and their tables hold, to the page. Mutants `x86-shstk-*`.

use super::harness::serial;
use crate::shstk::{forget, grow, take, STACKS};
use azos_arch::cpu::cfi;
use azos_arch::mmu::PAGE_SIZE;

const THREADS: core::ops::RangeInclusive<u32> = 1..=4;
/// The first page of a program's shadow stacks, and the two tables that lead to it.
const FIRST: u32 = 3;

struct Program {
    root: usize,
    before: usize,
}

impl Program {
    /// A program with `limit` pages (0: any number), whose first thread runs.
    fn start(limit: u32) -> Self {
        azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).expect("a kernel root");
        for tid in THREADS {
            azos_sched::shim_bind_domain(tid, 1);
            azos_sched::shim_set_exiting(tid, false);
            azos_sched::set_current_task_tid(tid);
            forget();
        }
        let before = azos_mm::shim_pages_in_use();
        let root = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
        azos_sched::shim_forget_space(root);
        azos_sched::set_current_user_pt(root);
        azos_sched::shim_set_page_limit(limit);
        azos_sched::shim_set_table_kmem_kib(0);
        azos_sched::take_current_pt_build();
        azos_sched::shim_charge_tables(true);
        azos_sched::set_current_task_tid(1);
        Program { root, before }
    }

    /// Thread `tid` enters ring 3: the top of the shadow stack it gets.
    fn enter(&self, tid: u32) -> Option<usize> {
        azos_sched::shim_set_exiting(tid, false);
        azos_sched::set_current_task_tid(tid);
        take(self.root).map(|ssp| ssp as usize)
    }

    /// The program is charged `pages`, and holds as many frames beside its root.
    fn pays(&self, pages: u32, when: &str) {
        assert_eq!(azos_sched::shim_user_pages(), pages, "charged {when}");
        assert_eq!(azos_mm::shim_pages_in_use() - self.before - 1, pages as usize, "held {when}");
    }

    fn end(self) {
        cfi::shim_set_user_words([0; 2]);
        azos_sched::shim_charge_tables(false);
        azos_sched::shim_set_page_limit(0);
        azos_sched::set_current_user_pt(0);
        azos_sched::shim_end_space(self.root);
        assert_eq!(azos_mm::shim_pages_in_use(), self.before, "every frame goes with the program");
        for tid in THREADS {
            azos_sched::shim_set_exiting(tid, false);
            azos_sched::shim_unbind_domain(tid);
        }
    }
}

#[test]
fn shadow_pages_charged_once() {
    let _g = serial();
    let p = Program::start(0);
    let top = p.enter(1).expect("a stack");
    assert_eq!(top, STACKS.top(0));
    p.pays(FIRST, "for the first page");
    assert_eq!(azos_sched::shim_table_kmem_bytes(), 2 * PAGE_SIZE as u64, "two tables");

    cfi::shim_set_user_words([cfi::U_CET_SHSTK, (top - PAGE_SIZE) as u64]);
    let next = (top - PAGE_SIZE - 8) as u64;
    assert!(grow(next), "the call that fills the first page gets another");
    p.pays(FIRST + 1, "for the second page");
    assert!(grow(next), "a second call for the same page finds it there");
    p.pays(FIRST + 1, "after a second fault on it");
    assert!(!grow((top - STACKS.bytes - 8) as u64), "the guard page stays out");
    p.pays(FIRST + 1, "after a fault on the guard page");
    p.end();
}

#[test]
fn ended_thread_leaves_its_stack() {
    let _g = serial();
    let p = Program::start(0);
    assert_eq!(p.enter(1), Some(STACKS.top(0)));
    assert_eq!(p.enter(2), Some(STACKS.top(1)));
    p.pays(FIRST + 1, "for two threads");
    for (ends, starts) in [(2, 3), (3, 4), (4, 2)] {
        azos_sched::shim_set_exiting(ends, true);
        assert_eq!(p.enter(starts), Some(STACKS.top(1)), "thread {starts} after {ends}");
        p.pays(FIRST + 1, "for two threads at a time");
    }
    p.end();
}

#[test]
fn refused_shadow_page_costs_nothing() {
    let _g = serial();
    for limit in 1..FIRST {
        let p = Program::start(limit);
        for _ in 0..2 {
            assert_eq!(p.enter(1), None, "{limit} pages hold no stack and its tables");
            p.pays(limit - 1, "for the tables that were built");
        }
        p.end();
    }
    let p = Program::start(FIRST);
    assert!(p.enter(1).is_some());
    assert_eq!(p.enter(2), None, "no page for a second thread");
    p.pays(FIRST, "for the first thread alone");
    p.end();
}

/// The other thread takes its stack while this one is about to build the tables both need, and the limit holds one pair of them.
#[test]
fn lost_table_race_still_maps() {
    let _g = serial();
    let p = Program::start(FIRST + 1);
    let root = p.root;
    azos_sched::shim_at_table_take(Box::new(move || {
        azos_sched::set_current_task_tid(2);
        assert_eq!(take(root), Some(STACKS.top(1) as u64));
        azos_sched::set_current_task_tid(1);
    }));
    assert_eq!(p.enter(1), Some(STACKS.top(0)), "the tables are there");
    p.pays(FIRST + 1, "for two pages and one pair of tables");
    p.end();
}

#[test]
fn other_spaces_tables_not_billed() {
    let _g = serial();
    let mut p = Program::start(0);
    let held = azos_mm::shim_pages_in_use();
    let page = || azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(page(), STACKS.base, page(), azos_arch_api::PagePerms::USER_RW).expect("a page of another space");
    p.before += azos_mm::shim_pages_in_use() - held;
    assert!(p.enter(1).is_some());
    p.pays(FIRST, "for its own");
    assert_eq!(azos_sched::take_current_pt_build(), 2, "the others wait for who asked for them");
    p.end();
}

#[test]
fn fresh_image_holds_no_stack() {
    let _g = serial();
    let p = Program::start(0);
    assert_eq!(p.enter(1), Some(STACKS.top(0)));
    forget();
    assert_eq!(p.enter(2), Some(STACKS.top(0)), "the stack of the image before is free");
    p.pays(FIRST, "for one stack");
    p.end();
}
