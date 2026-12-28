// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real allocator, against the kernel's own `PAGE_SIZE`.

extern crate alloc;

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

#[expect(dead_code, reason = "the host allocator tests use only selected address operations")]
#[path = "../../../../crates/core/mm/src/addr.rs"]
mod addr;

#[expect(dead_code, reason = "the host allocator tests use only selected frame operations")]
#[path = "../../../../crates/core/mm/src/frame.rs"]
mod frame;
#[allow(dead_code, reason = "the suite builds node maps by hand, as the firmware's tables would")]
#[path = "../../../../crates/core/mm/src/numa.rs"]
mod numa;
#[expect(dead_code, reason = "the suite exercises the buddy allocator without kernel allocation callers")]
#[path = "../../../../crates/core/mm/src/buddy.rs"]
mod buddy;
#[allow(dead_code, reason = "cfg(test) exercises zone policies on simulated memory")]
#[path = "../../../../crates/core/mm/src/zone.rs"]
mod zone;
#[allow(dead_code, reason = "cfg(test) exercises the lists of returned addresses")]
#[path = "../../../../crates/core/mm/src/va_reuse.rs"]
mod va_reuse;

#[allow(dead_code, reason = "the suite reads the owner without the kernel's hook or Domains")]
#[path = "../../../../crates/core/mm/src/page_owner.rs"]
mod page_owner;
#[expect(dead_code, reason = "the suite exercises physical allocation without kernel boot")]
#[path = "../../../../crates/core/mm/src/pmm.rs"]
mod pmm;
#[allow(dead_code, reason = "the suite exercises the heap's page count without the heap")]
#[path = "../../../../crates/core/mm/src/kheap_pages.rs"]
mod kheap_pages;

#[path = "../../../../crates/core/mm/src/retire.rs"]
mod retire;

#[path = "../../../../crates/core/mm/src/scrub.rs"]
mod scrub;

// No page table and no dereference, so the host can run the real rule.
#[allow(dead_code, reason = "cfg(test) exercises write and execute permissions on host")]
#[path = "../../../../crates/core/mm/src/wx.rs"]
mod wx;

#[allow(dead_code, reason = "cfg(test) exercises the copy-on-write table through the paging fixture")]
#[path = "../../../../crates/core/mm/src/cow_table.rs"]
mod cow_table;

#[allow(dead_code, reason = "the suite tags blocks on a model of the CPU's tag memory")]
#[path = "../../../../crates/core/mm/src/kheap_tags.rs"]
mod kheap_tags;
#[allow(dead_code, reason = "the suite reads the stall clock without the kernel's waits")]
#[path = "../../../../crates/core/mm/src/stall.rs"]
mod stall;
#[expect(dead_code, reason = "the suite exercises allocation budgets without kernel task accounting")]
#[path = "../../../../crates/core/mm/src/budget.rs"]
mod budget;

#[cfg(test)]
#[path = "../../../../userspace/bench/vsbench/src/fault_cost.rs"]
mod fault_cost;
#[cfg(test)]
mod kmem_charge;

#[cfg(test)]
#[path = "../../../../crates/core/mm/src/space_bill.rs"]
mod space_bill;
#[cfg(test)]
mod space_bill_tests;

#[cfg(test)]
mod livepatch;

#[expect(dead_code, reason = "the suite exercises mapping bookkeeping without installing hardware mappings")]
#[path = "../../../../crates/core/mm/src/mapping.rs"]
mod mapping;
#[expect(dead_code, reason = "the suite exercises slot bookkeeping without kernel capability dispatch")]
#[path = "../../../../crates/core/mm/src/slot.rs"]
mod slot;

#[expect(dead_code, reason = "the suite exercises stack lists without kernel thread creation")]
#[path = "../../../../crates/core/mm/src/kstack_lists.rs"]
mod kstack_lists;
#[cfg(test)]
mod kstack_tests;

#[expect(dead_code, reason = "the suite exercises frame reservations without the kernel fault path")]
#[path = "../../../../crates/core/mm/src/resv.rs"]
mod resv;
#[cfg(test)]
mod thp_resv;

#[expect(dead_code, reason = "the suite exercises slab allocation without kernel boot")]
#[path = "../../../../crates/core/mm/src/slab.rs"]
mod slab;
#[cfg(test)]
mod slab_tests;
#[cfg(test)]
mod slab_harden;

#[path = "../../../../crates/core/mm/src/path_reserve.rs"]
mod path_reserve;
#[cfg(test)]
mod spill_tests;

#[allow(dead_code, reason = "the suite drives the retry, not the reclaim task's wake")]
#[path = "../../../../crates/core/mm/src/assist.rs"]
mod assist;
#[cfg(test)]
mod reclaim_assist;
#[cfg(test)]
mod numa_tests;

#[allow(dead_code, reason = "the suite drives the choice of block and the order of a move, not the pager's holders")]
#[path = "../../../../crates/core/mm/src/compact.rs"]
mod compact;
#[cfg(test)]
mod compaction;
#[cfg(test)]
mod stall_tests;
#[cfg(test)]
mod kheap_tags_tests;

#[cfg(test)]
#[path = "../../../../crates/core/mm/src/last_resort.rs"]
mod last_resort_rule;
#[cfg(test)]
mod last_resort;
#[cfg(test)]
#[path = "../../../../crates/core/mm/src/shortage.rs"]
mod shortage_rule;
#[cfg(test)]
mod shortage;

#[path = "../../../../crates/core/mm/src/boot_cache.rs"]
mod boot_cache;

#[allow(dead_code, reason = "cfg(test) exercises page table routines on simulated memory")]
#[path = "../../../../crates/core/mm/src/pt.rs"]
mod pt;
#[cfg(feature = "pt-pool")]
#[allow(dead_code, reason = "cfg(test) exercises the page table pool with simulated frames")]
#[path = "../../../../crates/core/mm/src/ptpool.rs"]
mod ptpool;
#[cfg(feature = "pt-protection")]
#[expect(dead_code, reason = "the suite exercises page table protection without hardware permission changes")]
#[path = "../../../../crates/core/mm/src/ptprot.rs"]
mod ptprot;
#[allow(dead_code, reason = "cfg(test) exercises PTE installation through host stubs")]
#[path = "../../../../crates/core/mm/src/pte_install.rs"]
mod pte_install;
#[cfg(test)]
mod pt_funnel;

/// The loser of the CAS adopts the winner's word.
/// Canary: replace `install`'s compare-exchange with a load-then-store (`slot.store(new)` after checking `seen`) and `a_lost_install_keeps_the_winners_word` and the threaded race go red.
#[cfg(test)]
mod pte_install_tests {
    use super::pte_install::{fill_empty, install};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    const EMPTY: u64 = 0;
    const V: u64 = 1; // valid bit
    const U: u64 = 1 << 4; // user bit
    const MARKER: u64 = 1 << 62; // an invalid, non-empty word (demand marker)
    fn valid(w: u64) -> bool { w & V != 0 }
    fn kernel_leaf(w: u64) -> bool { w & U == 0 }

    #[test]
    fn a_lost_install_keeps_the_winners_word() {
        let slot = AtomicU64::new(EMPTY);
        let seen_user = slot.load(Ordering::Relaxed);
        let seen_kernel = slot.load(Ordering::Relaxed);
        let user_table = 0x1000 | V;
        assert_eq!(install(&slot, seen_user, user_table), Ok(()));
        let kernel_table = 0x2000 | V;
        assert_eq!(install(&slot, seen_kernel, kernel_table), Err(user_table));
        assert_eq!(slot.load(Ordering::Relaxed), user_table);
    }

    #[test]
    fn two_threads_racing_for_one_word_leave_exactly_one_winner() {
        for round in 0..2000u64 {
            let slot = Arc::new(AtomicU64::new(EMPTY));
            let go = Arc::new(Barrier::new(2));
            let words = [(round << 13) | 0x1000 | V, (round << 13) | 0x2000 | V];
            let hs: Vec<_> = words.iter().map(|&w| {
                let (slot, go) = (slot.clone(), go.clone());
                std::thread::spawn(move || {
                    let seen = slot.load(Ordering::Relaxed);
                    go.wait();
                    match install(&slot, seen, w) { Ok(()) => w, Err(cur) => cur }
                })
            }).collect();
            let adopted: Vec<u64> = hs.into_iter().map(|h| h.join().unwrap()).collect();
            let fin = slot.load(Ordering::Relaxed);
            assert_eq!(adopted, vec![fin, fin], "round {round}");
            assert!(words.contains(&fin));
        }
    }

    #[test]
    fn the_merge_copies_kernel_leaves_into_a_user_table_and_keeps_the_users_words() {
        let user: Vec<AtomicU64> = (0..8).map(|_| AtomicU64::new(EMPTY)).collect();
        let kern: Vec<AtomicU64> = (0..8).map(|_| AtomicU64::new(EMPTY)).collect();
        user[0].store(0xa000 | V | U, Ordering::Relaxed); // the user's page
        user[2].store(MARKER, Ordering::Relaxed); // a demand reservation
        kern[0].store(0xb000 | V, Ordering::Relaxed); // collides with the user's page
        kern[1].store(0xc000 | V, Ordering::Relaxed); // device page: copied
        kern[2].store(0xd000 | V, Ordering::Relaxed); // collides with the marker
        kern[3].store(0xe000 | V | U, Ordering::Relaxed); // a USER word: never copied
        kern[4].store(0xf000, Ordering::Relaxed); // invalid: never copied
        let n = fill_empty(&user, &kern, EMPTY, valid, kernel_leaf);
        assert_eq!(n, 1);
        let got: Vec<u64> = user.iter().map(|w| w.load(Ordering::Relaxed)).collect();
        assert_eq!(got[0], 0xa000 | V | U);
        assert_eq!(got[1], 0xc000 | V);
        assert_eq!(got[2], MARKER);
        assert_eq!(&got[3..], &[EMPTY; 5]);
        // Idempotent: a second push writes nothing.
        assert_eq!(fill_empty(&user, &kern, EMPTY, valid, kernel_leaf), 0);
    }
}

#[allow(dead_code, reason = "cfg(test) exercises roster accounting without kernel teardown")]
#[path = "../../../../crates/core/mm/src/roster.rs"]
mod roster;

/// `resume_walk` takes the lock once per visited entry and resumes after the last index it visited.
/// Canary: make `resume_walk` take `hold()` once before its loop and `one_hold_per_visited_entry` goes red.
#[cfg(test)]
mod roster_tests {
    use super::roster::resume_walk;
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard};

    const N: usize = 8;

    /// The guard the walk holds, with the number of `visit`s run under it.
    struct G<'a> {
        live: MutexGuard<'a, [bool; N]>,
        visits: Cell<usize>,
    }

    fn walk(
        m: &Mutex<[bool; N]>,
        holds: &Cell<usize>,
        mut on_visit: impl FnMut(usize) -> Result<(), usize>,
        seen: &mut Vec<usize>,
    ) -> Result<usize, usize> {
        resume_walk(
            N,
            || {
                holds.set(holds.get() + 1);
                G { live: m.lock().unwrap(), visits: Cell::new(0) }
            },
            |g, i| g.live[i],
            |g, i| {
                g.visits.set(g.visits.get() + 1);
                assert_eq!(g.visits.get(), 1, "two entries visited under one hold");
                assert!(g.live[i], "visited a dead entry");
                seen.push(i);
                on_visit(i)
            },
        )
    }

    #[test]
    fn one_hold_per_visited_entry() {
        let m = Mutex::new([false, true, false, true, true, false, true, false]);
        let holds = Cell::new(0);
        let mut seen = Vec::new();
        assert_eq!(walk(&m, &holds, |_| Ok(()), &mut seen), Ok(4));
        assert_eq!(seen, [1, 3, 4, 6]);
        // One hold per visit plus the final scan that finds nothing.
        assert_eq!(holds.get(), 5);
        assert!(m.try_lock().is_ok());
    }

    #[test]
    fn the_last_slot_needs_no_extra_scan() {
        let mut live = [false; N];
        live[N - 1] = true;
        let m = Mutex::new(live);
        let holds = Cell::new(0);
        let mut seen = Vec::new();
        assert_eq!(walk(&m, &holds, |_| Ok(()), &mut seen), Ok(1));
        assert_eq!(seen, [N - 1]);
        assert_eq!(holds.get(), 1);
    }

    #[test]
    fn empty_roster_takes_one_hold() {
        let m = Mutex::new([false; N]);
        let holds = Cell::new(0);
        let mut seen = Vec::new();
        assert_eq!(walk(&m, &holds, |_| Ok(()), &mut seen), Ok(0));
        assert!(seen.is_empty());
        assert_eq!(holds.get(), 1);
    }

    /// Between two holds an entry ahead of the scan dies (teardown leaves
    /// the roster) and one behind it is born: the dead one is not visited,
    /// the new one is not revisited, the walk still ends.
    #[test]
    fn changes_between_holds() {
        let m = Mutex::new([true, false, true, false, true, false, false, true]);
        let holds = Cell::new(0);
        let mut seen = Vec::new();
        let mut step = 0;
        let got = resume_walk(
            N,
            || {
                holds.set(holds.get() + 1);
                // The lock is free here: another hart's change lands.
                // After 0 and 2 are visited: scan resumes at 3.
                if step == 2 {
                    let mut l = m.lock().unwrap();
                    l[4] = false;
                    l[1] = true;
                    l[5] = true;
                }
                step += 1;
                m.lock().unwrap()
            },
            |g, i| g[i],
            |g, i| {
                assert!(g[i]);
                seen.push(i);
                Ok::<(), ()>(())
            },
        );
        assert_eq!(got, Ok(4));
        assert_eq!(seen, [0, 2, 5, 7]);
    }

    #[test]
    fn an_error_stops_the_walk_and_frees_the_lock() {
        let m = Mutex::new([true; N]);
        let holds = Cell::new(0);
        let mut seen = Vec::new();
        assert_eq!(walk(&m, &holds, |i| if i == 2 { Err(i) } else { Ok(()) }, &mut seen), Err(2));
        assert_eq!(seen, [0, 1, 2]);
        assert_eq!(holds.get(), 3);
        assert!(m.try_lock().is_ok());
    }
}

/// A user walk refuses a table the kernel shares. The push can land before the read, or between the read and the CAS.
/// Canary: make `shadow_step` return `Ok(0)` unconditionally and the two push tests go red. Make `user_may_modify` return `true` and `a_kernel_leaf_is_not_the_users_to_modify` goes red.
#[cfg(test)]
mod kernel_shadow_tests {
    use super::pte_install::{install, shadow_step, user_may_modify};
    use std::sync::atomic::{AtomicU64, Ordering};

    const EMPTY: u64 = 0;
    const V: u64 = 1;
    const LEAF: u64 = 1 << 1;
    const U: u64 = 1 << 4;
    const MARKER: u64 = 1 << 62;
    const N: usize = 8; // entries per model table

    fn is_table(w: u64) -> bool { w & V != 0 && w & LEAF == 0 }
    fn phys(w: u64) -> usize { (w >> 12) as usize }
    fn link(t: usize) -> u64 { ((t as u64) << 12) | V }

    /// Frame `i` is table `i`; frame 0 is never a table (it means "none").
    struct Mem { t: Vec<Vec<AtomicU64>>, next: std::cell::Cell<usize> }
    impl Mem {
        fn new(frames: usize, first_free: usize) -> Self {
            Mem {
                t: (0..frames).map(|_| (0..N).map(|_| AtomicU64::new(EMPTY)).collect()).collect(),
                next: std::cell::Cell::new(first_free),
            }
        }
        fn w(&self, t: usize, i: usize) -> &AtomicU64 { &self.t[t][i] }
        fn alloc(&self) -> usize { let n = self.next.get(); self.next.set(n + 1); n }
        fn snapshot(&self, t: usize) -> Vec<u64> {
            self.t[t].iter().map(|w| w.load(Ordering::Relaxed)).collect()
        }
    }

    /// `walk(root, va, alloc = true)` then the leaf install, at `path`
    /// (vpn2, vpn1, vpn0). `push(level, before_cas)` runs at each level
    /// before the read (`false`) and, when the word was empty, between the
    /// read and the CAS (`true`).
    fn writer_map(m: &Mem, root: usize, kroot: usize, path: [usize; 3], leaf: u64,
                  mut push: impl FnMut(usize, bool)) -> Result<usize, ()> {
        let mut pt = root;
        let mut kt = if kroot == root { 0 } else { kroot };
        for (level, &vpn) in [(2usize, &path[0]), (1, &path[1])] {
            push(level, false);
            let w = m.w(pt, vpn).load(Ordering::Acquire);
            let child = if w & V != 0 {
                phys(w)
            } else {
                let new = m.alloc();
                push(level, true);
                match install(m.w(pt, vpn), w, link(new)) { Ok(()) => new, Err(cur) => phys(cur) }
            };
            kt = shadow_step(kt, child, || m.w(kt, vpn).load(Ordering::Relaxed), is_table, phys)?;
            pt = child;
        }
        install(m.w(pt, path[2]), EMPTY, leaf).map_err(|_| ())?;
        Ok(pt)
    }

    /// Kernel root 1 -> its L1 2 -> its L0 3 at (0, 5), with a device leaf at
    /// 3[0]. User root 4 owns its L1 5 in that merge slot (vpn2 0). Frames 6..
    /// are free.
    fn setup() -> Mem {
        let m = Mem::new(16, 6);
        m.w(1, 0).store(link(2), Ordering::Relaxed);
        m.w(2, 5).store(link(3), Ordering::Relaxed);
        m.w(3, 0).store((0x9 << 12) | V | LEAF, Ordering::Relaxed);
        m.w(4, 0).store(link(5), Ordering::Relaxed);
        m
    }
    /// The push: link the kernel's L0 into the user's L1 word, by CAS from
    /// empty, as `merge_kernel_l2`'s L1 fill does.
    fn push(m: &Mem) { let _ = install(m.w(5, 5), EMPTY, link(3)); }

    const USER_LEAF: u64 = (0x77 << 12) | V | LEAF | U;

    #[test]
    fn a_push_before_the_read_is_refused_and_the_kernel_table_is_untouched() {
        let m = setup();
        let before = m.snapshot(3);
        let r = writer_map(&m, 4, 1, [0, 5, 2], USER_LEAF, |lvl, cas| if lvl == 1 && !cas { push(&m) });
        assert_eq!(r, Err(()));
        assert_eq!(m.snapshot(3), before, "a USER leaf landed in the kernel's shared L0");
    }

    #[test]
    fn a_push_between_the_read_and_the_cas_is_refused_and_the_kernel_table_is_untouched() {
        let m = setup();
        let before = m.snapshot(3);
        let r = writer_map(&m, 4, 1, [0, 5, 2], USER_LEAF, |lvl, cas| if lvl == 1 && cas { push(&m) });
        assert_eq!(r, Err(()));
        assert_eq!(m.snapshot(3), before, "a USER leaf landed in the kernel's shared L0");
    }

    #[test]
    fn without_a_push_the_writer_fills_its_own_table_and_the_push_then_loses() {
        let m = setup();
        let before = m.snapshot(3);
        let l0 = writer_map(&m, 4, 1, [0, 5, 2], USER_LEAF, |_, _| {}).unwrap();
        assert_ne!(l0, 3);
        assert_eq!(m.w(l0, 2).load(Ordering::Relaxed), USER_LEAF);
        push(&m); // loses the CAS: the user's table stays
        assert_eq!(m.w(5, 5).load(Ordering::Relaxed), link(l0));
        assert_eq!(m.snapshot(3), before);
    }

    #[test]
    fn the_kernel_writing_its_own_root_is_not_refused() {
        let m = setup();
        let l0 = writer_map(&m, 1, 1, [0, 5, 2], (0x8 << 12) | V | LEAF, |_, _| {}).unwrap();
        assert_eq!(l0, 3);
    }

    #[test]
    fn a_kernel_leaf_is_not_the_users_to_modify() {
        let valid = |w: u64| w & V != 0;
        let user = |w: u64| w & U != 0;
        let device = (0x9 << 12) | V | LEAF;
        // The merge's copy of the kernel's device window: the kernel maps the same frame.
        assert!(!user_may_modify(device, valid, user, || true));
        // A kernel-permission page only this root maps (the TLB smoke's): the root's own.
        assert!(user_may_modify(device, valid, user, || false));
        // The task's pages and reservations: never asks the kernel.
        assert!(user_may_modify(USER_LEAF, valid, user, || unreachable!()));
        assert!(user_may_modify(EMPTY, valid, user, || unreachable!()));
        assert!(user_may_modify(MARKER, valid, user, || unreachable!()));
    }
}

/// Every test that touches the `pmm` singleton, or the frame window it publishes, takes this.
#[cfg(test)]
static PMM_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod pmm_tests;
#[cfg(test)]
mod buddy_tests;
#[cfg(test)]
mod zone_tests;
#[cfg(test)]
mod va_reuse_tests;
#[cfg(test)]
mod ro_hooks;
#[cfg(test)]
mod seal_set;

/// The verifier reads the same ranges the enforcer writes.
#[cfg(test)]
mod wx_rule {
    use super::wx::{self, PageVerdict, WxReport};
    use azos_arch_api::{PagePerms, PAGE_SIZE};

    /// `.text`/`.rodata` share a page, and `.rodata`/`.data` share a different one.
    const BASE: usize = 0x8020_0000;
    const TEXT_START: usize = BASE;
    const TEXT_END: usize = BASE + 0x3_0800;      // mid-page
    const RO_START: usize = TEXT_END;
    const RO_END: usize = BASE + 0x4_0400;        // mid-page
    const DATA_START: usize = RO_END;
    const KERNEL_END: usize = BASE + 0x5_0000;    // page-aligned

    fn plan() -> [wx::WxRange; 3] {
        wx::plan(TEXT_START, TEXT_END, RO_START, RO_END, DATA_START, KERNEL_END)
    }

    /// A page holding the end of `.text` and the start of `.rodata` keeps X. Dropping it would fault the code in that page's first half.
    #[test]
    fn a_page_shared_by_text_and_rodata_stays_executable() {
        let [text, rodata, _] = plan();
        let shared = TEXT_END & !(PAGE_SIZE - 1);
        assert!(
            shared < text.end,
            ".text must extend past {shared:#x} to cover the shared page",
        );
        assert!(
            rodata.start > shared,
            ".rodata must start after the shared page, not reclaim it: \
             starts {:#x}, shared page {shared:#x}", rodata.start,
        );
        assert!(text.flags.exec);
    }

    #[test]
    fn a_page_shared_by_rodata_and_data_stays_read_only() {
        let [_, rodata, data] = plan();
        let shared = RO_END & !(PAGE_SIZE - 1);
        assert!(shared < rodata.end, ".rodata must cover the shared page");
        assert!(
            data.start >= rodata.end,
            ".data must not reclaim the page .rodata still needs",
        );
        assert!(!rodata.flags.write);
    }

    /// No range the planner emits may be writable and executable.
    #[test]
    fn no_planned_range_is_both_writable_and_executable() {
        for r in plan() {
            assert!(
                !wx::is_write_exec(r.flags),
                "{} was planned W+X: {:?}", r.name, r.flags,
            );
        }
    }

    #[test]
    fn each_section_gets_exactly_the_permission_it_needs() {
        let [text, rodata, data] = plan();
        assert!(text.flags.exec && !text.flags.write);
        assert!(!rodata.flags.exec && !rodata.flags.write);
        assert!(data.flags.write && !data.flags.exec);

        assert_eq!(rodata.flags, PagePerms::KERNEL_RO);
    }

    /// Ranges must tile the image. An overlap lets a later `remap_range` undo an earlier one.
    #[test]
    fn the_three_ranges_tile_the_image_without_gaps() {
        let [text, rodata, data] = plan();
        assert_eq!(text.start, TEXT_START & !(PAGE_SIZE - 1));
        assert_eq!(rodata.start, text.end, "gap or overlap between .text and .rodata");
        assert_eq!(data.start, rodata.end, "gap or overlap between .rodata and .data");
        assert_eq!(data.end, KERNEL_END, "the plan must reach the end of the image");
    }

    /// A section inside its predecessor's last page is an empty range. `end < start` would make the loop overflow.
    #[test]
    fn a_section_swallowed_by_the_previous_page_is_empty_not_backwards() {
        // `.text` must end mid-page: its range then rounds up over the whole page, and a 16-byte `.rodata` in that page has nothing left.
        let t_end = BASE + 0x800;
        let p = wx::plan(BASE, t_end, t_end, t_end + 16, t_end + 16, BASE + 0x2000);
        let rodata = p[1];
        assert!(rodata.is_empty(), "expected an empty range, got {rodata:?}");
        assert_eq!(rodata.pages(), 0);
        assert!(
            rodata.start <= rodata.end,
            "a range must never run backwards: enforce_wx would loop past it \
             and verify_wx would walk to overflow — {rodata:?}",
        );
        assert_eq!(p[2].start, BASE + 0x1000, ".data must start on the next whole page");
        assert_eq!(p[2].end, BASE + 0x2000);
    }

    // REQ-013
    /// An invalid PTE is not a violation, whatever permission bits are left in it.
    #[test]
    fn only_a_valid_mapping_can_violate_wx() {
        assert!(wx::is_write_exec(PagePerms::KERNEL_RWX));
        assert!(!wx::is_write_exec(PagePerms::KERNEL_RX));
        assert!(!wx::is_write_exec(PagePerms::KERNEL_RW));
        assert!(!wx::is_write_exec(PagePerms::KERNEL_RO));
    }

    // REQ-013
    /// A W+X page is a violation even when the plan asked for it. The predicate is about the hardware.
    #[test]
    fn write_exec_outranks_a_flag_match() {
        assert_eq!(
            wx::judge(PagePerms::KERNEL_RWX, PagePerms::KERNEL_RWX),
            PageVerdict::WriteExec,
            "matching a W+X plan is still a W+X page",
        );
    }

    /// Flags that differ from the plan but are not W+X are a separate finding.
    #[test]
    fn a_mismatch_that_is_not_write_exec_is_reported_apart() {
        assert_eq!(wx::judge(PagePerms::KERNEL_RX, PagePerms::KERNEL_RX), PageVerdict::Ok);
        assert_eq!(
            wx::judge(PagePerms::KERNEL_RX, PagePerms::KERNEL_RO),
            PageVerdict::WrongFlags,
            "a .text page that lost X is not a W^X violation, and is still wrong",
        );
    }

    /// An unmapped page inside the image fails the report. It is not a W+X violation.
    #[test]
    fn a_clean_report_and_a_safe_report_are_not_the_same_question() {
        let mut r = WxReport::default();
        r.record(0x1000, PageVerdict::Ok);
        assert!(r.is_clean() && !r.has_wx_violation());

        let mut unmapped = WxReport::default();
        unmapped.record(0x2000, PageVerdict::Unmapped);
        assert!(!unmapped.is_clean(), "an unmapped image page must not read as clean");
        assert!(
            !unmapped.has_wx_violation(),
            "and it must not be reported as a security violation either",
        );

        let mut wx_bad = WxReport::default();
        wx_bad.record(0x3000, PageVerdict::WriteExec);
        assert!(!wx_bad.is_clean() && wx_bad.has_wx_violation());
    }

    /// An unsplit megapage is a violation: `remap_range` would write 4 KiB flags into a 2 MiB leaf.
    #[test]
    fn an_unsplit_megapage_counts_as_a_violation_not_a_surprise() {
        let mut r = WxReport::default();
        r.record(0x4000, PageVerdict::UnsplitMegapage);
        assert!(
            r.has_wx_violation(),
            "a 2 MiB leaf under the kernel image means the enforcement did not happen",
        );
    }

    /// The first bad address is kept. A later failure does not overwrite it.
    #[test]
    fn the_report_remembers_the_first_bad_page_not_the_last() {
        let mut r = WxReport::default();
        r.record(0x1000, PageVerdict::Ok);
        r.record(0x2000, PageVerdict::WriteExec);
        r.record(0x3000, PageVerdict::WrongFlags);
        assert_eq!(r.first_bad, 0x2000);
        assert_eq!(r.checked, 3);
        assert_eq!(r.write_exec, 1);
        assert_eq!(r.wrong_flags, 1);
    }
}

/// `vmm::init` maps RAM `KERNEL_RWX` because it runs before paging. The sweep then takes EXEC off every leaf outside the image.
/// Disabling it on a 128 MiB board left 60 megapages + 311 pages executable, first at 0x80000000.
#[cfg(test)]
mod nx_outside_image {
    use super::wx::{self, RamExecReport};
    use azos_arch_api::{PagePerms, PAGE_SIZE};

    const MEGA: usize = 2 * 1024 * 1024;

    /// EXEC is the only permission that comes off. Clearing `dirty` would fault the next write on a core with software-managed A/D.
    #[test]
    fn stripping_exec_changes_exec_and_nothing_else() {
        let before = PagePerms::KERNEL_RWX;
        let after = wx::without_exec(before).expect("RWX is executable");
        assert_eq!(after, PagePerms { exec: false, ..before });
        assert_eq!(after, PagePerms::KERNEL_RW, "RWX minus X must BE the RW mapping");
        assert_eq!(before.read, after.read, "the sweep must not touch read");
        assert_eq!(before.write, after.write, "the sweep must not touch write");
        assert_eq!(before.user, after.user, "the sweep must not touch user");
        assert_eq!(before.mem, after.mem, "the sweep must not touch the memory type");
        assert_eq!(before.accessed, after.accessed, "the sweep must not touch accessed");
        assert_eq!(before.dirty, after.dirty, "the sweep must not touch dirty");
    }

    /// `None` when nothing changes, so the caller counts mappings it changed.
    #[test]
    fn a_non_executable_mapping_is_left_alone() {
        assert_eq!(wx::without_exec(PagePerms::KERNEL_RW), None);
        assert_eq!(wx::without_exec(PagePerms::KERNEL_RO), None);
    }

    /// Outside the image every page is data, so the question is whether it is executable at all.
    #[test]
    fn read_execute_counts_as_executable_out_here() {
        assert!(wx::is_exec(PagePerms::KERNEL_RX));
        assert!(!wx::is_write_exec(PagePerms::KERNEL_RX), "and it is NOT a W^X violation");
        assert_eq!(wx::without_exec(PagePerms::KERNEL_RX), Some(PagePerms::KERNEL_RO));
    }

    /// One level-1 leaf covers 512 times one level-0 leaf, so the byte total is what gets printed.
    #[test]
    fn the_report_totals_bytes_not_entries() {
        let mut r = RamExecReport::default();
        for i in 0..60 { r.record_mega(0x8000_0000 + i * MEGA); }
        for i in 0..311 { r.record_page(0x8600_0000 + i * PAGE_SIZE); }
        assert_eq!(r.megapages, 60);
        assert_eq!(r.pages, 311);
        // The figure the boot line prints, and the one measured by disabling
        // the sweep on a real 128 MiB boot.
        assert_eq!(r.bytes() >> 20, 121, "60 megapages + 311 pages is 121 MiB");
        assert!(!r.is_empty());
    }

    /// The first executable address is kept. A later find does not overwrite it.
    #[test]
    fn the_report_remembers_the_first_address_across_both_units() {
        let mut r = RamExecReport::default();
        r.record_mega(0x8000_0000);
        r.record_page(0x8010_0000);
        r.record_mega(0x8020_0000);
        assert_eq!(r.first, 0x8000_0000);

        // And a page seen before any megapage sets it just the same.
        let mut p = RamExecReport::default();
        p.record_page(0x8140_0000);
        p.record_mega(0x8000_0000);
        assert_eq!(p.first, 0x8140_0000, "first SEEN, not lowest");
    }

    /// An empty report is the success the boot line keys on.
    #[test]
    fn an_empty_report_means_nothing_executable_was_found() {
        let r = RamExecReport::default();
        assert!(r.is_empty());
        assert_eq!(r.bytes(), 0);
    }
}

/// The real table and a `Vec` must agree at every step.
#[cfg(test)]
mod cow_table_tests {
    use super::cow_table::{page_addref, page_decref, page_getref};
    use super::pmm;
    use azos_arch::mmu::PAGE_SIZE;
    use azos_common::error::KernelError;

    /// Managed frames in the test window.
    const FRAMES: usize = 4096;
    /// The descriptors (and with `page-owner` the site table), rounded up to whole frames, and one spare.
    const ARRAY: usize = super::frame::table_bytes(FRAMES) / PAGE_SIZE + 1;

    /// `init` writes the frame descriptors into the RAM it manages.
    fn base() -> usize {
        use std::sync::OnceLock;
        static BASE: OnceLock<usize> = OnceLock::new();
        *BASE.get_or_init(|| {
            let raw = vec![0u8; (FRAMES + ARRAY + 1) * PAGE_SIZE].leak();
            (raw.as_ptr() as usize + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
        })
    }

    /// Holds the crate-wide pmm lock for the whole test.
    fn window() -> std::sync::MutexGuard<'static, ()> {
        let g = super::PMM_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // The descriptors take the first frames of the arena; the frames the
        // tests count are the ones after them.
        assert_eq!(super::frame::table_bytes(FRAMES + ARRAY), ARRAY * PAGE_SIZE);
        assert!(pmm::init(base(), (FRAMES + ARRAY) * PAGE_SIZE, base()));
        g
    }

    /// The `n`th frame past the descriptor array.
    fn frame(n: usize) -> usize { base() + (ARRAY + n) * PAGE_SIZE }

    /// Drop every frame in `0..n` from the table, whatever its count.
    fn drain(n: usize) {
        for i in 0..n {
            super::cow_table::shim_set_refcount(frame(i), 0);
        }
    }

    #[derive(Default)]
    struct Model(Vec<(usize, u32)>);
    impl Model {
        fn addref(&mut self, p: usize) {
            match self.0.iter_mut().find(|e| e.0 == p) {
                Some(e) => e.1 = e.1.saturating_add(1),
                None => self.0.push((p, 2)),
            }
        }
        fn decref(&mut self, p: usize) -> bool {
            match self.0.iter().position(|e| e.0 == p) {
                Some(i) if self.0[i].1 <= 1 => { self.0.remove(i); true }
                Some(i) => { self.0[i].1 -= 1; false }
                None => true, // untracked: the caller is the sole owner
            }
        }
        fn getref(&self, p: usize) -> u32 {
            self.0.iter().find(|e| e.0 == p).map_or(0, |e| e.1)
        }
    }

    #[test]
    fn matches_a_plain_vec_over_thousands_of_mixed_operations() {
        let _g = window();
        const PAGES: usize = 48;
        drain(PAGES);
        let mut m = Model::default();
        // xorshift: deterministic, so a failure names its step.
        let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
        for step in 0..6000 {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            let p = frame((s >> 8) as usize % PAGES);
            match (s >> 40) % 3 {
                0 => { page_addref(p).unwrap(); m.addref(p); }
                1 => assert_eq!(page_decref(p), m.decref(p), "decref({p:#x}) at step {step}"),
                _ => {}
            }
            assert_eq!(page_getref(p), m.getref(p), "getref({p:#x}) at step {step}");
        }
        for i in 0..PAGES {
            assert_eq!(page_getref(frame(i)), m.getref(frame(i)), "final state of page {i}");
        }
        drain(PAGES);
    }

    /// A fork, a second fork, then both children exiting. Nothing may be lost or miscounted.
    #[test]
    fn a_fork_shaped_walk_counts_every_page() {
        let _g = window();
        const N: usize = 200;
        drain(N);
        for _ in 0..3 {
            for i in 0..N { page_addref(frame(i)).unwrap(); }
        }
        // First fork takes a page to 2, later ones add one each: 2 + 1 + 1.
        for i in 0..N { assert_eq!(page_getref(frame(i)), 4, "page {i}"); }
        for round in 0..3 {
            for i in 0..N {
                assert!(!page_decref(frame(i)), "page {i} freed early in round {round}");
            }
        }
        // 4 -> 1 after three drops; the last holder's decref frees it.
        for i in 0..N { assert_eq!(page_getref(frame(i)), 1, "page {i}"); }
        for i in 0..N { assert!(page_decref(frame(i)), "page {i} not freed by its last holder"); }
        for i in 0..N { assert_eq!(page_getref(frame(i)), 0, "page {i} left a count behind"); }
    }

    #[test]
    fn a_process_past_the_old_512_page_ceiling_can_fork() {
        let _g = window();
        let n = FRAMES - 1;
        assert!(n > 512, "the test must exceed the old ceiling to mean anything");
        drain(n);
        for i in 0..n {
            assert_eq!(page_addref(frame(i)), Ok(()), "page {i} refused: a ceiling is back");
        }
        for i in 0..n { assert_eq!(page_getref(frame(i)), 2, "page {i}"); }
        for i in 0..n { assert!(!page_decref(frame(i)), "page {i}"); }
        for i in 0..n { assert!(page_decref(frame(i)), "page {i}"); }
        for i in 0..n { assert_eq!(page_getref(frame(i)), 0, "page {i}"); }
    }

    /// Two frames never share a counter. The first and last frames of the window are both real.
    #[test]
    fn distinct_frames_have_distinct_counters_at_the_window_edges() {
        let _g = window();
        let (first, last) = (frame(0), frame(FRAMES - 1));
        drain(FRAMES);
        page_addref(first).unwrap();
        assert_eq!(page_getref(first), 2);
        assert_eq!(page_getref(last), 0, "the last frame aliased the first");
        assert_eq!(page_getref(frame(1)), 0, "an adjacent frame aliased");
        page_addref(last).unwrap();
        page_addref(last).unwrap();
        assert_eq!(page_getref(last), 3);
        assert_eq!(page_getref(first), 2, "counting the last frame moved the first");
        drain(FRAMES);
    }

    /// Anything that is not a managed, page-aligned frame is refused, and a later ask does not touch a counter.
    #[test]
    fn a_frame_outside_the_window_or_unaligned_is_refused() {
        let _g = window();
        drain(FRAMES);
        for bad in [base() - PAGE_SIZE, frame(FRAMES), frame(FRAMES) + PAGE_SIZE, frame(0) + 1, frame(0) + PAGE_SIZE - 1, 0] {
            assert_eq!(page_addref(bad), Err(KernelError::InvalidArg), "{bad:#x} was accepted");
            assert_eq!(page_getref(bad), 0, "{bad:#x}");
            assert!(page_decref(bad), "{bad:#x}: not ours to count, so the caller is the sole owner");
        }
        // And the refused calls counted nothing anywhere.
        for i in [0, 1, FRAMES - 1] { assert_eq!(page_getref(frame(i)), 0, "frame {i}"); }
    }

    /// Updates from several threads to one frame must all land.
    #[test]
    fn concurrent_addrefs_and_decrefs_lose_no_update() {
        let _g = window();
        drain(1);
        let p = frame(0);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| for _ in 0..5000 { page_addref(p).unwrap(); });
            }
        });
        assert_eq!(page_getref(p), 2 + 19_999, "the first addref makes it 2, every other adds one");
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| for _ in 0..5000 { assert!(!page_decref(p)); });
            }
        });
        assert_eq!(page_getref(p), 1);
        assert!(page_decref(p), "the last holder frees");
        assert_eq!(page_getref(p), 0);
    }

    /// The reuse path clears the count only for the sole holder. A fork that counted the frame meanwhile makes it refuse.
    #[test]
    fn forget_if_sole_clears_only_a_sole_holders_count() {
        use super::cow_table::{page_forget_if_sole, page_is_shared, page_is_sole};
        let _g = window();
        drain(2);
        let p = frame(1);
        assert!(page_is_sole(p) && !page_is_shared(p), "untracked: one holder");
        assert!(page_forget_if_sole(p));
        super::cow_table::shim_set_refcount(p, 1);
        assert!(page_is_sole(p));
        assert!(page_forget_if_sole(p));
        assert_eq!(page_getref(p), 0);
        page_addref(p).unwrap();
        assert!(!page_is_sole(p) && page_is_shared(p));
        assert!(!page_forget_if_sole(p), "a second holder: refused");
        assert_eq!(page_getref(p), 2, "and the count is untouched");
        let outside = frame(FRAMES);
        assert!(!page_is_sole(outside) && !page_is_shared(outside) && !page_forget_if_sole(outside));
        drain(2);
    }

    /// A count at `u32::MAX` stays there. Wrapping to 0 would read as untracked and free a shared frame.
    #[test]
    fn a_count_saturates_and_never_wraps_to_untracked() {
        let _g = window();
        let p = frame(7);
        drain(8);
        super::cow_table::shim_set_refcount(p, u32::MAX - 3);
        for _ in 0..50 { page_addref(p).unwrap(); }
        assert_eq!(page_getref(p), u32::MAX, "saturation lost");
        assert!(!page_decref(p), "a saturated page is still shared");
        assert_eq!(page_getref(p), u32::MAX - 1);
        drain(8);
    }
}

/// `mm_charge` is three integers behind a task-table index. The QEMU `mem-quota-canary` does not exercise this arithmetic.
#[cfg(test)]
mod budget_tests {
    use super::budget::{growth_pool, set_growth_pool, Granted, PageBudget, RequestRefused};

    /// The growth pool is one for the whole suite: the rows that grow take turns.
    pub(crate) static POOL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    pub(crate) fn pool(pages: u64) -> std::sync::MutexGuard<'static, ()> {
        let g = POOL.lock().unwrap_or_else(|e| e.into_inner());
        set_growth_pool(pages);
        g
    }

    /// 80 free pages. A may grow into the 10 left after bases of 30 and 40. A's later growth is refused with nothing charged.
    /// **Canary** `budget-pool-ignored-canary`: A grows by 20 and the two hold 90 of 80 pages.
    #[test]
    fn a_domains_growth_never_takes_another_domains_base() {
        let _g = pool(10);
        let (a, b) = (PageBudget::new(), PageBudget::new());
        a.set_limit(30);
        a.set_ceiling(80);
        b.set_limit(40);
        assert_eq!(a.charge_request(30, true), Ok(Granted::Within));
        assert_eq!(a.charge_request(20, true), Err(RequestRefused::Pool), "20 past the base, 10 in the pool");
        assert_eq!(a.used(), 30, "a refusal charges nothing");
        assert_eq!(a.charge_request(10, true), Ok(Granted::Grew(10)));
        assert_eq!(growth_pool(), 0);
        assert_eq!(b.charge_request(40, false), Ok(Granted::Within), "the real-time base is all there");
        assert!(a.used() + b.used() <= 80, "never more than the free pages");
        assert_eq!(a.charge_request(1, true), Err(RequestRefused::Pool));
        a.set_limit_marked(30, 0, 0);
        assert_eq!(growth_pool(), 10, "a new declaration gives the growth back");
    }

    /// A grown Domain's base is the limit it was declared with. The growth is never handed on as base.
    /// **Canary** `budget-keep-grown-canary`: the grown limit is the base.
    #[test]
    fn the_base_is_the_declared_limit_not_the_grown_one() {
        let _g = pool(100);
        let a = PageBudget::new();
        a.set_limit(16);
        a.set_ceiling(64);
        assert_eq!(a.charge_request(24, true), Ok(Granted::Grew(8)));
        assert_eq!((a.limit(), a.base(), a.ceiling()), (24, 16, 64));
    }

    /// A request past the limit grows the limit by exactly what it needs, when the ceiling holds it. Past the ceiling, nothing is charged.
    /// **Canary** (by hand): grow the limit to the ceiling instead of by the request: red at the limit it grew to.
    #[test]
    fn a_request_grows_the_limit_by_itself_up_to_the_ceiling() {
        let _g = pool(1 << 20);
        let b = PageBudget::new();
        b.set_limit(16);
        b.set_ceiling(32);
        assert_eq!(b.charge_request(10, true), Ok(Granted::Within));
        assert_eq!(b.charge_request(10, true), Ok(Granted::Grew(4)), "grew by the request");
        assert_eq!((b.used(), b.limit(), b.grown()), (20, 20, 4));
        assert!(!b.charge(1), "a charge that is not a request stays within the limit");
        assert_eq!(b.charge_request(13, true), Err(RequestRefused::Ceiling));
        assert_eq!((b.used(), b.limit()), (20, 20), "a refusal charges nothing");
        assert_eq!(b.charge_request(12, true), Ok(Granted::Grew(12)));
        assert_eq!((b.used(), b.limit(), b.grown()), (32, 32, 16));
        b.discharge(12);
        assert_eq!(b.charge_request(12, true), Ok(Granted::Within), "the grown limit stays");
    }

    /// A Domain that may not grow is refused at its limit, whatever its ceiling. A new declaration drops the ceiling and the growth.
    #[test]
    fn a_domain_that_does_not_grow_is_refused_at_its_limit() {
        let _g = pool(1 << 20);
        let b = PageBudget::new();
        b.set_limit(8);
        b.set_ceiling(64);
        assert_eq!(b.charge_request(9, false), Err(RequestRefused::Limit), "real time never grows");
        assert_eq!(b.used(), 0);
        assert_eq!(b.charge_request(9, true), Ok(Granted::Grew(1)));
        b.set_limit_marked(8, 0, 0);
        b.reset();
        assert_eq!((b.limit(), b.grown()), (8, 0), "a new declaration starts at its base");
        assert_eq!(b.charge_request(9, true), Err(RequestRefused::Limit), "and grows no more");
        b.set_ceiling(4);
        assert_eq!(b.charge_request(9, true), Err(RequestRefused::Limit), "a ceiling under the limit is none");
    }

    /// A zero-length charge leaves `used` and `peak` alone.
    #[test]
    fn charging_zero_pages_is_a_free_no_op() {
        let b = PageBudget::new();
        b.set_limit(4);
        assert!(b.charge(0));
        assert_eq!(b.used(), 0);
        assert_eq!(b.peak(), 0);
    }

    /// A limit of 0 means unlimited, the state of a task with no `mem_pages` row.
    #[test]
    fn a_zero_limit_means_unlimited() {
        let b = PageBudget::new();
        assert!(b.charge(1_000_000));
        assert_eq!(b.used(), 1_000_000);
    }

    #[test]
    fn charging_within_the_limit_succeeds_and_tracks_the_peak() {
        let b = PageBudget::new();
        b.set_limit(16);
        assert!(b.charge(10));
        assert_eq!(b.used(), 10);
        assert_eq!(b.peak(), 10);
        assert!(b.charge(6));
        assert_eq!(b.used(), 16);
        assert_eq!(b.peak(), 16);
    }

    /// One page at a time stops at the budget. The next page charges nothing.
    /// `mem-quota-canary` row (`tools/gate/ci_check.sh`, budget dropped to 16, `abitest` asks for 256 and is granted 16).
    #[test]
    fn a_runaway_charge_one_page_at_a_time_is_refused_exactly_at_the_ceiling() {
        let b = PageBudget::new();
        b.set_limit(16);
        for i in 0..16 {
            assert!(b.charge(1), "page {i} of 16 must be granted");
        }
        assert_eq!(b.used(), 16, "the budget must bind exactly, not early");
        assert!(!b.charge(1), "the 17th page must be refused");
        assert_eq!(b.used(), 16, "a refused charge must charge NOTHING");
        assert!(!b.charge(1));
        assert_eq!(b.used(), 16);
    }

    /// The whole request is charged at once. A caller that asked for 64 pages cannot use 40.
    #[test]
    fn a_whole_request_over_budget_is_refused_wholesale_not_partially_charged() {
        let b = PageBudget::new();
        b.set_limit(16);
        assert!(b.charge(10));
        assert!(!b.charge(10), "10 more would be 20, over a budget of 16");
        assert_eq!(b.used(), 10, "the refused 10-page request must not land any of its pages");
    }

    /// Discharge floors at 0. A wrap to `u32::MAX` would refuse memory the task still has.
    #[test]
    fn discharging_more_than_used_floors_at_zero_instead_of_wrapping() {
        let b = PageBudget::new();
        b.charge(3);
        b.discharge(10);
        assert_eq!(b.used(), 0);
        b.set_limit(4);
        assert!(b.charge(4));
    }

    /// `reset` (on `exec_user` and on exit) clears `used` and `peak`, so the next task in the slot inherits neither.
    #[test]
    fn reset_clears_both_used_and_the_peak() {
        let b = PageBudget::new();
        b.set_limit(0);
        b.charge(50);
        assert_eq!(b.peak(), 50);
        b.reset();
        assert_eq!(b.used(), 0);
        assert_eq!(b.peak(), 0, "a stale peak would misattribute the next task's cost");
    }

    /// `panic = "abort"` with `overflow-checks = true` makes a plain `+` a board reset, so `charge` saturates.
    /// Canary verified by hand (not left in the tree): replacing `self.used.saturating_add(pages)` in `budget.rs` with a plain `+` aborts with "attempt to add with overflow".
    /// `pmm::init` canary: `init_refuses_a_mem_start_past_kernel_end_instead_of_underflowing`.
    #[test]
    fn charging_near_u32_max_saturates_instead_of_overflowing() {
        let b = PageBudget::new();
        b.set_limit(0); // unlimited: saturation, not the ceiling, is under test
        assert!(b.charge(u32::MAX - 1));
        assert!(b.charge(10), "would overflow u32 with a plain `+`");
        assert_eq!(b.used(), u32::MAX);
        assert_eq!(b.peak(), u32::MAX);
    }

    /// The discharge side of the same rule: `saturating_sub`, not `-`.
    #[test]
    fn discharging_past_zero_saturates_instead_of_underflowing() {
        let b = PageBudget::new();
        b.set_limit(0);
        assert!(b.charge(1));
        b.discharge(u32::MAX); // would underflow u32 with a plain `-`
        assert_eq!(b.used(), 0);
    }

    /// **Canary** `budget-racy-charge-canary` (feature of the pulled file): the test and the store are separate steps, and the totals disagree.
    #[test]
    fn concurrent_charges_never_pass_the_limit_or_lose_an_update() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;
        const LIMIT: u32 = 1000;
        // Short rounds behind a barrier (2000 tries). One long round hid the racy canary on a loaded host.
        for _ in 0..60 {
            let b = Arc::new(PageBudget::new());
            b.set_limit(LIMIT);
            let granted = Arc::new(AtomicU32::new(0));
            let start = Arc::new(std::sync::Barrier::new(8));
            let mut ts = Vec::new();
            for _ in 0..8 {
                let (b, granted, start) = (b.clone(), granted.clone(), start.clone());
                ts.push(std::thread::spawn(move || {
                    start.wait();
                    for _ in 0..2_000 {
                        if b.charge(1) {
                            granted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }));
            }
            for t in ts {
                t.join().unwrap();
            }
            assert_eq!(granted.load(Ordering::Relaxed), LIMIT, "grants passed the limit or fell short");
            assert_eq!(b.used(), LIMIT, "an update was lost");
            assert!(b.peak() <= LIMIT, "the peak passed the limit");
        }

        let b = Arc::new(PageBudget::new());
        let mut ts = Vec::new();
        for _ in 0..4 {
            let b = b.clone();
            ts.push(std::thread::spawn(move || {
                for _ in 0..50_000 {
                    assert!(b.charge(3));
                    b.discharge(3);
                }
            }));
        }
        for t in ts {
            t.join().unwrap();
        }
        assert_eq!(b.used(), 0, "a charge or a discharge was lost");
    }
}

/// COW breaks are counted and not charged. A refusal would kill the task: the store fault has no way to hand it back.
#[cfg(test)]
mod cow_break_tests {
    use super::cow_table::{cow_break_frames, note_cow_break, shim_set_cow_breaks};

    /// One global counter, so these tests take a lock of their own.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static COW_BREAK_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        COW_BREAK_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn note_cow_break_increments_the_visible_count() {
        let _g = serial();
        shim_set_cow_breaks(0);
        note_cow_break();
        note_cow_break();
        note_cow_break();
        assert_eq!(cow_break_frames(), 3);
    }

    /// **The saturation canary.** `AtomicU32::fetch_add` wraps (atomics skip `overflow-checks`) and would read 0.
    #[test]
    fn a_saturated_count_never_wraps_to_zero() {
        let _g = serial();
        shim_set_cow_breaks(u32::MAX);
        note_cow_break();
        assert_eq!(cow_break_frames(), u32::MAX,
            "a wrapped counter reads as \"no COW breaks\" — the wrong direction for a diagnostic");
        shim_set_cow_breaks(0); // leave the shared counter clean for other tests
    }
}

/// Whether an address is mapped, by which object's page, and with what permission.
#[cfg(test)]
mod mapping_tests {
    use super::mapping::{Backing, MapError, MapSet, Mapping};
    const P: usize = 4096;
    const OBJ: usize = 0x1000;

    /// Pages `a..b` of the one object `OBJ`, its page `a` at `a`.
    fn anon(a: usize, b: usize, w: bool) -> Mapping {
        Mapping::anon(a * P, b * P, w, OBJ, a)
    }

    fn spans<const N: usize>(s: &MapSet<N>) -> Vec<(usize, usize, bool)> {
        s.as_slice().iter().map(|r| (r.start / P, r.end / P, r.write)).collect()
    }

    #[test]
    fn lookup_answers_inside_and_only_inside() {
        let mut s = MapSet::<4>::new();
        s.insert(anon(10, 20, true)).unwrap();
        s.insert(anon(30, 31, false)).unwrap();
        assert!(s.find(9 * P + P - 1).is_none());
        assert_eq!(s.find(10 * P).map(|r| r.write), Some(true));
        assert_eq!(s.find(20 * P - 1).map(|r| r.write), Some(true));
        assert!(s.find(20 * P).is_none(), "end is exclusive");
        assert_eq!(s.find(30 * P + 5).map(|r| r.write), Some(false));
        assert!(s.find(31 * P).is_none());
        assert_eq!(s.reserved_pages(), 11);
    }

    fn finds_every_record<const N: usize>() {
        let mut s = MapSet::<N>::new();
        for i in 0..N {
            s.insert(Mapping::anon(2 * i * P, (2 * i + 1) * P, true, OBJ + i, 2 * i)).unwrap();
        }
        for i in 0..N {
            assert_eq!(s.find(2 * i * P).and_then(|m| m.anon_obj()), Some(OBJ + i));
            assert_eq!(s.find(2 * i * P + P - 1).and_then(|m| m.anon_obj()), Some(OBJ + i));
            assert!(s.find((2 * i + 1) * P).is_none(), "the hole after record {i}");
        }
        assert!(s.find(2 * N * P).is_none());
        assert_eq!(s.ending_at((2 * N - 1) * P).and_then(|m| m.anon_obj()), Some(OBJ + N - 1));
        assert!(s.ending_at(2 * N * P).is_none());
    }

    #[test]
    fn the_scan_and_the_search_find_every_record_of_a_full_set() {
        use super::mapping::SCAN_MAX;
        finds_every_record::<SCAN_MAX>();
        finds_every_record::<{ 2 * SCAN_MAX }>();
        finds_every_record::<1>();
    }

    #[test]
    fn adjacent_compatible_ranges_fold() {
        let mut s = MapSet::<2>::new();
        s.insert(anon(10, 11, true)).unwrap();
        s.insert(anon(11, 12, true)).unwrap();
        s.insert(anon(9, 10, true)).unwrap();
        assert_eq!(spans(&s), vec![(9, 12, true)]);
        s.insert(anon(14, 15, true)).unwrap();
        s.insert(anon(12, 14, true)).unwrap();
        assert_eq!(spans(&s), vec![(9, 15, true)]);
        s.insert(anon(15, 16, false)).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s.insert(anon(20, 21, true)), Err(MapError::Full));
        assert_eq!(s.len(), 2, "a refusal changes nothing");
    }

    #[test]
    fn only_the_next_pages_of_one_object_fold() {
        let mut s = MapSet::<4>::new();
        s.insert(Mapping::anon(10 * P, 12 * P, true, OBJ, 0)).unwrap();
        s.insert(Mapping::anon(12 * P, 13 * P, true, OBJ + 1, 2)).unwrap();
        s.insert(Mapping::anon(13 * P, 14 * P, true, OBJ, 5)).unwrap();
        assert_eq!(s.len(), 3);
        assert_eq!(s.naming(OBJ), 2);
        let mut t = MapSet::<4>::new();
        t.insert(Mapping::anon(10 * P, 12 * P, true, OBJ, 0)).unwrap();
        t.insert(Mapping::anon(12 * P, 13 * P, true, OBJ, 2)).unwrap();
        assert_eq!(spans(&t), vec![(10, 13, true)], "pages 0..3 of one object: one record");
        // A file mapping never folds, not even with its own next pages.
        let mut f = MapSet::<4>::new();
        f.insert(Mapping::file(10 * P, 11 * P, true, false, 7, 0)).unwrap();
        f.insert(Mapping::file(11 * P, 12 * P, true, false, 7, 1)).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f.as_slice()[0].backing, Backing::File { obj: 7, shared: false });
    }

    #[test]
    fn overlap_and_bad_ranges_are_refused() {
        let mut s = MapSet::<4>::new();
        s.insert(anon(10, 20, true)).unwrap();
        assert_eq!(s.insert(anon(19, 21, true)), Err(MapError::Overlap));
        assert_eq!(s.insert(anon(5, 11, true)), Err(MapError::Overlap));
        assert_eq!(s.insert(anon(12, 13, false)), Err(MapError::Overlap));
        assert_eq!(s.insert(Mapping::anon(P, P, true, OBJ, 0)), Err(MapError::Invalid));
        assert_eq!(s.insert(Mapping::anon(P + 1, 2 * P, true, OBJ, 0)), Err(MapError::Invalid));
        assert_eq!(spans(&s), vec![(10, 20, true)]);
    }

    #[test]
    fn remove_range_trims_cuts_and_counts() {
        let mut s = MapSet::<4>::new();
        s.insert(anon(10, 20, true)).unwrap();
        s.insert(anon(30, 40, false)).unwrap();
        assert_eq!(s.remove_range(12 * P, 14 * P), Ok(2));
        assert_eq!(spans(&s), vec![(10, 12, true), (14, 20, true), (30, 40, false)]);
        assert_eq!(s.naming(OBJ), 3, "the pieces name the one object");
        assert_eq!(s.remove_range(18 * P, 35 * P), Ok(2 + 5));
        assert_eq!(spans(&s), vec![(10, 12, true), (14, 18, true), (35, 40, false)]);
        assert_eq!(s.remove_range(0, 100 * P), Ok(2 + 4 + 5));
        assert!(s.is_empty());
        assert_eq!(s.naming(OBJ), 0);
        assert_eq!(s.remove_range(0, P), Ok(0));
    }

    #[test]
    fn a_cut_needs_a_slot() {
        let mut s = MapSet::<2>::new();
        s.insert(anon(10, 20, true)).unwrap();
        s.insert(anon(30, 40, true)).unwrap();
        assert_eq!(s.remove_range(12 * P, 14 * P), Err(MapError::Full));
        assert_eq!(spans(&s), vec![(10, 20, true), (30, 40, true)], "nothing changed");
        assert_eq!(s.remove_range(10 * P, 12 * P), Ok(2));
        assert_eq!(s.remove_range(38 * P, 50 * P), Ok(2));
    }

    #[test]
    fn protect_splits_then_folds_back() {
        let mut s = MapSet::<4>::new();
        s.insert(anon(10, 20, true)).unwrap();
        s.protect_range(12 * P, 14 * P, false).unwrap();
        assert_eq!(spans(&s), vec![(10, 12, true), (12, 14, false), (14, 20, true)]);
        assert_eq!(s.find(13 * P).map(|r| r.write), Some(false));
        s.protect_range(0, 100 * P, true).unwrap();
        assert_eq!(spans(&s), vec![(10, 20, true)], "same permission again: one record");
        s.protect_range(5 * P, 11 * P, false).unwrap();
        assert_eq!(spans(&s), vec![(10, 11, false), (11, 20, true)]);
        assert_eq!(s.reserved_pages(), 10);
    }

    #[test]
    fn protect_refuses_when_its_cuts_do_not_fit() {
        let mut s = MapSet::<2>::new();
        s.insert(anon(10, 20, true)).unwrap();
        assert_eq!(s.protect_range(12 * P, 14 * P, false), Err(MapError::Full));
        assert_eq!(spans(&s), vec![(10, 20, true)]);
        s.protect_range(10 * P, 14 * P, false).unwrap();
        assert_eq!(spans(&s), vec![(10, 14, false), (14, 20, true)]);
    }

    #[test]
    fn page_index_follows_the_cut() {
        let mut s = MapSet::<4>::new();
        s.insert(Mapping::anon(10 * P, 20 * P, true, OBJ, 0)).unwrap();
        s.remove_range(10 * P, 13 * P).unwrap();
        let r = *s.find(15 * P).unwrap();
        assert_eq!(r.off, 3);
        assert_eq!(r.page_index(15 * P), 5, "object offset survives the trim");
    }
}

#[expect(dead_code, reason = "the suite exercises compressed paging with a host heap")]
#[path = "../../../../crates/core/mm/src/zpool.rs"]
mod zpool;
#[expect(dead_code, reason = "the suite exercises selected aging policies without a reclaim thread")]
#[path = "../../../../crates/core/mm/src/aging.rs"]
mod aging;
#[cfg(test)]
#[path = "aging.rs"]
mod aging_rows;
#[cfg(test)]
#[path = "zpool.rs"]
mod zpool_rows;
#[allow(dead_code, reason = "cfg(test) exercises swap with simulated backing storage")]
#[path = "../../../../crates/core/mm/src/swap.rs"]
mod swap;
#[expect(dead_code, reason = "the swap fixture reuses partition parsing without boot discovery")]
#[path = "../../../../crates/drivers/block/src/partition.rs"]
mod partition;
#[allow(dead_code, reason = "cfg(test) exercises the extents area with a simulated medium")]
#[path = "../../../../crates/core/mm/src/swap_extents.rs"]
mod swap_extents;
#[path = "../../../../crates/core/mm/src/swap_hold.rs"]
mod swap_hold;
#[cfg(test)]
mod swap_hold_tests;
#[cfg(test)]
#[path = "swap.rs"]
mod swap_rows;
#[cfg(test)]
mod sync_cell;
#[cfg(test)]
mod compress_reclaim;
#[cfg(test)]
mod pressure;
#[cfg(test)]
mod budget_stress;
#[cfg(test)]
mod swap_f1;
#[cfg(test)]
mod swap_file;
#[cfg(test)]
mod page_cache;
#[cfg(test)]
mod mmap_file;
#[cfg(test)]
mod pgsz;
#[cfg(test)]
mod marker_pte;
#[cfg(test)]
mod reclaim_pin_sources;
#[cfg(test)]
mod reclaim_ram;

#[cfg(test)]
mod ram_sweep;

#[cfg(test)]
#[allow(dead_code, reason = "the loader map converter shares the boot seed module")]
#[path = "../../../../arch/x86_64/src/ext/bootseed.rs"]
mod bootseed;
#[cfg(test)]
mod ext {
    pub(crate) use super::bootseed;
}
