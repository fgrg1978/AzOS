// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_sched` is RV64-only, so the class, EEVDF, RT and slot-bitmap sources are pulled in here.

#[path = "../../../../crates/core/sched/src/class.rs"]
pub mod class;

#[path = "../../../../crates/core/sched/src/eevdf_core.rs"]
pub mod eevdf_core;

#[path = "../../../../crates/core/sched/src/eevdf_tree.rs"]
pub mod eevdf_tree;

#[path = "../../../../crates/core/sched/src/eevdf_groups.rs"]
pub mod eevdf_groups;
#[cfg(test)]
mod eevdf_groups_tests;
#[path = "../../../../crates/core/sched/src/domain_cbs.rs"]
pub mod domain_cbs;
#[cfg(test)]
mod domain_cap_tests;

#[cfg(test)]
mod eevdf_tree_tests;

// The lifecycle hooks the kernel installs once: every point reaches its function after the install, none before.
#[cfg(test)]
#[path = "../../../../crates/core/sched/src/task_hooks.rs"]
mod task_hooks;
#[cfg(test)]
mod task_hooks_tests;

// The Linux personality's points the scheduler calls: closed until the kernel installs them.
#[cfg(test)]
#[path = "../../../../crates/core/sched/src/linux_hooks.rs"]
mod linux_hooks;
#[cfg(test)]
mod linux_hooks_tests;

// Where the Linux vDSO object may map: the check `set_image` and the kernel's build-time assert share.
#[cfg(test)]
#[path = "../../../../crates/core/sched/src/vdso_window.rs"]
mod vdso_window;
#[cfg(test)]
mod vdso_window_tests;

#[cfg(test)]
mod eevdf_tests;

#[path = "../../../../crates/core/sched/src/psi.rs"]
pub mod psi;

#[cfg(test)]
mod psi_tests;
#[cfg(test)]
mod pressure_rows;

#[path = "../../../../crates/core/sched/src/runnable_count.rs"]
pub mod runnable_count;

#[cfg(test)]
mod runnable_tests;

#[cfg(test)]
mod topo;

#[cfg(test)]
mod balance;

#[cfg(test)]
mod resv_balance;

#[cfg(test)]
mod one_graph;

#[cfg(test)]
mod async_lend;

#[cfg(test)]
mod irq_time_tests;

#[cfg(test)]
mod misfit;

#[cfg(test)]
mod core_sched;

#[cfg(test)]
mod nohz;
#[cfg(test)]
mod cpu_power;
#[cfg(test)]
mod offline_steps_tests;
#[cfg(test)]
mod rt_exactness;
#[cfg(test)]
mod rt_declared;
#[cfg(test)]
mod rt_lend;
#[cfg(test)]
mod steady_tests;
#[cfg(test)]
mod roam_tests;
#[cfg(test)]
mod hung_chain_tests;
#[cfg(test)]
mod domain_share_rt;
#[cfg(test)]
mod domain_share_swap;

pub use azos_sched_core::rt_core;
#[path = "../../../../crates/core/sched/src/rt_receipt.rs"]
pub mod rt_receipt;

pub use azos_sched_core::sc;

#[path = "../../../../crates/core/sched/src/slot_bitmap.rs"]
pub mod slot_bitmap;

#[path = "../../../../crates/core/sched/src/row_gate.rs"]
pub mod row_gate;
#[path = "../../../../crates/core/sched/src/tid_scan.rs"]
pub mod tid_scan;
#[cfg(test)]
mod tid_scan_tests;
#[path = "../../../../crates/core/sched/src/freeze_rule.rs"]
pub mod freeze_rule;
#[cfg(test)]
mod freeze_rule_tests;
#[cfg(test)]
mod row_gate_tests;
#[cfg(test)]
mod ignored_results;

/// Fleet `MAX_TASKS` is 4096. Slots sit on both sides of a word boundary. The two-sample filter is `prev & cur`.
#[cfg(test)]
mod slot_bitmap_tests {
    use super::slot_bitmap::{claim_pass, words_for, ClaimCounts, SlotBitmap};
    use std::collections::BTreeSet;

    const FLEET_SLOTS: usize = 4096;
    const W: usize = words_for(FLEET_SLOTS);

    #[test]
    fn audit_full_bitmap_at_limit() {
        super::slot_bitmap::check_full_bitmap();
    }

    #[test]
    fn the_bitmap_has_one_word_per_64_slots() {
        assert_eq!(words_for(32), 1, "embedded, MAX_TASKS 32");
        assert_eq!(words_for(64), 1, "edge, MAX_TASKS 64: the one word the u64 mask was");
        assert_eq!(words_for(65), 2);
        assert_eq!(W, 64, "fleet, MAX_TASKS 4096");
        assert_eq!(SlotBitmap::<W>::capacity(), FLEET_SLOTS);
        assert_eq!(words_for(16384), 256, "the config/limits/Kconfig.limits ceiling");
    }

    #[test]
    fn slots_past_63_are_distinct_members_and_duplicates_are_seen() {
        const IN: [usize; 8] = [0, 1, 63, 64, 65, 127, 128, 4095];
        const OUT: [usize; 7] = [2, 62, 66, 126, 129, 1000, 4094];
        let mut set = SlotBitmap::<W>::new();
        for i in IN {
            assert!(!set.insert(i), "slot {i} read as already present in a set holding only lower slots");
        }
        for i in IN {
            assert!(set.contains(i), "slot {i} was inserted and is not present");
            assert!(set.insert(i), "a second entry for slot {i} must count as a duplicate");
        }
        for i in OUT {
            assert!(!set.contains(i), "slot {i} was never inserted and reads as present");
        }
        // Past the capacity: not stored. A panic here resets the board (the audit runs in the timer ISR).
        for i in [FLEET_SLOTS, FLEET_SLOTS + 1, usize::MAX] {
            assert!(!set.insert(i), "slot {i} is past the bitmap");
            assert!(!set.contains(i), "slot {i} is past the bitmap");
        }
    }

    /// `valid` holds a task, `claimed` claims a queue entry, `listed` has one.
    fn tick(
        prev: &mut [u64; W],
        slots: usize,
        valid: &dyn Fn(usize) -> bool,
        claimed: &BTreeSet<usize>,
        listed: &[usize],
    ) -> (ClaimCounts, Vec<usize>, Vec<usize>) {
        let mut present = SlotBitmap::<W>::new();
        for &i in listed {
            present.insert(i);
        }
        let mut asked = Vec::new();
        let mut reported = Vec::new();
        let counts = claim_pass(
            &present,
            slots,
            |i| {
                asked.push(i);
                if valid(i) { Some(claimed.contains(&i)) } else { None }
            },
            |w, mask| core::mem::replace(&mut prev[w], mask),
            |p, c| p & c,
            |i| reported.push(i),
        );
        (counts, reported, asked)
    }

    fn set(v: &[usize]) -> BTreeSet<usize> {
        v.iter().copied().collect()
    }

    /// 127 and 128 are adjacent slots in different words. 64 and 65 share a word, and 65's streak restarts at tick 3.
    #[test]
    fn a_4096_slot_audit_counts_and_reports_slots_past_63() {
        let mut prev = [0u64; W];
        let valid = |i: usize| i != 70;

        let (c, reported, asked) = tick(
            &mut prev, FLEET_SLOTS, &valid,
            &set(&[63, 64, 65, 70, 127, 1000, 4094, 4095]), &[63, 128, 4095],
        );
        assert_eq!(asked, (0..FLEET_SLOTS).collect::<Vec<_>>(), "every slot is asked about once, in order");
        assert_eq!(
            c,
            ClaimCounts { claim_no_entry: 5, entry_no_claim: 1, persistent: 0 },
            "tick 1: slots 64, 65, 127, 1000 and 4094 claim without an entry, 128 has an entry without a claim",
        );
        assert!(reported.is_empty(), "tick 1 has no previous sample, got {reported:?}");

        let (c, reported, _) = tick(
            &mut prev, FLEET_SLOTS, &valid,
            &set(&[7, 64, 70, 128, 1000, 4094]), &[7],
        );
        assert_eq!(c, ClaimCounts { claim_no_entry: 4, entry_no_claim: 0, persistent: 3 }, "tick 2");
        assert_eq!(
            reported,
            vec![64, 1000, 4094],
            "tick 2 must report exactly the slots claiming without an entry in both ticks, once each, in order",
        );

        let (c, reported, _) = tick(&mut prev, FLEET_SLOTS, &valid, &set(&[65]), &[]);
        assert_eq!(c, ClaimCounts { claim_no_entry: 1, entry_no_claim: 0, persistent: 0 }, "tick 3");
        assert!(reported.is_empty(), "65 was clean in tick 2, so its streak restarted; got {reported:?}");
        let mut expect = [0u64; W];
        expect[1] = 1 << 1;
        assert_eq!(prev, expect, "the stored sample is tick 3's alone: slot 65, word 1 bit 1");
    }

    #[test]
    fn the_pass_stops_at_the_last_slot_of_a_partial_word() {
        const SLOTS: usize = 100;
        let mut prev = [0u64; W];
        let every = |_: usize| true;
        let claimed = set(&[99, 100, 101, 4095]);
        tick(&mut prev, SLOTS, &every, &claimed, &[]);
        let (c, reported, asked) = tick(&mut prev, SLOTS, &every, &claimed, &[]);
        assert_eq!(asked, (0..SLOTS).collect::<Vec<_>>());
        assert_eq!(c, ClaimCounts { claim_no_entry: 1, entry_no_claim: 0, persistent: 1 });
        assert_eq!(reported, vec![99]);
        assert!(prev[2..].iter().all(|&w| w == 0), "no word past the pool is stored: {prev:?}");
    }
}

#[cfg(test)]
mod class_tests {
    use super::class::SchedClass;

    #[test]
    fn from_raw_round_trip() {
        for &c in &SchedClass::ALL {
            assert_eq!(SchedClass::from_raw(c as u8), Some(c));
        }
        assert_eq!(SchedClass::from_raw(99), None);
    }
}

/// The pool's free-slot set: the lowest free slot out, a freed slot back in.
#[cfg(test)]
mod free_pool_tests {
    use super::slot_bitmap::{words_for, FreePool};

    const FLEET: usize = 4096;
    const W: usize = words_for(FLEET);

    #[test]
    fn new_pool_starts_all_free() {
        for slots in [1, 32, 63, 64, 65, 100, FLEET] {
            let p = FreePool::<W>::new(slots);
            assert_eq!(p.count(), slots, "{slots} slots");
            assert_eq!(p.lowest(), Some(0));
            assert!(p.is_free(slots - 1));
            assert!(!p.is_free(slots), "slot {slots} does not exist");
        }
    }

    #[test]
    fn allocation_takes_the_lowest() {
        let mut p = FreePool::<W>::new(FLEET);
        for want in 0..200 {
            assert_eq!(p.lowest(), Some(want));
            assert!(p.claim(want));
        }
    }

    #[test]
    fn a_freed_slot_is_reused() {
        let mut p = FreePool::<W>::new(FLEET);
        for i in 0..130 {
            p.claim(i);
        }
        assert!(!p.give(70), "70 was held");
        assert_eq!(p.lowest(), Some(70), "the freed slot is not the next one out");
        p.claim(70);
        assert_eq!(p.lowest(), Some(130));
    }

    #[test]
    fn an_exhausted_pool_refuses() {
        let mut p = FreePool::<W>::new(100);
        for i in 0..100 {
            assert!(p.claim(i));
        }
        assert_eq!((p.lowest(), p.count()), (None, 0));
        assert!(!p.claim(100), "a slot past the end was never free");
        assert!(!p.claim(FLEET), "past the bitmap");
        p.give(99);
        assert_eq!(p.lowest(), Some(99));
    }

    #[test]
    fn double_give_is_seen() {
        let mut p = FreePool::<W>::new(64);
        p.claim(5);
        assert!(!p.give(5));
        assert!(p.give(5), "a second give of one slot goes unseen");
        assert_eq!(p.count(), 64);
    }

    #[test]
    fn the_count_follows_the_walk() {
        let mut p = FreePool::<W>::new(FLEET);
        let mut held = Vec::new();
        for round in 0..3 * FLEET {
            if round % 3 != 2 {
                if let Some(i) = p.lowest() {
                    p.claim(i);
                    held.push(i);
                }
            } else if let Some(i) = held.pop() {
                p.give(i);
            }
            assert_eq!(p.count(), FLEET - held.len(), "round {round}");
        }
    }
}

/// A slot stops being valid in one helper, and a free slot is published only after the claim reset it. Reads the sources of the crate, comments stripped.
#[cfg(test)]
mod pool_discipline {
    use super::tid_lookup::{body, strip};
    use std::path::Path;

    fn walk(dir: &Path, out: &mut String) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push_str(&strip(&std::fs::read_to_string(&p).unwrap()));
                out.push('\n');
            }
        }
    }

    fn crate_code() -> String {
        let mut all = String::new();
        walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../crates/core/sched/src"), &mut all);
        all
    }

    fn mod_code() -> String {
        strip(include_str!("../../../../crates/core/sched/src/scheduler/mod.rs"))
    }

    fn pool_code() -> String {
        strip(include_str!("../../../../crates/core/sched/src/scheduler/slot_pool.rs"))
    }

    #[test]
    fn one_helper_frees_a_slot() {
        let c = crate_code();
        let frees: Vec<&str> = c
            .split(';')
            .filter(|st| st.contains("TASK_VALID[") && st.contains(".store(false"))
            .collect();
        assert_eq!(frees.len(), 1, "`TASK_VALID[..].store(false` outside `slot_free`: {frees:?}");
        let p = pool_code();
        assert!(body(&p, "unsafe fn slot_free(").contains("TASK_VALID[idx].store(false"));
    }

    #[test]
    fn a_freed_slot_goes_back() {
        let p = pool_code();
        let b = body(&p, "unsafe fn slot_free(");
        let off = b.find("TASK_VALID[idx].store(false").unwrap();
        let give = b.find(".give(idx)").expect("`slot_free` does not return the slot to the free set");
        assert!(off < give, "the slot is free to claim while `TASK_VALID` still reads true");
    }

    /// A class change and the base and bucket it goes with are one hold of the slot lock.
    #[test]
    fn a_class_change_is_one_slot_lock_hold() {
        let rt = strip(include_str!("../../../../crates/core/sched/src/rt.rs"));
        let b = body(&rt, "pub fn set_base_priority(");
        let steps = ["c.lock()", "on_base_priority(idx, prio)", "base_priority.store(prio", "donation::settle(&c)", "c.unlock()"];
        let at = steps.map(|s| b.find(s).unwrap_or_else(|| panic!("`{s}` left `set_base_priority`")));
        assert!(at.is_sorted(), "the class is written outside the hold: {steps:?} at {at:?}");
        assert_eq!(b.matches("on_base_priority(").count(), 1, "a second class write");
    }

    #[test]
    fn a_claim_precedes_the_publish() {
        let p = pool_code();
        let b = body(&p, "unsafe fn alloc_slot(");
        let claim = b.find(".claim(i)").expect("`alloc_slot` does not take the slot out of the free set");
        let reset = b.find("clear_tid()").unwrap();
        let fence = b.find("fence(Ordering::Release)").unwrap();
        let publish = b.find("TASK_VALID[i].store(true").unwrap();
        assert!(claim < reset && reset < fence && fence < publish, "claim, reset, Release fence, publish");
        assert!(!b.contains("0..MAX_TASKS"), "`alloc_slot` walks the pool again");
    }

    #[test]
    fn free_set_needs_the_guard() {
        let c = crate_code();
        assert_eq!(c.matches("slot_bitmap::FreePool").count(), 3, "the free set is named outside `PoolGuard::slots`");
        let p = pool_code();
        assert!(body(&p, "fn slots(&mut self)").contains("static FREE"), "the free set is no longer local to the guard");
    }

    #[test]
    fn wake_bit_brackets_the_list() {
        let m = mod_code();
        let defer = body(&m, "unsafe fn defer_remote_wake(");
        let set = defer.find("ON_WAKE_LIST[idx].store(true").expect("a push leaves the bit clear");
        assert!(set < defer.find("wake_list::push(").unwrap(), "the bit is set after the push");
        let c = crate_code();
        assert_eq!(c.matches("off_wake_list(i);").count(), 2, "each drain clears the bit of the slot it takes");
        let p = pool_code();
        let free = body(&p, "unsafe fn slot_free(");
        assert!(free.contains("ON_WAKE_LIST[idx]") && free.contains("SLOT_FREE_ON_WAKE_LIST"));
    }

    #[test]
    fn idle_reads_the_count() {
        let e = strip(include_str!("../../../../crates/core/sched/src/energy.rs"));
        assert!(!e.contains("0..MAX_TASKS"), "the idle path walks the pool");
        assert!(e.contains("bound_band_tasks(cpu)"));
        assert!(!e.contains("cpu < 32"), "parking holds 32 CPUs");
    }
}

/// `TID_SLOT` is a hint. Believing it without `TASK_VALID` and `tid` wakes whoever now occupies a recycled slot.
/// Comments are stripped before the count, so a comment that quotes a pattern is not code.
#[cfg(test)]
mod tid_lookup {
    const SRC: &str = concat!(
        include_str!("../../../../crates/core/sched/src/scheduler/mod.rs"),
        include_str!("../../../../crates/core/sched/src/scheduler/table.rs"),
        include_str!("../../../../crates/core/sched/src/scheduler/wake.rs"),
        include_str!("../../../../crates/core/sched/src/scheduler/ipc_fast.rs"),
        include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"),
        include_str!("../../../../crates/core/sched/src/scheduler/budget.rs"),
        include_str!("../../../../crates/core/sched/src/scheduler/donation.rs"),
    );

    pub(super) fn strip(src: &str) -> String {
        src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n")
    }

    pub(super) fn code() -> String {
        strip(SRC)
    }

    pub(super) fn body<'a>(code: &'a str, sig: &str) -> &'a str {
        let at = code.find(sig).unwrap_or_else(|| panic!("`{sig}` moved or was renamed"));
        let open = at + code[at..].find('{').unwrap();
        let mut depth = 0usize;
        for (i, c) in code[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => { depth -= 1; if depth == 0 { return &code[open..open + i + 1]; } }
                _ => {}
            }
        }
        panic!("unbalanced braces after `{sig}`");
    }

    #[test]
    fn handoffs_consume_publication() {
        let sched = code();
        for (name, field, entry) in [
            ("fn take_current_task_fork_ctx(", "fork_ctx_ready", "task.fork_entry"),
            ("fn take_current_task_exec_slots(", "exec_ctx_ready", "task.exec_entry"),
        ] {
            let take = body(&sched, name);
            let consume = format!("if !task.{field}.swap(false, Ordering::Acquire) {{");
            let (before, after) = take.split_once(consume.as_str()).expect("take published context once");
            assert!(after.trim_start().starts_with("return None;"));
            assert!(after.contains(entry));
            assert!(!before.contains(entry));
        }
    }

    #[test]
    fn lookup_uses_the_confirmed_scan() {
        let c = code();
        let b = body(&c, "pub fn idx_for_tid(");
        assert!(b.contains("TID_SLOT["), "the hint is no longer read");
        assert!(b.contains("tid_scan::find("), "the lookup no longer goes through the confirmed scan");
        assert!(!b.contains("TASKS[i].tid"), "a slot's TID is read here outside the scan's two passes");
    }

    #[test]
    fn the_tid_publication_names_the_fence_that_pairs_with_it() {
        let src = include_str!("../../../../crates/core/sched/src/task.rs");
        let doc_of = |sig: &str| -> String {
            let at = src.find(sig).unwrap_or_else(|| panic!("`{sig}` moved or was renamed"));
            let head = &src[..at];
            head.lines().rev().skip(1).take_while(|l| l.trim_start().starts_with("///") || l.trim_start().starts_with("#[")).collect::<Vec<_>>().join("\n")
        };
        for sig in ["pub fn tid(&self)", "pub fn publish_tid("] {
            assert!(doc_of(sig).contains("tid_scan::confirmed"), "{sig} does not name the Acquire fence that gives its ordering");
        }
    }

    /// The stops asked of the leader and of the thread are read and written again under both slots' donation locks, over the
    /// filter the image keeps. A TID is written where a task is created and where its slot is freed, nowhere else.
    #[test]
    fn exec_carries_under_both_locks() {
        let e = strip(include_str!("../../../../crates/core/sched/src/scheduler/exec.rs"));
        let b = body(&e, "fn carry(");
        let steps = ["TASKS.carry_filter(from, idx)", "first.lock()", "second.lock()", "asked_carry(", "forced_clear(", "record_stop_locked(idx, lead, stop)", "second.unlock()"];
        let at = steps.map(|s| b.find(s).unwrap_or_else(|| panic!("`{s}` left the exec")));
        assert!(at.is_sorted(), "the order changed: {steps:?} at {at:?}");
        assert!(!e.contains("clear_tid(") && !e.contains("publish_tid("), "an exec moves a TID");
        assert!(body(&e, "fn stop_thread(").contains("StopReason::SHUTDOWN }, false)"), "the exec's own stop would follow the process into the new image");
    }

    #[test]
    fn group_refusal_keeps_count() {
        let flat = |s: &str| -> String { s.split_whitespace().collect() };
        let p = strip(include_str!("../../../../crates/core/sched/src/process.rs"));
        let t = flat(body(&p, "pub fn thread_create_impl("));
        let admit = t.find("||!crate::group::admit(leader,leader_idx){returnAGAIN;}").expect("the thread is admitted to its group first");
        let made = t.find("HeldChild::create(").expect("the thread takes a slot");
        let joined = t.find("crate::group::join(child_idx,leader)").expect("the thread joins");
        assert!(admit < made && made < joined, "a slot is taken before the group has room");
        let after = &t[made..joined];
        assert_eq!(after.matches("returnAGAIN;").count(), after.matches("crate::group::unadmit(leader,leader_idx);returnAGAIN;").count(),
                   "a refusal after the admission keeps the group's count");
        let g = strip(include_str!("../../../../crates/core/sched/src/group.rs"));
        assert!(flat(body(&g, "pub(crate) fn admit(")).contains("letroom=e.live<GROUP_THREADS_MAX&&!e.exiting&&e.exec_idle();e.live+=roomasu32;room"),
                "a refused thread is counted in its group");
    }

    #[test]
    fn group_end_clears_under_lock() {
        let g = strip(include_str!("../../../../crates/core/sched/src/group.rs"));
        let b = body(&g, "fn member_gone(");
        assert!(b.contains("dissolve_entry(gi, e, leader_idx)"), "the leader's mark is cleared after the lock, over the group it forms next");
        assert!(body(&g, "fn dissolve_entry(").contains("LEAD[leader_idx].store(0"), "a dissolved group leaves its leader's mark");
    }

    /// A hart enters a root as of the generation that gave it its ASID. One read later may be the next generation, in which the
    /// ASID is another space's: the hart then keeps the first one's translations for it. Mutant `asid-entered-as-of-later`.
    #[test]
    fn root_entered_in_its_generation() {
        let a = strip(include_str!("../../../../crates/core/sched/src/asid.rs"));
        for (f, enter) in [("unsafe fn prepare_switch_slow(", "tlb_gen::enter(h, g)"), ("pub fn install_exec_root(", "tlb_gen::enter_installed(h, g)")] {
            let b = body(&a, f);
            assert!(b.contains(", g) = switch_word(word);") && b.contains(enter), "{f}");
            assert!(!b.contains("generation()") && !b.contains("GEN.load("), "{f} reads the generation apart from the word");
        }
        let b = body(&a, "fn alloc(");
        let ends: Vec<_> = b.match_indices("unlock(irq);").map(|(i, _)| i).collect();
        assert_eq!(ends.len(), 2);
        assert!(ends.iter().all(|&i| b[..i].trim_end().ends_with("let g = GEN.load(Ordering::Relaxed);")), "the generation is read outside the lock");
    }

    /// CPU hotplug: what a moved sleeper sleeps on is read under the lock of the heap it goes to. Mutant `timer-moved-for-old-instant`.
    #[test]
    fn moved_sleeper_keeps_its_instant() {
        let t = strip(include_str!("../../../../crates/core/sched/src/timer_sleepers.rs"));
        let b = body(&t, "fn migrate_off(");
        let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("`{s}` left migrate_off"));
        assert!(at("Guard::take(to, prev)") < at("live_on(to, slot)") && at("live_on(to, slot)") < at("arm_ranked(slot, fire, rank)"));
    }

    /// A thread admitted before the process began to end or exec, and listed after, is stopped by its creator: nobody looks for
    /// it again. Mutant `late-thread-runs`. What lowers the count of threads wakes the exec that waits for it.
    #[test]
    fn late_thread_is_stopped() {
        let g = strip(include_str!("../../../../crates/core/sched/src/group.rs"));
        assert!(body(&g, "fn join(").contains("!e.exiting && e.exec_idle()"), "a thread joins a process that is ending");
        assert_eq!(g.matches("e.live = e.live.saturating_sub(1)").count(), 2);
        for f in ["fn unadmit(", "fn member_gone("] {
            let b = body(&g, f);
            let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("`{s}` left {f}"));
            assert!(at("exec_waiter(") < at("dissolve_entry(") && at("e.live = ") < at("look_again("), "{f}");
        }
        let p = strip(include_str!("../../../../crates/core/sched/src/process.rs"));
        assert!(p.contains("let unlisted = !crate::group::join(child_idx, leader);") && p.contains("if !before_release(child) || unlisted {"));
        let e = strip(include_str!("../../../../crates/core/sched/src/scheduler/exec.rs"));
        for f in ["pub fn exec_enter<", "fn hand_over("] {
            let b = body(&e, f);
            let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("`{s}` left {f}"));
            assert!(at("group::begin_exec(") < at("stop_others("), "{f}: the list is read before late threads are refused");
        }
    }

    #[test]
    fn every_tid_lookup_goes_through_the_one_verified_helper() {
        let c = code();
        for sig in [
            "pub fn wake_task_by_tid(",
            "pub fn wq_wake_by_tid(",
        ] {
            let b = body(&c, sig);
            assert!(b.contains("idx_for_tid(tid)"), "{sig} no longer uses idx_for_tid");
            assert!(!b.contains("0..MAX_TASKS"), "{sig} has its own scan again");
        }
    }

    #[test]
    fn the_tid_hint_is_published_in_exactly_two_places() {
        let c = code();
        // Per statement, not per line: two writes on one line are two writes. The issue site, and `idx_for_tid`'s repair.
        let writes = c
            .match_indices("TID_SLOT[")
            .filter(|(at, _)| c[*at..].split(';').next().unwrap_or("").contains(".store("))
            .count();
        assert_eq!(writes, 2, "TID_SLOT is written where the TID is issued and where a scan repairs it, nowhere else");
        let repair = body(&c, "pub fn idx_for_tid(");
        assert!(repair.contains("TID_SLOT[tid as usize & (TID_SLOT_LEN - 1)].store(found.idx as u16"),
                "the repair writes the scanned slot for the looked-up TID");
    }
}

#[cfg(test)]
mod doorbell_wiring;
#[path = "../../../../crates/core/sched/src/wake_place.rs"]
pub mod wake_place;
#[cfg(test)]
mod wake_place_tests;

/// Under `SCHED_DEFAULT_RT` the label and the priority level disagree; the scheduler cannot run on the host, so the one
/// rule both the pick and the wake use for the running task is pinned in the source.
#[cfg(test)]
mod running_class {
    use super::tid_lookup::{body, strip as code};

    #[test]
    fn pick_and_wake_share_class() {
        let classes = code(include_str!("../../../../crates/core/sched/src/classes.rs"));
        let wake = code(include_str!("../../../../crates/core/sched/src/scheduler/wake.rs"));
        assert!(body(&classes, "unsafe fn prev_class(").contains("level_class("), "the pick no longer uses level_class");
        assert!(body(&wake, "unsafe fn preempt_facts(").contains("_ if running || rt::lent_level(idx) == p => classes::level_class(p)"),
                "the wake reads the running task's class from somewhere else than the pick");
        let check = body(&wake, "unsafe fn wake_preempt_check(");
        assert!(check.contains("preempt_facts(cpu, cur_idx, true)") && check.contains("preempt_facts(cpu, idx, false)"));
    }

    /// The ktest `sched_class_order_live` sees the pick; this is the half a host can judge. Mutant `pick-fair-before-rt`.
    #[test]
    fn live_pick_in_class_order() {
        let classes = code(include_str!("../../../../crates/core/sched/src/classes.rs"));
        let order = classes.split_once("type Classes = ").expect("the class list").1;
        let order = order[..order.find(';').unwrap()].split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty());
        assert!(order.eq(["StopClass", "DlClass", "RtClass", "FairClass", "IdleClass"]));
        for step in ["Stop", "Dl", "Rt", "Fair", "Idle"] {
            let of = body(&classes, &format!("impl ClassStep<PickCtx> for {step}Class"));
            assert!(of.contains(&format!("const CLASS: Class = Class::{step};")), "{step}Class says it is another class");
        }
        let pick = body(&classes, "unsafe fn pick(");
        assert!(pick.trim_end().trim_end_matches('}').trim_end().ends_with("walk::<PickCtx, Classes>(&mut ctx)"));
        assert!(pick.contains("if azos_limits::CANARY_RUNTIME && INVERTED_PICK"), "a product build could pick backwards");
    }
}

/// `from_name` takes the five topology class names plus `session`. An unknown name is `None`, not a nearest match.
#[cfg(test)]
mod class_name_tests {
    use super::class::SchedClass;
    use azos_abi::syscall_nr::{QOS_DEFAULT, QOS_LATENCY};

    #[test]
    fn every_class_round_trips_through_its_name() {
        for c in SchedClass::ALL {
            if c == SchedClass::Interactive {
                // Reported as `interactive`, declared as `session`.
                continue;
            }
            assert_eq!(SchedClass::from_name(c.name().as_bytes()), Some(c));
        }
        assert_eq!(SchedClass::from_name(b"hard_rt"), Some(SchedClass::HardRT));
        assert_eq!(SchedClass::from_name(b"best_effort"), Some(SchedClass::BestEffort));
    }

    /// `principal = "user"` is the interactive class, at the latency QoS tier.
    #[test]
    fn the_session_class_reports_and_runs_as_interactive() {
        let c = SchedClass::from_name(b"session").expect("the shell's class exists");
        assert_eq!(c, SchedClass::Interactive);
        assert_ne!(c, SchedClass::BestEffort);
        assert_eq!(c.name(), "interactive");
        assert_eq!(SchedClass::from_raw(c as u8), Some(SchedClass::Interactive));
        assert_eq!(SchedClass::from_raw(c as u8).map(SchedClass::name), Some("interactive"));
        assert_eq!(c.qos_hint(), QOS_LATENCY);
        // A plain task starts in the default tier and the best-effort class.
        for other in SchedClass::ALL.into_iter().filter(|o| *o != SchedClass::Interactive) {
            assert_eq!(other.qos_hint(), QOS_DEFAULT, "{}", other.name());
        }
        assert_eq!(SchedClass::from_raw(3), Some(SchedClass::BestEffort), "DEFAULT_SCHED_CLASS_RAW");
        // Not a real-time class (`RT_CLASS_MAX` = 2).
        assert_eq!(SchedClass::Idle as u8, 4);
        assert!(c as u8 > 2);
        assert_eq!(SchedClass::from_name(b"Session"), None);
        assert_eq!(SchedClass::from_name(b"session "), None);
        // `interactive` is what it reports, not a name a topology declares.
        assert_eq!(SchedClass::from_name(b"interactive"), None);
    }

    /// The scheduler cannot run on the host, so the spawn and autorun call sites are pinned in the source.
    #[test]
    fn the_class_qos_is_applied_where_the_class_is_written() {
        let sched = include_str!("../../../../crates/core/sched/src/scheduler/mod.rs");
        let life = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
        let classes = include_str!("../../../../crates/core/sched/src/classes.rs");
        assert!(sched.contains("task.sched_class_raw = class_raw;\n            classes::on_row_class(idx, class_raw);"));
        assert!(life.contains("classes::on_row_class(idx, task.sched_class_raw);"));
        assert!(classes.contains("sc.set_qos(class.qos_hint());"));
    }

    #[test]
    fn an_unknown_or_near_miss_name_is_a_class_the_build_lacks() {
        for n in [&b""[..], b"gpu_batch", b"HARD_RT", b"hard-rt", b"best_effort ", b"soft_rt\0"] {
            assert_eq!(SchedClass::from_name(n), None, "{:?}", core::str::from_utf8(n));
        }
    }
}

/// Per-hart, per-reservation arithmetic from `rt_core.rs`. The kernel stores the values and calls them at dispatch, tick and switch.
#[cfg(test)]
mod rt_core_tests {
    use super::rt_core::*;

    #[test]
    fn a_one_hart_mask_pins_the_child() {
        assert_eq!(sole_hart_pin(0b1), 0);
        assert_eq!(sole_hart_pin(1 << 5), 5);
        assert_eq!(sole_hart_pin(1 << 63), 63);
        assert_eq!(sole_hart_pin(0), -1);
        assert_eq!(sole_hart_pin(0b11), -1);
        assert_eq!(sole_hart_pin(u64::MAX), -1);
    }

    /// CPUs 0-1 are class 0, 2-3 class 1: a reservation is admitted only on CPUs of one class.
    #[test]
    fn a_reservation_on_differing_cpus_names_cpus_of_one_class() {
        let class = |c: usize| (c >= 2) as u8;
        assert_eq!(single_class(true, 0b0011, class), Ok(()));
        assert_eq!(single_class(true, 0b1100, class), Ok(()));
        assert_eq!(single_class(true, 0b0110, class), Err(Refusal::CoreClass), "crosses classes");
        assert_eq!(single_class(false, 0b0001, class), Err(Refusal::CoreClass), "no statement of where");
        assert_eq!(single_class(true, 0, class), Ok(()), "no CPU online named: admission finds no room");
        assert_eq!(Refusal::CoreClass.status(), azos_abi::error::Status::Busy);
        assert_eq!(Refusal::CoreClass.name(), "core-class");
        assert_eq!(Refusal::CoreClass.code(), 8);
    }

    // `classes` false is the `sched-dl-in-level` canary.

    /// `rt::pick` between the best reservation (`resv`: level, deadline) and queued level `l`: `Some(true)` the reservation, `Some(false)` the level's task.
    fn pick_model(classes: bool, resv: &[(u32, u64)], level: u32) -> bool {
        let mut best: Option<(u32, u64)> = None;
        for &(p, d) in resv {
            let p = dl_rank(classes, p);
            if best.map_or(true, |(bp, bd)| edf_before(p, d, bp, bd)) {
                best = Some((p, d));
            }
        }
        matches!(best, Some((bp, _)) if bp <= level)
    }

    #[test]
    fn the_canary_rank_is_the_level() {
        for l in 0..32 {
            assert_eq!(dl_rank(false, l), l);
            for r in 0..32 {
                assert_eq!(exempt_first(false, l, Some(r)), l <= r, "exempt {l} vs {r}");
            }
            assert!(exempt_first(false, l, None));
        }
        // Level 5 runs before that level's FIFO tasks, not before level 2. The within-level order the canary restores.
        assert!(pick_model(false, &[(5, 100)], 5));
        assert!(!pick_model(false, &[(5, 100)], 2));
    }

    #[test]
    fn classes_rank_puts_every_reservation_above_the_band() {
        for l in 0..32 {
            assert_eq!(dl_rank(true, l), 0);
            assert!(pick_model(true, &[(11, 100)], l), "level {l} beat DL");
        }
    }

    /// Exempt safety loops are the stop class, above DL. Legacy never takes the stop step.
    #[test]
    fn classes_puts_exempt_loops_above_dl_and_legacy_does_not() {
        for l in 0..12 {
            // Even at the band's last level, ahead of a rank-0 reservation.
            assert!(exempt_first(true, l, Some(0)), "exempt {l} lost to DL");
            assert!(exempt_first(true, l, None));
            assert_eq!(stop_pick(None, Some(l)), StopPick::Take);
            assert_eq!(stop_pick(Some(l), None), StopPick::Keep);
            assert!(stop_preempts(false, true));
            assert!(!stop_preempts(true, true));
            assert!(!stop_preempts(false, false));
        }
        // Between exempt loops: the more urgent level, a tie keeps the runner.
        assert_eq!(stop_pick(Some(5), Some(2)), StopPick::Take);
        assert_eq!(stop_pick(Some(2), Some(5)), StopPick::Keep);
        assert_eq!(stop_pick(Some(3), Some(3)), StopPick::Keep);
        assert_eq!(stop_pick(None, None), StopPick::Pass);
    }

    #[test]
    fn classes_orders_reservations_by_deadline_across_levels() {
        // Legacy: the level-2 reservation first though its deadline is later.
        let (a, b) = ((2u32, 900u64), (9u32, 100u64));
        assert!(edf_before(dl_rank(false, a.0), a.1, dl_rank(false, b.0), b.1));
        // Classes: deadline alone.
        assert!(edf_before(dl_rank(true, b.0), b.1, dl_rank(true, a.0), a.1));
        assert!(!edf_before(dl_rank(true, a.0), a.1, dl_rank(true, b.0), b.1));
    }

    #[test]
    fn a_first_release_opens_a_server_period() {
        let mut c = Cbs::new(10, 100, 50, true, 0, 0);
        assert!(c.release_due);
        assert!(c.release(1_000));
        assert_eq!((c.deadline, c.budget, c.release_due), (1_050, 10, false));
    }

    /// Keep `(budget, deadline)` only while `budget / (deadline - now) <= q / t`.
    #[test]
    fn the_release_rule_keeps_a_period_only_while_the_bandwidth_fits() {
        let mut c = Cbs::new(10, 100, 100, true, 0, 0);
        c.release(0);
        assert!(!c.charge(5));
        // 5 left, 50 to the deadline: 5/50 == 10/100, kept.
        assert!(!c.release(50));
        assert_eq!((c.deadline, c.budget), (100, 5));
        // 5 left, 40 to the deadline: 5/40 > 10/100, a new period.
        assert!(c.release(60));
        assert_eq!((c.deadline, c.budget), (160, 10));
        // A deadline already past is always a new period.
        c.charge(1);
        assert!(c.release(500));
        assert_eq!((c.deadline, c.budget), (600, 10));
    }

    /// A constrained server (`d < t`) is held to density `q / d`, which can keep a period the `q / t` test would reopen.
    #[test]
    fn a_constrained_server_keeps_its_period_while_the_density_fits() {
        let mut c = Cbs::new(10, 100, 20, true, 0, 0);
        c.release(0);
        c.charge(5);
        // 5 left, 12 to the deadline: 5/12 <= 10/20, kept (5/12 > 10/100).
        assert!(!c.release(8));
        assert_eq!((c.deadline, c.budget), (20, 5));
        let mut old = Cbs::new(10, 100, 20, true, 0, 0);
        old.release(0);
        old.charge(5);
        assert!(old.release_at_rate(8, 100), "the q/t test opens a new period here");
        // 5 left, 8 to the deadline: 5/8 > 10/20, a new period.
        assert!(c.release(12));
        assert_eq!((c.deadline, c.budget), (32, 10));
    }

    /// From a release to the deadline it holds, at most `q / d` of that span, plus one budget of rounding. Over 10,000 ticks of run-1-sleep-1, the `q / t` test let it run half the time.
    #[test]
    fn a_self_suspending_server_never_runs_above_its_density() {
        for (span_is_d, limit) in [(true, true), (false, false)] {
            let (q, t, d) = (10u64, 200u64, 40u64);
            let mut c = Cbs::new(q, t, d, true, 0, 0);
            let (mut now, mut ran) = (0u64, 0u64);
            while now < 10_000 {
                if c.throttled {
                    now = now.max(c.deadline);
                    c.replenish_if_due(now);
                }
                if span_is_d { c.release(now); } else { c.release_at_rate(now, t); }
                if c.throttled {
                    continue;
                }
                // Run one tick, then sleep one.
                ran += 1;
                now += 1;
                if c.charge(1) {
                    c.exhaust(now);
                }
                c.release_due = true;
                now += 1;
            }
            let bound = 10_000 * q / d + q;
            assert_eq!(ran <= bound, limit, "ran {} of 10000, density bound {}", ran, bound);
        }
    }

    #[test]
    fn a_hard_overrun_is_counted_and_throttled_until_its_deadline() {
        let mut c = Cbs::new(10, 100, 100, true, 0, 0);
        c.release(0);
        assert!(c.charge(25), "ran past its budget");
        c.exhaust(10);
        assert!(c.throttled && !c.eligible());
        assert_eq!(c.overruns, 1);
        // A release while throttled does not refill it.
        assert!(!c.release(50));
        assert!(c.throttled);
        assert!(!c.replenish_if_due(99));
        assert!(c.replenish_if_due(100));
        assert!(!c.throttled);
        assert_eq!((c.deadline, c.budget), (200, 10));
    }

    #[test]
    fn a_late_replenish_takes_a_fresh_deadline() {
        let mut c = Cbs::new(10, 100, 40, true, 0, 0);
        c.release(0);
        c.charge(10);
        c.exhaust(10);
        // Replenished long after: deadline + t is already past.
        assert!(c.replenish_if_due(1_000));
        assert_eq!((c.deadline, c.budget), (1_040, 10));
    }

    #[test]
    fn a_soft_overrun_postpones_and_keeps_competing() {
        let mut c = Cbs::new(10, 100, 100, false, 0, 0);
        c.release(0);
        c.charge(10);
        c.exhaust(10);
        assert!(!c.throttled);
        assert_eq!((c.deadline, c.budget, c.overruns), (200, 10, 1));
    }

    /// `rt-soft-canary`: red. The soft rule has no kernel caller.
    #[test]
    fn an_admitted_overrun_throttles() {
        let mut c = Cbs::admitted(10, 100, 100, 0, 100_000);
        c.release(0);
        assert_eq!(c.charge_running(10, 10), (true, true));
        assert!(c.throttled && !c.eligible(), "an admitted server must stop at its budget");
        assert_eq!(c.deadline, 100, "its deadline does not move");
    }

    /// The request has no soft-server field. Admission builds [`Cbs::admitted`], and `rt.rs` does not call `Cbs::new`.
    #[test]
    fn kernel_admits_only_hard_servers() {
        let rt = include_str!("../../../../crates/core/sched/src/rt.rs");
        let req = &rt[rt.find("pub struct Reservation {").expect("Reservation")..];
        let req = &req[..req.find("\n}\n").expect("end of Reservation")];
        assert!(!req.contains("hard"), "the request names a CBS kind");
        assert_eq!(rt.matches("Cbs::admitted(").count(), 1, "admission builds the hard server");
        assert!(!rt.contains("Cbs::new("), "the kernel builds a server another way");
    }

    fn bk(level: u32, q: u64, t: u64, d: u64) -> Booked {
        Booked { level, q, d, density_ppm: density_ppm(q, t, d).unwrap() }
    }

    fn fixed(b: &[Booked]) -> bool {
        levels_check(LevelOrder::Fixed, b).is_ok()
    }

    /// `rt-levels-always-canary` refuses EDF. `rt-levels-never-canary` admits fixed priority. H's 5 ms at level 4 runs before L's 2 ms at level 6.
    #[test]
    fn a_short_deadline_below_a_long_budget_is_refused_only_under_fixed_priority() {
        let mixed = [bk(4, 5_000, 20_000, 20_000), bk(6, 1_000, 20_000, 2_000)];
        assert_eq!(levels_check(LevelOrder::Fixed, &mixed), Err(6));
        assert_eq!(levels_check(LevelOrder::Edf, &mixed), Ok(()));
        assert!(fixed(&[bk(4, 5_000, 20_000, 20_000), bk(4, 1_000, 20_000, 2_000)]));
        // Upside down (the short deadline above) it fits too.
        assert!(fixed(&[bk(4, 1_000, 20_000, 2_000), bk(6, 5_000, 20_000, 20_000)]));
    }

    #[test]
    fn one_level_is_the_density_sum() {
        assert!(fixed(&[bk(4, 5_000, 10_000, 10_000), bk(4, 5_000, 10_000, 10_000)]));
        assert!(!fixed(&[bk(4, 5_000, 10_000, 10_000), bk(4, 5_001, 10_000, 10_000)]));
    }

    /// A 6/10 ms server can run [d-6, d] and, replenished at d, [d, d+6]. A 3/10 ms reservation below it, released at d-4, gets nothing by d+6. A 10/100 ms one fits.
    #[test]
    fn a_carried_budget_counts_against_the_level_below() {
        assert!(!fixed(&[bk(4, 6_000, 10_000, 10_000), bk(20, 3_000, 10_000, 10_000)]));
        assert!(fixed(&[bk(4, 6_000, 10_000, 10_000), bk(20, 10_000, 100_000, 100_000)]));
    }

    /// A hart whose density fits but whose levels do not is skipped. Alone, it refuses with `Levels`.
    #[test]
    fn first_fit_skips_a_hart_whose_levels_do_not_fit() {
        let loads = [HartLoad::default(), HartLoad::default()];
        assert_eq!(first_fit_by(&loads, 0b11, 100_000, false, 950_000, |h| h == 1), Ok(1));
        assert_eq!(first_fit_by(&loads, 0b01, 100_000, false, 950_000, |h| h == 1), Err(Refusal::Levels));
        assert_eq!(Refusal::Levels.status(), azos_abi::error::Status::Busy);
    }

    /// A reservation naming CPU 40 lands there (NR_CPUS goes to 64). A `u32` mask cannot name CPUs 32..63.
    #[test]
    fn a_reservation_lands_on_cpu_40() {
        let mut loads = [HartLoad::default(); 64];
        assert_eq!(first_fit_by(&loads, 1u64 << 40, 100_000, false, 950_000, |_| true), Ok(40));
        assert_eq!(first_fit(&loads, 1u64 << 63, 100_000, false, 950_000), Ok(63));
        // The first CPU of the mask with room: 40 is full, 41 takes it.
        loads[40] = HartLoad { total_ppm: 1_000_000, band_ppm: 0 };
        assert_eq!(first_fit(&loads, 3u64 << 40, 100_000, false, 950_000), Ok(41));
        // The refusal receipt counts the room of the CPUs the mask names.
        let ask = Ask { runtime_us: 1_000, period_us: 10_000, deadline_us: 0, band: false };
        let n = refusal_numbers(Refusal::NoRoom, ask, &loads, 1u64 << 40, 950_000);
        assert_eq!(n[2] & 0xFFFF_FFFF, 0, "CPU 40 is full: no room to report");
        loads[40] = HartLoad::default();
        let n = refusal_numbers(Refusal::NoRoom, ask, &loads, 1u64 << 40, 950_000);
        assert!(n[2] & 0xFFFF_FFFF > 0, "the receipt sees CPU 40");
        assert_eq!(single_class(true, 1u64 << 40 | 1 << 41, |_| 0), Ok(()));
        assert_eq!(single_class(true, 1u64 << 3 | 1 << 40, |c| (c >= 32) as u8), Err(Refusal::CoreClass));
    }

    /// A hard reservation that ran out is exhausted once, however many points charge it before the switch. A soft one is exhausted each time its budget runs out.
    #[test]
    fn cbs_overrun_is_counted_once() {
        let mut hard = Cbs::new(10, 100, 100, true, 0, 100_000);
        hard.release(0);
        assert_eq!(hard.charge_running(10, 10), (true, true));
        assert!(hard.throttled);
        assert_eq!(hard.charge_running(3, 13), (true, false), "the pick charges it again");
        assert_eq!(hard.charge_running(2, 15), (true, false), "so does the dispatch tail");
        assert_eq!(hard.overruns, 1);
        assert!(hard.replenish_if_due(100));
        assert_eq!(hard.charge_running(10, 110), (true, true));
        assert_eq!(hard.overruns, 2, "a new period's overrun counts");

        let mut soft = Cbs::new(10, 100, 100, false, 0, 100_000);
        soft.release(0);
        assert_eq!(soft.charge_running(10, 10), (true, true));
        assert_eq!(soft.charge_running(4, 14), (false, false), "refilled: not out");
        assert_eq!(soft.overruns, 1);
        assert_eq!(soft.charge_running(6, 20), (true, true));
        assert_eq!(soft.overruns, 2);
    }

    /// `cap` itself fits and one part per million more does not. A cap of 100 % is the full hart.
    #[test]
    fn admission_stops_at_the_dl_cap() {
        let empty = HartLoad::default();
        let half = HartLoad { total_ppm: 500_000, band_ppm: 0 };
        for cap in [950_000u64, 900_000, 1_000_000] {
            assert_eq!(fits_cap(empty, cap as u32, false, 1_000_000, cap), Ok(()), "at the cap {cap}");
            assert_eq!(fits_cap(empty, cap as u32 + 1, false, 1_000_000, cap), Err(Refusal::NoRoom), "over {cap}");
            let rest = (cap - 500_000) as u32;
            assert_eq!(fits_cap(half, rest, false, 1_000_000, cap), Ok(()));
            assert_eq!(fits_cap(half, rest + 1, false, 1_000_000, cap), Err(Refusal::NoRoom));
            assert_eq!(headroom_cap(half, false, 1_000_000, cap), rest);
            assert_eq!(headroom_cap(HartLoad { total_ppm: cap as u32 + 5, band_ppm: 0 }, false, 1_000_000, cap), 0);
        }
        // The Kconfig value is what `fits` applies: 96 % of an empty hart is refused under the default 95, taken at 100.
        assert_eq!(DL_CAP_PPM, azos_limits::RT_DL_CAP_PCT as u64 * 10_000);
        let at = DL_CAP_PPM as u32;
        assert_eq!(fits(empty, at, false, 1_000_000), Ok(()));
        assert_eq!(fits(empty, at + 1, false, 1_000_000), Err(Refusal::NoRoom));
        assert_eq!(headroom(empty, false, 1_000_000), at);
        let loads = [HartLoad { total_ppm: at, band_ppm: 0 }, empty];
        assert_eq!(first_fit(&loads, 0b11, 1, false, 1_000_000), Ok(1), "a hart at the cap is skipped");
        assert_eq!(first_fit(&loads, 0b01, 1, false, 1_000_000), Err(Refusal::NoRoom));
    }

    #[test]
    fn edf_orders_by_level_then_deadline_and_ties_keep_the_incumbent() {
        assert!(edf_before(4, 900, 5, 10));
        assert!(edf_before(4, 10, 4, 11));
        assert!(!edf_before(4, 11, 4, 10));
        assert!(!edf_before(4, 10, 4, 10));
    }

    /// `rt-edf-canary` order: A misses. `rt-cbs-canary`: X is never charged, so A and B miss behind X.
    fn simulate(edf: bool, cbs: bool) -> (u32, u32, u32) {
        struct J { c: Cbs, demand: u64, left: u64, offset: u64, due: u64, misses: u32 }
        let mut s = [
            J { c: Cbs::new(5, 20, 20, true, 0, 0), demand: 4, left: 0, offset: 0, due: 0, misses: 0 },
            J { c: Cbs::new(2, 10, 3, true, 0, 0), demand: 1, left: 0, offset: 0, due: 0, misses: 0 },
            J { c: Cbs::new(1, 10, 10, true, 0, 0), demand: u64::MAX, left: 0, offset: 5, due: 0, misses: 0 },
        ];
        for now in 0..400u64 {
            for j in s.iter_mut() {
                if now >= j.offset && (now - j.offset) % j.c.t == 0 && j.demand != u64::MAX || (j.demand == u64::MAX && now == j.offset) {
                    if j.left != 0 {
                        j.misses += 1; // the previous job did not finish
                    }
                    // It blocked since it last ran (or never ran): released.
                    j.left = j.demand;
                    j.due = now + j.c.d;
                    j.c.release_due = true;
                    j.c.release(now);
                }
                if cbs {
                    j.c.replenish_if_due(now);
                }
            }
            let mut pick: Option<usize> = None;
            for k in 0..s.len() {
                if s[k].left == 0 || !s[k].c.eligible() {
                    continue;
                }
                pick = match pick {
                    None => Some(k),
                    Some(p) if edf && edf_before(4, s[k].c.deadline, 4, s[p].c.deadline) => Some(k),
                    keep => keep,
                };
            }
            let Some(k) = pick else { continue };
            let j = &mut s[k];
            if j.left != u64::MAX {
                j.left -= 1;
                if j.left == 0 && now + 1 > j.due {
                    j.misses += 1; // finished late
                }
            }
            if cbs && j.c.charge(1) && j.left != 0 {
                j.c.exhaust(now + 1);
            }
        }
        (s[1].misses, s[0].misses, s[2].c.overruns)
    }

    #[test]
    fn edf_with_hard_cbs_keeps_every_deadline_an_overrun_threatens() {
        let (a, b, x) = simulate(true, true);
        assert_eq!((a, b), (0, 0), "a deadline was missed with EDF + CBS");
        assert!(x >= 30, "the overrunning server was throttled every period ({x})");
    }

    #[test]
    fn fifo_order_or_no_cbs_misses_deadlines() {
        let (a_fifo, _, _) = simulate(false, true);
        assert!(a_fifo > 0, "FIFO inside the level did not make A miss");
        let (a_nocbs, b_nocbs, _) = simulate(true, false);
        assert!(a_nocbs + b_nocbs > 0, "without CBS the overrun did not cost a deadline");
    }

    #[test]
    fn density_rounds_up_over_the_tighter_window_and_rejects_malformed() {
        assert_eq!(density_ppm(1_000, 10_000, 0), Ok(100_000));
        assert_eq!(density_ppm(1_000, 10_000, 4_000), Ok(250_000));
        assert_eq!(density_ppm(1, 3, 0), Ok(333_334));
        assert_eq!(density_ppm(0, 10, 0), Err(Refusal::Malformed));
        assert_eq!(density_ppm(1, 0, 0), Err(Refusal::Malformed));
        assert_eq!(density_ppm(5, 10, 4), Err(Refusal::Malformed));
        assert_eq!(density_ppm(1, 10, 11), Err(Refusal::Malformed));
    }

    #[test]
    fn the_band_cap_bounds_band_reservations_but_not_others() {
        let band_limit = 950_000;
        let mut l = HartLoad::default();
        assert_eq!(fits(l, 600_000, true, band_limit), Ok(()));
        l.total_ppm = 600_000;
        l.band_ppm = 600_000;
        assert_eq!(fits(l, 400_000, true, band_limit), Err(Refusal::BandCap));
        assert_eq!(fits_cap(l, 400_000, false, band_limit, PPM), Ok(()));
        assert_eq!(fits_cap(l, 400_001, false, band_limit, PPM), Err(Refusal::NoRoom));
    }

    #[test]
    fn first_fit_follows_the_mask_and_names_the_reason() {
        let full = HartLoad { total_ppm: 900_000, band_ppm: 900_000 };
        let loads = [full, HartLoad::default(), HartLoad::default()];
        assert_eq!(first_fit(&loads, 0b111, 200_000, true, 950_000), Ok(1));
        assert_eq!(first_fit(&loads, 0b100, 200_000, true, 950_000), Ok(2));
        assert_eq!(first_fit(&loads, 0b001, 200_000, false, 950_000), Err(Refusal::NoRoom));
        let banded = [HartLoad { total_ppm: 900_000, band_ppm: 900_000 }];
        assert_eq!(first_fit(&banded, 1, 60_000, true, 950_000), Err(Refusal::BandCap));
        assert_eq!(first_fit(&loads, 0, 1, false, 950_000), Err(Refusal::NoRoom));
    }

    #[test]
    fn refusals_map_to_statuses() {
        assert_eq!(Refusal::NoRoom.status(), azos_abi::error::Status::Busy);
        assert_eq!(Refusal::BandCap.status(), azos_abi::error::Status::Busy);
        assert_eq!(Refusal::Busy.status(), azos_abi::error::Status::Busy);
        assert_eq!(Refusal::Malformed.status(), azos_abi::error::Status::Invalid);
    }

    /// Every refusal's errno is one the ABI names, so `from_syscall_ret` never gets `None`. A class compiled out is `Unsupported`.
    #[test]
    fn every_refusal_errno_is_an_abi_errno() {
        use azos_abi::error::Status;
        let all = [Refusal::Malformed, Refusal::NoRoom, Refusal::BandCap, Refusal::Busy, Refusal::Levels, Refusal::ClassOff, Refusal::Envelope, Refusal::CoreClass, Refusal::Unschedulable, Refusal::RunAhead];
        // Exhaustive: a new variant does not compile here until it is listed.
        for r in all {
            match r {
                Refusal::Malformed | Refusal::NoRoom | Refusal::BandCap | Refusal::Busy | Refusal::Levels | Refusal::ClassOff | Refusal::Envelope | Refusal::CoreClass | Refusal::Unschedulable | Refusal::RunAhead => {}
            }
            assert_eq!(Status::from_syscall_ret(r.status().to_syscall_ret()), Some(r.status()), "{}", r.name());
        }
        assert_eq!(Refusal::ClassOff.status(), azos_abi::error::Status::Unsupported);
        assert_eq!(Refusal::Envelope.status(), azos_abi::error::Status::Denied);
    }

    #[test]
    fn microseconds_become_ticks_rounded_up() {
        assert_eq!(us_to_ticks(1_000, 10_000_000), 10_000);
        assert_eq!(us_to_ticks(1, 4_000_000), 4);
        assert_eq!(us_to_ticks(1, 1_000_001), 2);
        assert_eq!(us_to_ticks(u64::MAX, 1_000_000_000), u64::MAX);
    }
}

/// The RT hooks sit at dispatch, tick and switch, and the pick is the class walk alone.
#[cfg(test)]
mod rt_wiring {
    use super::tid_lookup::{body, code, strip};

    #[test]
    fn the_dead_edf_path_is_deleted() {
        let c = code();
        for gone in ["find_earliest_deadline", "DEADLINE_TASKS", "DeadlinePickGuard",
                     "task_set_deadline", "deadline_admission_check", "DEADLINE_TICK_COUNTER",
                     "TICKS_PER_US"] {
            assert!(!c.contains(gone), "`{gone}` is back in scheduler.rs");
        }
    }

    #[test]
    fn the_dispatch_tail_charges_after_the_last_comparator_write() {
        let c = code();
        let ds = body(&c, "unsafe fn do_schedule(");
        // Do_schedule passes the priority it already loaded.
        let tail = ds.rfind("rt::on_switch_prio(cpu, next_idx").expect("on_switch missing");
        let last_tickless = ds.rfind("set_next_tick_tickless(").unwrap();
        let switch = ds.rfind("context_switch(old_ptr").unwrap();
        assert!(last_tickless < tail && tail < switch,
                "rt::on_switch must sit after the tickless write and before the switch");
        assert!(ds.contains("classes::pick(cpu,"), "the class walk is not wired");
        assert!(!ds.contains("np > op"),
                "a second priority guard is back beside the walk (the running task competes in it)");
    }

    #[test]
    fn the_tick_asks_rt_before_the_band_keeps_the_hart() {
        let c = code();
        let s = body(&c, "pub fn schedule()");
        let rt = s.find("rt::tick(cpu, current_idx)").expect("rt::tick missing");
        let class_return = s.find("classes::tick(cpu, current_idx)").expect("the class tick is not wired");
        assert!(rt < class_return, "a band task returns before rt::tick could throttle it");
    }

    #[test]
    fn the_spawn_creates_its_child_on_the_reserved_hart() {
        let spawn = include_str!("../../../../crates/core/syscall/src/spawn.rs");
        assert!(spawn.contains("sole_hart_pin(r.cpu_mask)"), "the spawn does not derive the child's pin from its reservation");
        assert!(spawn.contains("hosted, pin, true)"), "the spawn does not hand the pin to spawn_prepare");
        let sched_spawn = strip(include_str!("../../../../crates/core/sched/src/spawn.rs"));
        let prepare = body(&sched_spawn, "pub fn spawn_prepare(");
        assert!(prepare.contains("priority, affinity, init"), "spawn_prepare creates the child on a hart of its own choosing");
    }

    #[test]
    fn the_direct_switch_defers_to_rt() {
        let c = code();
        assert!(c.contains("deadline_live: rt::holds_direct_switch(claim_cpu, cur, cur_prio, i, prio)"));
    }
}

/// The kernel safety loops are the stop class: only kernel code exempts a task.
#[cfg(test)]
mod rt_exemption {
    /// The flag is set only by kernel code. No syscall, spawn path or topology code calls the setter.
    #[test]
    fn only_the_kernel_safety_loops_are_exempted() {
        const TASKS: &str = include_str!("../../../../kernel/src/tasks/create.rs");
        const BOOT_SCHED: &str = include_str!("../../../../kernel/src/boot/sched/kthreads.rs");
        const KILL_SWITCH: &str = include_str!("../../../../crates/drivers/kill-switch/src/lib.rs");
        const ROBOT_LOOPS: &str = include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs");
        const ROBOT_SENSORS: &str = include_str!("../../../../crates/domains/robot/safety-core/src/sensor_tasks.rs");
        let calls = |src: &str| src.matches("rt::exempt_from_band_cap(").count();
        let exempted_after = |src: &str, created: &str, what: &str| {
            let at = src.find(created).unwrap_or_else(|| panic!("{what} is not created where expected"));
            assert!(src[at..(at + 400).min(src.len())].contains("rt::exempt_from_band_cap("),
                    "{what} is not exempted right after creation");
        };
        assert_eq!(calls(TASKS), 0, "the kernel's own task list exempts nothing");
        // imu, the robot's RT sensor producer, created by its manifest's task hook.
        assert_eq!(calls(ROBOT_SENSORS), 1, "imu");
        exempted_after(ROBOT_SENSORS, "\"imu\", imu_task", "imu");
        // sys-wdt, every registered effect loop, and the enforcement task. The kill switch is a base provider beside sys-wdt.
        assert_eq!(calls(BOOT_SCHED), 3, "sys-wdt, spawn_effect_loop and enforce");
        exempted_after(BOOT_SCHED, "fn spawn_effect_loop(", "a registered effect loop");
        exempted_after(BOOT_SCHED, "\"enforce\", azos_actuation::enforce::enforce_task", "the enforcement task");
        for name in ["RT_MOTOR", "FLIGHT_CTRL"] {
            assert!(ROBOT_LOOPS.contains(&format!("pub static {name}: azos_ext_api::EffectLoop")),
                    "{name} is not a registered effect loop");
        }
        assert_eq!(calls(KILL_SWITCH), 1, "kill-switch");
        let at = KILL_SWITCH.find("\"kill-switch\", kill_switch_task").expect("the kill-switch task is created by its provider");
        assert!(KILL_SWITCH[at..(at + 400).min(KILL_SWITCH.len())].contains("rt::exempt_from_band_cap("),
                "the kill switch is not exempted right after creation");
        for (path, src) in [
            ("syscall/src/topo_sched.rs", include_str!("../../../../crates/core/syscall/src/topo_sched.rs")),
            ("syscall/src/row_start.rs", include_str!("../../../../crates/core/syscall/src/row_start.rs")),
            ("syscall/src/spawn.rs", include_str!("../../../../crates/core/syscall/src/spawn.rs")),
            ("syscall/src/handlers.rs", include_str!("../../../../crates/core/syscall/src/handlers.rs")),
            ("topology/src/types.rs", include_str!("../../../../crates/core/topology/src/types.rs")),
            ("topology/src/parser.rs", include_str!("../../../../crates/core/topology/src/parser.rs")),
            ("kernel/src/tasks/loader.rs", include_str!("../../../../kernel/src/tasks/loader.rs")),
        ] {
            assert!(!src.contains("exempt_from_band_cap"), "{path} can grant the band exemption");
        }
    }
}

#[cfg(test)]
mod sc_tests {
    use crate::sc::*;

    const THR: u32 = 12;
    const IDLE: u32 = 31;

    #[test]
    fn precedence_is_stop_dl_rt_fair_idle() {
        assert_eq!(Class::PRECEDENCE, [Class::Stop, Class::Dl, Class::Rt, Class::Fair, Class::Idle]);
        for (i, c) in Class::PRECEDENCE.iter().enumerate() {
            assert_eq!(c.rank() as usize, i);
            assert_eq!(Class::from_raw(i as u8), Some(*c));
            assert_eq!(Class::from_name(c.name().as_bytes()), Some(*c));
        }
        assert!(Class::Dl.preempts(Class::Rt) && Class::Rt.preempts(Class::Fair));
        assert!(!Class::Fair.preempts(Class::Fair) && !Class::Idle.preempts(Class::Fair));
        assert_eq!(Class::from_raw(5), None);
    }

    #[test]
    fn classify_maps_legacy_state() {
        assert_eq!(classify(8, false, false, THR, IDLE), Class::Rt);
        assert_eq!(classify(11, false, false, THR, IDLE), Class::Rt);
        assert_eq!(classify(12, false, false, THR, IDLE), Class::Fair);
        assert_eq!(classify(16, false, false, THR, IDLE), Class::Fair);
        assert_eq!(classify(31, false, false, THR, IDLE), Class::Idle);
        // A reservation is DL whatever its level; a stop task beats it.
        assert_eq!(classify(16, true, false, THR, IDLE), Class::Dl);
        assert_eq!(classify(8, true, true, THR, IDLE), Class::Stop);
        // No RT class: the band levels are fair.
        assert_eq!(classify(8, false, false, 0, IDLE), Class::Fair);
    }

    #[test]
    fn sc_layout_is_frozen() {
        assert_eq!(core::mem::size_of::<SchedContext>(), SC_SIZE);
        let sc = SchedContext::new(Class::Fair);
        assert_eq!(sc.class(), Class::Fair);
        assert_eq!(sc.on_cpu.load(core::sync::atomic::Ordering::Relaxed), NO_CPU);
        sc.set_class(Class::Dl, 9);
        assert_eq!(sc.class(), Class::Dl);
    }

    /// Six words and sixteen bytes of fixed-width fields: 64 on a 64-bit target, 40 on rv32. The times are one word each.
    #[test]
    fn sc_is_words_plus_fixed_fields() {
        assert_eq!(SC_SIZE, 6 * core::mem::size_of::<usize>() + 4 + 4 + 2 + 2 + 4);
        let sc = SchedContext::new(Class::Dl);
        sc.set_times(500, 10_000, 0);
        assert_eq!((sc.budget_us(), sc.period_us(), sc.deadline_us()), (500, 10_000, 0));
        sc.set_times(u64::MAX, 1, 2);
        assert_eq!(sc.budget_us(), usize::MAX as u64);
        assert_eq!((sc.period_us(), sc.deadline_us()), (1, 2));
    }

    /// Every SC starts at the default QoS hint (Energy section 8). A level above the highest is refused and the old one stays.
    #[test]
    fn qos_hint_is_recorded_and_bounded() {
        let sc = SchedContext::new(Class::Rt);
        assert_eq!(sc.qos(), QOS_DEFAULT);
        for q in [QOS_LATENCY, QOS_THROUGHPUT, QOS_BACKGROUND, QOS_DEFAULT] {
            assert!(sc.set_qos(q));
            assert_eq!(sc.qos(), q);
        }
        sc.set_qos(QOS_LATENCY);
        assert!(!sc.set_qos(QOS_MAX + 1));
        assert!(!sc.set_qos(u32::MAX));
        assert_eq!(sc.qos(), QOS_LATENCY, "a refused hint changes nothing");
        assert_eq!(sc.class(), Class::Rt, "a hint is not a class");
        assert_eq!(core::mem::size_of::<SchedContext>(), SC_SIZE, "no field was added");
    }

    /// `qos-rt-slack-canary` gives the real-time classes the fair rule. Only the fair class has slack.
    #[test]
    fn qos_timer_slack_is_fair_class_only() {
        let tiers = [100, 200, 300, 400];
        for class in [Class::Stop, Class::Dl, Class::Rt, Class::Idle] {
            for mode in [SlackMode::Off, SlackMode::Rows, SlackMode::All] {
                for qos in 0..=QOS_MAX + 1 {
                    for row in [false, true] {
                        assert_eq!(
                            timer_slack_us(class, qos, row, mode, &tiers), 0,
                            "{class:?} mode {mode:?} qos {qos} row {row} got a slack window"
                        );
                    }
                }
            }
        }
        // The positive control: the same call for a fair task is the tier.
        assert_eq!(timer_slack_us(Class::Fair, QOS_BACKGROUND, false, SlackMode::All, &tiers), 400);
    }

    /// Off gives nothing. Rows gives the tier only to a task whose row opted in. All gives every fair task its tier.
    #[test]
    fn qos_timer_slack_follows_mode_tier_and_row() {
        let tiers = [0, 0, 2_000, 20_000];
        for q in [QOS_DEFAULT, QOS_LATENCY, QOS_THROUGHPUT, QOS_BACKGROUND] {
            assert_eq!(timer_slack_us(Class::Fair, q, true, SlackMode::Off, &tiers), 0);
            assert_eq!(timer_slack_us(Class::Fair, q, false, SlackMode::Rows, &tiers), 0, "rows: no flag, no slack");
            assert_eq!(timer_slack_us(Class::Fair, q, true, SlackMode::Rows, &tiers), tiers[q as usize]);
            assert_eq!(timer_slack_us(Class::Fair, q, false, SlackMode::All, &tiers), tiers[q as usize]);
        }
        assert_eq!(timer_slack_us(Class::Fair, u32::MAX, false, SlackMode::All, &tiers), 20_000);
        assert_eq!(timer_slack_us(Class::Fair, QOS_LATENCY, false, SlackMode::All, &tiers), 0, "latency: exact");
    }

    /// The server and desktop presets give a task with no hint 50 us (the tier table those presets build); the
    /// real-time classes keep 0 under the same table.
    #[test]
    fn server_default_slack_is_50us() {
        let kconfig = include_str!("../../../../crates/core/sched/Kconfig.sched");
        let block = kconfig
            .split("config QOS_SLACK_DEFAULT_US")
            .nth(1)
            .and_then(|b| b.split("\nconfig ").next())
            .expect("QOS_SLACK_DEFAULT_US is in Kconfig.sched");
        let line = block.lines().find(|l| l.trim_start().starts_with("default 50 if")).expect("a 50 us default");
        assert!(line.contains("PRESET_SERVER") && line.contains("USE_DESKTOP"), "{line}");
        let uses = include_str!("../../../../config/axes/Kconfig.use");
        let desktop = uses.split("\nconfig USE_DESKTOP\n").nth(1).and_then(|b| b.lines().next()).expect("USE_DESKTOP is in Kconfig.use");
        assert!(desktop.trim_start().starts_with("def_bool PRESET_DESKTOP"), "{desktop}");
        let tiers = [50, 0, 2_000, 20_000];
        assert_eq!(timer_slack_us(Class::Fair, QOS_DEFAULT, false, SlackMode::All, &tiers), 50);
        for class in [Class::Stop, Class::Dl, Class::Rt, Class::Idle] {
            assert_eq!(timer_slack_us(class, QOS_DEFAULT, false, SlackMode::All, &tiers), 0, "{class:?}");
        }
    }

    /// The row's `timer_slack` is one bit of `flags`. Setting it leaves the other bits.
    #[test]
    fn timer_slack_row_flag_is_one_bit() {
        let sc = SchedContext::new(Class::Fair);
        assert!(!sc.timer_slack_row());
        sc.flags.store(0x80, core::sync::atomic::Ordering::Relaxed);
        sc.set_timer_slack_row(true);
        assert!(sc.timer_slack_row());
        assert_eq!(sc.flags.load(core::sync::atomic::Ordering::Relaxed), 0x80 | SC_FLAG_TIMER_SLACK);
        sc.set_timer_slack_row(false);
        assert!(!sc.timer_slack_row());
        assert_eq!(sc.flags.load(core::sync::atomic::Ordering::Relaxed), 0x80, "the other bits stay");
        assert_eq!(core::mem::size_of::<SchedContext>(), SC_SIZE, "no field was added");
    }

    struct Ctx {
        queued: [Option<usize>; Class::COUNT],
        prev: Option<Class>,
        asked: u8,
    }
    impl WalkCtx for Ctx {
        fn prev_class(&self) -> Option<Class> { self.prev }
    }
    struct Stub<const K: u8, const ON: bool>;
    impl<const K: u8, const ON: bool> ClassStep<Ctx> for Stub<K, ON> {
        const CLASS: Class = match Class::from_raw(K) { Some(c) => c, None => Class::Idle };
        const ON: bool = ON;
        fn pick_next(ctx: &mut Ctx) -> Step {
            ctx.asked |= 1 << K;
            match ctx.queued[K as usize].take() {
                Some(idx) => Step::Run { idx, force: false },
                None if ctx.prev == Some(Self::CLASS) => Step::Keep,
                None => Step::Pass,
            }
        }
    }
    type All = (Stub<0, true>, (Stub<1, true>, (Stub<2, true>, (Stub<3, true>, (Stub<4, true>, ())))));
    type FairIdle = (Stub<0, true>, (Stub<1, false>, (Stub<2, false>, (Stub<3, true>, (Stub<4, true>, ())))));

    fn ctx(queued: [Option<usize>; Class::COUNT], prev: Option<Class>) -> Ctx {
        Ctx { queued, prev, asked: 0 }
    }

    #[test]
    fn walk_takes_the_first_class_with_work() {
        let q = [None, None, Some(2), Some(3), Some(4)];
        assert_eq!(walk::<Ctx, All>(&mut ctx(q, None)), Step::Run { idx: 2, force: false });
        let mut c = ctx([None, None, Some(2), Some(3), Some(4)], None);
        assert_eq!(walk::<Ctx, FairIdle>(&mut c), Step::Run { idx: 3, force: false });
        assert_eq!(c.asked, 1 << 0 | 1 << 3, "a class compiled out is never asked");
        // Nothing anywhere: the running task (or the idle CPU) stays.
        assert_eq!(walk::<Ctx, All>(&mut ctx([None; Class::COUNT], None)), Step::Keep);
    }

    #[test]
    fn the_running_task_outranks_every_later_class() {
        // A running RT task against queued fair and idle work is kept, and the later classes are not asked.
        let mut c = ctx([None, None, None, Some(3), Some(4)], Some(Class::Rt));
        assert_eq!(walk::<Ctx, All>(&mut c), Step::Keep);
        assert_eq!(c.asked, 1 << 0 | 1 << 1 | 1 << 2);
        // A running fair task gives way to a queued RT one.
        let q = [None, None, Some(2), Some(3), None];
        assert_eq!(walk::<Ctx, All>(&mut ctx(q, Some(Class::Fair))), Step::Run { idx: 2, force: false });
        // Inside its own class the class decides. The stub keeps it when its queue is empty.
        assert_eq!(walk::<Ctx, All>(&mut ctx([None, None, None, None, Some(4)], Some(Class::Fair))), Step::Keep);
    }
}

/// The token bucket the durable denial records pass (`azos_decision::deny`), pulled in by path.
#[allow(dead_code, reason = "The denial limiter is exercised only under cfg(test)")]
#[path = "../../../../crates/core/decision/src/deny.rs"]
mod deny_limiter;

/// Durable capability denials, rate-limited per subject. Each test takes its own subject and moves the clock a hundred seconds on.
#[cfg(test)]
mod deny_receipts {
    use azos_decision::{record, Rule, Verdict, DENY_DURABLE_BURST as BURST, DENY_DURABLE_PER_SEC as RATE};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    const HZ: u64 = 1000;
    static GUARD: Mutex<()> = Mutex::new(());
    static NOW: AtomicU64 = AtomicU64::new(0);
    static GOT: Mutex<Vec<(u8, u8, u32, [u64; 3])>> = Mutex::new(Vec::new());

    fn clock() -> u64 { NOW.load(Ordering::Relaxed) }
    fn sink(p: &azos_decision::ProvenanceRecord) {
        GOT.lock().unwrap().push((p.rule, p.verdict, p.subject, p.n));
    }
    /// Sink and clock installed, the clock a hundred seconds on, the log empty.
    fn scene() -> std::sync::MutexGuard<'static, ()> {
        let g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
        azos_decision::set_durable_sink(sink);
        azos_decision::set_clock(clock, HZ);
        NOW.fetch_add(100 * HZ, Ordering::Relaxed);
        deny(0xFFFF_0000);
        GOT.lock().unwrap().clear();
        g
    }
    fn deny(subject: u32) { record(Rule::CapDenial, Verdict::Deny, subject, [1, 2, 0]); }
    fn written(subject: u32) -> Vec<[u64; 3]> {
        let lim = Rule::RefusalLimited as u8;
        GOT.lock().unwrap().iter().filter(|r| r.2 == subject && r.0 != lim).map(|r| r.3).collect()
    }
    /// The `refusal-limited` reports of a Domain key: `(rule, held, started)`.
    fn reports(key: u32) -> Vec<[u64; 3]> {
        let lim = Rule::RefusalLimited as u8;
        GOT.lock().unwrap().iter().filter(|r| r.2 == key && r.0 == lim).map(|r| r.3).collect()
    }
    fn expired(tid: u32, key: u32) {
        azos_decision::record_keyed(Rule::DeadlineExpired, Verdict::Refuse, tid, key, [10, 20, 0]);
    }
    fn refused_with(rule: u8) -> usize {
        GOT.lock().unwrap().iter().filter(|r| r.0 == rule && r.1 == Verdict::Refuse as u8).count()
    }

    /// The bucket's depth bounds the refill. A second later, `RATE` more denials are durable.
    #[test]
    fn a_subject_gets_its_burst_then_its_rate() {
        let _g = scene();
        for _ in 0..BURST * 3 { deny(11); }
        assert_eq!(written(11).len() as u64, BURST, "the burst");
        NOW.fetch_add(HZ, Ordering::Relaxed);
        for _ in 0..BURST * 3 { deny(11); }
        assert_eq!(written(11).len() as u64, BURST + RATE.min(BURST), "one second's refill");
    }


    #[test]
    fn one_subjects_flood_does_not_cost_another() {
        let _g = scene();
        for _ in 0..BURST * 3 { deny(21); }
        deny(22);
        assert_eq!(written(22).len(), 1, "a quiet subject's first denial was dropped");
    }

    /// Threads of one Domain share a bucket key, and one burst.
    #[test]
    fn subjects_sharing_a_bucket_key_share_a_burst() {
        let _g = scene();
        let k = 0x7700_0001;
        for _ in 0..BURST { azos_decision::record_keyed(Rule::CapDenial, Verdict::Deny, 61, k, [1, 2, 0]); }
        for _ in 0..BURST { azos_decision::record_keyed(Rule::CapDenial, Verdict::Deny, 62, k, [1, 2, 0]); }
        assert_eq!(written(61).len() as u64 + written(62).len() as u64, BURST, "one bucket for the pair");
        azos_decision::record_keyed(Rule::CapDenial, Verdict::Deny, 63, 0x7700_0002, [1, 2, 0]);
        assert_eq!(written(63).len(), 1, "another key has its own bucket");
    }

    /// A warrant revoke is a `Deny` with the slot count in its third number. The bucket leaves it alone.
    #[test]
    fn a_warrant_revoke_is_not_limited_and_keeps_its_number() {
        let _g = scene();
        for _ in 0..BURST * 3 { record(Rule::CapRevoke, Verdict::Deny, 71, [5, 6, 3]); }
        assert!(written(71).is_empty(), "a revoke is a ring record, never durable through the bucket");
        if azos_decision::ON {
            let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
            assert_eq!(r.n, [5, 6, 3], "the slot count is intact");
        }
    }

    /// The count is in the third number of the next record only. The total is `decisions/deny_dropped`.
    #[test]
    fn the_dropped_count_rides_in_the_next_record_written() {
        let _g = scene();
        let t0 = azos_decision::deny_dropped_total();
        for _ in 0..BURST + 5 { deny(31); }
        assert_eq!(azos_decision::deny_dropped_total() - t0, 5);
        assert!(written(31).iter().all(|n| n[2] == 0), "a record carried a drop count before any was owed");
        NOW.fetch_add(HZ, Ordering::Relaxed);
        deny(31);
        deny(31);
        let w = written(31);
        assert_eq!(w[BURST as usize], [1, 2, 5], "the next record written carries the 5 dropped before it");
        assert_eq!(w[BURST as usize + 1], [1, 2, 0], "and only that one");
        assert_eq!(azos_decision::deny_dropped_total() - t0, 5, "a record that was written is not a drop");
        if azos_decision::ON {
            let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
            assert_eq!((r.verdict, r.n), (Verdict::Deny as u8, [1, 2, 0]));
        }
    }

    /// The ring, when on, shows the count on the record that carries it. Without `decision-dev` there is no ring and the test is a no-op.
    #[test]
    fn the_ring_shows_the_count_on_the_record_that_carries_it() {
        if !azos_decision::ON { return; }
        let _g = scene();
        for _ in 0..BURST + 3 { deny(41); }
        NOW.fetch_add(HZ, Ordering::Relaxed);
        deny(41);
        let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
        assert_eq!((r.verdict, r.subject, r.n), (Verdict::Deny as u8, 41, [1, 2, 3]));
        let mut line = String::new();
        azos_decision::ProvenanceRecord::from_record(&r).write_line(&mut line).unwrap();
        assert!(line.contains(" dropped=3 "), "{line}");
        deny(41);
        let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
        let mut line = String::new();
        azos_decision::ProvenanceRecord::from_record(&r).write_line(&mut line).unwrap();
        assert!(!line.contains("dropped"), "a zero count is not printed: {line}");
    }

    /// The first drop is reported at once. The rest ride the next record.
    #[test]
    fn an_expired_deadline_flood_is_limited_and_accounted() {
        let _g = scene();
        let key = 0x7800_0001;
        let calls = BURST * 3;
        for i in 0..calls { expired(100 + i as u32 % 4, key); }
        assert_eq!(refused_with(Rule::DeadlineExpired as u8) as u64, BURST, "the burst, whichever threads");
        assert_eq!(reports(key), vec![[Rule::DeadlineExpired as u64, 1, 1]], "the start of the run is reported at once");
        NOW.fetch_add(HZ, Ordering::Relaxed);
        expired(100, key);
        let held: u64 = reports(key).iter().map(|r| r[1]).sum();
        assert_eq!(held + BURST + 1, calls + 1, "the reports and the records account for every call");
    }

    /// An admitted exec is never durable.
    #[test]
    fn a_flood_of_refused_execs_is_limited() {
        let _g = scene();
        let key = 0x7800_0020;
        let calls = BURST * 3;
        for i in 0..calls {
            azos_decision::record_keyed(Rule::ExecGrant, Verdict::Refuse, 100 + i as u32 % 4, key, [0xD1, 4, 0]);
        }
        assert_eq!(refused_with(Rule::ExecGrant as u8) as u64, BURST, "the burst, whichever threads");
        assert_eq!(reports(key), vec![[Rule::ExecGrant as u64, 1, 1]], "the start of the run is reported at once");
        azos_decision::record_keyed(Rule::ExecGrant, Verdict::Admit, 100, key, [0xD1, 1, 0]);
        assert_eq!(refused_with(Rule::ExecGrant as u8) as u64, BURST, "an admitted exec adds no durable record");
    }

    /// `pledge-unpaced-canary`: the `Deny`s after the first stay in the ring, and nothing past the first is durable.
    #[test]
    fn a_pledge_refusal_flood_is_durable_to_the_burst_and_reported() {
        let _g = scene();
        let tid = 0x7800_0040;
        record(Rule::Pledge, Verdict::Refuse, tid, [0b101, 1, 7]);
        for _ in 0..BURST * 3 {
            record(Rule::Pledge, Verdict::Deny, tid, [0b101, 1, 7]);
        }
        let durable = GOT.lock().unwrap().iter().filter(|r| r.0 == Rule::Pledge as u8 && r.2 == tid).count() as u64;
        assert_eq!(durable, BURST + 1, "the first refusal (never paced) and the burst of denials");
        assert_eq!(reports(tid), vec![[Rule::Pledge as u64, 1, 1]], "the start of the run is reported at once");
    }

    /// Otherwise a `brk` loop pushes every other receipt out of the journal.
    #[test]
    fn a_loop_of_growths_past_the_ceiling_is_limited() {
        let _g = scene();
        let key = 0x7800_0030;
        let calls = BURST * 3;
        for _ in 0..calls {
            record(Rule::BudgetGrow, Verdict::Refuse, key, [64, 32, 48]);
        }
        assert_eq!(refused_with(Rule::BudgetGrow as u8) as u64, BURST, "the burst");
        assert_eq!(reports(key), vec![[Rule::BudgetGrow as u64, 1, 1]], "the start of the run is reported at once");
    }


    #[test]
    fn a_flood_of_unserved_effects_is_limited() {
        let _g = scene();
        let key = 0x7800_0021;
        let calls = BURST * 3;
        for i in 0..calls {
            azos_decision::record_receipt(Rule::EffectUnserved, Verdict::Refuse, key, [1 << 8 | 1, i as u64 % 2, 0]);
        }
        assert_eq!(refused_with(Rule::EffectUnserved as u8) as u64, BURST, "the burst");
        assert_eq!(reports(key), vec![[Rule::EffectUnserved as u64, 1, 1]], "the start of the run is reported at once");
    }

    /// `flush_limited` reports the flooder's silence. Another Domain's one refusal stays durable.
    #[test]
    fn a_flood_does_not_cost_another_domain_and_a_stopped_flood_is_reported() {
        let _g = scene();
        let (flood, quiet) = (0x7800_0010, 0x7800_0011);
        for _ in 0..BURST * 5 { expired(200, flood); }
        expired(300, quiet);
        assert_eq!(GOT.lock().unwrap().iter().filter(|r| r.0 == Rule::DeadlineExpired as u8 && r.2 == 300).count(), 1);
        azos_decision::flush_limited();
        let before: u64 = reports(flood).iter().map(|r| r[1]).sum();
        assert_eq!(before, 1, "not quiet yet");
        NOW.fetch_add(2 * HZ, Ordering::Relaxed);
        azos_decision::flush_limited();
        let held: u64 = reports(flood).iter().map(|r| r[1]).sum();
        assert_eq!(held, BURST * 4, "every call past the burst is in a report");
        azos_decision::flush_limited();
        assert_eq!(reports(flood).iter().map(|r| r[1]).sum::<u64>(), held, "reported twice");
    }

    static MASKED: AtomicU64 = AtomicU64::new(0);

    fn masked(f: &mut dyn FnMut()) {
        MASKED.fetch_add(1, Ordering::Relaxed);
        f();
    }

    /// What a waiter sees while a holder it interrupted keeps the buckets: no look takes them.
    fn never_free(_: &mut dyn FnMut()) {}

    /// **Canary** `limiter-irqs-on-canary`: the buckets are held with interrupts on.
    #[test]
    fn limiter_masks_interrupts() {
        let _g = scene();
        azos_decision::set_irqs_off(masked);
        let before = MASKED.load(Ordering::Relaxed);
        deny(81);
        assert_ne!(MASKED.load(Ordering::Relaxed), before);
        assert_eq!(written(81).len(), 1);
    }

    /// **Canary** `limiter-spins-canary`: the denial never returns.
    #[test]
    fn busy_limiter_counts_and_returns() {
        let _g = scene();
        let t0 = azos_decision::deny_dropped_total();
        azos_decision::set_irqs_off(never_free);
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            deny(82);
            deny(82);
            done.send(()).unwrap();
        });
        let returned = wait.recv_timeout(std::time::Duration::from_secs(20));
        assert!(returned.is_ok(), "a refusal waited for a holder that cannot run");
        assert!(written(82).is_empty(), "no bucket, no durable record");
        assert_eq!(azos_decision::deny_dropped_total() - t0, 2);
        azos_decision::set_irqs_off(masked);
        deny(83);
        assert_eq!(reports(0), vec![[Rule::CapDenial as u64, 2, 0]], "the drops are reported by rule, under no Domain");
        deny(83);
        assert_eq!(reports(0).len(), 1, "reported once");
    }

    /// A refusal is not a drop, and it does not owe the next denial anything.
    #[test]
    fn refusals_are_not_limited_and_not_touched() {
        let _g = scene();
        for _ in 0..BURST * 3 { deny(51); }
        let t0 = azos_decision::deny_dropped_total();
        let n: usize = BURST as usize * 10;
        for i in 0..n {
            record(Rule::DeadlineAdmission, Verdict::Refuse, 52, [7, 8, 9 + i as u64]);
        }
        let lim = Rule::RefusalLimited as u8;
        let got: Vec<_> =
            GOT.lock().unwrap().iter().filter(|r| r.1 == Verdict::Refuse as u8 && r.0 != lim).cloned().collect();
        assert_eq!(got.len(), n, "a refusal was dropped");
        assert!(got.iter().enumerate().all(|(i, r)| r.3 == [7, 8, 9 + i as u64]), "a refusal's numbers changed");
        assert_eq!(azos_decision::deny_dropped_total(), t0, "a refusal counted as a drop");
        // The denials' owed count is still owed.
        NOW.fetch_add(HZ, Ordering::Relaxed);
        deny(51);
        assert_eq!(*written(51).last().unwrap(), [1, 2, BURST * 2], "the owed count was spent on a refusal");
    }
}

/// The receipt of a refused run-time reservation (`rt_receipt::record_refusal`, once from `rt::reserve`'s refusal arm).
#[cfg(test)]
mod refusal_receipts {
    use super::rt_core::*;
    use super::rt_receipt::{held_by_row, record_refusal};
    use std::sync::Mutex;

    static GUARD: Mutex<()> = Mutex::new(());
    static GOT: Mutex<Vec<(u8, u8, u32, [u64; 3])>> = Mutex::new(Vec::new());

    fn sink(p: &azos_decision::ProvenanceRecord) {
        GOT.lock().unwrap().push((p.rule, p.verdict, p.subject, p.n));
    }

    const LIMIT: u32 = 700_000;
    const ASK: Ask = Ask { runtime_us: 300_000, period_us: 1_000_000, deadline_us: 0, band: false };

    /// Density, first fit, and on a refusal the one `record_refusal` call. Returns the sink's records and the ring total.
    fn reserve_model(tid: u32, ask: Ask, loads: &[HartLoad], mask: u64) -> (Result<usize, Refusal>, Vec<(u8, u8, u32, [u64; 3])>, u64) {
        azos_decision::set_durable_sink(sink);
        GOT.lock().unwrap().clear();
        let before = azos_decision::total();
        let res = density_ppm(ask.runtime_us, ask.period_us, ask.deadline_us)
            .and_then(|d| first_fit(loads, mask, d, ask.band, LIMIT));
        if let Err(why) = res {
            record_refusal(tid, why, ask, loads, mask, LIMIT);
        }
        let got = GOT.lock().unwrap().clone();
        (res, got, azos_decision::total() - before)
    }

    fn expect_one(got: &[(u8, u8, u32, [u64; 3])], tid: u32, n: [u64; 3]) {
        assert_eq!(got.len(), 1, "exactly one durable record per refusal: {got:?}");
        let rule = azos_decision::Rule::DeadlineAdmission as u8;
        let refuse = azos_decision::Verdict::Refuse as u8;
        assert_eq!(got[0], (rule, refuse, tid, n));
    }

    /// A reservation that does not fit leaves one record: budget and period asked, best room left (200 ms of the 1 s window: 800 000 ppm taken), reason no-room = 2 above bit 32.
    #[test]
    fn a_refused_reserve_leaves_exactly_one_durable_record() {
        let _g = GUARD.lock().unwrap();
        let loads = [HartLoad { total_ppm: DL_CAP_PPM as u32 - 200_000, band_ppm: 0 }, HartLoad { total_ppm: DL_CAP_PPM as u32 - 100_000, band_ppm: 0 }];
        let (res, got, _) = reserve_model(41, ASK, &loads, 0b11);
        assert_eq!(res, Err(Refusal::NoRoom));
        expect_one(&got, 41, [300_000, 1_000_000, 200_000 | 2 << 32]);
    }

    /// The band cap is the tighter room: 200 000 ppm under the cap although 400 000 ppm are free, reason band-cap = 3.
    #[test]
    fn a_band_refusal_names_the_band_room() {
        let _g = GUARD.lock().unwrap();
        let loads = [HartLoad { total_ppm: 600_000, band_ppm: 500_000 }];
        let ask = Ask { band: true, ..ASK };
        let (res, got, _) = reserve_model(42, ask, &loads, 0b1);
        assert_eq!(res, Err(Refusal::BandCap));
        expect_one(&got, 42, [300_000, 1_000_000, 200_000 | 3 << 32]);
    }

    #[test]
    fn an_admitted_reserve_leaves_none() {
        let _g = GUARD.lock().unwrap();
        let loads = [HartLoad { total_ppm: 500_000, band_ppm: 0 }];
        let (res, got, ring) = reserve_model(43, ASK, &loads, 0b1);
        assert_eq!(res, Ok(0));
        assert!(got.is_empty(), "an admitted reservation was recorded: {got:?}");
        assert_eq!(ring, 0);
        // An admission or a placement does not reach the sink. A denial does, under its rate limit.
        use azos_decision::{record, Rule, Verdict};
        for v in [Verdict::Admit, Verdict::Place] {
            record(Rule::DeadlineAdmission, v, 43, [1, 2, 3]);
        }
        assert!(GOT.lock().unwrap().is_empty(), "a verdict that is neither a refusal nor a denial reached the durable sink");
    }

    /// With the ring off (`DECISION_RECORDS_DEV=n`) the durable receipt is still written. With it on, the ring has the same refusal once.
    #[test]
    fn the_receipt_does_not_depend_on_the_ring() {
        let _g = GUARD.lock().unwrap();
        let loads = [HartLoad { total_ppm: 1_000_000, band_ppm: 0 }];
        let (res, got, ring) = reserve_model(44, ASK, &loads, 0b1);
        assert_eq!(res, Err(Refusal::NoRoom));
        expect_one(&got, 44, [300_000, 1_000_000, 2 << 32]);
        assert_eq!(azos_decision::ON, cfg!(feature = "decision-dev"));
        assert!(azos_decision::DURABLE);
        // One id claimed either way; the ring holds it only when it is built.
        assert_eq!(ring, 1, "ids claimed");
        assert_eq!(azos_decision::get(azos_decision::total()).is_some(), azos_decision::ON);
    }

    /// A malformed ask (no CPU in the mask, zero runtime) is a refusal, with nothing available and reason malformed = 1.
    #[test]
    fn a_malformed_ask_leaves_a_receipt() {
        let _g = GUARD.lock().unwrap();
        let ask = Ask { runtime_us: 0, ..ASK };
        let (res, got, _) = reserve_model(45, ask, &[HartLoad::default()], 0);
        assert_eq!(res, Err(Refusal::Malformed));
        expect_one(&got, 45, [0, 1_000_000, 1 << 32]);
    }

    /// Found by its id and by a filter on rule, verdict and subject. Its chain names the rule, the numbers and the reason.
    #[test]
    fn a_refused_reserve_resolves_through_the_query() {
        use azos_decision::{Filter, Rule, Verdict};
        let _g = GUARD.lock().unwrap();
        let loads = [HartLoad { total_ppm: DL_CAP_PPM as u32 - 200_000, band_ppm: 0 }];
        let before = azos_decision::total();
        let (res, _, _) = reserve_model(46, ASK, &loads, 0b1);
        assert_eq!(res, Err(Refusal::NoRoom));
        let mut ids = [0u64; 4];
        let f = Filter { rule: Some(Rule::DeadlineAdmission as u8), verdict: Some(Verdict::Refuse as u8), subject: Some(46), after: before };
        assert_eq!(azos_decision::query(&f, &mut ids), 1, "one refusal, one id");
        let p = azos_decision::lookup(ids[0]).expect("the id resolves");
        assert_eq!((p.rule, p.verdict, p.subject, p.n), (Rule::DeadlineAdmission as u8, Verdict::Refuse as u8, 46, [300_000, 1_000_000, 200_000 | 2 << 32]));
        let mut chain = String::new();
        p.write_chain(&mut chain).unwrap();
        assert!(chain.contains("numbers   runtime_us=300000 period_us=1000000 available_us=200000 reason=2(no-room)"), "{chain}");
    }

    /// [`REFUSAL_REASONS`] is in the order `Refusal::code` numbers them.
    #[test]
    fn the_decision_crate_names_every_refusal_reason() {
        for r in [Refusal::Malformed, Refusal::NoRoom, Refusal::BandCap, Refusal::Busy, Refusal::Levels, Refusal::ClassOff, Refusal::Envelope, Refusal::Unschedulable, Refusal::RunAhead] {
            assert_eq!(azos_decision::REFUSAL_REASONS[r.code() as usize], r.name());
        }
        assert_eq!(azos_decision::REFUSAL_REASONS.len(), 11);
    }

    /// Task `HELD_TID` sits in a Domain whose `rt_time` row caps one reservation at `ROW_CAP_PPM`. Any other task is in a `full` one. A no writes `Rule::EnvelopeRtTime`.
    const HELD_TID: u32 = 0xE1_0001;
    const FREE_TID: u32 = 0xE1_0002;
    const ROW_CAP_PPM: u32 = 200_000;
    static ASKED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    fn row_gate(a: azos_common::envelope::Ask) -> bool {
        use azos_common::envelope::Ask as A;
        ASKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match a {
            A::RtTimeDry { tid, density_ppm } => tid != HELD_TID || density_ppm <= ROW_CAP_PPM,
            A::RtTime { tid, density_ppm } if tid == HELD_TID && density_ppm > ROW_CAP_PPM => {
                azos_decision::record(
                    azos_decision::Rule::EnvelopeRtTime,
                    azos_decision::Verdict::Refuse,
                    tid,
                    [density_ppm as u64, ROW_CAP_PPM as u64, 1],
                );
                false
            }
            _ => true,
        }
    }

    /// Ask the row first and refuse as it says if it holds, else admit. On a refusal, one `record_refusal`.
    fn reserve_with_row(tid: u32, ask: Ask, loads: &[HartLoad], beside: u32, owes: u32) -> (Result<usize, Refusal>, Vec<(u8, u8, u32, [u64; 3])>, u64) {
        azos_decision::set_durable_sink(sink);
        GOT.lock().unwrap().clear();
        let before = azos_decision::total();
        let res = if let Some(why) = held_by_row(tid, ask.runtime_us, ask.period_us, ask.deadline_us, beside, owes) {
            Err(why)
        } else {
            density_ppm(ask.runtime_us, ask.period_us, ask.deadline_us)
                .and_then(|d| first_fit(loads, 0b1, d, ask.band, LIMIT))
        };
        if let Err(why) = res {
            record_refusal(tid, why, ask, loads, 0b1, LIMIT);
        }
        let got = GOT.lock().unwrap().clone();
        (res, got, azos_decision::total() - before)
    }

    /// A reservation the Domain's `rt_time` row holds is refused with `Refusal::Envelope` (reason 7, `envelope`): one gate record `Rule::EnvelopeRtTime`, none of `Rule::DeadlineAdmission`.
    /// **Canary.** `--features rt-envelope-canary` (`held_by_row` never asks): the held reservation is admitted, red.
    #[test]
    fn a_reservation_the_row_holds_is_refused_and_leaves_one_record() {
        let _g = GUARD.lock().unwrap();
        azos_common::envelope::set_ask_gate(row_gate);
        let loads = [HartLoad { total_ppm: 0, band_ppm: 0 }];
        ASKED.store(0, std::sync::atomic::Ordering::SeqCst);
        let (res, got, ring) = reserve_with_row(HELD_TID, ASK, &loads, 0, 0);
        azos_common::envelope::clear_ask_gate_for_test();
        let Err(why) = res else { panic!("a reservation of 300000 ppm went through a row that caps one at {ROW_CAP_PPM}") };
        assert_eq!(why, Refusal::Envelope);
        assert_eq!((why.status(), why.code(), why.name()), (azos_abi::error::Status::Denied, 7, "envelope"));
        assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 1, "one question per reservation");
        assert_eq!(ring, 1, "one refusal, one record");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, azos_decision::Rule::EnvelopeRtTime as u8, "the gate's record, not the admission's");
        assert_eq!(got[0].1, azos_decision::Verdict::Refuse as u8);
        assert!(got.iter().all(|r| r.0 != azos_decision::Rule::DeadlineAdmission as u8));

        // The same shape for a Domain of a `full` row is admitted, and asks once.
        azos_common::envelope::set_ask_gate(row_gate);
        ASKED.store(0, std::sync::atomic::Ordering::SeqCst);
        let (res, got, ring) = reserve_with_row(FREE_TID, ASK, &loads, 0, 0);
        azos_common::envelope::clear_ask_gate_for_test();
        assert_eq!(res, Ok(0));
        assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!((got.is_empty(), ring) == (true, 0), "an admitted reservation left a record: {got:?}");
    }

    /// What the Domain owes for threads that are gone is `RunAhead` only if the request fits without it, and either way one record is left.
    /// Mutants `rt-row-debt-is-denied`, `rt-row-debt-any-refusal`.
    #[test]
    fn debt_refusal_leaves_one_record() {
        use azos_decision::Rule::{DeadlineAdmission, EnvelopeRtTime};
        let _g = GUARD.lock().unwrap();
        let ask = Ask { runtime_us: 150_000, ..ASK };
        let mut seen = Vec::new();
        for (beside, owes) in [(0, 50_000), (0, 50_001), (50_001, 1), (100_000, 0)] {
            azos_common::envelope::set_ask_gate(row_gate);
            let (res, got, ring) = reserve_with_row(HELD_TID, ask, &[HartLoad::default()], beside, owes);
            azos_common::envelope::clear_ask_gate_for_test();
            assert_eq!(ring as usize, got.len());
            seen.push((res, got.iter().map(|r| (r.0, r.3[0])).collect::<Vec<_>>()));
        }
        assert_eq!(seen, [
            (Ok(0), vec![]),
            (Err(Refusal::RunAhead), vec![(DeadlineAdmission as u8, 150_000)]),
            (Err(Refusal::Envelope), vec![(EnvelopeRtTime as u8, 200_002)]),
            (Err(Refusal::Envelope), vec![(EnvelopeRtTime as u8, 250_000)]),
        ]);
    }

    /// A gate that refuses for a reason of its own (its queue is full) is no debt.
    #[test]
    fn full_queue_is_no_debt() {
        fn full(a: azos_common::envelope::Ask) -> bool {
            matches!(a, azos_common::envelope::Ask::RtTimeDry { .. })
        }
        let _g = GUARD.lock().unwrap();
        azos_common::envelope::set_ask_gate(full);
        let r = held_by_row(HELD_TID, 1, 1_000_000, 0, 0, 1);
        azos_common::envelope::clear_ask_gate_for_test();
        assert_eq!(r, Some(Refusal::Envelope));
    }

    /// A shape with no density is not asked. A build with no gate holds nothing. A reservation at the row's cap is let through.
    #[test]
    fn the_row_is_not_asked_about_a_malformed_shape_and_not_held_without_a_gate() {
        let _g = GUARD.lock().unwrap();
        azos_common::envelope::set_ask_gate(row_gate);
        ASKED.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(held_by_row(HELD_TID, 0, 1_000_000, 0, 0, 0), None, "a zero runtime");
        assert_eq!(held_by_row(HELD_TID, 2_000_000, 1_000_000, 0, 0, 0), None, "a runtime above the period");
        assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 0, "asked about a malformed shape");
        assert_eq!(held_by_row(HELD_TID, 200_000, 1_000_000, 0, 0, 0), None, "exactly the cap");
        assert_eq!(held_by_row(HELD_TID, 200_001, 1_000_000, 0, 0, 0), Some(Refusal::Envelope), "one ppm past the cap");
        azos_common::envelope::clear_ask_gate_for_test();
        assert_eq!(held_by_row(HELD_TID, 900_000, 1_000_000, 0, 0, 0), None, "no gate installed");
    }

    /// `record_refusal` for `Refusal::Envelope` writes none. The same call for another reason still writes the admission's.
    #[test]
    fn record_refusal_leaves_the_envelope_refusal_to_the_gate() {
        let _g = GUARD.lock().unwrap();
        azos_decision::set_durable_sink(sink);
        GOT.lock().unwrap().clear();
        let before = azos_decision::total();
        record_refusal(60, Refusal::Envelope, ASK, &[HartLoad::default()], 0b1, LIMIT);
        assert!(GOT.lock().unwrap().is_empty(), "the envelope refusal was recorded twice");
        assert_eq!(azos_decision::total(), before);
        record_refusal(60, Refusal::NoRoom, ASK, &[HartLoad::default()], 0b1, LIMIT);
        assert_eq!(GOT.lock().unwrap().len(), 1);
    }

    /// Both classes ask the row once, in `Asked::new`, before the critical section and the admission lock, and its refusal is the first step
    /// of the admission. Whitespace stripped so a reformat does not move the match.
    #[test]
    fn row_asked_once_before_locks() {
        let src = |s: &str| -> String { s.split_whitespace().collect() };
        let rt = src(include_str!("../../../../crates/core/sched/src/rt.rs"));
        let declare = src(include_str!("../../../../crates/core/sched/src/rt/declare.rs"));
        let row = src(include_str!("../../../../crates/core/sched/src/rt/row.rs"));
        assert_eq!(row.matches("held_by_row(").count(), 1, "one question per request");
        assert!(!rt.contains("held_by_row(") && !declare.contains("held_by_row("), "a request is asked for twice");
        assert!(row.contains("ifwas_booked||idx>=MAX_TASKS{None}"), "a bad slot is asked about");
        assert!(rt.contains("{reserve_asked(idx,r,&Asked::new(idx,r.runtime_us,r.period_us,r.deadline_us))}"));
        assert!(declare.contains("declare_booked(idx,level,runtime_us,period_us,false,&Asked::new(idx,runtime_us,period_us,0))"));
        for (s, open) in [(&rt, "fnreserve_asked("), (&declare, "fndeclare_booked(")] {
            let body = &s[s.find(open).expect(open)..];
            let at = |t: &str| body.find(t).unwrap_or_else(|| panic!("{open} lost `{t}`"));
            assert!(at("critical_section()") < at("letres_=(||{"));
            assert!(at("letres_=(||{ifletSome(why)=asked.held{returnErr(why);}") < at("admit_fit("), "something runs before the row's refusal");
        }
    }

    /// `reserve` calls `record_refusal` once, in the refusal arm, after the `ADMIT` lock is released.
    #[test]
    fn reserve_calls_record_refusal_once_from_its_refusal_arm() {
        let src = include_str!("../../../../crates/core/sched/src/rt.rs");
        let body = &src[src.find("fn reserve_asked(").expect("reserve")..];
        let body = &body[..body.find("\n}\n").expect("end of reserve")];
        assert_eq!(body.matches("record_refusal(").count(), 1, "reserve must record each refusal once");
        let call = body.find("record_refusal(").unwrap();
        let closure_end = body.find("})();").expect("the admission closure");
        let ok_arm = body.find("Ok((cpu, density, load)) =>").expect("the admitted arm");
        let err_arm = body.find("Err(why) =>").expect("the refusal arm");
        let line = body.find("admission REFUSED").expect("the refusal line");
        assert!(closure_end < ok_arm && ok_arm < err_arm, "arms out of order");
        assert!(err_arm < line && line < call, "the record is not in the refusal arm after its line");
    }
}

/// `current_cpu_id()` then `PER_CPU[cpu].current_idx` is two steps. A tick between them returns another hart's task. `scheduler::on_this_hart` masks interrupts across the pair.
#[cfg(test)]
mod percpu_accessor_window {
    use super::tid_lookup::{body, code};

    /// A hart-then-slot read of their own. Interrupts are already masked, or a stale hart only worsens a hint.
    const MASKED: &[(&str, &str)] = &[
        ("schedule", "called by the timer trap with interrupts masked"),
        ("on_this_hart", "the window itself"),
        ("here", "reads through on_this_hart"),
        ("task_entry_wrapper", "first instructions of a task, entered from the switch with interrupts off"),
        ("set_current_sched_params", "disable_all around the read and the writes"),
        ("set_current_partition", "disable_all around the read, for the tag cached under the id"),
        ("block_current", "disable_all at the top"),
        ("ktest_unswitched_block", "disable_all around the read; pinned by its ktest"),
        ("ipc_wake_target_cpu", "co-location hint of a wake: a stale hart costs a placement, never a wrong task"),
        ("task_running_on_other_hart", "documented snapshot: a stale answer costs one bounded spin or one block"),
    ];

    /// `current_cpu_id()` and, within the next few lines, a load of the per-hart slot or filter word.
    fn two_step_functions() -> Vec<String> {
        let c = code();
        let lines: Vec<&str> = c.lines().collect();
        let mut out = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            if !l.contains("current_cpu_id()") || l.contains("fn current_cpu_id") {
                continue;
            }
            let near = lines[i..lines.len().min(i + 6)].join("\n");
            if !(near.contains("current_idx.load(") || near.contains("current_filter.load(")) {
                continue;
            }
            // The enclosing function: the nearest `fn` above.
            let name = lines[..=i]
                .iter()
                .rev()
                .find_map(|p| p.find("fn ").map(|a| p[a + 3..].split(|ch: char| !(ch.is_alphanumeric() || ch == '_')).next().unwrap().to_string()))
                .unwrap_or_default();
            out.push(name);
        }
        out
    }

    /// The `schedule` entry of [`MASKED`] is checked where it runs: its first statement asserts interrupts are off.
    #[test]
    fn schedule_asserts_its_mask() {
        let src = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
        let body = &src[src.find("pub fn schedule() {").expect("schedule") + "pub fn schedule() {".len()..];
        let first = body.trim_start().lines().next().unwrap_or_default();
        assert!(first.starts_with("debug_assert!(!azos_arch::Interrupts::interrupts_enabled(&azos_arch::ARCH)"), "first statement: {first}");
    }

    #[test]
    fn no_accessor_reads_the_hart_id_and_then_the_slot_with_interrupts_on() {
        let bad: Vec<String> = two_step_functions()
            .into_iter()
            .filter(|f| !MASKED.iter().any(|(m, _)| m == f))
            .collect();
        assert!(
            bad.is_empty(),
            "these read `current_cpu_id()` and then a per-hart slot of their own; \
             go through `on_this_hart` / `here` / `my_idx` (or list the function in \
             MASKED with the reason interrupts are already off): {bad:?}"
        );
    }

    #[test]
    fn the_masked_list_names_only_functions_that_still_have_the_two_steps() {
        let have = two_step_functions();
        let stale: Vec<&str> = MASKED
            .iter()
            .map(|(m, _)| *m)
            .filter(|m| !["on_this_hart", "here"].contains(m) && !have.iter().any(|f| f == m))
            .collect();
        assert!(stale.is_empty(), "MASKED lists functions without the pattern (delete the entries): {stale:?}");
    }

    #[test]
    fn nothing_indexes_the_per_hart_table_by_an_inline_hart_read() {
        assert!(
            !["PER_CPU", "CPU_SCHED"].iter().any(|name| code().contains(&format!("{name}[current_cpu_id()]"))),
            "`PER_CPU[current_cpu_id()]` is the two-step in one expression"
        );
    }

    #[test]
    fn the_window_masks_between_the_id_and_the_table_read() {
        let c = code();
        let w = body(&c, "pub(crate) fn on_this_hart<R>(");
        let off = w.find("irq_off()").expect("on_this_hart no longer masks");
        let id = w.find("current_cpu_id()").expect("on_this_hart no longer reads the hart id");
        let read = w.find("read(cpu)").expect("on_this_hart no longer runs the read");
        let on = w.find("irq_restore(").expect("on_this_hart no longer restores");
        assert!(off < id && id < read && read < on, "mask, id, read, restore: {w}");
        assert!(
            w.contains("percpu-accessor-race-canary"),
            "the gate canary that removes the mask is gone: {w}"
        );
    }

    #[test]
    fn the_filter_verdicts_read_the_word_inside_the_window() {
        let c = code();
        let table = include_str!("../../../../crates/core/sched/src/scheduler/table.rs");
        let read = body(table, "fn with_current_filter<");
        assert!(read.contains("on_this_hart(|cpu| CPU_SCHED[cpu].current_filter.load(Ordering::Relaxed))"));
        assert!(body(&c, "pub(crate) fn here()").contains("on_this_hart(|cpu| (cpu, table::CPU_SCHED[cpu].current_idx.load("));
        for sig in [
            "pub fn current_syscall_verdict(",
            "pub fn current_iface_verdict(",
            "pub fn current_op_verdict(",
        ] {
            let b = body(&c, sig);
            assert!(b.contains("table::with_current_filter("), "{sig}: {b}");
        }
    }

    #[test]
    fn the_writers_act_through_a_slot_read_in_the_window() {
        let c = code();
        for sig in ["pub(crate) fn set_current_task_satp(", "pub fn set_current_user_info("] {
            let b = body(&c, sig);
            assert!(b.contains("my_idx()"), "{sig} writes through a slot read outside the window: {b}");
            assert!(!b.contains("current_cpu_id()"), "{sig}: {b}");
        }
    }
}

/// A thread or a fork is made Held and queued by its hand-off alone. In no queue it cannot run, so nothing ends it while its
/// creator still writes its slot, and what it was given (slot, place in the group) has one way back: its own exit.
#[cfg(test)]
mod thread_birth_order {
    use super::tid_lookup::{body, strip};

    fn process() -> String {
        strip(include_str!("../../../../crates/core/sched/src/process.rs"))
    }

    fn at(b: &str, s: &str) -> usize {
        b.find(s).unwrap_or_else(|| panic!("`{s}` left the function: {b}"))
    }

    /// Mutant `thread-queued-at-birth`.
    #[test]
    fn new_task_is_queued_last() {
        let c = process();
        for (sig, writes) in [
            ("pub fn thread_create_impl(", &["group::join(", "set_task_thread_info(", "set_clear_tid(", "fp::fork_copy(", "pac::inherit_from_current("][..]),
            ("fn fork_hooked_inner(", &["set_task_mem_row(", "set_task_user_info(", "set_task_mem(", "fp::fork_copy(", "pac::inherit_from_current("][..]),
        ] {
            let b = body(&c, sig);
            assert!(!b.contains("try_task_create"), "{sig} queues a task whose slot it still writes");
            let (made, released) = (at(b, "HeldChild::create("), at(b, "held.release("));
            for w in writes {
                assert!(made < at(b, w) && at(b, w) < released, "{sig}: `{w}` is outside the held window");
            }
        }
    }

    /// Mutants `refused-thread-kept`, `refused-fork-kept`.
    #[test]
    fn refused_child_ends_at_once() {
        let flat = |s: &str| -> String { s.split_whitespace().collect() };
        let c = process();
        assert!(flat(body(&c, "pub fn thread_create_impl(")).contains("if!before_release(child)||unlisted{held.cancel();returnAGAIN;}"));
        assert!(flat(body(&c, "fn fork_hooked_inner(")).contains("ifletSome(why)=refused{held.abandon();returnwhy;}"));
        let h = strip(include_str!("../../../../crates/core/sched/src/scheduler/held.rs"));
        assert!(flat(&h).contains("fndrop(&mutself){ifself.tid!=0{self.cancel();}}"), "a child neither released nor cancelled keeps its slot");
        let exit = body(&h, "fn cancel_child(");
        assert!(at(exit, "exit_if_forced()") < at(exit, "task_exit_with_code(-1)"), "a cancelled child ends by the common exit: {exit}");
    }

    /// The creator, not the parent: a thread has no parent and a fork by a thread is its process's. Mutant `held-by-anyone`.
    #[test]
    fn only_creator_finishes_held_child() {
        let h = strip(include_str!("../../../../crates/core/sched/src/scheduler/held.rs"));
        let b = body(&h, "fn held_by(");
        assert!(b.contains("slot_holds(idx, tid)") && b.contains("TaskState::Held") && b.contains("CREATOR[idx].load(Ordering::Relaxed) == creator"), "{b}");
        assert!(body(&h, "fn cancel_on_exit(").contains("CREATOR[idx].load(Ordering::Relaxed) != owner"));
        let m = strip(include_str!("../../../../crates/core/sched/src/scheduler/mod.rs"));
        let f = body(&m, "fn finish_child(");
        assert!(at(f, "PoolGuard::acquire()") < at(f, "held::held_by(idx, tid, current_task_tid())")
            && at(f, "held::held_by(") < at(f, "prepare(") && at(f, "prepare(") < at(f, "cpu_enqueue("), "{f}");
    }

    /// A thread its creator refuses ends alone: the mark is there before it is queued to end, and an exit that finds it does not end
    /// the process. Mutant `refused-thread-ends-process`.
    #[test]
    fn refused_thread_ends_alone() {
        let h = strip(include_str!("../../../../crates/core/sched/src/scheduler/held.rs"));
        let b = body(&h, "fn cancel_child(");
        assert!(at(b, "finish_child(") < at(b, "group::lead_of_idx(idx) != 0") && at(b, "group::lead_of_idx(idx) != 0") < at(b, "group::mark_thread_only(idx)"));
        let l = strip(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
        assert!(body(&l, "unsafe fn group_exit(").contains("if !crate::group::take_thread_only(idx) && crate::group::begin_exit(lead, code)"));
    }

    /// Whoever sees a slot held sees who made it: the creator is written in the pool lock's hold that fills the slot, before its state.
    /// Mutant `held-creator-late`.
    #[test]
    fn held_slot_names_its_creator() {
        let l = strip(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
        let b = body(&l, "pub(super) fn try_task_create_in_state(");
        assert!(at(b, "PoolGuard::acquire()") < at(b, "held::made_by_caller(idx)") && at(b, "held::made_by_caller(idx)") < at(b, "reused_in("));
    }

    /// x86_64: a non-canonical entry would make the first `iretq` fault in ring 0.
    #[test]
    fn non_canonical_entry_refused_early() {
        let c = process();
        let b = body(&c, "pub fn thread_create_impl(");
        assert!(at(b, "!azos_arch::cpu::is_canonical_user(entry)") < at(b, "HeldChild::create("), "the entry is checked after the thread exists: {b}");
    }

    #[test]
    fn hand_off_precedes_any_exit() {
        let c = process();
        let b = body(&c, "pub(crate) fn fork_child_entry(");
        let first_exit = ["exit_if_forced(", "sret_to_user_forked(", "task_exit"].iter().filter_map(|s| b.find(s)).min().expect("the entry has no exit at all");
        assert!(at(b, "take_current_task_fork_ctx()") < first_exit, "the child can exit or enter user mode before its hand-off: {b}");
    }
}

/// Which task runs a reservation whose holder is blocked in a chain of calls.
#[cfg(test)]
mod proxy_tests {
    use super::rt_core::proxy_chain;

    /// Tasks 0..8: `blocked[t]`, `calls[t]` (the server `t` is blocked calling), `reserved[t]`.
    struct Chain {
        blocked: [bool; 8],
        calls: [Option<usize>; 8],
        reserved: [bool; 8],
    }

    impl Chain {
        fn proxy(&self, holder: usize, depth: usize) -> Option<usize> {
            proxy_chain(holder, depth, |t| self.blocked[t], |t| self.calls[t], |t| self.reserved[t])
        }
    }

    const A: usize = 1;
    const B: usize = 2;
    const C: usize = 3;

    /// A calls B, which calls C: A's reservation runs C, then B once C has answered. An active server at the end runs on its own.
    /// **Canary** `rt-proxy-canary` (`cargo test --features rt-proxy-canary`): no proxy is ever found, and this test goes red.
    #[test]
    fn a_passive_server_runs_on_the_reservation_of_the_call_it_serves() {
        let mut c = Chain { blocked: [false; 8], calls: [None; 8], reserved: [false; 8] };
        c.reserved[A] = true;
        c.blocked[A] = true;
        c.calls[A] = Some(B);
        c.blocked[B] = true;
        c.calls[B] = Some(C);
        assert_eq!(c.proxy(A, 16), Some(C), "two hops: the server at the end of the chain");
        // C answers B: B runs again, on A's reservation.
        c.blocked[B] = false;
        c.calls[B] = None;
        assert_eq!(c.proxy(A, 16), Some(B));
        // An active server serves on its own reservation.
        c.reserved[B] = true;
        assert_eq!(c.proxy(A, 16), None);
        // A runs: nothing to proxy.
        c.reserved[B] = false;
        c.blocked[A] = false;
        assert_eq!(c.proxy(A, 16), None);
    }

    /// The chain is followed only through calls, only `depth` hops, and never around a cycle.
    #[test]
    fn the_chain_stops_at_anything_but_a_call_at_the_depth_and_at_a_cycle() {
        let mut c = Chain { blocked: [true; 8], calls: [None; 8], reserved: [false; 8] };
        c.reserved[A] = true;
        // A blocked on something that is not a call (a futex, its accept).
        assert_eq!(c.proxy(A, 16), None);
        // A -> B -> C -> 4 -> 5, all blocked but 5.
        c.calls[A] = Some(B);
        c.calls[B] = Some(C);
        c.calls[C] = Some(4);
        c.calls[4] = Some(5);
        c.blocked[5] = false;
        assert_eq!(c.proxy(A, 4), Some(5));
        assert_eq!(c.proxy(A, 3), None, "longer than the depth");
        // B waits on something else: the chain ends there, blocked.
        c.calls[B] = None;
        assert_eq!(c.proxy(A, 16), None);
        // A cycle back to the holder.
        c.calls[B] = Some(A);
        assert_eq!(c.proxy(A, 16), None);
    }
}

/// What a proxy has spent on the call it serves, kept across the runs it is switched away and back.
#[cfg(test)]
mod call_budget_tests {
    use super::rt_core::{call_over, proxy_run_bound, CallMeter};

    // Handles: a generation above the record index; only the low 32 bits key.
    const KEY: u64 = 0x0000_0207;
    const OTHER: u64 = 0x0000_0307;
    const LIMIT: u64 = 2_000;

    /// A server switched away and back adds its runs up, and the bound fires at the total. A new call starts from nothing.
    /// **Canary** `ipc-budget-canary` (`cargo test --features ipc-budget-canary`): no call is ever over its budget and this goes red.
    #[test]
    fn proxy_runs_sum_to_budget() {
        let mut m = CallMeter::NONE;
        assert!(!call_over(m, KEY, LIMIT), "nothing spent");
        m = m.charge(KEY, 700);
        assert_eq!(m.spent(KEY), 700);
        assert!(!call_over(m, KEY, LIMIT));
        m = m.charge(KEY, 1_000);
        assert_eq!(m.spent(KEY), 1_700, "the second run adds to the first");
        assert!(!call_over(m, KEY, LIMIT), "300 ticks left");
        m = m.charge(KEY, 300);
        assert!(call_over(m, KEY, LIMIT), "exactly the budget is the budget spent");
        assert_eq!(m.spent(OTHER), 0, "another call has spent nothing");
        assert!(!call_over(m, OTHER, LIMIT));
        m = m.charge(OTHER, 5);
        assert_eq!(m.spent(OTHER), 5, "a new call starts from nothing");
        assert_eq!(m.spent(KEY), 0, "and the old call's total is gone");
        assert!(!call_over(m, OTHER, LIMIT));
        assert!(!call_over(CallMeter::NONE.charge(KEY, 9_999), KEY, 0), "no budget declared: never over");
    }

    /// The number a call is admitted against is the number it is held to: a server that states only its call budget is over it once it has
    /// spent that much, and the kernel reads the limit from nowhere else. A server with a reservation of its own has no turn.
    ///
    /// **Canary** `ipc-budget-canary`: the server is never over. Mutation: read another word than the scheduling context's in `call_limit`.
    #[test]
    fn admitted_budget_is_enforced() {
        use super::rt_core::turn_limit;
        use super::sc::{Class, SchedContext};
        const HZ: u64 = 10_000_000;
        let sc = SchedContext::new(Class::Fair);
        assert_eq!(turn_limit(sc.call_budget_us(), HZ), 0, "none declared");
        sc.set_call_budget(200);
        let limit = turn_limit(sc.call_budget_us(), HZ);
        assert_eq!(limit, 2_000);
        assert!(!call_over(CallMeter::NONE.charge(KEY, limit - 1), KEY, limit));
        assert!(call_over(CallMeter::NONE.charge(KEY, limit), KEY, limit));
        sc.set_times(500, 1_000, 1_000);
        assert_eq!(turn_limit(sc.call_budget_us(), HZ), 0, "its own period bounds it");
        let rt: String = include_str!("../../../../crates/core/sched/src/rt.rs").split_whitespace().collect();
        let body = &rt[rt.find("fncall_limit(").expect("call_limit")..];
        assert!(body[..body.find("fncall_key(").expect("the next item")].contains("sc.call_budget_us()"));
    }

    /// The enforcement instant is the sooner of the reservation's and the call's, never 0.
    #[test]
    fn run_bound_takes_sooner_budget() {
        let m = CallMeter::NONE.charge(KEY, 1_500);
        assert_eq!(proxy_run_bound(10_000, m, KEY, LIMIT), 500, "the call has 500 left, the reservation 10,000");
        assert_eq!(proxy_run_bound(300, m, KEY, LIMIT), 300, "the reservation runs out first");
        assert_eq!(proxy_run_bound(10_000, m, KEY, 0), 10_000, "no per-call budget: the reservation's");
        assert_eq!(proxy_run_bound(10_000, m, OTHER, LIMIT), LIMIT, "a new call has all of it");
        let spent = m.charge(KEY, 600);
        assert_eq!(proxy_run_bound(10_000, spent, KEY, LIMIT), 1, "an overspent call is armed for the next tick");
        assert_eq!(proxy_run_bound(0, m, KEY, LIMIT), 1);
    }

    /// The total saturates. A call that spent 2^32 ticks is over every budget that fits.
    #[test]
    fn the_total_saturates() {
        let m = CallMeter::NONE.charge(KEY, u64::MAX).charge(KEY, 1);
        assert_eq!(m.spent(KEY), 0xFFFF_FFFF);
        assert!(call_over(m, KEY, 1 << 40), "a budget past the word is capped, so the call is over");
    }
}

/// `exec_commit` calls the exec hook before the old space goes, and the kernel's hook runs `memobj_exec` and forgets the handle mask. A missed call leaves a record naming a destroyed root.
#[cfg(test)]
mod exec_hook {
    use super::tid_lookup::strip as code;

    #[test]
    fn exec_commit_runs_memobj_hook() {
        let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
        let from = process.find("pub fn exec_commit").expect("exec_commit moved");
        let body = &process[from..];
        let commit = &body[..body.find("\n}\n").expect("exec_commit has no end")];
        let at = |needle: &str| commit.find(needle).unwrap_or_else(|| panic!("exec_commit no longer calls {needle}"));
        // The new space is current before the hook runs. The old space is handed over only after it.
        assert!(
            at("set_current_user_info(") < at("invoke_task_exec_hook(") && at("invoke_task_exec_hook(") < at("set_current_task_exec_slots("),
            "the exec hook must run after the new space is current and before the old one is handed over"
        );
        let boot = code(include_str!("../../../../kernel/src/boot/sched/task.rs"));
        assert!(boot.contains("carried: azos_ipc::endpoint::label::carry,"), "a thread's exec sheds what the thread had read");
        assert!(
            boot.contains("exec: task_execed,") && boot.contains("azos_sched::install_task_hooks(&TASK_HOOKS)"),
            "the kernel no longer installs its exec hook"
        );
        let hook = &boot[boot.find("fn task_execed(").expect("task_execed moved")..];
        let hook = &hook[..hook.find("\n}\n").expect("task_execed has no end")];
        for call in ["azos_caps::cap_store::forget_handle_mask(tid);", "azos_ipc::task_exec(tid, old_root);", "azos_syscall::file_lease::image_replaced(tid);"] {
            assert!(hook.contains(call), "the exec hook no longer calls {call}");
        }
        let ipc = code(include_str!("../../../../crates/core/ipc/src/lib.rs"));
        let ipc = &ipc[ipc.find("pub fn task_exec(").expect("task_exec moved")..];
        let ipc = &ipc[..ipc.find("\n}\n").expect("task_exec has no end")];
        for call in ["memobj::memobj_exec(tid, old_root);", "fastcall::image_replaced(tid);"] {
            assert!(ipc.contains(call), "the ipc exec hook no longer calls {call}");
        }
    }

    /// The old image's locks are handed over while its words can still be reached. Mutant `exec-locks-kept`.
    #[test]
    fn exec_releases_the_locks_first() {
        let process = code(include_str!("../../../../crates/core/sched/src/process.rs"));
        let commit = &process[process.find("pub fn exec_commit").expect("exec_commit moved")..];
        let commit = &commit[..commit.find("\n}\n").expect("exec_commit has no end")];
        let at = |needle: &str| commit.find(needle).unwrap_or_else(|| panic!("exec_commit no longer calls {needle}"));
        assert!(at("release_image_locks();") < at("set_current_user_info("), "the robust list is read through the new image's root");
        assert!(at("release_image_locks();") < at("group::on_exec();"), "the list's head is cleared before it is walked");
        let life = code(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
        let locks = &life[life.find("fn release_image_locks(").expect("release_image_locks moved")..];
        let locks = &locks[..locks.find("\n}\n").expect("release_image_locks has no end")];
        let (robust, pi) = (locks.find("robust_list_exit(").expect("no robust walk"), locks.find("release_pi_futexes(").expect("no PI hand-over"));
        assert!(robust < pi, "the walk marks the word before the graph gives it away");
    }

    /// A leader waits for its threads: what it holds goes to them before, whether its list could be read or not, and it owns no more.
    /// Mutant `leader-keeps-pi`.
    #[test]
    fn leader_gives_locks_before_waiting() {
        let life = code(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
        let exit = &life[life.find("unsafe fn group_exit(").expect("group_exit moved")..];
        let exit = &exit[..exit.find("\n}\n").expect("group_exit has no end")];
        let at = |needle: &str| exit.find(needle).unwrap_or_else(|| panic!("group_exit no longer has {needle}"));
        let walk = at("robust_list_exit(idx, tid, lead);");
        let gives = at("classes::release_pi_futexes(idx, true);");
        assert!(walk < gives && gives < at("while crate::group::live_members(lead) > 1"));
    }

    /// The leader that takes a thread's new image had ended its own code: it can own PI futexes before the image runs. Mutant
    /// `handed-image-owns-no-pi`.
    #[test]
    fn handed_image_can_own_locks() {
        let exec = code(include_str!("../../../../crates/core/sched/src/scheduler/exec.rs"));
        let b = &exec[exec.find("fn enter_if_handed(").expect("enter_if_handed moved")..];
        let at = |needle: &str| b.find(needle).unwrap_or_else(|| panic!("enter_if_handed no longer has {needle}"));
        assert!(at("holds_image(lead)") < at("classes::owns_pi_futexes_again(idx);") && at("owns_pi_futexes_again(idx);") < at("restart_stack("));
    }

    /// A stop that came with a thread's image ends the leader before user mode. Mutant `exec-stop-ignored`.
    #[test]
    fn handed_image_checks_for_stop() {
        let exec = code(include_str!("../../../../crates/core/sched/src/scheduler/exec.rs"));
        let enter = &exec[exec.find("fn enter_handed(").expect("enter_handed moved")..];
        let enter = &enter[..enter.find("\n}\n").expect("enter_handed has no end")];
        let at = |needle: &str| enter.find(needle).unwrap_or_else(|| panic!("enter_handed no longer calls {needle}"));
        assert!(at("image.enter(ended)") < at("exit_if_forced();") && at("exit_if_forced();") < at("take_current_task_exec_ctx()"));
    }

    /// Native and Linux forks both end in this hook. Without the call a child's inherited handle words name nothing.
    #[test]
    fn fork_hook_gives_the_mask() {
        let boot = code(include_str!("../../../../kernel/src/boot/sched/task.rs"));
        assert!(boot.contains("fork: azos_ipc::task_fork_grant,"), "the kernel no longer installs its fork hook");
        let ipc = code(include_str!("../../../../crates/core/ipc/src/lib.rs"));
        let hook = &ipc[ipc.find("pub fn task_fork_grant(").expect("task_fork_grant moved")..];
        let hook = &hook[..hook.find("\n}").expect("task_fork_grant has no end")];
        assert!(hook.contains("cap_store::inherit_handle_mask(parent_tid, child_tid);"), "a fork child draws its own mask");
    }

    /// Only a personality forks: every line of the fork hook is compiled out of a native kernel. Mutants
    /// `fork-hook-native`, `fork-hook-slot-native`.
    #[test]
    fn fork_hook_is_personality_only() {
        let boot = code(include_str!("../../../../kernel/src/boot/sched/task.rs"));
        let hooks = code(include_str!("../../../../crates/core/sched/src/task_hooks.rs"));
        for (name, src, uses) in [("boot/sched/task.rs", &boot, 1), ("task_hooks.rs", &hooks, 4)] {
            let lines: Vec<&str> = src.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            let at: Vec<usize> = (1..lines.len())
                .filter(|&i| ["fork:", "pub fork:", "if !cfg!(feature = \"task-hook-unset-canary\")"].iter().any(|p| lines[i].starts_with(p)))
                .collect();
            assert_eq!(at.len(), uses, "{name}: the fork hook's lines moved");
            for i in at {
                assert!(
                    lines[i - 1].starts_with("#[cfg(any(") && lines[i - 1].contains("\"personality-linux\", feature = \"personality-foreign\""),
                    "{name}: {} is in a native kernel", lines[i]
                );
            }
        }
    }
}

const _: () = assert!(azos_sched_core::API_LEVEL == 5);
