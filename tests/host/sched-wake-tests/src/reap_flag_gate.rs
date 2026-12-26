// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The reap flag gate of the task sched word.

use super::task::sched_word::{self, reap_orphaned_stamp, wake_transition, WakeTransition};
use super::task::TaskState;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const SCHED: &str = concat!(
    include_str!("../../../../crates/core/sched/src/scheduler/mod.rs"),
    include_str!("../../../../crates/core/sched/src/scheduler/wake.rs"),
    include_str!("../../../../crates/core/sched/src/scheduler/ipc_fast.rs"),
    include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"),
    include_str!("../../../../crates/core/sched/src/scheduler/budget.rs"),
    include_str!("../../../../crates/core/sched/src/scheduler/donation.rs"),
);
const RT: &str = include_str!("../../../../crates/core/sched/src/rt.rs");

fn body_of(src: &'static str, sig: &str) -> &'static str {
    let start = src.find(sig).unwrap_or_else(|| panic!("`{sig}` not found"));
    let rest = &src[start..];
    let end = rest.find("\n}\n").expect("function end");
    &rest[..end]
}

/// Code lines only: a comment that names a call must not satisfy a check.
fn code(body: &str) -> String {
    body.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_unsaved_stamp_sets_the_flag_unconditionally() {
    let b = code(body_of(SCHED, "fn note_unsaved_stamp("));
    let store = b.find("STAMP_PENDING.store(true").expect("the stamp site must set the flag");
    // The store must not sit under a `#[cfg(...)]` of its own: the line
    // before it is the reap-event mark, which is the only gated line.
    let before = b[..store].trim_end();
    let last = before.lines().last().unwrap_or("");
    assert!(!last.trim_start().starts_with("#[cfg"),
            "the flag store is compiled out in some build: `{last}`");
}

#[test]
fn each_stamping_waker_reports_its_stamp() {
    let src = code(SCHED);
    assert_eq!(src.matches("wake_transition(").count(), 3, "a new waker must be reviewed here");
    // One definition plus one call per waker.
    assert_eq!(src.matches("note_unsaved_stamp(").count(), 4,
               "every wake_transition caller must call note_unsaved_stamp");
    // And in that order inside each waker.
    let mut from = 0;
    for _ in 0..3 {
        let w = from + src[from..].find("wake_transition(").unwrap();
        let n = w + src[w..].find("note_unsaved_stamp(").expect("note after the transition");
        let next = src[w + 1..].find("wake_transition(").map(|x| x + w + 1);
        if let Some(nx) = next {
            assert!(n < nx, "a waker stamps without reporting it before the next waker");
        }
        from = w + 1;
    }
}

#[test]
fn the_sweep_runs_only_when_flagged_and_reflags_what_it_leaves() {
    let tick = code(body_of(SCHED, "pub fn reap_stamped_sleepers("));
    let swap = tick.find("STAMP_PENDING.swap(false").expect("the flag is taken first");
    let gate = tick.find("if _pending").expect("the walk is gated on the flag");
    let sweep = tick.find("reap_sweep()").expect("the walk");
    assert!(swap < gate && gate < sweep, "swap, then test, then walk");
    assert_eq!(tick.matches("reap_sweep()").count(), 1, "no ungated walk");
    // The safety net is the idle task's, never the tick's.
    assert!(!tick.contains("reap_idle"), "the tick runs the idle walk");
    let walk = code(body_of(SCHED, "fn reap_sweep("));
    let again = walk.find("Reap::Again").expect("a stamp still switching away");
    assert!(walk[again..].contains("STAMP_PENDING.store(true"),
            "a stamp left for later must keep the next tick walking");
}

/// The protocol the gate relies on, through the kernel's own transitions:
/// a tick that lands between a waker's stamp and its flag store misses the
/// stamp; the store makes the next tick reap it. `flag` stands for
/// `STAMP_PENDING`, `tick` for `reap_stamped_sleepers`.
#[test]
fn a_stamp_flagged_late_is_reaped_one_tick_later() {
    let w = AtomicU32::new(sched_word::pack(TaskState::Blocked));
    let flag = AtomicBool::new(false);
    let tick = |w: &AtomicU32| flag.swap(false, Ordering::AcqRel) && reap_orphaned_stamp(w, w.load(Ordering::Acquire));

    // The waker stamps a target that is still switching away.
    assert_eq!(wake_transition(&w, || true, || true, false, || false), WakeTransition::Stamped);
    // A tick before the waker's flag store: gated out, nothing delivered.
    assert!(!tick(&w));
    assert_eq!(sched_word::state_of(w.load(Ordering::Acquire)), TaskState::Blocked);
    // The waker's `note_unsaved_stamp`; the target has parked since.
    flag.store(true, Ordering::Release);
    assert!(tick(&w), "the next tick must deliver the wake");
    assert_eq!(sched_word::state_of(w.load(Ordering::Acquire)), TaskState::Ready);
    // Nothing left: the following tick neither walks nor reaps.
    assert!(!tick(&w));
}

#[test]
fn the_rt_set_is_empty_exactly_when_the_flag_is_clear() {
    let it = code(body_of(RT, "fn set_iter("));
    assert!(it.contains("& F_RESV != 0"), "set_iter must test F_RESV");
    // reserve: slot first, flag second (a reader seeing the flag sees the slot).
    let res = code(body_of(RT, "fn reserve_asked("));
    let slot = res.find("set_of(cpu)[k].store(idx").expect("the slot store");
    let flag = res.find("fetch_or(F_RESV").expect("the flag set");
    assert!(slot < flag, "F_RESV is set before the slot it announces");
    // release: the flag is cleared only once every slot is empty.
    let rel = code(body_of(RT, "fn clear_resv_if_empty("));
    let empty = rel.find(".all(|s| s.load(Ordering::Relaxed) == usize::MAX)").expect("emptiness test");
    let clear = rel.find("fetch_and(!F_RESV").expect("the flag clear");
    assert!(empty < clear, "F_RESV is cleared without checking the set is empty");
    // Nothing else clears the flag.
    assert_eq!(code(RT).matches("!F_RESV").count(), 1, "a second F_RESV clear site");
}

const SYSTEM: &str = include_str!("../../../../kernel/src/tasks/system.rs");

/// The count the idle walk skips on is bumped by the transition itself,
/// for the `!saved` stamp only (the state the reaper acts on), so a waker
/// that forgets `note_unsaved_stamp` cannot hide its stamp from it.
/// Canary: delete the `REAPABLE_STAMPS.fetch_add` in `wake_transition`.
#[test]
fn every_reapable_stamp_moves_the_idle_count() {
    let before = sched_word::reapable_stamps();
    let w = AtomicU32::new(sched_word::pack(TaskState::Blocked));
    assert_eq!(wake_transition(&w, || true, || true, false, || false), WakeTransition::Stamped);
    let after = sched_word::reapable_stamps();
    assert!(after != before, "an unswitched-block stamp left the count unchanged");
    // A saved task is dispatched, a running one stamped for its own
    // commit to consume: neither is the reaper's, and other tests running
    // in parallel may bump the count, so only the stamp case is asserted.
    let r = AtomicU32::new(sched_word::pack(TaskState::Running));
    assert_eq!(wake_transition(&r, || true, || true, true, || true), WakeTransition::Stamped);
}

/// The idle walk: skipped on one load when the count has not moved or
/// the tick owns a flagged stamp; each slot reaped with interrupts masked
/// (the tick's own condition); the count marked swept only when no slot
/// was left for later; never called from the tick.
#[test]
fn the_idle_walk_is_gated_masked_and_bounded() {
    let gate = code(body_of(SCHED, "pub fn reap_idle_sweep("));
    let load = gate.find("reapable_stamps()").expect("the count is read");
    let skip = gate.find("IDLE_SWEPT.load(").expect("compared with the last walk");
    let pend = gate.find("STAMP_PENDING.load(").expect("a flagged stamp is the tick's");
    let walk = gate.find("reap_idle_walk(").expect("the walk");
    assert!(load < walk && skip < walk && pend < walk, "the walk runs before its skip tests");
    let w = code(body_of(SCHED, "fn reap_idle_walk("));
    let lp = w.find("for i in 0..MAX_TASKS").expect("one bounded pass");
    let look = w.find("if !looks_reapable(i)").expect("unstamped slots skipped unmasked");
    let mask = w.find("ARCH.disable_all()").expect("masked like the ISR");
    assert!(lp < look && look < mask, "the read-only look precedes the masked window");
    let lr = code(body_of(SCHED, "fn looks_reapable("));
    assert!(lr.contains("TASK_VALID[i]") && lr.contains("WAKE_STAMP != 0")
            && lr.contains("TaskState::Blocked"), "looks_reapable is not reap_one's own test");
    let reap = w.find("reap_one(i)").expect("the slot");
    let unmask = w.find("ARCH.restore(").expect("unmasked between slots");
    assert!(lp < mask && mask < reap && reap < unmask, "each slot is reaped with interrupts masked");
    let again = w.find("Reap::Again => again = true").expect("a slot left for later");
    let mark = w.find("IDLE_SWEPT.store(").expect("the count marked swept");
    assert!(again < mark && w[..mark].contains("if !again"), "a pass with a slot left marks the count swept");
    assert_eq!(code(SCHED).matches("reap_idle_walk(").count(), 2, "one definition, one caller");
    assert!(!code(body_of(SCHED, "pub fn reap_stamped_sleepers(")).contains("reap_idle"));
}

/// The idle loop (one body for every ISA) runs the net and yields to
/// what it woke before going back to `wfi`. Canary: drop either call.
#[test]
fn both_idle_loops_run_the_net_and_yield() {
    let src = code(SYSTEM);
    for f in ["pub(crate) fn idle_task("] {
        let b = code(body_of(SYSTEM, f));
        let call = b.find("if azos_sched::scheduler::reap_idle_sweep() {").unwrap_or_else(|| panic!("{f} does not run the net"));
        assert!(b[call..].trim_start_matches("if azos_sched::scheduler::reap_idle_sweep() {").trim_start().starts_with("azos_sched::task_yield();"),
                "{f} sleeps on a task the net just woke");
    }
    assert_eq!(src.matches("reap_idle_sweep()").count(), 1);
}

/// A forgotten flag: the tick never walks, the idle walk delivers the wake.
/// `flag` is `STAMP_PENDING`, `swept` is `IDLE_SWEPT`; the transitions and
/// the count are the kernel's own.
#[test]
fn a_stamp_whose_flag_was_forgotten_is_reaped_when_idle() {
    let w = AtomicU32::new(sched_word::pack(TaskState::Blocked));
    let flag = AtomicBool::new(false);
    let swept = AtomicU32::new(sched_word::reapable_stamps());
    assert_eq!(wake_transition(&w, || true, || true, false, || false), WakeTransition::Stamped);
    // No `note_unsaved_stamp`: every tick is gated out.
    for _ in 0..3 {
        assert!(!(flag.swap(false, Ordering::AcqRel) && reap_orphaned_stamp(&w, w.load(Ordering::Acquire))));
    }
    // The hart goes idle; the target has parked.
    let seen = sched_word::reapable_stamps();
    assert!(seen != swept.load(Ordering::Relaxed) && !flag.load(Ordering::Acquire),
            "the idle skip test hides the stamp");
    assert!(reap_orphaned_stamp(&w, w.load(Ordering::Acquire)), "the idle walk must deliver the wake");
    swept.store(seen, Ordering::Relaxed);
    assert_eq!(sched_word::state_of(w.load(Ordering::Acquire)), TaskState::Ready);
}

/// Teardown, off the task list, notice: a parent on another CPU may reap in the instant the notice is out.
#[test]
fn ended_task_unlisted_before_notice() {
    let exit = code(body_of(SCHED, "pub fn task_exit_with_code("));
    let at = |what: &str| exit.find(what).unwrap_or_else(|| panic!("`{what}` not found"));
    let (teardown, unlisted, notice) = (at("release_address_space_at_exit(idx)"), at("view_note(idx)"), at("note_exit(idx, code)"));
    assert!(teardown < unlisted, "the row goes only once nothing of the task is left");
    assert!(unlisted < notice, "a reaped child is still on the task list");
}

/// The end of a Domain is recorded, its parent gets the notice, and then its ports are told: a parent that waits for a subtree and is woken
/// by the last notice finds that all ended, and does not sleep a whole turn more.
#[test]
fn end_recorded_before_notice() {
    let exit = code(body_of(SCHED, "pub fn task_exit_with_code("));
    let at = |what: &str| exit.find(what).unwrap_or_else(|| panic!("`{what}` not found"));
    let (recorded, notice, told) = (at("domain::record_end("), at("note_exit(idx, code)"), at("domain::tell_end("));
    assert!(recorded < notice && notice < told);
}
