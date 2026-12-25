// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::psi::*;
use std::sync::atomic::{AtomicU32, Ordering};

type T = Table<2, 4, 3>;

const MARKS: Marks = Marks { warn: 100, crit: 400, hyst: 30 };

#[test]
fn two_ready_tasks_one_stall() {
    let t = T::new();
    t.ready(1, 10);
    t.ready(1, 20);
    t.unready(1, 30);
    t.unready(1, 50);
    assert_eq!(t.sample(1, 50).some, 40);
    assert_eq!(t.sample(1, 90).some, 40, "nothing waits after the last one left");
}

#[test]
fn a_task_ready_then_run() {
    let t = T::new();
    t.ready(2, 10);
    t.unready(2, 25);
    t.switched(0, Some(2), 25);
    t.switched(0, None, 60);
    let s = t.sample(2, 100);
    assert_eq!((s.some, s.run, s.busy), (15, 35, 50));
}

#[test]
fn open_stall_counts_to_now() {
    let t = T::new();
    t.ready(0, 10);
    assert_eq!(t.sample(0, 25).some, 15);
    assert_eq!(t.sample(0, 40).some, 30);
    t.unready(0, 40);
    assert_eq!(t.sample(0, 100).some, 30);
}

#[test]
fn busy_unions_states() {
    let t = T::new();
    t.switched(0, Some(1), 0);
    t.ready(1, 20);
    t.unready(1, 60);
    t.switched(0, None, 100);
    let s = t.sample(1, 100);
    assert_eq!((s.some, s.run, s.busy), (40, 100, 100));
}

#[test]
fn cpus_share_one_stall() {
    let t = T::new();
    t.ready(1, 10);
    t.ready(1, 20);
    t.unready(1, 30);
    t.unready(1, 50);
    t.switched(0, Some(1), 0);
    t.switched(1, Some(1), 40);
    t.switched(0, None, 60);
    t.switched(1, None, 90);
    let s = t.sample(1, 100);
    assert_eq!((s.some, s.run), (40, 90), "the Domain ran while one CPU or the other held a task of it");
}

#[test]
fn domains_keep_their_own_cell() {
    let t = T::new();
    t.ready(0, 10);
    t.ready(1, 15);
    t.unready(0, 20);
    t.unready(1, 40);
    assert_eq!((t.sample(0, 40).some, t.sample(1, 40).some), (10, 25));
}

#[test]
fn leaving_empty_queue_ignored() {
    let t = T::new();
    t.unready(3, 10);
    t.ready(3, 20);
    t.unready(3, 30);
    t.unready(3, 40);
    assert_eq!(t.sample(3, 50).some, 10);
}

#[test]
fn slots_past_the_table_drop() {
    let t = T::new();
    t.ready(4, 10);
    t.switched(0, Some(4), 10);
    assert_eq!(t.sample(4, 50), Sample::default());
}

#[test]
fn taken_slot_starts_at_zero() {
    let t = T::new();
    t.ready(1, 10);
    t.unready(1, 30);
    t.reset(1);
    assert_eq!(t.sample(1, 100), Sample::default());
}

#[test]
fn none_ends_the_run() {
    let t = T::new();
    t.switched(1, Some(1), 10);
    t.switched(1, None, 30);
    assert_eq!(t.sample(1, 30).run, 20);
    t.switched(1, None, 40);
    assert_eq!(t.sample(1, 90).run, 20);
}

#[test]
fn share_per_mille_of_busy() {
    assert_eq!(permille(40, 100), 400);
    assert_eq!(permille(5, 0), 0);
    assert_eq!(permille(300, 100), 1000);
    assert_eq!(permille(u64::MAX, 1), 1000);
}

#[test]
fn level_has_hysteresis() {
    let step = |cur, p| level_after(cur, p, 100, 400, 30);
    assert_eq!(step(0, 99), 0);
    assert_eq!(step(0, 100), 1);
    assert_eq!(step(1, 80), 1, "inside the band under the warning mark");
    assert_eq!(step(1, 69), 0);
    assert_eq!(step(0, 400), 2);
    assert_eq!(step(2, 380), 2, "inside the band under the critical mark");
    assert_eq!(step(2, 369), 1);
    assert_eq!(step(2, 50), 0);
    assert_eq!(step(2, 75), 1);
    assert_eq!(step(1, 400), 2);
}

#[test]
fn the_poll_reports_changes_only() {
    let mut tr = Tracker::new();
    let at = |some, busy| Sample { some, run: 0, busy };
    assert_eq!(tr.look(7, at(0, 0), &MARKS), None, "the first look is the baseline");
    assert_eq!(tr.look(7, at(5, 100), &MARKS), None);
    assert_eq!(tr.look(7, at(55, 200), &MARKS), Some((2, 500)));
    assert_eq!(tr.look(7, at(105, 300), &MARKS), None, "still critical");
    assert_eq!(tr.look(7, at(115, 400), &MARKS), Some((1, 100)));
    assert_eq!(tr.look(7, at(120, 500), &MARKS), Some((0, 50)));
}

#[test]
fn new_key_starts_from_now() {
    let mut tr = Tracker::new();
    let at = |some, busy| Sample { some, run: 0, busy };
    tr.look(1, at(0, 0), &MARKS);
    assert_eq!(tr.look(1, at(900, 1000), &MARKS), Some((2, 900)));
    assert_eq!(tr.look(2, at(10, 20), &MARKS), None, "another Domain in the slot is not the old one's level");
    assert_eq!(tr.look(2, at(10, 120), &MARKS), None);
    tr.forget();
    assert_eq!(tr.look(2, at(500, 1000), &MARKS), None);
}

#[test]
fn a_read_never_goes_back() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    let t = T::new();
    let clock = AtomicU64::new(1);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..50_000 {
                t.ready(1, clock.fetch_add(1, SeqCst));
                t.ready(1, clock.fetch_add(1, SeqCst));
                t.unready(1, clock.fetch_add(1, SeqCst));
                t.unready(1, clock.fetch_add(1, SeqCst));
            }
            done.store(true, SeqCst);
        });
        let mut last = Sample::default();
        while !done.load(SeqCst) {
            let s = t.sample(1, clock.load(SeqCst) - 1);
            assert!(s.some >= last.some && s.busy >= last.busy, "{s:?} after {last:?}");
            last = s;
        }
    });
    assert_eq!(t.sample(1, clock.load(SeqCst) - 1).some, 50_000 * 3);
}

/// An edge whose `now` is older than a sample already taken closes the interval short; the next read keeps what was published.
#[test]
fn late_edge_never_lowers_read() {
    let t = T::new();
    t.ready(1, 0);
    let first = t.sample(1, 12);
    t.unready(1, 10);
    let next = t.sample(1, 13);
    assert!(next.some >= first.some && next.busy >= first.busy, "{next:?} after {first:?}");
    t.switched(0, Some(2), 0);
    let first = t.sample(2, 12);
    t.switched(0, None, 10);
    let next = t.sample(2, 13);
    assert!(next.run >= first.run && next.busy >= first.busy, "{next:?} after {first:?}");
}

struct Probe;

static OFF: AtomicU32 = AtomicU32::new(0);
static ON: AtomicU32 = AtomicU32::new(0);
static MASKED: AtomicU32 = AtomicU32::new(0);

impl Irq for Probe {
    type Saved = usize;
    fn off() -> usize {
        OFF.fetch_add(1, Ordering::SeqCst);
        MASKED.store(1, Ordering::SeqCst);
        0xA5
    }
    fn on(saved: usize) {
        assert_eq!(saved, 0xA5, "the state `off` returned is the one put back");
        ON.fetch_add(1, Ordering::SeqCst);
        MASKED.store(0, Ordering::SeqCst);
    }
}

#[test]
fn cell_masks_every_entry() {
    let t = Table::<2, 4, 3, Probe>::new();
    t.ready(1, 10);
    t.unready(1, 30);
    t.switched(0, Some(1), 30);
    t.switched(0, None, 60);
    t.reset(2);
    let _ = t.sample(1, 90);
    assert_eq!(OFF.load(Ordering::SeqCst), 6, "ready, unready, run start and stop, reset, read: one mask each");
    assert_eq!(ON.load(Ordering::SeqCst), 6, "and each is undone");
    assert_eq!(MASKED.load(Ordering::SeqCst), 0);
}

#[test]
fn task_leaves_cell_it_joined() {
    let t = T::new();
    t.task_ready(0, 1, 10);
    t.task_unready(0, 30);
    assert_eq!(t.sample(1, 90).some, 20, "the cell it joined closes its stall");
    assert_eq!(t.sample(2, 90).some, 0, "no other cell is touched");
}

#[test]
fn queued_tasks_leave_own_cells() {
    let t = T::new();
    t.task_ready(0, 1, 10);
    t.task_ready(1, 2, 12);
    t.task_unready(0, 30);
    t.task_unready(1, 40);
    assert_eq!((t.sample(1, 100).some, t.sample(2, 100).some), (20, 28));
}

#[test]
fn uncounted_task_leaves_nothing() {
    let t = T::new();
    t.task_ready(0, 1, 10);
    t.task_unready(1, 20);
    t.task_unready(0, 30);
    t.task_unready(0, 40);
    assert_eq!(t.sample(1, 100).some, 20, "a second leaving of the same task and a task never counted change nothing");
}

/// A poll between the birth of a Domain and the clearing of its cell would start it from the former occupant's counters, and see no stall
/// until it had passed them: the clearing is part of the birth (`domain::create_child_with`).
///
/// Mutant `domain-birth-keeps-pressure`.
#[test]
fn birth_clears_the_pressure() {
    let life = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
    let create = &life[life.find("fn try_task_create_in_state(").expect("the creation path")..];
    let create = &create[..create.find("PoolGuard::acquire()").expect("the slot is claimed")];
    assert!(create.contains("crate::domain::create_child_with(p, psi_reset)"));
    let t = T::new();
    let mut poll = Tracker::new();
    let marks = Marks { warn: 1, crit: 400, hyst: 0 };
    t.ready(1, 0);
    t.unready(1, 5_000);
    assert_eq!(poll.look(7, t.sample(1, 5_000), &marks), None);
    t.reset(1);
    assert_eq!(poll.look(8, t.sample(1, 5_000), &marks), None, "the baseline of the new Domain");
    t.ready(1, 5_000);
    t.unready(1, 5_100);
    assert_eq!(poll.look(8, t.sample(1, 5_100), &marks), Some((2, 1_000)), "its first stalled window");
}
