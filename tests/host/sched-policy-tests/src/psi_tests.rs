// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::psi::*;
use std::sync::atomic::{AtomicU32, Ordering};

/// The cells of `C` CPUs and the readers' side, as the scheduler puts them together, with the words of three tasks.
struct Table<const C: usize, const D: usize, I: Irq = NoIrq> {
    cpu: [Cells<D, I>; C],
    reported: Reported<D>,
    joined: [AtomicU32; 3],
}

impl<const C: usize, const D: usize, I: Irq> Table<C, D, I> {
    fn new() -> Self {
        Self { cpu: std::array::from_fn(|_| Cells::new()), reported: Reported::new(), joined: [const { AtomicU32::new(0) }; 3] }
    }
    // On CPU 0.
    fn ready(&self, dom: usize, now: u64) { self.cpu[0].ready(dom, now) }
    fn unready(&self, dom: usize, now: u64) { self.cpu[0].unready(dom, now) }
    fn task_ready(&self, task: usize, dom: usize, now: u64) { self.cpu[0].task_ready(&self.joined[task], dom, now) }
    fn task_unready(&self, task: usize, now: u64) { self.cpu[0].task_unready(&self.joined[task], now) }
    fn switched(&self, cpu: usize, next: Option<usize>, now: u64) { self.cpu[cpu].switched(next, now) }
    fn reset(&self, dom: usize) { self.reported.reset(dom, || self.cpu.iter().for_each(|c| c.reset(dom))) }
    fn sample(&self, dom: usize, now: u64) -> Sample {
        self.reported.answer(dom, || Some(()), self.cpu.iter().map(|c| c.read(dom, now))).unwrap().1
    }
}

type T = Table<2, 4>;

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

/// Each CPU counts its own states and a read adds them. Mutant `psi-one-cpu-read`.
#[test]
fn all_cpus_cells_add_up() {
    let t = T::new();
    t.cpu[0].ready(1, 10);
    t.cpu[1].switched(Some(1), 10);
    t.cpu[1].switched(None, 50);
    t.cpu[0].unready(1, 50);
    let s = t.sample(1, 100);
    assert_eq!((s.some, s.run, s.busy), (40, 40, 80));
}

/// The slot of a Domain that used a CPU for long is made for another. Neither a reader that stops with the old sum in its hands nor
/// one that comes in the middle of the reset leaves the old total to the new Domain, which would then read as never stalled.
/// Mutants `psi-sum-before-lock`, `psi-reset-in-two`.
#[test]
fn slot_reset_drops_old_total() {
    use std::{sync::mpsc, time::Duration};
    /// Long enough for the other thread to finish if nothing holds it, and the time the test waits when the lock does.
    const HELD: Duration = Duration::from_millis(200);
    let used = || {
        let t = T::new();
        t.cpu[0].switched(Some(1), 0);
        t.cpu[0].switched(None, 1_000_000);
        t
    };
    let new_domain_reads_its_own = |t: &T| {
        t.cpu[0].switched(Some(1), 2_000_000);
        assert_eq!(t.sample(1, 2_000_030).run, 30, "the new Domain has the old one's total");
    };

    let t = used();
    std::thread::scope(|s| {
        let (done, finished) = mpsc::channel();
        let (t, mut done) = (&t, Some(done));
        let stops = (0..=t.cpu.len()).filter_map(|k| {
            if let Some(c) = t.cpu.get(k) {
                return Some(c.read(1, 1_000_000));
            }
            let done = done.take()?;
            s.spawn(move || { t.reset(1); let _ = done.send(()); });
            let _ = finished.recv_timeout(HELD);
            None
        });
        assert_eq!(t.reported.answer(1, || Some(7), stops).map(|(k, s)| (k, s.run)), Some((7, 1_000_000)));
    });
    new_domain_reads_its_own(&t);

    let t = used();
    std::thread::scope(|s| {
        let (done, finished) = mpsc::channel();
        let t = &t;
        t.reported.reset(1, || {
            s.spawn(move || { t.sample(1, 1_000_000); let _ = done.send(()); });
            let _ = finished.recv_timeout(HELD);
            t.cpu.iter().for_each(|c| c.reset(1));
        });
    });
    new_domain_reads_its_own(&t);
}

/// A slot nobody holds answers nothing.
#[test]
fn free_slot_answers_nothing() {
    assert_eq!(T::new().reported.answer(1, || None::<u32>, std::iter::empty()), None);
}

/// Waits on two CPUs at once are the stall of both: no CPU's cell knows of the other.
#[test]
fn two_cpus_stall_twice() {
    let t = T::new();
    t.cpu[0].ready(1, 10);
    t.cpu[1].ready(1, 20);
    t.cpu[0].unready(1, 30);
    assert_eq!(t.sample(1, 40).some, 20 + 20, "the second one is open still");
    t.cpu[1].unready(1, 50);
    let s = t.sample(1, 90);
    assert_eq!((s.some, s.busy), (50, 50));
}

/// What two CPUs write at an enqueue or a switch is on lines of their own.
#[test]
fn cpus_share_no_line() {
    assert_eq!(std::mem::align_of::<Cells<4>>(), 64);
    assert_eq!(std::mem::size_of::<Cells<4>>() % 64, 0);
    let hooks = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/scheduler/psi_hooks.rs"));
    for f in ["fn psi_ready(", "fn psi_unready(", "fn psi_switched("] {
        let b = crate::tid_lookup::body(&hooks, f);
        assert!(b.contains("cpu_queue_state(cpu).psi.") && !b.contains("REPORTED"), "{f} writes outside its CPU's area: {b}");
    }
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
fn share_is_per_mille() {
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

/// The poll of one Domain on `C` CPUs, with what it has seen.
struct Poll<const C: usize> {
    tr: Tracker,
    seen: [Sample; C],
}

impl<const C: usize> Poll<C> {
    fn new() -> Self {
        Self { tr: Tracker::new(), seen: [Sample::default(); C] }
    }
    /// A look at `now` at (some, busy) of each CPU.
    fn look(&mut self, key: u32, now: u64, cpus: [(u64, u64); C]) -> Option<(u8, u16)> {
        self.tr.look(key, now, &cpus.map(|(some, busy)| Sample { some, run: 0, busy }), &mut self.seen, &MARKS)
    }
}

/// A Domain that woke for 10 of 1000 ticks and waited all of them is stalled for a hundredth of the time, not for all of it.
/// Mutant `psi-share-of-busy`.
#[test]
fn pressure_is_of_wall_clock() {
    let mut p = Poll::<1>::new();
    p.look(7, 0, [(0, 0)]);
    assert_eq!(p.look(7, 1_000, [(10, 10)]), None);
    assert_eq!(p.look(7, 2_000, [(510, 510)]), Some((2, 500)));
}

/// Two CPUs that each stall for a tenth of the window are a tenth, not a fifth; a CPU the Domain hardly used weighs little.
/// Mutant `psi-cpus-add-up`.
#[test]
fn cpus_weigh_by_use() {
    let mut p = Poll::<2>::new();
    p.look(7, 0, [(0, 0); 2]);
    assert_eq!(p.look(7, 1_000, [(150, 1_000); 2]), Some((1, 150)));
    assert_eq!(p.look(7, 2_000, [(150, 2_000), (250, 1_100)]), Some((0, 9)), "100 of 100 beside 0 of 1000");
}

#[test]
fn the_poll_reports_changes_only() {
    let mut p = Poll::<1>::new();
    assert_eq!(p.look(7, 0, [(0, 0)]), None, "the first look is the baseline");
    assert_eq!(p.look(7, 100, [(5, 100)]), None);
    assert_eq!(p.look(7, 200, [(55, 200)]), Some((2, 500)));
    assert_eq!(p.look(7, 300, [(105, 300)]), None, "still critical");
    assert_eq!(p.look(7, 400, [(115, 400)]), Some((1, 100)));
    assert_eq!(p.look(7, 500, [(120, 500)]), Some((0, 50)));
}

/// A cell read short of an earlier one, by an edge with an older clock, is no stall and loses none. Mutant `psi-seen-goes-back`.
#[test]
fn short_read_is_no_stall() {
    let mut p = Poll::<1>::new();
    p.look(7, 0, [(500, 500)]);
    assert_eq!(p.look(7, 100, [(490, 490)]), None);
    assert_eq!(p.look(7, 300, [(510, 510)]), None, "10 since the largest read, not 20");
    assert_eq!(p.look(7, 400, [(530, 530)]), Some((1, 200)));
}

#[test]
fn new_key_starts_from_now() {
    let mut p = Poll::<1>::new();
    p.look(1, 0, [(0, 0)]);
    assert_eq!(p.look(1, 1_000, [(900, 1_000)]), Some((2, 900)));
    assert_eq!(p.look(2, 1_100, [(10, 20)]), None, "another Domain in the slot is not the old one's level");
    assert_eq!(p.look(2, 1_200, [(10, 120)]), None);
    assert_eq!(p.look(2, 1_300, [(60, 220)]), Some((2, 500)), "counted from its own first look");
    p.tr.forget();
    assert_eq!(p.look(2, 2_300, [(900, 1_000)]), None);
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
    let t = Table::<2, 4, Probe>::new();
    t.ready(1, 10);
    t.unready(1, 30);
    t.switched(0, Some(1), 30);
    t.switched(0, None, 60);
    t.reset(2);
    let _ = t.sample(1, 90);
    assert_eq!(OFF.load(Ordering::SeqCst), 8, "ready, unready, run start and stop, and the reset and the read of two CPUs: one mask each");
    assert_eq!(ON.load(Ordering::SeqCst), 8, "and each is undone");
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
/// until it had passed them: the clearing is part of the birth (`scheduler::new_domain`).
///
/// Mutant `domain-birth-keeps-pressure`.
#[test]
fn birth_clears_the_pressure() {
    let life = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
    let create = &life[life.find("fn try_task_create_in_state(").expect("the creation path")..];
    let create = &create[..create.find("PoolGuard::acquire()").expect("the slot is claimed")];
    assert!(create.contains("parent.and_then(new_domain)"));
    let hooks = include_str!("../../../../crates/core/sched/src/scheduler/psi_hooks.rs");
    assert!(hooks.contains("crate::domain::create_child_with(parent, psi_reset)"));
    let t = T::new();
    let mut poll = Poll::<2>::new();
    let mut look = |key, now| poll.tr.look(key, now, &t.cpu.each_ref().map(|c| c.read(1, now)), &mut poll.seen, &MARKS);
    t.ready(1, 0);
    t.unready(1, 5_000);
    assert_eq!(look(7, 5_000), None);
    t.reset(1);
    assert_eq!(look(8, 5_000), None, "the baseline of the new Domain");
    t.ready(1, 5_000);
    t.unready(1, 5_100);
    assert_eq!(look(8, 5_100), Some((2, 1_000)), "its first stalled window");
}
