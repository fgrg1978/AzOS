// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lockdep's graph over raw locks and the waits for other CPUs. Each `Cpu` is one context of the kernel: what it holds, against the shared graph.
//! No order here deadlocks as it is taken: the parts of a cycle are seen one at a time.

use crate::lockdep::*;
use std::panic::Location;

type G = Graph<64, 64>;

struct Cpu<'a> {
    g: &'a G,
    held: Vec<Held>,
}

impl<'a> Cpu<'a> {
    fn new(g: &'a G) -> Self { Cpu { g, held: Vec::new() } }

    #[track_caller]
    fn wait(&self, l: &Lock) -> Option<Report> {
        self.g.check(&self.held, &l.at(Location::caller()), &mut Search::<64>::new())
    }

    #[track_caller]
    fn take(&mut self, l: &Lock) -> Option<Report> {
        let r = self.wait(l);
        self.hold(l);
        r
    }

    #[track_caller]
    fn hold(&mut self, l: &Lock) { self.held.push(l.at(Location::caller())); }

    fn drop_all(&mut self) { self.held.clear(); }
}

/// A lock or a wait: its key, and which one of its family.
#[derive(Clone, Copy)]
struct Lock {
    key: u32,
    kind: Kind,
    addr: usize,
    decl: &'static Location<'static>,
}

impl Lock {
    fn at(&self, site: &'static Location<'static>) -> Held {
        Held { addr: self.addr, key: self.key, kind: self.kind, class: Some(self.decl), site: Some(site), ..Held::EMPTY }
    }
}

#[track_caller]
fn lock(kind: Kind) -> Lock {
    let decl = Location::caller();
    Lock { key: class_key(decl.file(), decl.line(), decl.column(), kind as u8), kind, addr: decl.line() as usize * 4096 + decl.column() as usize * 8, decl }
}

fn shoot() -> Lock { Lock { key: SHOOT.key(), addr: 0, ..lock(Kind::Shoot) } }
fn section() -> Lock { Lock { key: SECTION.key(), addr: 0, ..lock(Kind::Section) } }
fn park() -> Lock { Lock { key: PARK.key(), addr: 0, ..lock(Kind::Park) } }

#[test]
fn two_locks_close_a_cycle() {
    let g = G::new();
    let (a, b) = (lock(Kind::Spin), lock(Kind::Raw));
    let mut one = Cpu::new(&g);
    assert!(one.take(&a).is_none() && one.take(&b).is_none());
    let mut two = Cpu::new(&g);
    assert!(two.take(&b).is_none());
    let r = two.wait(&a).expect("the lock of the first CPU under the raw one");
    assert_eq!((r.what, r.way.len), (What::Inversion, 1));
    assert!(!r.what.is_note(), "it fails the run");
    assert!(two.wait(&a).is_none(), "once");
}

#[test]
fn three_locks_close_a_cycle() {
    let g = G::new();
    let a = lock(Kind::Spin);
    let b = lock(Kind::Spin);
    let c = lock(Kind::Spin);
    for (outer, inner) in [(&a, &b), (&b, &c)] {
        let mut cpu = Cpu::new(&g);
        assert!(cpu.take(outer).is_none() && cpu.take(inner).is_none());
    }
    let mut cpu = Cpu::new(&g);
    assert!(cpu.take(&c).is_none());
    let r = cpu.wait(&a).expect("a waits for b, b for c, c for a");
    assert_eq!((r.what, r.way.len), (What::Cycle, 2));
    let line = r.to_string();
    let at = |l: &Lock| format!("SpinLock {}:{}", l.decl.file(), l.decl.line());
    assert!(line.starts_with(&format!("lockdep: lock order cycle; holding {}", at(&c))), "{line}");
    assert!(line.contains(&format!("; taking {}", at(&a))), "{line}");
    let (under_a, under_b) = (line.find(&format!("; under that, {}", at(&b))), line.find(&format!("; under that, {}", at(&c))));
    assert!(under_a.is_some() && under_a < under_b, "the other chain, in order: {line}");
}

#[test]
fn shootdown_under_a_raw_lock() {
    let g = G::new();
    let raw = lock(Kind::Raw);
    let mut cpu = Cpu::new(&g);
    assert!(cpu.take(&raw).is_none(), "a raw lock alone is in order");
    let r = cpu.wait(&shoot()).expect("the CPU that spins on the lock never answers");
    assert_eq!((r.what, r.held.kind, r.taken.kind), (What::Cycle, Kind::Raw, Kind::Shoot));
    assert!(r.to_string().contains("; under that, RawLock "), "{r}");
}

/// The halves are seen on two CPUs at two moments, and neither is wrong alone.
#[test]
fn shootdown_under_raw_holders_lock() {
    let g = G::new();
    let (raw, l) = (lock(Kind::Raw), lock(Kind::Spin));
    let mut one = Cpu::new(&g);
    assert!(one.take(&raw).is_none() && one.take(&l).is_none());
    let mut two = Cpu::new(&g);
    assert!(two.take(&l).is_none());
    let r = two.wait(&shoot()).expect("raw -> l -> shootdown -> raw");
    assert_eq!((r.what, r.way.len), (What::Cycle, 2));
}

/// The same cycle when the raw lock is waited for last: before it, no CPU was known to spin on it.
#[test]
fn raw_lock_after_the_shootdown() {
    let g = G::new();
    let (raw, l) = (lock(Kind::Raw), lock(Kind::Spin));
    let mut one = Cpu::new(&g);
    one.hold(&raw);
    assert!(one.wait(&l).is_none());
    let mut two = Cpu::new(&g);
    assert!(two.take(&l).is_none() && two.wait(&shoot()).is_none(), "nobody spins on the raw lock yet");
    let r = Cpu::new(&g).wait(&raw).expect("now somebody does");
    assert_eq!((r.what, r.held.kind, r.taken.kind), (What::Cycle, Kind::Shoot, Kind::Raw));
}

#[test]
fn park_wait_under_raw_lock() {
    let g = G::new();
    let mut cpu = Cpu::new(&g);
    assert!(cpu.wait(&park()).is_none(), "with nothing held it is in order");
    assert!(cpu.take(&lock(Kind::Raw)).is_none());
    let r = cpu.wait(&park()).expect("the CPU that parked it waits for those that spin on the lock");
    assert_eq!((r.what, r.way.len), (What::Cycle, 2));
    assert!(r.to_string().contains("; under that, Shootdown "), "{r}");
}

/// A walk inside a user-copy section that waits for a parked entry; the CPU that parked it waits for the section.
#[test]
fn park_wait_in_a_section() {
    let g = G::new();
    let mut shooter = Cpu::new(&g);
    shooter.hold(&park());
    assert!(shooter.take(&shoot()).is_none() && shooter.wait(&section()).is_none());
    let mut copy = Cpu::new(&g);
    copy.hold(&section());
    let r = copy.wait(&park()).expect("the CPU that parked it waits for every section");
    assert_eq!((r.what, r.held.kind, r.taken.kind), (What::Inversion, Kind::Section, Kind::Park));
}

/// The same walk on a machine that never parked an entry: whoever would, shoots down.
#[test]
fn section_walk_before_any_park() {
    let g = G::new();
    let mut shooter = Cpu::new(&g);
    assert!(shooter.take(&shoot()).is_none() && shooter.wait(&section()).is_none());
    let mut copy = Cpu::new(&g);
    copy.hold(&section());
    let r = copy.wait(&park()).expect("section -> park -> shootdown -> section");
    assert_eq!((r.what, r.way.len), (What::Cycle, 2));
}

#[test]
fn a_section_waits_for_itself() {
    let g = G::new();
    let mut cpu = Cpu::new(&g);
    cpu.hold(&section());
    assert_eq!(cpu.wait(&section()).map(|r| r.what), Some(What::Recursive));
}

/// What the kernel does all day. None of it may be reported.
#[test]
fn legal_orders_are_silent() {
    let g = G::new();
    let (l, m, pool) = (lock(Kind::Spin), lock(Kind::Mutex), lock(Kind::Raw));
    let slot = lock(Kind::Raw);
    let next = Lock { addr: slot.addr + 1, ..slot };
    let cpu_lock = lock(Kind::Raw);
    let mut cpu = Cpu::new(&g);
    let mut clean = |chain: &[&Lock], why: &str| {
        for k in chain {
            let r = cpu.take(k);
            assert!(r.is_none(), "{why}: {}", r.unwrap());
        }
        cpu.drop_all();
    };
    clean(&[&m, &l, &shoot(), &section()], "a SpinLock waiter answers while it spins");
    clean(&[&l, &pool], "a raw lock under a SpinLock that shoots down");
    clean(&[&slot, &next, &cpu_lock], "two of one raw family in index order");
    clean(&[&pool, &slot, &cpu_lock], "raw locks nest");
    clean(&[&l, &park()], "a walk waits for a parked entry under a SpinLock");
    clean(&[&park(), &shoot(), &section()], "the CPU that parked an entry shoots it down");
}

#[test]
fn raw_family_out_of_order() {
    let g = G::new();
    let slot = lock(Kind::Raw);
    let next = Lock { addr: slot.addr + 1, ..slot };
    let mut up = Cpu::new(&g);
    assert!(up.take(&slot).is_none() && up.take(&next).is_none());
    let mut down = Cpu::new(&g);
    assert!(down.take(&next).is_none());
    assert_eq!(down.wait(&slot).map(|r| r.what), Some(What::SameClass), "though the chain up was checked");
}

/// Two CPUs search at once, find nothing, and record opposite orders. The one that counts last has to look again.
#[test]
fn opposite_orders_recorded_at_once() {
    static SHARED: G = G::new();
    fn pair() -> (Lock, Lock) { (lock(Kind::Spin), lock(Kind::Mutex)) }
    fn other_cpu() {
        let (a, b) = pair();
        let mut cpu = Cpu::new(&SHARED);
        cpu.hold(&b);
        assert!(cpu.wait(&a).is_none(), "the first order is not recorded yet");
    }
    let (a, b) = pair();
    let mut cpu = Cpu::new(&SHARED);
    cpu.hold(&a);
    MEANWHILE.set(Some(other_cpu));
    let r = cpu.wait(&b).expect("one of the two sees both orders");
    assert_eq!(r.what, What::Inversion);
}

/// A search with no room left is counted and reported, and the order it was for is still recorded.
#[test]
fn cut_search_is_counted() {
    let g = G::new();
    let ring: Vec<Held> = (1..=6u32).map(|k| Held { key: k, addr: k as usize, ..Held::EMPTY }).collect();
    for w in ring.windows(2) {
        assert!(g.check(&w[..1], &w[1], &mut Search::<64>::new()).is_none());
    }
    let r = g.check(&[Held { key: 9, addr: 9, ..Held::EMPTY }], &ring[0], &mut Search::<3>::new()).expect("six classes in three places");
    assert_eq!(r.what, What::SearchCut);
    assert!(!r.what.is_note());
    assert_eq!((r.held.key, r.taken.key), (9, 1), "it names the order it could not check");
    let other = g.check(&[Held { key: 10, addr: 10, ..Held::EMPTY }], &ring[0], &mut Search::<3>::new()).expect("cut again");
    assert_eq!(other.dedup_key(), r.dedup_key(), "one report for the table");
    assert_eq!(g.searches_cut(), 2);
    assert!(g.edge(9, 1).is_some());
}

/// Of two locks held, the first is not in reach of the search and the second closes a cycle: the cycle is what gets reported.
#[test]
fn cycle_outlives_a_cut_search() {
    let g = G::new();
    let at = |k: u32| Held { key: k, addr: k as usize, ..Held::EMPTY };
    for (from, to) in [(1, 2), (2, 3), (3, 4)] {
        assert!(g.check(&[at(from)], &at(to), &mut Search::<64>::new()).is_none());
    }
    let r = g.check(&[at(9), at(2)], &at(1), &mut Search::<3>::new()).expect("2 is held and waited for under 1");
    assert_eq!(g.searches_cut(), 1, "the search for 9 ran out of room");
    assert_eq!((r.what, r.held.key, r.taken.key), (What::Cycle, 2, 1));
}

/// A task preempted in a shootdown holds it still when the switch takes a lock: the shootdown does not wait for that lock.
#[test]
fn preempted_shootdown_orders_nothing() {
    let g = G::new();
    let l = lock(Kind::Spin);
    let mut one = Cpu::new(&g);
    assert!(one.take(&l).is_none() && one.wait(&shoot()).is_none(), "a shootdown under a SpinLock is in order");
    let mut two = Cpu::new(&g);
    assert!(two.take(&shoot()).is_none());
    assert!(two.wait(&l).is_none(), "and so is the lock over a preempted one");
}

#[test]
fn interrupt_shoots_over_a_task() {
    let g = G::new();
    let mut cpu = Cpu::new(&g);
    cpu.hold(&shoot());
    let irq = Held { irq_ctx: true, ..shoot().at(Location::caller()) };
    assert!(g.check(&cpu.held, &irq, &mut Search::<64>::new()).is_none(), "the task's shootdown is not this one");
    assert_eq!(cpu.wait(&shoot()).map(|r| r.what), Some(What::Recursive), "in one context it is");
}

/// A cycle longer than a report has room for says how much it leaves out.
#[test]
fn long_cycle_is_cut_short() {
    let g = G::new();
    let ring: Vec<Held> = (1..=9u32).map(|k| Held { key: k, addr: k as usize, ..Held::EMPTY }).collect();
    for w in ring.windows(2) {
        assert!(g.check(&w[..1], &w[1], &mut Search::<64>::new()).is_none());
    }
    let r = g.check(&ring[8..], &ring[0], &mut Search::<64>::new()).expect("nine classes in a ring");
    assert_eq!((r.what, r.way.len), (What::Cycle, 8));
    assert!(r.to_string().ends_with("; and 2 more"), "{r}");
}

/// A slow machine makes notes without end: they never take the room of a violation.
///
/// **Mutant** `lockdep-notes-fill-the-queue`.
#[test]
fn notes_leave_room_for_violations() {
    let queued = (0..10_000).filter(|&n| note_is_queued(n, 64)).count();
    assert_eq!(queued, 32);
    assert!(!note_is_queued(0, 1), "the only place is a violation's");
}
