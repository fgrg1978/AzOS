// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! A declared caller lends its band level to the ring-3 server it waits on and pays for what the server runs there. The rules are the
//! kernel's own (`rt/lend.rs`, `rt_core::Budget`, `rt_core::DueSet`). The model gives them two CPUs, tasks and calls.
//! Each interleaving names its two threads: T1 and T2, with the CPU each runs on.

#[path = "../../../../crates/core/sched/src/rt/lend.rs"]
mod lend;

use super::tid_lookup::{body, strip};
use crate::rt_core::{band_lender, waits_on, Budget, DueSet};
use core::cell::Cell;
use lend::{Lend, Lends, Meter, Tasks};

const DEPTH: usize = 4;
const CPUS: usize = 2;
const SLOTS: usize = 4;
const TASKS: usize = 8;
/// The most urgent priority a ring-3 task has without a lend.
const FLOOR: u32 = 12;
const FAIR: u32 = 20;

/// The declared caller, on CPU `X`, and its level.
const C: usize = 1;
const LEVEL: u32 = 5;
/// The server, and a second one behind it.
const S: usize = 2;
const S2: usize = 3;
/// Another waiter, more urgent than `C`.
const D: usize = 4;
/// A less urgent real-time task that never sleeps.
const LOWER: usize = 5;
const LOWER_LEVEL: u32 = 9;
const X: usize = 0;
const Y: usize = 1;
const BUDGET: u64 = 10;
const PERIOD: u64 = 1_000;

struct Task {
    ring3: Cell<bool>,
    asleep: Cell<bool>,
    home: Cell<usize>,
    pin: Cell<Option<usize>>,
    base: Cell<u32>,
    prio: Cell<u32>,
    calls: Cell<Option<usize>>,
}

/// The kernel around the lends: tasks, calls and what admission booked.
struct World {
    tasks: [Task; TASKS],
    /// The declared task of each slot and its level.
    set: [[Cell<Option<(usize, u32)>>; SLOTS]; CPUS],
    here: Cell<usize>,
    lends: Lends<TASKS>,
    /// The next read of a call finds it ended, and the graph makes the lend of `S` again right after.
    made_again: Cell<bool>,
    asked: Asked,
}

/// What the payer search read: CPUs, slots, and waits followed.
#[derive(Default)]
struct Asked {
    cpus: Cell<usize>,
    slots: Cell<usize>,
    waits: Cell<usize>,
}

impl Asked {
    fn count(c: &Cell<usize>) {
        c.set(c.get() + 1);
    }

    /// Since the last time.
    fn take(&self) -> (usize, usize, usize) {
        (self.cpus.take(), self.slots.take(), self.waits.take())
    }
}

impl World {
    /// Everybody sleeps on `X` at a fair priority.
    fn new() -> Self {
        World {
            tasks: core::array::from_fn(|_| Task {
                ring3: Cell::new(true),
                asleep: Cell::new(true),
                home: Cell::new(X),
                pin: Cell::new(None),
                base: Cell::new(FAIR),
                prio: Cell::new(FAIR),
                calls: Cell::new(None),
            }),
            set: [const { [const { Cell::new(None) }; SLOTS] }; CPUS],
            here: Cell::new(X),
            lends: Lends::new(),
            made_again: Cell::new(false),
            asked: Asked::default(),
        }
    }

    fn declare(&self, cpu: usize, slot: usize, task: usize, level: u32) {
        self.set[cpu][slot].set(Some((task, level)));
        let t = &self.tasks[task];
        t.home.set(cpu);
        t.pin.set(Some(cpu));
        t.base.set(level);
        t.prio.set(level);
    }

    fn wake(&self, task: usize, cpu: usize) {
        self.tasks[task].home.set(cpu);
        self.tasks[task].asleep.set(false);
    }

    /// The wait graph asks again from `t` down its chain of calls.
    fn graph(&self, t: usize) {
        let mut at = Some(t);
        for _ in 0..DEPTH {
            let Some(s) = at else { return };
            self.lends.renew(s, |held| lend::choose(self, s, held));
            self.settle(s);
            at = self.tasks[s].calls.get();
        }
    }

    /// `from`, running on `cpu`, calls `to` and sleeps.
    fn call(&self, cpu: usize, from: usize, to: usize) {
        self.here.set(cpu);
        self.tasks[from].calls.set(Some(to));
        self.graph(to);
        self.tasks[from].asleep.set(true);
    }

    fn answer(&self, caller: usize) {
        let to = self.tasks[caller].calls.take().unwrap();
        self.graph(to);
    }

    fn slot_of(&self, cpu: usize, task: usize) -> Option<usize> {
        self.set[cpu].iter().position(|s| s.get().is_some_and(|(t, _)| t == task))
    }

    fn unbook(&self, cpu: usize, task: usize) {
        let slot = self.slot_of(cpu, task).unwrap();
        self.set[cpu][slot].set(None);
    }

    /// The pick of `cpu` demotes `task`.
    fn demote(&self, cpu: usize, task: usize) {
        self.unbook(cpu, task);
        self.tasks[task].base.set(FAIR);
        self.graph(task);
    }

    fn payer(&self, s: usize) -> Option<Lend> {
        self.lends.get(s).map(|(l, _)| l)
    }

    fn prio(&self, s: usize) -> u32 {
        self.tasks[s].prio.get()
    }
}

impl Tasks for World {
    const SLOTS: usize = SLOTS;
    const DEPTH: usize = DEPTH;
    fn declared_on(&self, cpu: usize) -> bool {
        Asked::count(&self.asked.cpus);
        self.set[cpu].iter().any(|s| s.get().is_some())
    }
    fn donor(&self, cpu: usize, slot: usize) -> Option<(usize, u32)> {
        Asked::count(&self.asked.slots);
        self.set[cpu][slot].get()
    }
    fn server_of(&self, t: usize) -> Option<usize> {
        Asked::count(&self.asked.waits);
        if self.made_again.take() {
            self.lends.renew(S, |held| held);
            return None;
        }
        self.tasks[t].calls.get()
    }
    fn borrows(&self, s: usize) -> bool {
        self.tasks[s].ring3.get()
    }
    fn base(&self, s: usize) -> u32 {
        self.tasks[s].base.get()
    }
    fn asleep(&self, s: usize) -> bool {
        self.tasks[s].asleep.get()
    }
    fn home(&self, s: usize) -> usize {
        self.tasks[s].home.get()
    }
    fn woken(&self, t: usize, cpu: usize) -> bool {
        !self.asleep(t) && self.home(t) == cpu
    }
    fn may_run(&self, s: usize, cpu: usize) -> bool {
        self.tasks[s].pin.get().is_none_or(|p| p == cpu)
    }
    fn here(&self) -> usize {
        self.here.get()
    }
    /// Whoever is waited on is at the floor at least: the graph's half, where no budget is asked for.
    fn settle(&self, s: usize) {
        let waited = self.tasks.iter().any(|t| t.calls.get() == Some(s));
        let graph = if waited { FLOOR } else { u32::MAX };
        let lent = self.lends.get(s).map_or(u32::MAX, |(l, _)| l.level);
        self.tasks[s].prio.set(self.base(s).min(graph).min(lent));
    }
}

/// One CPU's dispatch: who runs, and the budgets it charges.
struct Cpu {
    id: usize,
    now: u64,
    runs: Option<usize>,
    budgets: [Budget; SLOTS],
    armed: [bool; SLOTS],
    charged: Option<(usize, usize)>,
    due: DueSet<SLOTS>,
    /// Ticks each task ran, and ticks a ring-3 task ran in the band with no budget charged.
    ran: [u64; TASKS],
    unpaid: u64,
}

struct Charging<'a> {
    w: &'a World,
    c: &'a mut Cpu,
}

impl Meter for Charging<'_> {
    fn charged(&self) -> Option<(usize, usize)> {
        self.c.charged
    }
    fn own(&self, idx: usize) -> Option<usize> {
        self.w.slot_of(self.c.id, idx)
    }
    fn armed(&self, slot: usize) -> bool {
        self.c.armed[slot]
    }
    fn book(&mut self) -> bool {
        self.charge(false)
    }
    fn stop(&mut self) -> bool {
        self.charge(true)
    }
    fn start(&mut self, slot: usize, task: usize) {
        self.c.budgets[slot].start(self.c.now);
        self.c.charged = Some((slot, task));
    }
}

impl Charging<'_> {
    fn charge(&mut self, stop: bool) -> bool {
        let Some((slot, task)) = self.c.charged else { return false };
        if stop {
            self.c.charged = None;
        }
        if self.w.slot_of(self.c.id, task) != Some(slot) {
            self.c.charged = None;
            return false;
        }
        let now = self.c.now;
        let over = if stop { self.c.budgets[slot].stop(now) } else { self.c.budgets[slot].charge(now) };
        if over {
            self.c.due.mark(task);
        }
        over
    }
}

impl Cpu {
    fn new(id: usize) -> Self {
        Cpu {
            id,
            now: 1,
            runs: None,
            budgets: [Budget::new(BUDGET, PERIOD, 1); SLOTS],
            armed: [true; SLOTS],
            charged: None,
            due: DueSet::EMPTY,
            ran: [0; TASKS],
            unpaid: 0,
        }
    }

    /// The tick's look at the task that runs. Whether the CPU must look for another.
    fn look(&mut self, w: &World) -> bool {
        let Some(idx) = self.runs else { return false };
        let id = self.id;
        lend::look(&mut Charging { w, c: self }, w, &w.lends, id, idx)
    }

    /// The pick: overruns are demoted, then the most urgent task that is awake here runs. Whether its lend is not good here.
    fn pick(&mut self, w: &World) -> bool {
        let (list, n) = self.due.take();
        for &t in &list[..n] {
            w.demote(self.id, t);
        }
        let next = (0..TASKS).filter(|&t| !w.asleep(t) && w.home(t) == self.id).min_by_key(|&t| w.prio(t));
        if next == self.runs {
            return false;
        }
        self.runs = next;
        let mut m = Charging { w, c: self };
        m.stop();
        let id = m.c.id;
        next.is_some_and(|idx| lend::switch_in(&mut m, w, &w.lends, id, idx))
    }

    /// `ticks` ticks: each runs the task there, looks at it and picks.
    fn run(&mut self, w: &World, ticks: u64) {
        for _ in 0..ticks {
            self.now += 1;
            if let Some(idx) = self.runs {
                self.ran[idx] += 1;
                if w.borrows(idx) && w.prio(idx) < FLOOR && self.charged.is_none() {
                    self.unpaid += 1;
                }
            }
            self.look(w);
            self.pick(w);
        }
    }
}

/// `C` is declared on `X`, and a less urgent real-time task spins there.
fn world() -> World {
    let w = World::new();
    w.declare(X, 0, C, LEVEL);
    w.tasks[LOWER].ring3.set(false);
    w.tasks[LOWER].base.set(LOWER_LEVEL);
    w.tasks[LOWER].prio.set(LOWER_LEVEL);
    w.wake(LOWER, X);
    w
}

/// One tick may pass between the budget's end and the look that finds it.
fn assert_bounded(c: &Cpu, server: usize) {
    assert_eq!(c.unpaid, 0, "band time nobody paid for");
    assert!(c.ran[server] <= BUDGET + 1, "the server ran {} ticks in the band on a budget of {BUDGET}", c.ran[server]);
}

/// The server never answers: it runs before the less urgent real-time task for the caller's budget, and not after.
/// Mutants `rt-lend-never` (nobody lends) and `rt-lend-switch-uncharged` (the switch charges nobody).
#[test]
fn callers_budget_bounds_server() {
    let w = world();
    let mut x = Cpu::new(X);
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    assert_eq!((x.runs, x.charged), (Some(S), Some((0, C))), "the switch charges the caller");
    x.run(&w, 100);
    assert!(x.ran[S] >= BUDGET, "a less urgent real-time task delayed the server");
    assert_bounded(&x, S);
    assert!(x.ran[LOWER] >= 80 && w.payer(S).is_none(), "the lend did not end with the budget");
}

/// T1, the server on `X`, sleeps inside the call. T2, the timer on `Y`, wakes it. It goes back to the CPU of its payer, though `Y` is idle.
/// Mutant `rt-lend-wakes-anywhere`.
#[test]
fn sleeper_wakes_on_payers_cpu() {
    let w = world();
    let (mut x, mut y) = (Cpu::new(X), Cpu::new(Y));
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    x.run(&w, 2);
    w.tasks[S].asleep.set(true);
    x.run(&w, 3);
    w.here.set(Y);
    let to = lend::cpu_of(&w.lends, S, CPUS).unwrap_or(Y);
    assert_eq!(to, X, "it left the CPU that pays for it");
    w.wake(S, to);
    x.run(&w, 100);
    y.run(&w, 100);
    assert_bounded(&x, S);
    assert!(x.ran[S] >= BUDGET);
    assert_eq!(lend::cpu_of(&w.lends, S, CPUS), None, "no lend, no place");
}

/// The payer's CPU is not online any more: a wake goes elsewhere, and the switch there finds the lend not good.
#[test]
fn payer_offline_places_nothing() {
    let w = world();
    w.call(X, C, S);
    assert_eq!((lend::cpu_of(&w.lends, S, 1), lend::cpu_of(&w.lends, S, 0)), (Some(X), None));
}

/// T1, the caller on `X`, lends to a server that sleeps. T2, a timer on `Y`, had already picked `Y` for its wake. `Y` runs it for no
/// longer than the switch. Mutant `rt-lend-stray-kept`.
#[test]
fn lend_ends_on_another_cpu() {
    let w = world();
    let mut y = Cpu::new(Y);
    w.call(X, C, S);
    w.wake(S, Y);
    assert!(y.pick(&w), "the switch does not ask for a look");
    assert_eq!((y.runs, y.charged), (Some(S), None));
    assert!(y.look(&w), "the look keeps a lend that rests on another CPU");
    assert_eq!((w.payer(S), w.prio(S)), (None, FLOOR), "it stays in the band and nobody pays");
}

/// T1, the first server on `Y`, calls the second one. T2, the second server, runs on `X` as a fair task, and no switch follows: the next
/// tick there charges the caller. Mutant `rt-lend-look-uncharged`.
#[test]
fn lend_reaches_running_server() {
    let w = world();
    w.tasks[LOWER].asleep.set(true);
    let mut x = Cpu::new(X);
    w.wake(S, Y);
    w.call(X, C, S);
    assert_eq!((w.payer(S), w.prio(S)), (None, FLOOR), "a server that runs on another CPU is lent nothing");
    w.wake(S2, X);
    x.pick(&w);
    x.run(&w, 5);
    assert_eq!((x.runs, x.charged), (Some(S2), None));
    w.call(Y, S, S2);
    assert_eq!(w.prio(S2), LEVEL);
    x.look(&w);
    assert_eq!(x.charged, Some((0, C)), "it runs in the band, and no budget is charged");
    w.wake(LOWER, X);
    let before = x.ran[S2];
    x.run(&w, 100);
    assert!(x.ran[S2] - before >= BUDGET && x.ran[S2] - before <= BUDGET + 1);
    assert_eq!((w.payer(S2), x.unpaid), (None, 0));
    assert!(x.ran[LOWER] >= 80);
}

/// Two callers wait: T1, `C`, on `X` with a budget there, and T2, `D`, more urgent and with none that `X` can charge. In either order the
/// server keeps the level of `C`. Mutant `rt-lend-running-never`.
#[test]
fn unpaid_waiter_takes_nothing_away() {
    for (first, second) in [(C, D), (D, C)] {
        for declared in [true, false] {
            let w = world();
            if declared {
                w.declare(Y, 0, D, LEVEL - 2);
            } else {
                w.tasks[D].ring3.set(false);
                w.tasks[D].base.set(LEVEL - 2);
                w.tasks[D].home.set(Y);
            }
            // It runs on `X`, so it does not follow a payer elsewhere.
            w.wake(S, X);
            for caller in [first, second] {
                w.call(w.home(caller), caller, S);
            }
            let l = w.payer(S).expect("a waiter with no budget took the lend away");
            assert_eq!((l.donor, l.cpu, w.prio(S)), (C, X, LEVEL));
            w.answer(D);
            assert_eq!(w.prio(S), LEVEL);
            w.answer(C);
            assert_eq!((w.payer(S), w.prio(S)), (None, FAIR));
        }
    }
}

/// Of two that pay, the more urgent does, and when it leaves the other one takes over.
#[test]
fn next_payer_takes_over() {
    let w = world();
    w.declare(X, 1, D, LEVEL - 2);
    w.call(X, C, S);
    w.call(X, D, S);
    assert_eq!(w.payer(S).map(|l| (l.donor, l.slot, l.level)), Some((D, 1, LEVEL - 2)));
    w.answer(D);
    assert_eq!(w.payer(S).map(|l| (l.donor, l.slot, l.level)), Some((C, 0, LEVEL)));
}

/// T1, the server on `X`, runs. T2, on `Y`, ends the wait or the booking of its caller and the graph has not asked again yet: the next look
/// ends the lend, and the caller pays for nothing after it. Mutant `rt-lend-outlives-wait`.
#[test]
fn look_ends_lend_without_payer() {
    for unbooked in [false, true] {
        let w = world();
        let mut x = Cpu::new(X);
        w.call(X, C, S);
        w.wake(S, X);
        x.pick(&w);
        x.run(&w, 2);
        if unbooked {
            w.unbook(X, C);
        } else {
            w.tasks[C].calls.set(None);
        }
        assert!(x.look(&w), "the CPU is not told to look for another task");
        assert_eq!((w.payer(S), x.charged), (None, None));
        x.pick(&w);
        assert_eq!(x.runs, Some(LOWER));
    }
}

/// T1, the look on `X`, read a lend and found it not good. T2, the graph on `Y`, makes the same lend again before T1 ends what it read.
/// Mutant `rt-lend-turn-lost`.
#[test]
fn old_look_spares_new_lend() {
    let w = world();
    w.call(X, C, S);
    let (_, seen) = w.lends.get(S).unwrap();
    assert!(!w.lends.renew(S, |held| held), "it is the same lend");
    assert!(!w.lends.end(S, seen), "a lend made after the look was ended by it");
    let (_, now) = w.lends.get(S).unwrap();
    assert!(w.lends.end(S, now) && !w.lends.end(S, now) && w.payer(S).is_none());
}

/// T1, the tick on `X`, looks at the server while T2, on `Y`, ends the wait of its caller and begins it again. The lend is the same to T2,
/// which asks for no look: T1 looks at it again by itself. Mutant `rt-lend-look-gives-up`.
#[test]
fn look_follows_lend_made_again() {
    let w = world();
    let mut x = Cpu::new(X);
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    w.made_again.set(true);
    assert!(!x.look(&w));
    assert_eq!((w.payer(S).map(|l| l.donor), x.charged), (Some(C), Some((0, C))), "it runs in the band uncharged");
}

#[test]
fn lend_word_keeps_every_field() {
    let l = Lends::<TASKS>::new();
    let most = Lend { donor: 0xf_ffff, slot: 0x3f, cpu: 0xfff, level: 0x1f };
    for lend in [most, Lend { donor: 0, slot: 0, cpu: 0, level: 0 }, Lend { donor: 1, slot: 2, cpu: 3, level: 4 }] {
        l.renew(0, |_| Some(lend));
        assert_eq!(l.get(0).map(|(l, _)| l), Some(lend));
    }
    assert_eq!((l.renew(TASKS, |_| Some(most)), l.close(TASKS), l.get(TASKS)), (false, None, None), "no such task");
}

/// The count of writes goes round and closes no slot. Mutant `rt-lend-count-closes-slot`.
#[test]
fn lend_outlasts_its_count() {
    let l = Lends::<TASKS>::new();
    let lend = Lend { donor: C, slot: 1, cpu: Y, level: LEVEL };
    for _ in 0..(1 << 20) + 1 {
        l.renew(S, |_| Some(lend));
    }
    assert_eq!(l.get(S).map(|(l, _)| l), Some(lend));
    assert!(l.renew(S, |_| None) && l.get(S).is_none(), "the slot takes no more writes");
}

/// T1, a walk of the graph on `X`, has chosen who lends to the server. T2, the server on `Y`, ends and clears its lend before T1 writes.
/// No lend is left, nor made by a later walk, until the slot is another task's.
/// Mutants `rt-lend-written-over` and `rt-lend-made-for-the-dead`.
#[test]
fn ended_task_gets_no_lend() {
    let lend = Lend { donor: C, slot: 0, cpu: X, level: LEVEL };
    for had in [false, true] {
        let lends = Lends::<TASKS>::new();
        if had {
            assert!(lends.renew(S, |_| Some(lend)));
        }
        let cleared = Cell::new(None);
        let moved = lends.renew(S, |_| {
            if cleared.get().is_none() {
                cleared.set(Some(lends.close(S)));
            }
            Some(lend)
        });
        assert_eq!((cleared.get(), lends.get(S)), (Some(had.then_some(lend)), None), "the exit's clear was written over");
        assert!(!moved && !lends.renew(S, |_| Some(lend)) && lends.get(S).is_none(), "a lend for a task that is over");
        lends.open(S);
        assert!(lends.get(S).is_none() && lends.renew(S, |_| Some(lend)), "the slot's next task is lent nothing");
    }
}

/// T1, a walk on `X`, has read the server's lend. T2, the look on `Y`, ends it before T1 writes: T1 chooses again, knowing that.
/// Mutant `rt-lend-written-over`.
#[test]
fn walk_chooses_again_after_end() {
    let (first, second) = (Lend { donor: C, slot: 0, cpu: Y, level: LEVEL }, Lend { donor: D, slot: 1, cpu: X, level: LEVEL });
    let lends = Lends::<TASKS>::new();
    lends.renew(S, |_| Some(first));
    let asked = Cell::new(0);
    let moved = lends.renew(S, |held| {
        asked.set(asked.get() + 1);
        if let Some((_, seen)) = lends.get(S) {
            assert!(lends.end(S, seen));
        }
        Some(held.unwrap_or(second))
    });
    assert_eq!((moved, asked.get(), lends.get(S).map(|(l, _)| l)), (true, 2, Some(second)), "a lend its CPU had ended is back");
}

/// T1 declares `C` while it waits. T2, its server, is switched in before the priority of `C` is set: the look after it charges `C`.
#[test]
fn late_armed_payer_is_charged() {
    let w = world();
    let mut x = Cpu::new(X);
    x.armed[0] = false;
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    assert_eq!(x.charged, None);
    x.armed[0] = true;
    x.look(&w);
    assert_eq!(x.charged, Some((0, C)));
}

/// A task that declared itself is booked as running by the declaration: a look does not do it, or its canary would show nothing.
#[test]
fn look_starts_no_declared_task() {
    let w = world();
    let mut x = Cpu::new(X);
    w.wake(C, X);
    x.runs = Some(C);
    assert!(!x.look(&w));
    assert_eq!(x.charged, None);
}

/// A server with a budget of its own runs above its level on its caller's, and at its level on its own.
#[test]
fn declared_server_pays_below_lend() {
    let w = world();
    let mut x = Cpu::new(X);
    w.declare(X, 1, S, LEVEL + 2);
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    x.run(&w, 3);
    assert_eq!((w.prio(S), x.charged), (LEVEL, Some((0, C))));
    w.answer(C);
    x.look(&w);
    assert_eq!((w.prio(S), x.charged), (LEVEL + 2, Some((1, S))));
}

/// A sleeping server goes to its caller's CPU, unless its pin says no. A kernel server is lent nothing: it has the level uncharged.
#[test]
fn pin_and_ring_decide() {
    let w = world();
    w.tasks[S].home.set(Y);
    w.call(X, C, S);
    assert_eq!(w.payer(S).map(|l| l.cpu), Some(X));
    w.tasks[S].pin.set(Some(Y));
    w.graph(S);
    assert_eq!((w.payer(S), w.prio(S)), (None, FLOOR));
    w.tasks[S].pin.set(None);
    w.tasks[S].ring3.set(false);
    w.graph(S);
    assert_eq!(w.payer(S), None);
}

/// The server never answers. The deadline of the call, or an order to stop, wakes the caller: it has the CPU after the next look, long
/// before its budget ends, though it is no more urgent than the server. Mutant `rt-lend-caller-queues`.
#[test]
fn woken_caller_takes_the_cpu() {
    let w = world();
    let mut x = Cpu::new(X);
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    x.run(&w, 2);
    assert!(!x.look(&w), "it gives way to a caller that sleeps");
    w.wake(C, X);
    assert!(lend::gives_way(&w, &w.lends, X, S) && x.look(&w), "the caller waits for the server it pays for");
    x.pick(&w);
    assert_eq!((x.runs, x.charged), (Some(C), Some((0, C))), "its own run is charged too");
    w.answer(C);
    assert_eq!((w.payer(S), w.prio(S), w.prio(C)), (None, FAIR, LEVEL), "the call is over, and the caller keeps its level");
}

/// The caller wakes for nothing and sleeps again in the same call, and no walk of the graph follows: the server goes on as before, on the
/// same budget. Mutant `rt-lend-ends-at-wake`.
#[test]
fn lend_survives_caller_sleeping_again() {
    let w = world();
    let mut x = Cpu::new(X);
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    x.run(&w, 2);
    w.wake(C, X);
    x.look(&w);
    x.pick(&w);
    w.tasks[C].asleep.set(true);
    assert!(!x.pick(&w), "a server whose caller sleeps is looked at at once");
    assert_eq!((x.runs, w.prio(S), x.charged), (Some(S), LEVEL, Some((0, C))));
    x.run(&w, 100);
    assert_bounded(&x, S);
}

/// T1, the server on `X`, was put there by a pick that found it before its caller, which T2, on `Y`, had just woken: the switch asks for a
/// look. Mutant `rt-lend-switch-keeps-caller-waiting`.
#[test]
fn switch_sees_caller_awake() {
    let w = world();
    let mut x = Cpu::new(X);
    w.call(X, C, S);
    w.wake(S, X);
    w.wake(C, X);
    let mut m = Charging { w: &w, c: &mut x };
    assert!(lend::switch_in(&mut m, &w, &w.lends, X, S), "the caller waits for the next tick");
}

/// `C` pays for the server. `D` waits on it too, at the same level and with a budget of its own that is not spent: it takes the CPU from
/// nobody when it wakes, on this CPU or on another. Mutant `rt-lend-any-caller-preempts`.
#[test]
fn unpaying_caller_waits_its_turn() {
    for cpu in [X, Y] {
        let w = world();
        w.declare(cpu, 1, D, LEVEL);
        let mut x = Cpu::new(X);
        w.call(X, C, S);
        w.wake(S, X);
        x.pick(&w);
        w.call(cpu, D, S);
        assert_eq!(w.payer(S).map(|l| l.donor), Some(C));
        w.wake(D, cpu);
        assert!(!x.look(&w), "it preempts a server that runs on another's budget");
        w.answer(C);
        assert_eq!(w.payer(S).map(|l| l.donor), (cpu == X).then_some(D));
        assert_eq!(x.look(&w), cpu == X, "now it is the caller that pays, where it has a budget to pay with");
    }
}

/// `C` calls one server, which calls a second one. The deadline of the inner call wakes the first server, whose level is lent as well: it
/// takes the CPU from the second one. Mutant `rt-lend-middle-queues`.
#[test]
fn woken_middle_server_takes_cpu() {
    let w = world();
    let mut x = Cpu::new(X);
    w.call(X, C, S);
    w.wake(S, X);
    x.pick(&w);
    w.call(X, S, S2);
    w.wake(S2, X);
    x.pick(&w);
    assert_eq!((x.runs, x.charged), (Some(S2), Some((0, C))));
    assert!(!x.look(&w));
    w.wake(S, X);
    assert!(x.look(&w), "it waits behind the server it called");
    x.pick(&w);
    assert_eq!((x.runs, x.charged), (Some(S), Some((0, C))));
    w.answer(S);
    assert_eq!((w.payer(S2), w.prio(S)), (None, LEVEL));
    assert!(!x.look(&w), "the caller of all still sleeps");
}

/// Nobody is declared, as on most machines: a CPU costs one read, whether it is the server's own, the calling one or both.
/// Mutants `rt-lend-slots-of-nobody` and `rt-lend-cpu-asked-twice`.
#[test]
fn search_skips_undeclared_cpus() {
    let w = World::new();
    w.call(X, C, S);
    assert_eq!(w.asked.take(), (1, 0, 0), "the server sleeps on the calling CPU");
    w.answer(C);
    w.asked.take();
    w.tasks[S].home.set(Y);
    w.call(X, C, S);
    assert_eq!(w.asked.take(), (2, 0, 0));
    w.wake(S, Y);
    w.graph(S);
    assert_eq!(w.asked.take(), (1, 0, 0), "one that is awake stays on its CPU");
}

/// Waits are followed for a caller that would win only. Of two CPUs the second is walked for a better level than the first gave.
/// Mutants `band-lender-walks-losers` and `rt-lend-second-cpu-walks-all`.
#[test]
fn search_walks_only_winners() {
    let w = world();
    w.declare(X, 1, D, LEVEL + 2);
    w.call(X, D, S);
    w.answer(D);
    w.call(X, C, S);
    w.tasks[D].calls.set(Some(S));
    w.asked.take();
    w.graph(S);
    assert_eq!((w.asked.take(), w.payer(S).map(|l| l.donor)), ((1, SLOTS, 1), Some(C)), "the less urgent caller was walked");
    w.declare(Y, 0, S2, LEVEL + 1);
    w.tasks[S2].calls.set(Some(S));
    w.tasks[S].home.set(Y);
    w.asked.take();
    w.graph(S);
    assert_eq!((w.asked.take(), w.payer(S).map(|l| l.cpu)), ((2, 2 * SLOTS, 1), Some(X)), "the other CPU was walked for a level that loses");
}

/// The worst case: every slot of every CPU asked is taken, and each task there waits on a chain that is as long as is followed and ends
/// elsewhere. The search does no more than this under the graph lock. Mutant `rt-lend-search-unbounded`.
#[test]
fn search_is_bounded() {
    let w = World::new();
    for (cpu, slot) in (0..CPUS).flat_map(|c| (0..SLOTS).map(move |s| (c, s))) {
        w.set[cpu][slot].set(Some((C, LEVEL)));
    }
    for (from, to) in [(C, D), (D, LOWER), (LOWER, 6), (6, 7)] {
        w.tasks[from].calls.set(Some(to));
    }
    w.tasks[S].home.set(Y);
    assert_eq!(lend::choose(&w, S, None), None);
    assert_eq!(w.asked.take(), (CPUS, CPUS * SLOTS, SLOTS * DEPTH));
}

/// `X` is full of callers that wait elsewhere, enough to spend a search, and `C` calls the server from `Y`.
fn crowded() -> World {
    let w = World::new();
    for slot in 0..SLOTS {
        w.set[X][slot].set(Some((D, LEVEL)));
    }
    w.set[Y][SLOTS - 1].set(Some((C, LEVEL)));
    for (from, to) in [(D, LOWER), (LOWER, 6), (6, 7), (7, 0), (C, S)] {
        w.tasks[from].calls.set(Some(to));
    }
    w
}

const FROM_Y: Option<Lend> = Some(Lend { donor: C, slot: SLOTS - 1, cpu: Y, level: LEVEL });

/// The payer the server has is found all the same, for its CPU is asked first; without the lend it is not, and nobody pays.
/// Mutant `rt-lend-held-asked-late`.
#[test]
fn spent_search_keeps_the_payer() {
    let w = crowded();
    w.here.set(X);
    w.tasks[S].home.set(Y);
    assert_eq!(lend::choose(&w, S, FROM_Y), FROM_Y);
    assert_eq!(lend::choose(&w, S, None), None);
    w.set[X][0].set(None);
    assert_eq!(lend::choose(&w, S, None), FROM_Y, "the search ends before its bound");
}

/// The server last ran on the crowded CPU, and the one that calls it now is on another: it pays. Mutant `rt-lend-home-before-caller`.
#[test]
fn callers_cpu_comes_before_home() {
    let w = crowded();
    w.here.set(Y);
    w.tasks[S].home.set(X);
    assert_eq!(lend::choose(&w, S, None), FROM_Y, "callers at the server's home hide the one that calls");
}

/// A chain of five servers behind `C`, whose budget reaches four: the fifth is named with `C`, whichever of them asks. A server that is
/// lent a level or has one is not left out, nor one of the kernel's, and a caller with no budget leaves out nobody.
/// Mutants `rt-lend-left-out-early`, `rt-lend-left-out-middle` and `rt-lend-left-out-paid`.
#[test]
fn server_past_reach_is_named() {
    const LAST: usize = 7;
    let w = World::new();
    w.declare(X, 0, C, LEVEL);
    let left_out = |t| lend::left_out(&w, &w.lends, t);
    for (from, to) in [(6, LAST), (D, 6), (S2, D), (S, S2)] {
        w.call(X, from, to);
        assert_eq!(left_out(from), None);
    }
    w.call(X, C, S);
    assert_eq!((w.payer(6).map(|l| l.donor), w.payer(LAST)), (Some(C), None));
    assert_eq!((left_out(C), left_out(6)), (Some((C, LAST)), Some((C, LAST))), "the caller, and the last server it pays for");
    w.tasks[LAST].ring3.set(false);
    assert_eq!(left_out(C), None, "a kernel server has the level");
    w.tasks[LAST].ring3.set(true);
    w.tasks[LAST].base.set(LEVEL);
    assert_eq!(left_out(C), None, "it has a level of its own");
    w.tasks[LAST].base.set(FAIR);
    w.lends.renew(LAST, |_| Some(Lend { donor: LOWER, slot: 1, cpu: X, level: LEVEL }));
    assert_eq!(left_out(C), None, "another caller pays for it");
    w.lends.renew(LAST, |_| None);
    w.answer(6);
    assert_eq!(left_out(C), None, "four servers are within reach");
    w.call(X, 6, LAST);
    w.unbook(X, C);
    assert_eq!(left_out(C), None, "it has no budget");
}

fn calls(edges: &'static [(usize, usize)]) -> impl Fn(usize) -> Option<usize> {
    move |t| edges.iter().find(|&&(c, _)| c == t).map(|&(_, s)| s)
}

/// Mutants `band-lender-least-urgent` and `band-lender-no-chain`.
#[test]
fn most_urgent_waiting_donor_pays() {
    let donors = [(0, 6, 1), (1, C, 7), (2, D, LEVEL)];
    let edges = calls(&[(C, S), (D, S2), (S2, S)]);
    let through = "through its chain; the task that waits on nobody pays nothing";
    assert_eq!(band_lender(S, DEPTH, donors.into_iter(), &edges), Some((2, D, LEVEL)), "{through}");
    assert_eq!(band_lender(S2, DEPTH, donors.into_iter(), &edges), Some((2, D, LEVEL)), "and the server in between");
    assert_eq!(band_lender(7, DEPTH, donors.into_iter(), &edges), None);
}

#[test]
fn looped_chain_lends_nothing() {
    assert!(!waits_on(C, S, DEPTH, calls(&[(C, S2), (S2, C)])));
    assert!(!waits_on(C, C, DEPTH, calls(&[(C, C)])), "itself");
    assert!(!waits_on(C, S, DEPTH, calls(&[(C, 3), (3, 4), (4, 5), (5, 6), (6, S)])), "past the depth followed");
    assert!(waits_on(C, S, DEPTH, calls(&[(C, 3), (3, 4), (4, 5), (5, S)])));
}

/// The kernel asks these rules where it dispatches, wakes and walks the graph.
#[test]
fn kernel_asks_lend_rules() {
    let rt = strip(include_str!("../../../../crates/core/sched/src/rt.rs"));
    let sw = body(&rt, "unsafe fn on_switch_slow(");
    let left = sw.find("charge_fp(&mut h, now, true)").expect("the task that leaves is not booked");
    let into = sw.find("payer::switch_in(&mut h, next_idx, now)").expect("a switch charges nobody");
    let flags = sw.find("sync_flags(cpu, h.o)").unwrap();
    let soon = sw.find("if h.o.stale_lend { now.saturating_add(1) }").expect("a lend that is not good waits for the next tick");
    assert!(left < into && into < flags && flags < soon);
    let tick = body(&rt, "pub(super) unsafe fn tick(");
    let late = tick.find("charge_late(&mut h, cur_idx, now)").unwrap();
    assert!(late < tick.find("let mut preempt = payer::look(&mut h, cur_idx, now)").expect("the tick charges nobody"));
    assert!(body(&rt, "fn charge_late(").contains("h.o.fp_cur >= MAX_TASKS"), "a late booking takes the run from the caller that pays");
    let pick = body(&rt, "pub(super) unsafe fn pick_begin(");
    assert!(pick.find("payer::look(&mut h, prev, now)").unwrap() < pick.find("flush_demote(cpu, h.o.due.take())").unwrap());
    assert!(body(&rt, "pub(super) unsafe fn step_band(").contains("FLAGS[ctx.cpu].fetch_or(F_LENT"), "a CPU with no declared task looks at no lend");
    assert!(body(&rt, "fn sync_flags(").contains("if o.stale_lend { F_LENT }"));

    let payer = strip(include_str!("../../../../crates/core/sched/src/rt/payer.rs"));
    assert!(body(&payer, "fn relend(").contains("LENDS.renew(idx, |held| lend::choose(&Kernel, idx, held))"));
    assert!(body(&payer, "fn forget_lend(").contains("LENDS.close(idx)") && body(&payer, "fn open_lend(").contains("LENDS.open(idx)"));
    assert!(payer.contains("const DEPTH: usize = azos_sync::waitgraph::LEND_DEPTH;"), "the graph asks about other servers than a lend reaches");
    assert!(body(&payer, "fn look(").contains("lend::look("));
    assert!(body(&payer, "fn told(").contains("kick_hart(cpu)"));
    assert!(body(&payer, "fn donor(").contains("terms::published("), "a rebooked slot gives one task at the level of another");
    for f in ["fn switch_in(", "fn told("] {
        assert!(body(&payer, f).contains("fence(Ordering::SeqCst)"), "`{f}`: the switch and the writer can miss each other");
    }

    let wake = strip(include_str!("../../../../crates/core/sched/src/scheduler/wake.rs"));
    assert!(
        body(&wake, "unsafe fn wake_preempt_check(").contains("|| (cur.is_some() && rt::gives_way(cpu, cur_idx))"),
        "a caller woken on its own CPU waits for the tick"
    );
    let target = body(&wake, "unsafe fn wake_target_cpu(");
    assert!(target.find("rt::lend_cpu(idx)").expect("a lent server wakes anywhere") < target.find("find_best_cpu(prio, idx)").unwrap());
    assert!(body(&wake, "unsafe fn ipc_wake_target_cpu(").contains("task.affinity() < 0 && rt::lend_cpu(idx).is_none()"));

    let classes = strip(include_str!("../../../../crates/core/sched/src/classes.rs"));
    assert!(body(&classes, "fn pi_floor(").contains(".min(rt::lent_level(idx))"), "the live priority leaves the lend out");
    let floor = body(&classes, "fn write_floor(");
    assert!(floor.contains("self.settle(idx)") && !floor.contains("relend"), "each server a boost reaches is searched for its payer");
    let changed = body(&classes, "fn payer_changed(");
    let settled = changed.find("self.settle(t as usize)").unwrap();
    assert!(changed.find("rt::relend(t as usize)").unwrap() < settled);
    assert!(body(&classes, "fn left_out(").contains("rt::left_out(t as usize)"), "a server past its caller's budget is not told of");
    assert!(settled < changed.find("rt::told(t as usize)").expect("a server that runs is not looked at"));
    assert!(body(&classes, "pub fn on_task_exit(").contains("rt::forget_lend(idx)"));
    assert!(body(&classes, "fn on_slot_graph_reset(").contains("rt::open_lend(idx)"), "a reused slot is lent nothing for good");
}
