// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The group level of the fair class on one CPU, run by the kernel's own trees: who gets how much, and what a queue costs.

use super::eevdf_core::*;
use super::eevdf_groups::*;
use super::eevdf_tree::{Store, Unlink};
use super::eevdf_tree_tests::VecStore;
use std::sync::atomic::AtomicUsize;

pub const GROUPS: usize = 3;
pub const TASKS: usize = 16;
pub const SLICE: u64 = 3000;
pub const TICK: u64 = 1000;

pub struct Task {
    pub e: Ent,
    pub group: usize,
    pub lag: Option<i64>,
    pub ran: u64,
    pub queued: bool,
}

/// One CPU: `switch` is `do_schedule`'s order (pick, claim, put the old one back, settle).
pub struct Cpu {
    pub q: Groups<GROUPS>,
    pub st: VecStore,
    pub run: AtomicUsize,
    pub ents: [GroupEnt; GROUPS],
    pub weights: [u32; GROUPS],
    pub t: Vec<Task>,
    pub cur: Option<usize>,
}

macro_rules! group_ctx {
    ($s:expr) => {
        $crate::eevdf_groups::Ctx { nodes: &$s.st, ents: &$s.ents, weigh: |g: usize| $crate::eevdf_groups::Weigh { weight: $s.weights[g], holder: 1 }, slice: $crate::eevdf_groups_tests::SLICE, tick: $crate::eevdf_groups_tests::TICK, level: 0, run: &$s.run }
    };
}

pub(crate) use group_ctx;

impl Cpu {
    pub fn new(weights: [u32; GROUPS], tasks: &[usize]) -> Self {
        let mut s = Cpu {
            q: Groups::new(0, 4, TASKS),
            st: VecStore::new(TASKS + GROUPS),
            run: AtomicUsize::new(TOP),
            ents: [const { GroupEnt::new() }; GROUPS],
            weights,
            t: tasks.iter().map(|&group| Task { e: Ent::new(NICE_0_WEIGHT, SLICE), group, lag: Some(0), ran: 0, queued: false }).collect(),
            cur: None,
        };
        for i in 0..s.t.len() {
            s.wake(i);
        }
        s
    }

    pub fn running(&self) -> Option<Cur> {
        self.cur.map(|i| Cur { idx: i, ent: self.t[i].e, group: self.t[i].group, behind: 0 })
    }

    fn wake(&mut self, i: usize) {
        let (cur, g) = (self.running(), self.t[i].group);
        let c = group_ctx!(self);
        let others = self.q.others(&c, g, Some(i), cur.as_ref());
        let lag = self.t[i].lag.take();
        place_wake(&others, &mut self.t[i].e, lag, TICK);
        assert!(self.q.insert(&c, i, &self.t[i].e, 0, g, cur.as_ref()));
        self.t[i].queued = true;
    }

    /// The running task sleeps, or runs on for `dt` and the CPU picks again.
    fn step(&mut self, dt: u64, sleeps: bool) {
        if let Some(i) = self.cur {
            charge(&mut self.t[i].e, dt);
            self.t[i].ran += dt;
            group_ctx!(self).charge(self.t[i].group, dt);
        }
        let old = self.cur;
        let cand = if sleeps { None } else { self.running() };
        let next = {
            let c = group_ctx!(self);
            match self.q.pick(&c, cand.as_ref()) {
                Choice::Task(n) => {
                    self.q.while_picking(true);
                    self.q.unlink(&c, n, cand.as_ref());
                    self.q.while_picking(false);
                    n
                }
                Choice::Cur => return,
                Choice::Empty if sleeps => usize::MAX,
                Choice::Empty => return,
            }
        };
        if let Some(o) = old {
            let c = group_ctx!(self);
            let g = self.t[o].group;
            if sleeps {
                self.t[o].lag = Some(lag_on_sleep(&self.q.others(&c, g, Some(o), None), &self.t[o].e, TICK));
            } else {
                assert!(self.q.insert(&c, o, &self.t[o].e, 0, g, cand.as_ref()));
                self.t[o].queued = true;
            }
        }
        self.cur = (next != usize::MAX).then_some(next);
        if next != usize::MAX {
            self.t[next].queued = false;
        }
        let now = self.running();
        let c = group_ctx!(self);
        self.q.settle(&c, now.as_ref().map_or(TOP, |r| r.group), now.as_ref());
        self.q.check(&c).unwrap();
    }

    fn run(&mut self, total: u64) {
        for _ in 0..total / TICK {
            self.step(TICK, false);
        }
    }

    /// Percent of the CPU each group got; the last entry is what tasks in no group got.
    pub fn shares(&self) -> [f64; GROUPS + 1] {
        let mut s = [0.0; GROUPS + 1];
        for t in &self.t {
            s[t.group.min(GROUPS)] += t.ran as f64;
        }
        let all: f64 = s.iter().sum();
        s.map(|x| x * 100.0 / all)
    }
}

pub fn near(got: f64, want: f64) {
    assert!((got - want).abs() < 3.0, "{got:.1} % for {want} %");
}

#[test]
fn groups_share_whatever_their_size() {
    let mut c = Cpu::new([1024; 3], &[0, 1, 1, 1, 1]);
    c.run(4_000_000);
    near(c.shares()[0], 50.0);
    near(c.shares()[1], 50.0);
    for t in &c.t[1..] {
        near(t.ran as f64 * 100.0 / 4_000_000.0, 12.5);
    }
}

#[test]
fn group_weight_sets_the_share() {
    let mut c = Cpu::new([1024, 3072, 1024], &[0, 0, 1]);
    c.run(4_000_000);
    near(c.shares()[0], 25.0);
    near(c.shares()[1], 75.0);
}

#[test]
fn ungrouped_task_counts_as_one() {
    let mut c = Cpu::new([1024; 3], &[TOP, 0, 0, 0, 0, 0]);
    c.run(4_000_000);
    near(c.shares()[GROUPS], 50.0);
    near(c.shares()[0], 50.0);
}

#[test]
fn slept_group_saves_no_time() {
    let mut c = Cpu::new([1024; 3], &[0, 1]);
    while c.cur != Some(0) {
        c.step(TICK, false);
    }
    c.step(TICK, true);
    c.run(10_000_000);
    c.wake(0);
    let from = [c.t[0].ran, c.t[1].ran];
    c.run(1_000_000);
    let got = [c.t[0].ran - from[0], c.t[1].ran - from[1]];
    near(got[0] as f64 / 10_000.0, 50.0);
}

/// A second task of a waiting group changes nothing in the CPU's tree.
#[test]
fn join_touches_one_entity() {
    let mut c = Cpu::new([1024; 3], &[1, 0, 0, 0, 0, 0]);
    c.run(20_000);
    while c.cur != Some(0) {
        c.step(TICK, false);
    }
    let entity = c.st.node(TASKS);
    assert!(entity.weight != 0, "the waiting group is linked");
    c.t.push(Task { e: Ent::new(NICE_0_WEIGHT, SLICE), group: 0, lag: Some(0), ran: 0, queued: false });
    c.wake(6);
    assert_eq!(c.st.node(TASKS), entity);
    assert_eq!(c.q.len(&group_ctx!(c)), 6);
}

#[test]
fn taken_slot_starts_afresh() {
    let mut c = Cpu::new([1024; 3], &[0, 1]);
    c.run(1_000_000);
    let st = VecStore::new(TASKS + GROUPS);
    let mut q = Groups::<GROUPS>::new(0, 4, TASKS);
    let run = AtomicUsize::new(TOP);
    let ctx = Ctx { nodes: &st, ents: &c.ents, weigh: |_: usize| Weigh { weight: 1024, holder: 2 }, slice: SLICE, tick: TICK, level: 0, run: &run };
    assert!(q.insert(&ctx, 0, &Ent::new(1024, SLICE), 0, 0, None));
    assert_eq!(st.node(TASKS).vruntime, 0, "the last holder's virtual time stayed");
}

/// Random wakes, sleeps, yields and ticks: the group entities stay in step with their tasks, and every task that waits is served.
#[test]
fn groups_hold_their_invariants() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut c = Cpu::new([1024, 512, 2048], &[0, 0, 1, 1, 2, TOP, TOP, 2]);
    for _ in 0..40_000 {
        match rnd() % 8 {
            0 => c.step(rnd() % (2 * TICK) + 1, true),
            1 | 2 => {
                let asleep: Vec<usize> = (0..c.t.len()).filter(|&i| !c.t[i].queued && c.cur != Some(i)).collect();
                if !asleep.is_empty() {
                    c.wake(asleep[rnd() as usize % asleep.len()]);
                    c.q.check(&group_ctx!(c)).unwrap();
                }
            }
            _ => c.step(rnd() % (2 * TICK) + 1, false),
        }
        assert_eq!(c.q.len(&group_ctx!(c)), c.t.iter().filter(|t| t.queued).count());
    }
    assert!(c.t.iter().all(|t| t.ran > 0), "a task never ran");
}

#[test]
fn foreign_node_is_left_alone() {
    let mut c = Cpu::new([1024; 3], &[0]);
    let mut other = Groups::<GROUPS>::new(1, 4, TASKS);
    let ctx = group_ctx!(c);
    assert_eq!(other.unlink(&ctx, 0, None), Unlink::Foreign);
    assert_eq!(c.q.unlink(&ctx, 0, None), Unlink::Done);
    assert_eq!(c.st.node(TASKS).weight, 0, "the group's entity goes with its last task");
}
