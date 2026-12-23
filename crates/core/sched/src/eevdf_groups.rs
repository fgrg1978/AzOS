// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One level of groups over the EEVDF tree of one CPU. A group is one entity of the CPU's tree with its own weight, and its tasks have a
//! tree of their own, so a queue or a wake inside a group touches one entity, however many tasks the group has. No scheduler state.
//!
//! The entity of the group whose member runs is out of the tree, as a running task is: it counts in the mean and is a candidate of the
//! pick. [`Groups`] is changed and read under the CPU's queue lock. What the CPU does
//! to its running group without it is in [`Ctx`].

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering::Relaxed};

use crate::eevdf_core::{self as eevdf, Avg, Choice, Ent};
use crate::eevdf_tree::{Store, Tree, Unlink};

/// The group of a task that is in none: it competes in the CPU's tree itself.
pub const TOP: usize = usize::MAX;

/// No lag stored: the entity was running, or was just picked, and keeps its numbers.
const NO_LAG: i64 = i64::MIN;

/// The entity of one group on one CPU.
pub struct GroupEnt {
    vruntime: AtomicI64,
    deadline: AtomicI64,
    lag: AtomicI64,
    /// As a task's: a wake or a tick leaves the group the CPU until its virtual runtime passes this.
    prot: AtomicI64,
    /// The holder of the group these numbers belong to ([`Weigh`]).
    held_by: AtomicU32,
}

impl GroupEnt {
    pub const fn new() -> Self {
        Self {
            vruntime: AtomicI64::new(0),
            deadline: AtomicI64::new(0),
            lag: AtomicI64::new(0),
            prot: AtomicI64::new(i64::MIN),
            held_by: AtomicU32::new(0),
        }
    }
}

impl Default for GroupEnt {
    fn default() -> Self {
        Self::new()
    }
}

/// Weight of a group and which holder of its slot it belongs to now: a slot taken again starts with fresh numbers.
#[derive(Clone, Copy, Debug)]
pub struct Weigh {
    pub weight: u32,
    pub holder: u32,
}

/// The task that runs on the CPU, as a candidate of its pick.
#[derive(Clone, Copy, Debug)]
pub struct Cur {
    pub idx: usize,
    pub ent: Ent,
    pub group: usize,
    /// Time already in `ent` that the owner has not charged to the group yet.
    pub behind: u64,
}

/// What every call reads: the nodes, the CPU's group entities, their weights and the two lengths of time.
pub struct Ctx<'a, S, const G: usize, W> {
    pub nodes: &'a S,
    pub ents: &'a [GroupEnt; G],
    pub weigh: W,
    pub slice: u64,
    pub tick: u64,
    /// Level a group's entity is linked at, for the order of equal deadlines.
    pub level: u32,
    /// The group whose member runs, or [`TOP`]. Written by the CPU itself under its lock, read by it without: so it is not in [`Groups`],
    /// which another CPU may be changing then.
    pub run: &'a AtomicUsize,
}

impl<S: Store, const G: usize, W: Fn(usize) -> Weigh> Ctx<'_, S, G, W> {
    fn ent(&self, g: usize) -> Ent {
        let (w, e) = ((self.weigh)(g), &self.ents[g]);
        if e.held_by.load(Relaxed) != w.holder {
            e.vruntime.store(0, Relaxed);
            e.deadline.store(0, Relaxed);
            e.prot.store(i64::MIN, Relaxed);
            // Joins at the mean.
            e.lag.store(0, Relaxed);
            e.held_by.store(w.holder, Relaxed);
        }
        Ent { weight: w.weight.max(1), slice: self.slice, vruntime: e.vruntime.load(Relaxed), deadline: e.deadline.load(Relaxed) }
    }

    fn store(&self, g: usize, e: &Ent) {
        self.ents[g].vruntime.store(e.vruntime, Relaxed);
        self.ents[g].deadline.store(e.deadline, Relaxed);
    }

    #[inline(always)]
    pub fn run(&self) -> usize {
        if G == 0 { TOP } else { self.run.load(Relaxed) }
    }

    /// `g`'s member ran for `dt`. Only while that group is the one that runs. From the CPU itself, no lock needed.
    #[inline]
    pub fn charge(&self, g: usize, dt: u64) {
        if G != 0 && g != TOP && self.run() == g {
            let mut e = self.ent(g);
            eevdf::charge(&mut e, dt);
            self.store(g, &e);
        }
    }

    /// Real time until the slice of the running task `e` of group `g` is due, or its group's, whichever is first. As [`charge`](Self::charge).
    pub fn slice_left(&self, g: usize, e: &Ent) -> u64 {
        let left = eevdf::slice_left(e);
        if G == 0 || g == TOP || self.run() != g { left } else { left.min(eevdf::slice_left(&self.ent(g))) }
    }
}

pub struct Groups<const G: usize> {
    top: Tree,
    sub: [Tree; G],
    /// Set while the pick takes its task off the queue: a group it empties is about to run, not asleep.
    picking: bool,
    /// The group the last pick emptied.
    picked: usize,
    /// Groups with no budget left ([`Groups::hold_back`]): their entity is off the tree while their tasks wait.
    held: [bool; G],
    /// Node of group 0's entity on this CPU.
    base: usize,
    stride: u32,
}

impl<const G: usize> Groups<G> {
    /// CPU `cpu` of `cpus`; `base` is the node index of its first group.
    pub const fn new(cpu: u32, cpus: u32, base: usize) -> Self {
        let mut sub = [const { Tree::new(0) }; G];
        let mut g = 0;
        while g < G {
            sub[g] = Tree::new(cpu + (g as u32 + 1) * cpus);
            g += 1;
        }
        Self { top: Tree::new(cpu), sub, picking: false, picked: TOP, held: [false; G], base, stride: cpus }
    }

    /// Tasks queued, in every group.
    pub fn len<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>) -> usize {
        let linked = (0..G).filter(|&g| self.linked(c, g)).count();
        self.top.len() - linked.min(self.top.len()) + self.sub.iter().map(Tree::len).sum::<usize>()
    }

    pub fn is_empty<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>) -> bool {
        self.len(c) == 0
    }

    /// Should `g`'s entity be on the CPU's tree?
    fn competes<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, g: usize) -> bool {
        g != c.run() && !self.held[g] && !self.sub[g].is_empty()
    }

    #[inline]
    fn tree(&self, g: usize) -> &Tree {
        if G == 0 || g == TOP { &self.top } else { &self.sub[g] }
    }

    fn linked<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, g: usize) -> bool {
        c.nodes.node(self.base + g).weight != 0
    }

    /// The running entity of the CPU's tree: the group that runs, else the running task if it is in none.
    fn top_cur<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, cur: Option<&Cur>) -> Option<(usize, Ent)> {
        let g = c.run();
        if g == TOP {
            return cur.filter(|r| r.group == TOP).map(|r| (r.idx, r.ent));
        }
        let mut e = c.ent(g);
        if let Some(behind) = cur.filter(|r| r.group == g && r.behind != 0).map(|r| r.behind) {
            eevdf::charge(&mut e, behind);
        }
        Some((self.base + g, e))
    }

    /// The mean a task of group `g` is placed against: its group's tasks, or the CPU's entities. `skip` is left out.
    pub fn others<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, g: usize, skip: Option<usize>, cur: Option<&Cur>) -> Avg {
        let t = self.tree(g);
        let mut a = skip.map_or_else(|| t.avg(), |idx| t.avg_without(c.nodes, idx));
        let running = if g == TOP { self.top_cur(c, cur) } else { cur.filter(|r| r.group == g).map(|r| (r.idx, r.ent)) };
        if let Some((i, e)) = running {
            if Some(i) != skip {
                a.add(&e);
            }
        }
        a
    }

    /// Queue task `idx` in group `g`. The group's entity joins the CPU's tree with its first task.
    #[must_use]
    pub fn insert<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, idx: usize, e: &Ent, level: u32, g: usize, cur: Option<&Cur>) -> bool {
        if G == 0 || g == TOP {
            return self.top.insert(c.nodes, idx, e, level);
        }
        if !self.sub[g].insert(c.nodes, idx, e, level) {
            return false;
        }
        g == c.run() || self.held[g] || self.wake_group(c, g, cur)
    }

    /// Link `g`'s entity unless it is linked. One that slept is placed by its lag; one that ran, or was picked and put back, keeps its numbers.
    fn wake_group<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, g: usize, cur: Option<&Cur>) -> bool {
        if self.linked(c, g) {
            return true;
        }
        let e = self.awake(c, g, cur);
        self.top.insert(c.nodes, self.base + g, &e, c.level)
    }

    /// `g`'s entity as it competes again.
    fn awake<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, g: usize, cur: Option<&Cur>) -> Ent {
        let mut e = c.ent(g);
        let lag = c.ents[g].lag.swap(NO_LAG, Relaxed);
        if self.picked == g {
            self.picked = TOP;
        } else if lag != NO_LAG {
            eevdf::place_wake(&self.others(c, TOP, None, cur), &mut e, Some(lag), c.tick);
            c.store(g, &e);
        }
        e
    }

    /// `g` has no task left here: it keeps the lag it leaves with.
    fn sleep_group<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, g: usize, others: &Avg) {
        c.ents[g].lag.store(eevdf::lag_on_sleep(others, &c.ent(g), c.tick), Relaxed);
    }

    /// Take task `idx` off whichever tree of this CPU holds it.
    pub fn unlink<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, idx: usize, cur: Option<&Cur>) -> Unlink {
        let n = c.nodes.node(idx);
        if G == 0 || n.weight == 0 || n.owner == self.top.id() {
            return self.top.remove(c.nodes, idx);
        }
        let g = (n.owner / self.stride) as usize;
        if n.owner % self.stride != self.top.id() || g == 0 || g > G {
            return Unlink::Foreign;
        }
        let g = g - 1;
        let r = self.sub[g].remove(c.nodes, idx);
        if self.sub[g].is_empty() && g != c.run() && self.linked(c, g) {
            let node = self.base + g;
            self.sleep_group(c, g, &self.others(c, TOP, Some(node), cur));
            self.top.remove(c.nodes, node);
            if self.picking {
                self.picked = g;
            }
        }
        r
    }

    /// The task that runs from now on is of group `g`: its entity leaves the tree and the one that ran before returns to it, or sleeps.
    /// Before any pick and at any switch, whichever sees the change first.
    #[inline]
    pub fn settle<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, g: usize, cur: Option<&Cur>) {
        if G != 0 && c.run() != g {
            self.settle_slow(c, g, cur);
        }
    }

    #[inline(never)]
    fn settle_slow<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, g: usize, cur: Option<&Cur>) {
        let was = c.run.swap(TOP, Relaxed);
        if was != TOP {
            if self.sub[was].is_empty() || self.held[was] {
                // Those that stay: the linked ones, and the one that takes over if it is off the tree already.
                let mut stay = self.top.avg();
                match cur.filter(|r| r.group == g) {
                    Some(r) if g == TOP => stay.add(&r.ent),
                    _ if g != TOP && self.picked == g && !self.linked(c, g) => stay.add(&c.ent(g)),
                    _ => {}
                }
                self.sleep_group(c, was, &stay);
            } else {
                c.ents[was].lag.store(NO_LAG, Relaxed);
                let _ = self.top.insert(c.nodes, self.base + was, &c.ent(was), c.level);
            }
        }
        if g != TOP {
            if self.linked(c, g) {
                self.top.remove(c.nodes, self.base + g);
            } else {
                self.awake(c, g, None);
            }
            c.ents[g].prot.store(c.ent(g).deadline, Relaxed);
        }
        self.picked = TOP;
        c.run.store(g, Relaxed);
    }

    /// The best task of the CPU: the pick of its tree, then of the group that won. `cur` keeps the CPU on a tie, as in [`Tree::pick`].
    pub fn pick<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, cur: Option<&Cur>) -> Choice {
        self.settle(c, cur.map_or(TOP, |r| r.group), cur);
        self.picked = TOP;
        loop {
            let g = match self.top.pick(c.nodes, self.top_cur(c, cur)) {
                Choice::Empty => return Choice::Empty,
                Choice::Cur => {
                    let Some(r) = cur.filter(|r| G != 0 && r.group != TOP) else { return Choice::Cur };
                    return self.sub[r.group].pick(c.nodes, Some((r.idx, r.ent)));
                }
                Choice::Task(n) if G == 0 || !(self.base..self.base + G).contains(&n) => return Choice::Task(n),
                Choice::Task(n) => n - self.base,
            };
            if let t @ Choice::Task(_) = self.sub[g].pick(c.nodes, None) {
                return t;
            }
            // An entity with no task: a broken tree. Each turn unlinks one, so the walk ends.
            self.top.remove(c.nodes, self.base + g);
        }
    }

    /// `g` has no budget: none of its tasks is picked until [`release`](Self::release). It keeps its lag, as if it slept.
    pub fn hold_back<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, g: usize, cur: Option<&Cur>) {
        self.held[g] = true;
        if self.linked(c, g) {
            let node = self.base + g;
            self.sleep_group(c, g, &self.others(c, TOP, Some(node), cur));
            self.top.remove(c.nodes, node);
        }
    }

    /// `g` has budget again.
    pub fn release<S: Store, W: Fn(usize) -> Weigh>(&mut self, c: &Ctx<S, G, W>, g: usize, cur: Option<&Cur>) {
        self.held[g] = false;
        if self.competes(c, g) {
            self.wake_group(c, g, cur);
        }
    }

    #[inline]
    pub fn is_held(&self, g: usize) -> bool {
        G != 0 && g != TOP && self.held[g]
    }

    /// No task of `g` waits or runs here.
    pub fn vacant<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, g: usize) -> bool {
        g != c.run() && g != self.picked && self.sub[g].is_empty()
    }

    /// `take` runs the claim of a picked task: a group it empties is about to run and keeps its numbers.
    pub fn while_picking(&mut self, on: bool) {
        self.picking = on;
    }

    /// `g`'s only task yields: so does its group.
    pub fn yielded<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, g: usize) {
        if G != 0 && g != TOP && c.run() == g && self.sub[g].is_empty() {
            let mut e = c.ent(g);
            eevdf::yield_now(&mut e);
            c.store(g, &e);
        }
    }

    /// Does queued `cand` of group `g` take the CPU from `cur`? Two tasks of one group ask each other's numbers; of two groups, the groups'.
    /// `prot` is the running task's protection.
    pub fn beats<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>, cur: &Cur, prot: i64, cand: &Ent, g: usize) -> bool {
        if self.is_held(cur.group) || self.is_held(g) {
            return !self.is_held(g);
        }
        if cur.group == g {
            return eevdf::fair_wake_preempts(&cur.ent, cand, &self.others(c, g, None, Some(cur)), prot);
        }
        let Some((_, ce)) = self.top_cur(c, Some(cur)) else { return true };
        let prot = if cur.group == TOP { prot } else { c.ents[cur.group].prot.load(Relaxed) };
        let ca = if g == TOP { *cand } else { c.ent(g) };
        eevdf::fair_wake_preempts(&ce, &ca, &self.others(c, TOP, None, Some(cur)), prot)
    }

    pub fn check<S: Store, W: Fn(usize) -> Weigh>(&self, c: &Ctx<S, G, W>) -> Result<(), &'static str> {
        self.top.check(c.nodes)?;
        for (g, t) in self.sub.iter().enumerate() {
            t.check(c.nodes)?;
            if self.linked(c, g) != self.competes(c, g) {
                return Err("a group's entity is linked with no task waiting, or waits unlinked");
            }
        }
        Ok(())
    }
}
