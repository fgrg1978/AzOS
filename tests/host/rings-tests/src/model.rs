// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Runs threads under every order of their steps and every value a load may return on a machine with
//! release/acquire ordering. `slot_model`, `log_model` and `trace_model` give it the shipped functions.
//!
//! Each location keeps all its stores. A thread has a view: the oldest store it may still read,
//! per location. An acquire joins the view the store carried, a release store carries the thread's
//! own, a relaxed one the view of the thread's last release fence. Bytes with one owner at a time
//! must be handed over through those views: a store there follows every store and every read of the
//! other threads. Not modelled: a store that lands before an older one of its location, and a load
//! that sees a store its own thread makes later.

use crate::word::Word;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::hash::Hash;
use std::marker::PhantomData;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering::{self, Acquire, Relaxed, Release};

/// Most locations a model has.
const LOCS: usize = 14;
const THREADS: usize = 4;
/// States one exploration may visit: past it the suite takes too long, so the model must shrink.
const MAX_STATES: usize = 60_000;

/// After the locations, how many owned words each thread had read.
type View = [u8; LOCS + THREADS];
const NOTHING: View = [0; LOCS + THREADS];
type Got = Result<u64, u64>;

#[derive(Clone, Copy)]
enum Op {
    Load(usize, Ordering),
    Store(usize, u64, Ordering),
    /// A load and a store of bytes that have one owner at a time.
    LoadOwn(usize),
    StoreOwn(usize, u64),
    Swap { loc: usize, old: u64, new: u64, ok: Ordering },
    Add(usize, u64, Ordering),
    Fence(Ordering),
}

enum Next<E> {
    End(E),
    Op(Op),
    /// A turn of a wait loop: go on from the step where the loop began.
    Again(usize),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Msg {
    val: u64,
    view: View,
}

#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Thread {
    /// What each step so far returned: the thread runs again from its start with them.
    got: Vec<Got>,
    now: View,
    /// What an acquire fence adds to `now`.
    pending: View,
    /// `now` at the last release fence.
    released: View,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    mem: Vec<Vec<Msg>>,
    /// Per location, each thread's count of owned words read when it last read this one.
    read_at: Vec<[u8; THREADS]>,
    threads: Vec<Thread>,
}

fn join(a: &mut View, b: &View) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = (*x).max(*y);
    }
}

impl State {
    fn last(&self, loc: usize) -> usize {
        self.mem[loc].len() - 1
    }

    /// Thread `t` reads store `i` of `loc`.
    fn read(&mut self, t: usize, loc: usize, i: usize, order: Ordering) -> u64 {
        let Msg { val, view } = self.mem[loc][i].clone();
        let th = &mut self.threads[t];
        th.now[loc] = th.now[loc].max(i as u8);
        th.pending[loc] = th.pending[loc].max(i as u8);
        join(&mut th.pending, &view);
        if order == Acquire {
            join(&mut th.now, &view);
        }
        val
    }

    /// Thread `t` stores `val`, on top of the view `base` of the store a read-modify-write read.
    fn write(&mut self, t: usize, loc: usize, val: u64, order: Ordering, base: View) {
        let i = self.mem[loc].len() as u8;
        let th = &mut self.threads[t];
        th.now[loc] = i;
        th.pending[loc] = i;
        let mut view = if order == Release { th.now } else { th.released };
        view[loc] = i;
        join(&mut view, &base);
        self.mem[loc].push(Msg { val, view });
    }

    /// Every state `op` of thread `t` may lead to.
    fn step(&self, t: usize, op: Op) -> Vec<State> {
        let mut out = Vec::new();
        let mut to = |f: &dyn Fn(&mut State) -> Got| {
            let mut s = self.clone();
            let got = f(&mut s);
            s.threads[t].got.push(got);
            out.push(s);
        };
        let from = |loc: usize| self.threads[t].now[loc] as usize..self.mem[loc].len();
        match op {
            Op::Fence(Acquire) => to(&|s| {
                s.threads[t].now = s.threads[t].pending;
                Ok(0)
            }),
            Op::Fence(_) => to(&|s| {
                s.threads[t].released = s.threads[t].now;
                Ok(0)
            }),
            Op::Load(loc, order) => from(loc).for_each(|i| to(&|s| Ok(s.read(t, loc, i, order)))),
            Op::Store(loc, val, order) => to(&|s| {
                s.write(t, loc, val, order, NOTHING);
                Ok(0)
            }),
            Op::LoadOwn(loc) => from(loc).for_each(|i| to(&|s| {
                let val = s.read(t, loc, i, Relaxed);
                let (th, clock) = (&mut s.threads[t], LOCS + t);
                th.now[clock] += 1;
                th.pending[clock] = th.now[clock];
                s.read_at[loc][t] = th.now[clock];
                Ok(val)
            })),
            Op::StoreOwn(loc, val) => {
                let now = &self.threads[t].now;
                assert_eq!(from(loc).len(), 1, "a store over bytes of an owner it does not follow");
                assert!((0..THREADS).all(|u| u == t || now[LOCS + u] >= self.read_at[loc][u]), "a store over bytes still being read");
                to(&|s| {
                    s.write(t, loc, val, Relaxed, NOTHING);
                    Ok(0)
                });
            }
            Op::Swap { loc, old, new, ok } => {
                for i in from(loc).filter(|&i| self.mem[loc][i].val != old) {
                    to(&|s| Err(s.read(t, loc, i, Relaxed)));
                }
                let top = self.last(loc);
                if self.mem[loc][top].val == old {
                    to(&|s| {
                        s.read(t, loc, top, ok);
                        s.write(t, loc, new, Relaxed, self.mem[loc][top].view);
                        Ok(old)
                    });
                }
            }
            Op::Add(loc, v, order) => {
                let top = self.last(loc);
                to(&|s| {
                    let val = s.read(t, loc, top, Relaxed);
                    s.write(t, loc, val + v, order, self.mem[loc][top].view);
                    Ok(val)
                });
            }
        }
        out
    }
}

/// A run of one thread up to its first step with no result yet.
pub struct Steps<'a> {
    got: &'a [Got],
    at: Cell<usize>,
    mark: Cell<usize>,
    next: Cell<Option<Op>>,
}

struct Paused;

impl Steps<'_> {
    fn take(&self, op: Op) -> Got {
        let i = self.at.replace(self.at.get() + 1);
        self.got.get(i).copied().unwrap_or_else(|| {
            self.next.set(Some(op));
            resume_unwind(Box::new(Paused))
        })
    }

    fn value(&self, op: Op) -> u64 {
        self.take(op).unwrap_or_else(|v| v)
    }

    /// The payload words of a record.
    pub fn copy(&self, locs: [usize; 2]) -> [u64; 2] {
        locs.map(|loc| self.value(Op::Load(loc, Relaxed)))
    }

    pub fn fill(&self, locs: [usize; 2], val: u64) {
        for loc in locs {
            self.value(Op::Store(loc, val, Relaxed));
        }
    }

    /// [`copy`](Self::copy) and [`fill`](Self::fill) of words with one owner at a time.
    pub fn copy_own(&self, locs: [usize; 2]) -> [u64; 2] {
        locs.map(|loc| self.value(Op::LoadOwn(loc)))
    }

    pub fn fill_own(&self, locs: [usize; 2], val: u64) {
        for loc in locs {
            self.value(Op::StoreOwn(loc, val));
        }
    }

    /// A wait loop that carries nothing from one turn to the next starts here.
    pub fn turn(&self) {
        self.mark.set(self.at.get());
    }

    /// The loop's next turn.
    pub fn again(&self) -> ! {
        resume_unwind(Box::new(Paused))
    }

    pub fn word<V>(&self, loc: usize) -> Loc<'_, V> {
        Loc { steps: self, loc, of: PhantomData }
    }
}

/// Location `loc` as a word of type `V`.
pub struct Loc<'a, V> {
    steps: &'a Steps<'a>,
    loc: usize,
    of: PhantomData<V>,
}

macro_rules! word {
    ($($v:ty)*) => {$(
        impl Word for Loc<'_, $v> {
            type V = $v;
            fn load(&self, order: Ordering) -> $v {
                self.steps.value(Op::Load(self.loc, order)) as $v
            }
            fn store(&self, v: $v, order: Ordering) {
                self.steps.value(Op::Store(self.loc, v as u64, order));
            }
            fn compare_exchange(&self, old: $v, new: $v, ok: Ordering, err: Ordering) -> Result<$v, $v> {
                assert_eq!(err, Relaxed, "a failed swap is modelled relaxed");
                self.steps.take(Op::Swap { loc: self.loc, old: old as u64, new: new as u64, ok }).map(|v| v as $v).map_err(|v| v as $v)
            }
            fn fetch_add(&self, v: $v, order: Ordering) -> $v {
                self.steps.value(Op::Add(self.loc, v as u64, order)) as $v
            }
            fn fence(&self, order: Ordering) {
                self.steps.value(Op::Fence(order));
            }
        }
    )*};
}
word!(u32 u64);

pub type Body<'a, E> = &'a dyn Fn(&Steps<'_>) -> E;

fn run<E>(body: Body<'_, E>, t: &Thread) -> Next<E> {
    let m = Steps { got: &t.got, at: Cell::new(0), mark: Cell::new(0), next: Cell::new(None) };
    match catch_unwind(AssertUnwindSafe(|| body(&m))) {
        Ok(end) => Next::End(end),
        Err(e) if e.is::<Paused>() => m.next.take().map_or(Next::Again(m.mark.get()), Next::Op),
        Err(e) => resume_unwind(e),
    }
}

/// Every way the threads can end, from memory `init`. `check` sees each end with the last value of
/// every location and panics on a wrong one. A state from which no end can be reached panics too:
/// a wait nothing ends.
pub fn explore<E>(init: &[u64], threads: &[Body<'_, E>], check: &dyn Fn(&[u64], &[E])) -> HashSet<Vec<E>>
where
    E: Clone + Debug + Eq + Hash,
{
    assert!(init.len() <= LOCS && threads.len() <= THREADS);
    let start = State {
        mem: init.iter().map(|&val| vec![Msg { val, view: NOTHING }]).collect(),
        read_at: vec![[0; THREADS]; init.len()],
        threads: vec![Thread::default(); threads.len()],
    };
    let mut ids = HashMap::from([(start.clone(), 0usize)]);
    let mut before: Vec<Vec<usize>> = vec![Vec::new()];
    let (mut todo, mut ended, mut ends) = (vec![(0usize, start)], Vec::new(), HashSet::new());
    while let Some((id, s)) = todo.pop() {
        let next: Vec<Next<E>> = threads.iter().zip(&s.threads).map(|(b, t)| run(*b, t)).collect();
        // A fence or a loop's turn changes nothing another thread sees, so its place among their steps does not matter.
        let alone = next.iter().position(|n| matches!(n, Next::Op(Op::Fence(_)) | Next::Again(_)));
        let (mut done, mut after) = (Vec::new(), Vec::new());
        for (t, n) in next.into_iter().enumerate() {
            match n {
                Next::End(e) => done.push(e),
                _ if alone.is_some_and(|a| a != t) => {}
                Next::Op(op) => after.extend(s.step(t, op)),
                Next::Again(keep) => {
                    let mut again = s.clone();
                    again.threads[t].got.truncate(keep);
                    after.push(again);
                }
            }
        }
        if done.len() == threads.len() {
            let last: Vec<u64> = s.mem.iter().map(|m| m[m.len() - 1].val).collect();
            check(&last, &done);
            ended.push(id);
            ends.insert(done);
        }
        for a in after {
            let new = ids.len();
            let to = *ids.entry(a.clone()).or_insert(new);
            if to == new {
                before.push(Vec::new());
                todo.push((new, a));
            }
            before[to].push(id);
        }
        assert!(ids.len() <= MAX_STATES, "the model is too large");
    }
    let mut ends_from = vec![false; ids.len()];
    while let Some(id) = ended.pop() {
        if !std::mem::replace(&mut ends_from[id], true) {
            ended.extend(&before[id]);
        }
    }
    assert!(ends_from.iter().all(|&e| e), "a thread can wait for ever");
    ends
}
