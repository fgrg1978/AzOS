// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! CPU pressure of a Domain: how long some of its tasks waited for a CPU.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::{Acquire, Relaxed, Release}};

use azos_sync::lockdep::OrderClass;
use azos_sync::spinlock::SpinLock;

pub(crate) static ORDER: OrderClass = OrderClass::raw();

/// How a cell keeps interrupts off while it holds its lock: `off` returns what `on` needs to put them back as they were.
pub trait Irq {
    type Saved: Copy;
    fn off() -> Self::Saved;
    fn on(saved: Self::Saved);
}

/// No interrupt state: for a caller that has already masked them, and for the host.
pub struct NoIrq;

impl Irq for NoIrq {
    type Saved = ();
    fn off() {}
    fn on(_: ()) {}
}

/// What a Domain's cells add up to, in timer counts: CPU time, so a state on two CPUs at once counts twice.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Sample {
    /// Time a CPU had at least one task of the Domain ready and not running.
    pub some: u64,
    /// Time a CPU ran a task of the Domain.
    pub run: u64,
    /// Time a CPU had a task of the Domain ready or running: what a CPU weighs in the share.
    pub busy: u64,
}

/// The cell of one Domain on one CPU: a count of its tasks ready there, whether one runs there, and the time of the states. Its CPU and one that queues or takes a task of it there hold it for a few instructions, with interrupts off.
pub struct Cell<I: Irq = NoIrq> {
    lock: AtomicU32,
    ready: AtomicU32,
    running: AtomicU32,
    some_since: AtomicU64,
    run_since: AtomicU64,
    busy_since: AtomicU64,
    some: AtomicU64,
    run: AtomicU64,
    busy: AtomicU64,
    irq: PhantomData<fn() -> I>,
}

impl<I: Irq> Cell<I> {
    pub const fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            ready: AtomicU32::new(0),
            running: AtomicU32::new(0),
            some_since: AtomicU64::new(0),
            run_since: AtomicU64::new(0),
            busy_since: AtomicU64::new(0),
            some: AtomicU64::new(0),
            run: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            irq: PhantomData,
        }
    }

    /// Interrupts are off while the lock is held, so an interrupt on the holder's CPU cannot wait for the holder, and the state they had comes back after.
    fn with<R>(&self, f: impl FnOnce(&Self) -> R) -> R {
        let saved = I::off();
        ORDER.acquire(&self.lock);
        while self.lock.swap(1, Acquire) != 0 {
            core::hint::spin_loop();
        }
        let r = f(self);
        ORDER.release(&self.lock);
        self.lock.store(0, Release);
        I::on(saved);
        r
    }

    fn idle(&self) -> bool {
        self.ready.load(Relaxed) == 0 && self.running.load(Relaxed) == 0
    }

    fn open_busy(&self, now: u64) {
        if self.idle() {
            self.busy_since.store(now, Relaxed);
        }
    }

    fn close_busy(&self, now: u64) {
        if self.idle() {
            self.busy.store(self.busy.load(Relaxed) + now.saturating_sub(self.busy_since.load(Relaxed)), Relaxed);
        }
    }

    /// Charges the open interval once per ready task, the sum of the waits: what "some" is not.
    fn fold_per_task(&self, n: u32, now: u64) {
        let span = now.saturating_sub(self.some_since.load(Relaxed));
        self.some.store(self.some.load(Relaxed) + span * u64::from(n), Relaxed);
        self.some_since.store(now, Relaxed);
    }

    /// A task of the Domain became ready.
    pub fn ready(&self, now: u64) {
        self.with(|c| {
            c.open_busy(now);
            let n = c.ready.load(Relaxed);
            if n == 0 {
                c.some_since.store(now, Relaxed);
            } else if cfg!(feature = "psi-some-double-count-canary") {
                c.fold_per_task(n, now);
            }
            c.ready.store(n + 1, Relaxed);
        });
    }

    /// A ready task of the Domain left the queue, to run or to go away.
    pub fn unready(&self, now: u64) {
        self.with(|c| {
            let n = c.ready.load(Relaxed);
            if n == 0 {
                return;
            }
            c.ready.store(n - 1, Relaxed);
            if n == 1 {
                c.some.store(c.some.load(Relaxed) + now.saturating_sub(c.some_since.load(Relaxed)), Relaxed);
            } else if cfg!(feature = "psi-some-double-count-canary") {
                c.fold_per_task(n, now);
            }
            c.close_busy(now);
        });
    }

    /// A task of the Domain got a CPU.
    pub fn run_start(&self, now: u64) {
        self.with(|c| {
            c.open_busy(now);
            let n = c.running.load(Relaxed);
            if n == 0 {
                c.run_since.store(now, Relaxed);
            }
            c.running.store(n + 1, Relaxed);
        });
    }

    /// A task of the Domain left its CPU.
    pub fn run_stop(&self, now: u64) {
        self.with(|c| {
            let n = c.running.load(Relaxed);
            if n == 0 {
                return;
            }
            c.running.store(n - 1, Relaxed);
            if n == 1 {
                c.run.store(c.run.load(Relaxed) + now.saturating_sub(c.run_since.load(Relaxed)), Relaxed);
            }
            c.close_busy(now);
        });
    }

    /// Back to zero for a Domain slot taken again. Nothing of the old Domain is ready or running.
    pub fn reset(&self) {
        self.with(|c| {
            for w in [&c.ready, &c.running] {
                w.store(0, Relaxed);
            }
            for w in [&c.some_since, &c.run_since, &c.busy_since, &c.some, &c.run, &c.busy] {
                w.store(0, Relaxed);
            }
        });
    }

    /// The counters at `now`, with the intervals still open counted to it.
    pub fn read(&self, now: u64) -> Sample {
        self.with(|c| {
            let (ready, running) = (c.ready.load(Relaxed), c.running.load(Relaxed));
            let open = |on: bool, since: &AtomicU64| if on { now.saturating_sub(since.load(Relaxed)) } else { 0 };
            let weight = if cfg!(feature = "psi-some-double-count-canary") { u64::from(ready) } else { 1 };
            Sample {
                some: c.some.load(Relaxed) + open(ready != 0, &c.some_since) * weight,
                run: c.run.load(Relaxed) + open(running != 0, &c.run_since),
                busy: c.busy.load(Relaxed) + open(ready != 0 || running != 0, &c.busy_since),
            }
        })
    }
}

/// One CPU's cells for `D` Domain slots, on lines no other CPU's cells share. All zero is empty.
#[repr(C, align(64))]
pub struct Cells<const D: usize, I: Irq = NoIrq> {
    /// The Domain slot the CPU runs, plus one; 0 for none. Written only by that CPU.
    running: AtomicU32,
    cells: [Cell<I>; D],
}

impl<const D: usize, I: Irq> Cells<D, I> {
    pub const fn new() -> Self {
        Self { running: AtomicU32::new(0), cells: [const { Cell::new() }; D] }
    }

    #[inline(always)]
    pub fn ready(&self, dom: usize, now: u64) {
        if let Some(c) = self.cells.get(dom) {
            c.ready(now);
        }
    }

    #[inline(always)]
    pub fn unready(&self, dom: usize, now: u64) {
        if let Some(c) = self.cells.get(dom) {
            c.unready(now);
        }
    }

    /// A task joins this CPU's queue. `joined` is the task's own word: the Domain slot it is counted ready under, plus one, 0 while it is not counted. Written by whoever queues or dequeues the task.
    #[inline(always)]
    pub fn task_ready(&self, joined: &AtomicU32, dom: usize, now: u64) {
        if dom < D {
            joined.store(dom as u32 + 1, Relaxed);
            self.ready(dom, now);
        }
    }

    /// It leaves this CPU's queue, and the cell it joined there, whatever Domain it is in now.
    #[inline(always)]
    pub fn task_unready(&self, joined: &AtomicU32, now: u64) {
        if let Some(dom) = joined.swap(0, Relaxed).checked_sub(1) {
            self.unready(dom as usize, now);
        }
    }

    /// The CPU runs a task of Domain slot `next` from now on.
    #[inline(always)]
    pub fn switched(&self, next: Option<usize>, now: u64) {
        let prev = self.running.load(Relaxed);
        let want = next.filter(|&d| d < D).map_or(0, |d| d as u32 + 1);
        if prev == want {
            return;
        }
        if prev != 0 {
            self.cells[prev as usize - 1].run_stop(now);
        }
        if want != 0 {
            self.cells[want as usize - 1].run_start(now);
        }
        self.running.store(want, Relaxed);
    }

    pub fn reset(&self, dom: usize) {
        if let Some(c) = self.cells.get(dom) {
            c.reset();
        }
    }

    pub fn read(&self, dom: usize, now: u64) -> Sample {
        self.cells.get(dom).map_or_else(Sample::default, |c| c.read(now))
    }
}

/// The readers' side: what was last answered of each Domain slot. An edge whose clock was read before a sample was taken closes its
/// interval short of it, and an answer never goes back.
/// One lock over a whole answer and over a whole reset, taken before a cell's: a reader that lost the CPU with a former Domain's sum
/// would else leave it to the slot's new one, whose pressure then reads as none until it has used as much. The queues and the switch
/// never take it.
pub struct Reported<const D: usize>(SpinLock<[[u64; 3]; D]>);

impl<const D: usize> Reported<D> {
    pub const fn new() -> Self {
        Self(SpinLock::new([[0; 3]; D]))
    }

    /// Who Domain slot `dom` holds (`key`) and its sample: the sum of its cell on each CPU (`parts`), or what was answered before if
    /// that is more. `None` for a slot nobody holds.
    pub fn answer<K>(&self, dom: usize, key: impl FnOnce() -> Option<K>, parts: impl Iterator<Item = Sample>) -> Option<(K, Sample)> {
        let mut all = self.0.lock();
        let key = key()?;
        let Some(last) = all.get_mut(dom) else { return Some((key, Sample::default())) };
        let sum = parts.fold(Sample::default(), |a, b| Sample { some: a.some + b.some, run: a.run + b.run, busy: a.busy + b.busy });
        *last = [last[0].max(sum.some), last[1].max(sum.run), last[2].max(sum.busy)];
        Some((key, Sample { some: last[0], run: last[1], busy: last[2] }))
    }

    /// The slot is another Domain's: `cells` clears its cell on each CPU.
    pub fn reset(&self, dom: usize, cells: impl FnOnce()) {
        let mut all = self.0.lock();
        if let Some(last) = all.get_mut(dom) {
            *last = [0; 3];
        }
        cells();
    }
}

/// `part` of the `whole` in per mille, at most 1000. Zero of nothing.
pub const fn permille(part: u64, whole: u64) -> u16 {
    if whole == 0 {
        return 0;
    }
    let p = part as u128 * 1000 / whole as u128;
    if p > 1000 { 1000 } else { p as u16 }
}

/// How long the Domain was stalled since `seen`, on the wall clock: the mean of what it waited on each CPU, weighted by how long it used or
/// waited for that CPU. `parts` is what each CPU's cell reads now and becomes `seen`, which never goes back.
/// This is the weighting of Linux's `collect_percpu_times`, so a share of it reads as `/proc/pressure/cpu` does.
fn stalled(parts: &[Sample], seen: &mut [Sample]) -> u64 {
    let (mut weighted, mut busy) = (0u128, 0u128);
    for (p, s) in parts.iter().zip(seen) {
        let (some, b) = (p.some.saturating_sub(s.some), p.busy.saturating_sub(s.busy));
        weighted += u128::from(some) * u128::from(b);
        busy += u128::from(b);
        *s = Sample { some: s.some.max(p.some), run: s.run.max(p.run), busy: s.busy.max(p.busy) };
    }
    weighted.checked_div(busy).unwrap_or(0) as u64
}

/// Level 0 normal, 1 warning, 2 critical. A level is left only after the value is `hyst` below the mark that raised it, so a value hovering at a mark does not flap.
pub const fn level_after(cur: u8, p: u16, warn: u16, crit: u16, hyst: u16) -> u8 {
    let up = if p >= crit { 2 } else if p >= warn { 1 } else { 0 };
    if up >= cur {
        return up;
    }
    let hold = if cur == 2 { crit.saturating_sub(hyst) } else { warn.saturating_sub(hyst) };
    if p >= hold {
        return cur;
    }
    if cur == 2 && p >= warn.saturating_sub(hyst) { 1 } else { 0 }
}

/// What the poll keeps for one Domain between two looks: who it is, when it looked, and its level.
#[derive(Clone, Copy)]
pub struct Tracker {
    key: u32,
    at: u64,
    level: u8,
}

pub const NO_KEY: u32 = u32::MAX;

pub struct Marks {
    pub warn: u16,
    pub crit: u16,
    pub hyst: u16,
}

impl Tracker {
    pub const fn new() -> Self {
        Self { key: NO_KEY, at: 0, level: 0 }
    }

    /// One look at `now` at the Domain `key`, whose cells read `parts` and read `seen` at the last look. `Some((level, per mille of the
    /// time since the last look))` when the level changed. A key other than the last one is a slot taken again: it starts from the
    /// counters it has now, at level 0.
    pub fn look(&mut self, key: u32, now: u64, parts: &[Sample], seen: &mut [Sample], marks: &Marks) -> Option<(u8, u16)> {
        if key != self.key {
            *self = Self { key, at: now, level: 0 };
            seen.fill(Sample::default());
            stalled(parts, seen);
            return None;
        }
        let p = permille(stalled(parts, seen), now.saturating_sub(self.at));
        self.at = now;
        let to = level_after(self.level, p, marks.warn, marks.crit, marks.hyst);
        (to != self.level).then(|| {
            self.level = to;
            (to, p)
        })
    }

    /// The Domain at `key` is gone: forget it, so a slot taken again starts clean.
    pub fn forget(&mut self) {
        *self = Self::new();
    }
}
