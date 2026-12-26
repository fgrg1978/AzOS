// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The band level a declared caller lends the ring-3 server it waits on. The payer is chosen when the lend is made and kept with it, and
//! the lend holds on the payer's CPU only, whose dispatch charges that budget and ends a lend that is good no more. No kernel state: the
//! host suite includes this file.

use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire, Relaxed}};

use crate::rt_core::{band_lender, waits_on};

/// A server's lend: it runs at `level` on CPU `cpu`, on the budget in slot `slot` there, booked for task `donor`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lend {
    pub donor: usize,
    pub slot: usize,
    pub cpu: usize,
    pub level: u32,
}

const LIVE: u64 = 1;
const LEVEL: (u32, u64) = (1, 0x1f);
const SLOT: (u32, u64) = (6, 0x3f);
const CPU: (u32, u64) = (12, 0xfff);
const DONOR: (u32, u64) = (24, 0xf_ffff);
/// Counts the writes: a lend made again is another word, so a look at the one before does not end it.
const TURN: (u32, u64) = (44, 0x7_ffff);
/// The task of this slot is over, and nobody lends to it.
const CLOSED: u64 = 1 << 63;

const fn put(v: u64, (at, mask): (u32, u64)) -> u64 {
    (v & mask) << at
}

const fn take(w: u64, (at, mask): (u32, u64)) -> u64 {
    (w >> at) & mask
}

/// The count of the write after `w`, and nothing else.
const fn next(w: u64) -> u64 {
    put(take(w, TURN) + 1, TURN)
}

impl Lend {
    const fn word(self) -> u64 {
        LIVE | put(self.level as u64, LEVEL) | put(self.slot as u64, SLOT) | put(self.cpu as u64, CPU) | put(self.donor as u64, DONOR)
    }

    fn of(w: u64) -> Option<Self> {
        (w & LIVE != 0).then(|| Self {
            donor: take(w, DONOR) as usize,
            slot: take(w, SLOT) as usize,
            cpu: take(w, CPU) as usize,
            level: take(w, LEVEL) as u32,
        })
    }
}

/// The lend of each of `N` tasks.
pub struct Lends<const N: usize>([AtomicU64; N]);

impl<const N: usize> Lends<N> {
    const FITS: () = assert!(N as u64 <= DONOR.1 + 1);

    pub const fn new() -> Self {
        let () = Self::FITS;
        Self([const { AtomicU64::new(0) }; N])
    }

    /// The lend of `idx`, and the word that says so.
    pub fn get(&self, idx: usize) -> Option<(Lend, u64)> {
        let w = self.0.get(idx)?.load(Acquire);
        Lend::of(w).map(|l| (l, w))
    }

    /// `idx` has the lend `who` names from now on; `who` is told the one it has. Under the graph lock. A CPU may end that lend meanwhile and
    /// an exit may close the slot: neither is written over, and `who` is asked again about what is there then. Each of the two happens
    /// once, so `who` is asked three times at most, and each time is a whole search ([`choose`]). Whether the lend changed.
    pub fn renew(&self, idx: usize, who: impl Fn(Option<Lend>) -> Option<Lend>) -> bool {
        let Some(a) = self.0.get(idx) else { return false };
        let mut w = a.load(Acquire);
        loop {
            if w & CLOSED != 0 {
                return false;
            }
            let had = Lend::of(w);
            let lend = who(had);
            if lend.is_none() && had.is_none() {
                return false;
            }
            let new = lend.map_or(0, Lend::word) | next(w);
            match a.compare_exchange(w, new, AcqRel, Acquire) {
                Ok(_) => return lend != had,
                Err(now) => w = now,
            }
        }
    }

    /// The task of `idx` is over: its lend ends, and none is made until [`Self::open`]. The lend it had. Without the graph lock: a walk that
    /// chose before this finds the slot closed when it writes.
    pub fn close(&self, idx: usize) -> Option<Lend> {
        self.clear(idx, CLOSED)
    }

    /// Slot `idx` is for a new task, which has no lend yet.
    pub fn open(&self, idx: usize) {
        self.clear(idx, 0);
    }

    fn clear(&self, idx: usize, state: u64) -> Option<Lend> {
        let old = self.0.get(idx)?.fetch_update(AcqRel, Acquire, |w| Some(next(w) | state));
        old.ok().and_then(Lend::of)
    }

    /// The lend read as `seen` ends, if it still is that one.
    pub fn end(&self, idx: usize, seen: u64) -> bool {
        self.0.get(idx).is_some_and(|a| a.compare_exchange(seen, seen & !LIVE, AcqRel, Relaxed).is_ok())
    }
}

/// What a lend rests on.
pub trait Tasks {
    /// Slots for declared tasks on one CPU.
    const SLOTS: usize;
    /// The longest chain of calls followed. A server further from a caller is lent nothing by it.
    const DEPTH: usize;
    /// Has `cpu` any declared task? One read, asked before its slots are.
    fn declared_on(&self, cpu: usize) -> bool;
    /// The declared task in slot `slot` of `cpu` and its level, both of one booking.
    fn donor(&self, cpu: usize, slot: usize) -> Option<(usize, u32)>;
    /// The server `t` waits on in a call.
    fn server_of(&self, t: usize) -> Option<usize>;
    /// May `s` be lent a band level at all: a ring-3 task with no reservation.
    fn borrows(&self, s: usize) -> bool;
    /// The priority `s` has with no boost.
    fn base(&self, s: usize) -> u32;
    fn asleep(&self, s: usize) -> bool;
    /// The CPU `s` runs on, is queued on, or last ran on.
    fn home(&self, s: usize) -> usize;
    /// Is `t`, which made a call, awake and queued on `cpu`, where its server runs?
    fn woken(&self, t: usize, cpu: usize) -> bool;
    /// Does the pin of `s` allow `cpu`?
    fn may_run(&self, s: usize, cpu: usize) -> bool;
    /// The calling CPU.
    fn here(&self) -> usize;
    /// The live priority of `s` follows its lend.
    fn settle(&self, s: usize);
}

/// Who lends to `s`, which has the lend `held` now. One that runs or is queued stays where it is, so only a payer there counts. One that
/// sleeps goes to the CPU of the most urgent payer when it wakes ([`cpu_of`]): the CPU it has a lend on, the calling one, where
/// the caller runs, and its own are asked, in that order. The wait graph asks this for some servers of a chain, under its lock: a CPU is asked once, its slots only if
/// it has declared tasks, and `SLOTS * DEPTH` waits are followed in all, which is the first CPU full of callers. Past that no other payer
/// is looked for: the best one found so far pays, or nobody. The CPU of the lend `held` comes first, so that lend is never lost to the bound,
/// and the callers of the server's own CPU come last, so they do not hide the one that calls now.
pub fn choose<T: Tasks>(k: &T, s: usize, held: Option<Lend>) -> Option<Lend> {
    if !k.borrows(s) {
        return None;
    }
    let left = Cell::new(T::SLOTS * T::DEPTH);
    let server_of = |t: usize| {
        left.set(left.get().checked_sub(1)?);
        k.server_of(t)
    };
    // The payer on `cpu`, if it lends a level under `below`.
    let on = |cpu: usize, below: u32| {
        if !k.may_run(s, cpu) || !k.declared_on(cpu) {
            return None;
        }
        let donors = (0..T::SLOTS).filter_map(|n| k.donor(cpu, n).map(|(d, level)| (n, d, level))).filter(|d| d.2 < below);
        band_lender(s, T::DEPTH, donors, server_of).map(|(slot, donor, level)| Lend { donor, slot, cpu, level })
    };
    let asleep = k.asleep(s);
    let cpus = [held.map(|l| l.cpu), asleep.then(|| k.here()), Some(k.home(s))];
    let mut best: Option<Lend> = None;
    for (n, &cpu) in cpus.iter().enumerate() {
        let Some(at) = cpu.filter(|_| !cpus[..n].contains(&cpu)) else { continue };
        best = on(at, best.map_or(k.base(s), |l| l.level)).or(best);
        if best.is_some() && !asleep {
            break;
        }
    }
    best
}

/// `t` waits in a call: the declared caller that pays for `t`, or `t` itself, and the first server on its chain past [`Tasks::DEPTH`], if
/// that one runs below the caller's level for it. A chain that short costs one read a call.
pub fn left_out<T: Tasks, const N: usize>(k: &T, lends: &Lends<N>, t: usize) -> Option<(usize, usize)> {
    let payer = lends.get(t).map(|(l, _)| l.donor);
    [payer, Some(t)].into_iter().flatten().find_map(|from| {
        let mut s = from;
        for _ in 0..=T::DEPTH {
            s = k.server_of(s)?;
        }
        let cpu = k.home(from);
        let declared = k.declared_on(cpu) && (0..T::SLOTS).any(|n| k.donor(cpu, n).is_some_and(|(d, _)| d == from));
        (declared && k.borrows(s) && lends.get(s).is_none() && k.base(s) > k.base(from)).then_some((from, s))
    })
}

/// The CPU a wake takes `idx` to: its payer's.
pub fn cpu_of<const N: usize>(lends: &Lends<N>, idx: usize, online: usize) -> Option<usize> {
    lends.get(idx).map(|(l, _)| l.cpu).filter(|&c| c < online)
}

/// The budgets of the declared tasks of one CPU, at one instant of its dispatch.
pub trait Meter {
    /// The budget charged now: its slot and its task.
    fn charged(&self) -> Option<(usize, usize)>;
    /// The slot of `idx` when it is a declared task of this CPU.
    fn own(&self, idx: usize) -> Option<usize>;
    /// A budget is charged once its task has its priority.
    fn armed(&self, slot: usize) -> bool;
    /// Book the run up to now and go on. Whether the budget ran over.
    fn book(&mut self) -> bool;
    /// Book the run up to now and charge nobody. Whether the budget ran over.
    fn stop(&mut self) -> bool;
    fn start(&mut self, slot: usize, task: usize);
}

/// Whose budget pays for `idx` on `cpu`, as slot and task, and the word of a lend that is not good there: its payer is not booked on
/// this CPU, or waits on `idx` no more.
fn payer<T: Tasks, const N: usize>(
    m: &impl Meter,
    k: &T,
    lends: &Lends<N>,
    cpu: usize,
    idx: usize,
) -> (Option<(usize, usize)>, Option<u64>) {
    let own = || m.own(idx).map(|slot| (slot, idx));
    let Some((l, w)) = lends.get(idx) else { return (own(), None) };
    let good = k.donor(cpu, l.slot) == Some((l.donor, l.level)) && waits_on(l.donor, idx, T::DEPTH, |t| k.server_of(t));
    if good { (Some((l.slot, l.donor)), None) } else { (own(), Some(w)) }
}

/// Is a task that waits on `idx`, through the chain its payer began, awake on `cpu`, where `idx` runs? It runs before `idx` does: it may
/// have to end its call, and `idx` has no more than its level. The lend stays, for it may as well sleep again in the same call.
/// Waiters whose budget is not the one spent are not asked: they wait their turn at the level.
pub fn gives_way<T: Tasks, const N: usize>(k: &T, lends: &Lends<N>, cpu: usize, idx: usize) -> bool {
    let Some((l, _)) = lends.get(idx) else { return false };
    let mut t = l.donor;
    for _ in 0..T::DEPTH {
        if t == idx {
            return false;
        }
        if k.woken(t, cpu) {
            return true;
        }
        match k.server_of(t) {
            Some(s) => t = s,
            None => return false,
        }
    }
    false
}

/// The tick and the pick of `cpu` look at `idx`, which runs there: the budget that pays for it is the one charged from now on, whether or
/// not a switch put it there. Whether the CPU must look for another task: a budget ran over, `idx` lost its level, or it [`gives_way`].
pub fn look<T: Tasks, const N: usize>(m: &mut impl Meter, k: &T, lends: &Lends<N>, cpu: usize, idx: usize) -> bool {
    let (pays, ended) = loop {
        match payer(m, k, lends, cpu, idx) {
            (pays, None) => break (pays, false),
            (pays, Some(w)) if lends.end(idx, w) => break (pays, true),
            // The graph has just made it again: the answer was about the lend before.
            _ => {}
        }
    };
    let pays = pays.filter(|&(slot, _)| m.armed(slot));
    let charged = m.charged();
    let over = if pays == charged {
        m.book()
    } else {
        let over = m.stop();
        // A declared task that runs uncharged is booked by its own declaration, not here.
        if let Some((slot, task)) = pays.filter(|&(_, task)| charged.is_some() || task != idx) {
            m.start(slot, task);
        }
        over
    };
    if ended {
        k.settle(idx);
    }
    over || ended || gives_way(k, lends, cpu, idx)
}

/// `cpu` switches to `idx`, nobody charged: its payer is. True when it has a lend that is not good here, or [`gives_way`]: the caller asks
/// for a tick at once, whose [`look`] sees to it.
pub fn switch_in<T: Tasks, const N: usize>(m: &mut impl Meter, k: &T, lends: &Lends<N>, cpu: usize, idx: usize) -> bool {
    let (pays, stale) = payer(m, k, lends, cpu, idx);
    if let Some((slot, task)) = pays.filter(|&(slot, _)| m.armed(slot)) {
        m.start(slot, task);
    }
    stale.is_some() || gives_way(k, lends, cpu, idx)
}
