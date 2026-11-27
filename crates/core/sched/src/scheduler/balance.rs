// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fair-class load balance. [`pull`] runs when a CPU is about to idle and stops at the first level that gave a task. [`push`] runs from a busy CPU's tick: an idle CPU is tickless.
//! A move must leave the receiver strictly below the sender: `scaled(dst) + w * (1 + hop) < scaled(src)`, `hop` 0 within the cache. The reverse never qualifies, and `w + 0 < w` is false, so the last runnable task stays. At most [`Params::moves`] tasks and [`Params::scan`] entries per call.
//! `eligible` leaves out offline CPUs and CPUs with real-time state. Weight is the runnable fair tasks, running one included, read unlocked. The sender's lock decides at `take`.

/// Bit `n` is CPU `n`.
pub type Mask = u64;

/// Capacity of the largest CPU.
pub const CAPACITY_SCALE: u64 = 1024;

#[inline]
const fn bit(cpu: usize) -> Mask {
    1u64 << cpu
}

/// One CPU, read unlocked. `capacity` 0 is read as 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Load {
    /// Runnable fair tasks, the running one included.
    pub weight: u32,
    /// [`CAPACITY_SCALE`] for the largest CPU.
    pub capacity: u16,
}

impl Load {
    /// Load over capacity, in [`CAPACITY_SCALE`] units per weight, plus `extra`.
    #[inline]
    pub fn scaled(&self, extra: u32) -> u64 {
        (self.weight as u64 + extra as u64) * CAPACITY_SCALE / self.capacity.max(1) as u64
    }
}

/// `hop` is the topology level crossed. A farther level costs more.
#[inline]
pub fn improves(src: &Load, dst: &Load, w: u32, hop: u32) -> bool {
    dst.scaled(w.saturating_mul(1 + hop)) < src.scaled(0)
}

/// Biggest idle CPU in `eligible` that is bigger than `me`, the first of equals. Every other CPU is read once.
pub fn misfit_target<R: Rq>(rq: &mut R, me: usize, eligible: Mask) -> Option<usize> {
    if eligible >> me & 1 == 0 {
        return None;
    }
    let mut best = rq.load(me).capacity;
    let mut to = None;
    let mut rest = eligible & !(1 << me);
    while rest != 0 {
        let c = rest.trailing_zeros() as usize;
        rest &= rest - 1;
        let l = rq.load(c);
        if l.weight == 0 && l.capacity > best {
            best = l.capacity;
            to = Some(c);
        }
    }
    to
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub moves: u32,
    pub scan: u32,
}

pub enum Take<T> {
    Got(T),
    /// No task may go, or the scan budget ran out.
    Nothing,
    /// The sender's queue lock was held.
    Busy,
}

pub trait Rq {
    type Task;

    fn load(&mut self, cpu: usize) -> Load;

    /// First queued task of `src` that may run on `dst` and whose weight satisfies `want`. Looks at no more than `*scan` entries. Never waits for another CPU's lock.
    fn take(
        &mut self,
        src: usize,
        dst: usize,
        scan: &mut u32,
        want: &mut dyn FnMut(u32) -> bool,
    ) -> Take<Self::Task>;

    fn give(&mut self, dst: usize, t: Self::Task);
}

/// CPUs at one topology level. `level` 0 is the last-level cache, 1 the node, 2 the package, and it stays when an equal level before it was dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ring {
    pub mask: Mask,
    pub level: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Moved {
    pub moved: u32,
    /// Farthest [`Ring::level`] a task crossed.
    pub hop: u32,
    /// Senders whose lock was busy.
    pub busy: u32,
    pub scanned: u32,
}
fn pick(
    rq: &mut impl Rq,
    mut ring: Mask,
    tried: Mask,
    better: impl Fn(&Load, &Load) -> bool,
) -> Option<(usize, Load)> {
    ring &= !tried;
    let mut best: Option<(usize, Load)> = None;
    while ring != 0 {
        let c = ring.trailing_zeros() as usize;
        ring &= ring - 1;
        let l = rq.load(c);
        if best.as_ref().is_none_or(|(_, b)| better(&l, b)) {
            best = Some((c, l));
        }
    }
    best
}

/// `levels` nearest first, each a superset of the one before.
pub fn pull<R: Rq>(rq: &mut R, me: usize, levels: &[Ring], eligible: Mask, p: &Params) -> Moved {
    let mut out = Moved::default();
    if eligible & bit(me) == 0 {
        return out;
    }
    let mut seen = bit(me);
    let mut scan = p.scan;
    for &Ring { mask, level } in levels {
        let ring = mask & eligible & !seen;
        seen |= mask;
        let mut tried: Mask = 0;
        while out.moved < p.moves && scan > 0 {
            let mine = rq.load(me);
            let Some((src, sl)) = pick(rq, ring, tried, |a, b| a.scaled(0) > b.scaled(0)) else { break };
            // The busiest of the ring is not busier than `me`: no task of it
            // can improve anything, and none of the others can either.
            if sl.scaled(0) <= mine.scaled(0) {
                break;
            }
            let before = scan;
            let r = rq.take(src, me, &mut scan, &mut |w| improves(&sl, &mine, w, level));
            out.scanned += before - scan;
            match r {
                Take::Got(t) => {
                    rq.give(me, t);
                    out.moved += 1;
                    out.hop = out.hop.max(level);
                }
                Take::Nothing => tried |= bit(src),
                Take::Busy => {
                    out.busy += 1;
                    tried |= bit(src);
                }
            }
        }
        // Stop at the nearest level that gave.
        if out.moved > 0 {
            break;
        }
    }
    out
}

/// Hand work to the least loaded CPU of the nearest level where it helps.
pub fn push<R: Rq>(rq: &mut R, me: usize, levels: &[Ring], eligible: Mask, p: &Params) -> Moved {
    let mut out = Moved::default();
    if eligible & bit(me) == 0 {
        return out;
    }
    let mut seen = bit(me);
    let mut scan = p.scan;
    for &Ring { mask, level } in levels {
        let ring = mask & eligible & !seen;
        seen |= mask;
        let mut tried: Mask = 0;
        while out.moved < p.moves && scan > 0 {
            let mine = rq.load(me);
            let Some((dst, dl)) = pick(rq, ring, tried, |a, b| a.scaled(0) < b.scaled(0)) else { break };
            // The least loaded of the ring is not less loaded than `me`.
            if dl.scaled(0) >= mine.scaled(0) {
                break;
            }
            let before = scan;
            let r = rq.take(me, dst, &mut scan, &mut |w| improves(&mine, &dl, w, level));
            out.scanned += before - scan;
            match r {
                Take::Got(t) => {
                    rq.give(dst, t);
                    out.moved += 1;
                    out.hop = out.hop.max(level);
                }
                Take::Nothing => tried |= bit(dst),
                Take::Busy => {
                    out.busy += 1;
                    tried |= bit(dst);
                }
            }
        }
        if out.moved > 0 {
            break;
        }
    }
    out
}

/// Nearest first. A level equal to the previous one is dropped, but each keeps its index in `masks`, so a move is charged at the level it crosses. Returns how many entries of `out` are set.
pub fn distinct_levels(masks: &[Mask], online: Mask, out: &mut [Ring]) -> usize {
    let mut n = 0;
    let mut last: Mask = 0;
    for (level, &m) in masks.iter().enumerate() {
        let m = m & online;
        if m != last && n < out.len() {
            out[n] = Ring { mask: m, level: level as u32 };
            n += 1;
            last = m;
        }
    }
    n
}
