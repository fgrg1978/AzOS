// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Deadline, then real time, then idle. No fair class and no stop class.
//! A profiled row is a CBS reservation. A hard server with no budget waits for its deadline.
//! Real time is fixed priority, round robin inside a level. Time is `mtime` ticks.

use core::sync::atomic::Ordering::Relaxed;

use crate::ceiling;
use crate::pi_attr::PiAttr;
use crate::rt_core::{edf_before, Cbs};
use crate::sc::{walk, Class, ClassStep, SchedContext, Step, WalkCtx};

/// One task, as the scheduler tracks it.
pub struct Entity {
    /// Class, level, and times. The layout lives in `sc.rs`.
    pub sc: SchedContext,
    /// CBS reservation. `Cbs::NONE` outside the deadline class.
    pub cbs: Cbs,
    /// Ready to run. Not blocked, sleeping, dead, or unborn.
    pub runnable: bool,
    /// Ceiling applied while it holds a request.
    pub ceiling: Option<PiAttr>,
    /// Round-robin ticks left in the current slice.
    pub slice_left: u32,
    /// Dispatch stamp. A lower value means it ran longer ago.
    pub last_run: u64,
}

impl Entity {
    /// Not schedulable yet.
    pub const fn unborn() -> Self {
        Self {
            sc: SchedContext::new(Class::Idle),
            cbs: Cbs::NONE,
            runnable: false,
            ceiling: None,
            slice_left: 0,
            last_run: 0,
        }
    }

    /// Level it competes at. Its own, or the ceiling's while it serves.
    fn level(&self) -> u32 {
        let base = self.sc.prio_or_weight.load(Relaxed);
        let attr = ceiling::base_attr(self.sc.class(), base.min(255) as u8);
        match ceiling::effective(attr, self.ceiling) {
            PiAttr::Rt { prio } => prio as u32,
            _ => base,
        }
    }

    /// Now runnable. A reservation applies the CBS release rule on its next pick.
    pub fn wake(&mut self) {
        self.runnable = true;
        if self.cbs.active() {
            self.cbs.release_due = true;
        }
    }

    /// Dispatched. New stamp, and the slice starts over.
    pub fn dispatched(&mut self, stamp: u64, slice: u32) {
        self.last_run = stamp;
        self.slice_left = slice;
    }
}

/// Task to run next, or `None` when nothing is runnable (the idle row is missing).
/// `cur` was running and keeps the processor against a same-level peer until its slice is spent.
/// Class order is the main kernel's walk (`sc::walk`). Each step below only picks inside its own class.
pub fn pick(ents: &mut [Entity], cur: Option<usize>, now: u64) -> Option<usize> {
    match walk::<Pick<'_>, (DlStep, (RtStep, (IdleStep, ())))>(&mut Pick { ents, cur, now }) {
        Step::Run { idx, .. } => Some(idx),
        Step::Keep | Step::Pass => None,
    }
}

/// State for one pick.
/// The running task is one of `ents`, so it competes inside its class step. The walk's running-task rule is not used.
struct Pick<'a> {
    ents: &'a mut [Entity],
    cur: Option<usize>,
    now: u64,
}

impl WalkCtx for Pick<'_> {
    fn prev_class(&self) -> Option<Class> {
        None
    }
}

/// Deadline class. Release a reservation that just woke, refill one whose deadline has come, then take the earliest eligible deadline.
struct DlStep;
/// Real time. Lowest level first. Inside a level, whoever ran longest ago, unless the running task still has slice.
struct RtStep;
/// Idle class. The first idle row.
struct IdleStep;

impl ClassStep<Pick<'_>> for DlStep {
    const CLASS: Class = Class::Dl;
    fn pick_next(p: &mut Pick<'_>) -> Step {
        for e in p.ents.iter_mut() {
            if e.runnable && e.sc.class() == Class::Dl && e.cbs.active() {
                if e.cbs.release_due {
                    e.cbs.release(p.now);
                }
                e.cbs.replenish_if_due(p.now);
            }
        }
        let ents = &*p.ents;
        let mut best: Option<usize> = None;
        for (i, e) in ents.iter().enumerate() {
            if !e.runnable || e.sc.class() != Class::Dl || !e.cbs.active() || !e.cbs.eligible() {
                continue;
            }
            if best.map_or(true, |b| edf_before(0, e.cbs.deadline, 0, ents[b].cbs.deadline)) {
                best = Some(i);
            }
        }
        best.map_or(Step::Pass, |idx| Step::Run { idx, force: false })
    }
}

impl ClassStep<Pick<'_>> for RtStep {
    const CLASS: Class = Class::Rt;
    fn pick_next(p: &mut Pick<'_>) -> Step {
        let ents = &*p.ents;
        let mut best: Option<usize> = None;
        for (i, e) in ents.iter().enumerate() {
            if !e.runnable || e.sc.class() != Class::Rt {
                continue;
            }
            best = match best {
                Some(b) if (ents[b].level(), ents[b].last_run) <= (e.level(), e.last_run) => Some(b),
                _ => Some(i),
            };
        }
        let Some(b) = best else { return Step::Pass };
        if let Some(c) = p.cur {
            let ce = &ents[c];
            if c != b && ce.runnable && ce.sc.class() == Class::Rt && ce.level() == ents[b].level() && ce.slice_left > 0 {
                return Step::Run { idx: c, force: false };
            }
        }
        Step::Run { idx: b, force: false }
    }
}

impl ClassStep<Pick<'_>> for IdleStep {
    const CLASS: Class = Class::Idle;
    fn pick_next(p: &mut Pick<'_>) -> Step {
        p.ents
            .iter()
            .position(|e| e.runnable && e.sc.class() == Class::Idle)
            .map_or(Step::Pass, |idx| Step::Run { idx, force: false })
    }
}

/// One tick passed with `e` running. Spend a tick of its slice.
/// When the slice hits zero, stamp the task with `stamp` (newer than any peer) so the others at its level go first.
pub fn slice_tick(e: &mut Entity, stamp: u64) {
    if e.slice_left > 0 {
        e.slice_left -= 1;
        if e.slice_left == 0 {
            e.last_run = stamp;
        }
    }
}
