// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A program found no frame for a page it may use. [`Waits`] is how long each such program goes on trying, [`Shortage`] what the
//! kernel ends for them. Another program pays only while the machine itself has no frame to give, and no wait is without end.

use core::sync::atomic::{AtomicU32, Ordering};

static STARVED: AtomicU32 = AtomicU32::new(0);

/// A program's access found no frame, after its wait for reclaim inside the fault.
pub fn note_starved() {
    STARVED.fetch_add(1, Ordering::AcqRel);
}

/// How many accesses have, since boot.
pub fn starved() -> u32 {
    STARVED.load(Ordering::Acquire)
}

/// What the failed access lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lack {
    /// A frame, and the machine has none to give.
    Machine,
    /// Frames are free and this access got none, or its page did not stay long enough. Ending somebody else does not help it.
    Own,
}

/// What a program whose access failed does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// Sleep and try again: the first failure at this page.
    First,
    /// Sleep and try again.
    Again,
    End,
}

#[derive(Clone, Copy, Debug)]
pub struct Rules {
    /// Sleeps a wait lasts ([`tries_in`]).
    pub tries: u32,
    /// A failure this long after the last one, in the caller's ticks, begins another wait: the program ran, or the machine slept.
    pub fresh: u64,
}

/// Whole waits after which a program ends by itself, whatever the looks say: the reclaim task may be held by a slow device, or
/// wait for a program that does not go.
const WAITS_MAX: u32 = 4;

/// How many sleeps fit in `wait_ms` with two looks of the reclaim task (`poll_ms`) after them, one that asks for the CPUs' caches
/// and one that ends something, when each takes at most `try_ms`.
#[must_use]
pub const fn tries_in(wait_ms: u64, poll_ms: u64, try_ms: u64) -> u32 {
    let n = wait_ms.saturating_sub(poll_ms.saturating_mul(2)) / if try_ms == 0 { 1 } else { try_ms };
    if n == 0 { 1 } else { n as u32 }
}

#[derive(Clone, Copy)]
struct Wait {
    page: u64,
    last: u64,
    /// The smaller began first.
    order: u64,
    /// 0: nobody waits in this task slot.
    tid: u32,
    /// Sleeps so far, and those after a [`Lack::Own`] among them.
    tries: u32,
    own: u32,
    machine: bool,
    /// The component manager's.
    manager: bool,
    picked: bool,
}

impl Wait {
    const NONE: Self =
        Wait { page: 0, last: 0, order: 0, tid: 0, tries: 0, own: 0, machine: false, manager: false, picked: false };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiter {
    pub slot: usize,
    pub tid: u32,
}

/// The task whose access failed.
#[derive(Clone, Copy, Debug)]
pub struct Who {
    pub slot: usize,
    pub tid: u32,
    /// In a real-time class.
    pub rt: bool,
    /// Of the component manager's Domain.
    pub manager: bool,
}

/// What the waiting programs ask of the machine at one look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// One of them has waited as long as a program may.
    pub due: bool,
    /// The one that has waited longest. The component manager only when nobody else waits.
    pub longest: Waiter,
    /// `longest` is the component manager.
    pub manager: bool,
}

/// The programs that wait for memory, by task slot.
pub struct Waits<const N: usize> {
    slots: [Wait; N],
    order: u64,
    waiting: u32,
}

impl<const N: usize> Waits<N> {
    pub const fn new() -> Self {
        Self { slots: [Wait::NONE; N], order: 0, waiting: 0 }
    }

    /// `who` could not have `page` at `now`. A real-time task gets one more try. A wait for frames the machine does not have is
    /// ended by [`pick`](Self::pick), or by itself after [`WAITS_MAX`] waits: the one that began first, and the component manager
    /// only when nobody else waits. The others then have a whole wait more, for the memory it gives back.
    pub fn failed(&mut self, who: Who, page: u64, lack: Lack, now: u64, rules: &Rules) -> Turn {
        let Who { slot, tid, rt, manager } = who;
        let Some(w) = self.slots.get_mut(slot) else { return Turn::End };
        if w.tid != tid || w.page != page || now.saturating_sub(w.last) >= rules.fresh {
            self.waiting += u32::from(w.tid == 0);
            self.order += 1;
            *w = Wait { page, last: now, order: self.order, tid, machine: lack == Lack::Machine, manager, ..Wait::NONE };
            return Turn::First;
        }
        w.last = now;
        w.machine = lack == Lack::Machine;
        w.tries += 1;
        w.own += u32::from(!w.machine);
        w.manager = manager;
        let w = *w;
        if w.picked || rt || w.own >= rules.tries {
            self.settled(slot);
            return Turn::End;
        }
        if w.tries < rules.tries.saturating_mul(WAITS_MAX) || !self.goes_first(&w, now, rules) {
            return Turn::Again;
        }
        self.settled(slot);
        let left = rules.tries.saturating_mul(WAITS_MAX - 1);
        self.slots.iter_mut().for_each(|w| w.tries = w.tries.min(left));
        Turn::End
    }

    /// Does nobody that still waits go before `w`? One that has not failed for as long as a wait lasts is gone, or runs.
    fn goes_first(&self, w: &Wait, now: u64, rules: &Rules) -> bool {
        self.slots
            .iter()
            .filter(|o| o.tid != 0 && now.saturating_sub(o.last) < rules.fresh)
            .all(|o| (w.manager, w.order) <= (o.manager, o.order))
    }

    /// The task in `slot` has its page, or is gone. Whether it had been told to end ([`pick`](Self::pick)).
    pub fn settled(&mut self, slot: usize) -> bool {
        let Some(w) = self.slots.get_mut(slot).filter(|w| w.tid != 0) else { return false };
        self.waiting -= 1;
        core::mem::replace(w, Wait::NONE).picked
    }

    pub fn waiting(&self) -> u32 {
        self.waiting
    }

    /// One look of the reclaim task: what is asked for, by those that wait because the machine has no frame. `live`: the slot
    /// still holds that task.
    pub fn look(&mut self, now: u64, rules: &Rules, live: impl Fn(usize, u32) -> bool) -> Option<Call> {
        if self.waiting == 0 {
            return None;
        }
        let mut due = false;
        let mut best: Option<(bool, u64, Waiter)> = None;
        for slot in 0..N {
            let w = self.slots[slot];
            if w.tid == 0 {
                continue;
            }
            if !live(slot, w.tid) {
                self.settled(slot);
                continue;
            }
            if !w.machine || now.saturating_sub(w.last) >= rules.fresh {
                continue;
            }
            due |= w.tries.saturating_sub(w.own) >= rules.tries;
            let this = (w.manager, w.order, Waiter { slot, tid: w.tid });
            if best.is_none_or(|b| (this.0, this.1) < (b.0, b.1)) {
                best = Some(this);
            }
        }
        best.map(|(manager, _, longest)| Call { due, longest, manager })
    }

    /// `who` ends at its next failure. One that finds a frame first goes on. `false`: it does not wait any more.
    pub fn pick(&mut self, who: Waiter) -> bool {
        let Some(w) = self.slots.get_mut(who.slot).filter(|w| w.tid == who.tid) else { return false };
        w.picked = true;
        true
    }
}

/// A Domain and a number of pages: what it holds, or what it holds past its base.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holder {
    /// 0: nobody.
    pub key: u32,
    pub pages: u32,
}

/// What a walk over the Domains found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holders {
    /// The furthest past its base (`PageBudget::over_base`) of those that may be ended. One whose pages in memory alone are past
    /// it goes before any that is so only with its stored pages: ending the first gives frames back.
    pub worst: Holder,
    /// `worst` is of the first kind.
    pub resident: bool,
    /// The one that holds most, whether it may be ended or not.
    pub largest: Holder,
    /// `largest` is one that is never ended.
    pub spared: bool,
}

impl Holders {
    /// `over`: pages past its base, by those in memory alone and with those stored. `spared`: the component manager, a Domain whose
    /// memory is locked or one with a real-time task. `ended`: already told to end.
    pub fn offer(&mut self, key: u32, holds: u32, over: [u32; 2], spared: bool, ended: bool) {
        if holds > self.largest.pages {
            (self.largest, self.spared) = (Holder { key, pages: holds }, spared);
        }
        let resident = over[0] != 0;
        let pages = if resident { over[0] } else { over[1] };
        if (resident, pages) > (self.resident, self.worst.pages) && !spared && !ended {
            (self.worst, self.resident) = (Holder { key, pages }, resident);
        }
    }
}

/// What is ended for the programs that wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relief {
    Nothing,
    /// Nobody yet: every CPU gives the free frames of its cache back first.
    Caches,
    /// The Domain furthest past its base.
    Over(Holder),
    /// A Domain of the topology's pressure list.
    Listed(u32),
    /// The program that has waited longest.
    Waiter(Waiter),
}

/// Looks that name different Domains before the last one named is taken.
const UNSURE_MAX: u32 = 3;

/// The reclaim task's state between looks.
#[derive(Debug, Default)]
pub struct Shortage {
    /// Whom the look before named: `None` before the first of a shortage, 0 for nobody.
    suspect: Option<u32>,
    unsure: u32,
    /// The CPUs were asked for their caches since the last end, or since the shortage began.
    asked: bool,
    ended_at: Option<u64>,
}

impl Shortage {
    pub const fn new() -> Self {
        Self { suspect: None, unsure: 0, asked: false, ended_at: None }
    }

    /// The machine has frames, nobody waits for one, or everything is frozen.
    pub fn hold(&mut self) {
        (self.suspect, self.unsure, self.asked) = (None, 0, false);
    }

    /// One look while the machine has no frame and `call` waits for one. One thing is ended a `window`, and none while `busy`: one
    /// already told to end still holds its memory. Before each end the CPUs give their caches back, and one more look must find
    /// the machine without a frame. First the Domain furthest past its base, once two looks name the same one: a
    /// page on its way between RAM and the pool counts twice for a moment. Then the first of the pressure list that runs
    /// (`listed`), then the program that has waited longest.
    pub fn look(&mut self, now: u64, window: u64, call: &Call, busy: bool, worst: Holder, listed: impl FnOnce() -> Option<u32>) -> Relief {
        let agree = self.suspect.replace(worst.key) == Some(worst.key);
        self.unsure = if agree { 0 } else { self.unsure + 1 };
        if !call.due || busy || self.ended_at.is_some_and(|t| now.saturating_sub(t) < window) {
            return Relief::Nothing;
        }
        if !core::mem::replace(&mut self.asked, true) {
            return Relief::Caches;
        }
        if !agree && self.unsure < UNSURE_MAX {
            return Relief::Nothing;
        }
        self.hold();
        self.ended_at = Some(now);
        if worst.key != 0 {
            return Relief::Over(worst);
        }
        listed().map_or(Relief::Waiter(call.longest), Relief::Listed)
    }
}
