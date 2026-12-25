// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds a hung wait up. A service that waits for a driver holds up its own callers too, and all of them run out of time together:
//! the task to act on is the one at the end, which waits for nobody. A wait is followed only if it stood as long as the hung one: what a
//! task happens to wait for when it is looked at says nothing about who is late. Pure: the host suite includes this file.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

/// One wait of one task. It is another one when the task has run in between, or waits for another call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WaitId {
    pub tid: u32,
    pub switches: u64,
    /// The handle of the call it waits for, new with each call; 0 for another wait. Switches are not counted in every build.
    pub call: u64,
}

/// The wait a task slot was last seen in, and since when. One scanner writes.
pub struct Watch {
    tid: AtomicU32,
    switches: AtomicU64,
    call: AtomicU64,
    since: AtomicU64,
    /// [`NEW`], [`ASKED`] or [`SETTLED`].
    state: AtomicU32,
}

/// The wait has not run out of time.
const NEW: u32 = 0;
/// It has, it was reported, and nobody was to blame yet.
const ASKED: u32 = 1;
const SETTLED: u32 = 2;

/// A wait that ran out of time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Late {
    pub waited: u64,
    /// It was handed out before, and is again because [`Watch::answered`] left it open.
    pub again: bool,
}

impl Watch {
    pub const fn new() -> Self {
        Self { tid: AtomicU32::new(0), switches: AtomicU64::new(0), call: AtomicU64::new(0), since: AtomicU64::new(0), state: AtomicU32::new(NEW) }
    }

    /// How long the wait has stood, `None` if it was not the one seen last.
    pub fn stood(&self, id: WaitId, now: u64) -> Option<u64> {
        let last = WaitId { tid: self.tid.load(Relaxed), switches: self.switches.load(Relaxed), call: self.call.load(Relaxed) };
        (last == id).then(|| now.wrapping_sub(self.since.load(Relaxed)))
    }

    /// [`Self::stood`], and a wait not seen before is watched from `now`.
    pub fn look(&self, id: WaitId, now: u64) -> Option<u64> {
        let stood = self.stood(id, now);
        if stood.is_none() {
            self.tid.store(id.tid, Relaxed);
            self.switches.store(id.switches, Relaxed);
            self.call.store(id.call, Relaxed);
            self.since.store(now, Relaxed);
            self.state.store(NEW, Relaxed);
        }
        stood
    }

    /// [`Self::look`], for a wait older than `timeout` that is not settled.
    pub fn late(&self, id: WaitId, now: u64, timeout: u64) -> Option<Late> {
        let waited = self.look(id, now)?;
        let state = self.state.load(Relaxed);
        (waited > timeout && state != SETTLED).then_some(Late { waited, again: state == ASKED })
    }

    /// Its task was frozen for the last `step`: the wait has not aged.
    pub fn stand(&self, step: u64) {
        self.since.fetch_add(step, Relaxed);
    }

    /// What came of [`Self::late`]: `settled`, or to be asked again in the next pass.
    pub fn answered(&self, settled: bool) {
        self.state.store(if settled { SETTLED } else { ASKED }, Relaxed);
    }

    /// The slot's task is in no wait to watch.
    pub fn clear(&self) {
        self.tid.store(0, Relaxed);
    }
}

impl Default for Watch {
    fn default() -> Self {
        Self::new()
    }
}

/// What a task in the chain is doing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    /// It waits for no task: it runs, or could, or sleeps on something of its own.
    Free,
    /// It waits for input from outside, which no task here can bring.
    Outside,
    /// It has waited for this task, `None` when the wait names nobody, for as long as [`Watch::stood`] says.
    WaitsFor(Option<u32>, Option<u64>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Blame {
    Task(u32),
    /// The wait ends outside, or at a call that names no server.
    Nobody,
    /// A task in between may be held up itself. Asked again, that is known: its wait ends and it is to blame, or it runs out.
    NotYet,
}

/// Who holds up a wait on `first` which stood for `timeout`, in at most `depth` steps. A task whose own wait has not stood for half of
/// that has run meanwhile and answered nobody: it is the one. One whose wait is older than that, but not `timeout` old, leaves it open.
/// `Nobody` too for a chain that changed while it was read.
pub fn held_up_by(first: u32, depth: usize, timeout: u64, link: impl Fn(u32) -> Link) -> Blame {
    let mut tid = first;
    for _ in 0..=depth {
        let (next, stood) = match link(tid) {
            Link::Free => return Blame::Task(tid),
            Link::Outside => return Blame::Nobody,
            Link::WaitsFor(next, stood) => (next, stood.unwrap_or(0)),
        };
        if stood < timeout / 2 {
            return Blame::Task(tid);
        }
        if stood < timeout {
            return Blame::NotYet;
        }
        let Some(next) = next else { return Blame::Nobody };
        tid = next;
    }
    Blame::Nobody
}
