// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admin task list, written where a task changes. The shape is built once, so a note needs only the node's seqlock.
//! `sched/tasks/<row>/{tid, name, state, priority, parent}`; tid 0 is a free row.
//! Ready, blocked and priority move at every switch, so those are sampled on refresh ([`TaskList::resample`]).
//! One writer per slot ([`coalesce`]): a note that finds a write in progress asks for another pass and returns.
//! That writer reads the slot once more before it lets go, so the last state is what is written.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use crate::{Builder, Error, NodeId, Writer};

/// Rows shown at most. A task with no free row is not listed; the refresh says so once ([`TaskList::cut_unsaid`]).
pub const ROWS: usize = 64;
/// Bytes of a task's name the list shows.
pub const NAME: usize = 16;

const _: () = assert!(ROWS < u8::MAX as usize && ROWS <= 1000);

/// One listed task. `state`: `R` ready or running, `S` blocked, `Z` exited and not freed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Task {
    pub tid: u32,
    pub parent: u32,
    pub priority: u32,
    pub state: u8,
    pub name: [u8; NAME],
}

#[derive(Clone, Copy)]
struct Nodes {
    tid: NodeId,
    name: NodeId,
    state: NodeId,
    priority: NodeId,
    parent: NodeId,
}

const NO_NODES: Nodes =
    Nodes { tid: NodeId::ROOT, name: NodeId::ROOT, state: NodeId::ROOT, priority: NodeId::ROOT, parent: NodeId::ROOT };

/// The rows' nodes, as [`build`] made them.
#[derive(Clone, Copy)]
pub struct Shape {
    rows: [Nodes; ROWS],
    n: usize,
}

impl Shape {
    pub const EMPTY: Shape = Shape { rows: [NO_NODES; ROWS], n: 0 };

    /// Rows built.
    pub fn rows(&self) -> usize {
        self.n
    }
}

/// Add up to [`ROWS`] task rows into `out`. A short region keeps what fit.
pub fn build(b: &mut Builder<'_, '_>, rows: usize, out: &mut Shape) -> Result<(), Error> {
    *out = Shape::EMPTY;
    let sched = b.dir(NodeId::ROOT, "sched")?;
    let tasks = b.dir(sched, "tasks")?;
    let mut name = [0u8; 3];
    for r in 0..rows.min(ROWS) {
        let d = b.dir(tasks, decimal(r, &mut name))?;
        out.rows[r] = Nodes {
            tid: b.u64(d, "tid", 0)?,
            name: b.string(d, "name", NAME, "")?,
            state: b.string(d, "state", 1, "")?,
            priority: b.u64(d, "priority", 0)?,
            parent: b.u64(d, "parent", 0)?,
        };
        out.n = r + 1;
    }
    Ok(())
}

/// `v` below 1000, in decimal.
fn decimal(v: usize, buf: &mut [u8; 3]) -> &str {
    let digits = if v >= 100 { 3 } else if v >= 10 { 2 } else { 1 };
    let mut x = v;
    for i in (0..digits).rev() {
        buf[i] = b'0' + (x % 10) as u8;
        x /= 10;
    }
    core::str::from_utf8(&buf[..digits]).unwrap_or("0")
}

/// Run `f`, or if it is already running ask that caller to run it once more. Never waits.
/// `flag`: 0 idle, 1 running, 2 running and asked again.
pub fn coalesce(flag: &AtomicU8, mut f: impl FnMut()) {
    loop {
        match flag.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => break,
            // Already running: ask for another pass, unless it finished (then retry).
            Err(1) => {
                if flag.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    loop {
        f();
        if flag.compare_exchange(1, 0, Ordering::Release, Ordering::Relaxed).is_ok() {
            return;
        }
        // Asked again while `f` ran.
        flag.store(1, Ordering::Relaxed);
    }
}

/// The published rows and which slot holds each.
pub struct TaskList<'a> {
    w: Writer<'a>,
    shape: Shape,
    /// Per row: the task slot holding it, plus one; 0 for a free row.
    holder: [AtomicU32; ROWS],
    /// Per row: the TID it shows, for its writer.
    shown: [AtomicU32; ROWS],
    /// This slot's row plus one, 0 for none. Only the slot's writer stores it.
    row_of: &'a [AtomicU8],
    /// Per task slot: [`coalesce`]'s flag.
    busy: &'a [AtomicU8],
    /// A task found no free row. `said` is set once the refresh has reported it.
    cut: AtomicBool,
    said: AtomicBool,
}

impl<'a> TaskList<'a> {
    /// `row_of` and `busy` are one word per task slot, all 0.
    pub fn new(w: Writer<'a>, shape: Shape, row_of: &'a [AtomicU8], busy: &'a [AtomicU8]) -> Self {
        TaskList {
            w,
            shape,
            holder: [const { AtomicU32::new(0) }; ROWS],
            shown: [const { AtomicU32::new(0) }; ROWS],
            row_of,
            busy,
            cut: AtomicBool::new(false),
            said: AtomicBool::new(false),
        }
    }

    /// Write `slot` from `read` (`None` or tid 0: empty). Any context; no lock, no wait.
    /// Gate canary `task-view-stale-canary`: a note writes nothing and the refresh rewrites
    /// every slot ([`TaskList::resample`]), so a task is listed a refresh late and a reaped
    /// one stays as long. `a_change_is_listed_before_the_note_returns` and the `inspect: views`
    /// task-list checks must fail.
    pub fn note(&self, slot: usize, read: &dyn Fn(usize) -> Option<Task>) {
        if !cfg!(feature = "task-view-stale-canary") {
            self.write(slot, read);
        }
    }

    fn write(&self, slot: usize, read: &dyn Fn(usize) -> Option<Task>) {
        let (Some(busy), Some(row_of)) = (self.busy.get(slot), self.row_of.get(slot)) else { return };
        coalesce(busy, || self.sync(slot, row_of, read(slot).filter(|t| t.tid != 0)));
    }

    /// `true` once, when a task found no free row. A note may run where nothing can be printed.
    pub fn cut_unsaid(&self) -> bool {
        self.cut.load(Ordering::Relaxed) && !self.said.swap(true, Ordering::Relaxed)
    }

    /// Re-read state and priority, which move at every switch. From the refresh.
    pub fn resample(&self, read: &dyn Fn(usize) -> Option<Task>) {
        if cfg!(feature = "task-view-stale-canary") {
            for slot in 0..self.busy.len() {
                self.write(slot, read);
            }
            return;
        }
        for h in &self.holder[..self.shape.n] {
            let s = h.load(Ordering::Acquire);
            if s != 0 {
                self.write(s as usize - 1, read);
            }
        }
        if self.cut.load(Ordering::Relaxed) && self.holder[..self.shape.n].iter().any(|h| h.load(Ordering::Acquire) == 0) {
            for (slot, row) in self.row_of.iter().enumerate() {
                if row.load(Ordering::Relaxed) == 0 {
                    self.write(slot, read);
                }
            }
        }
    }

    /// Make `slot`'s row show `t`.
    fn sync(&self, slot: usize, row_of: &AtomicU8, t: Option<Task>) {
        let mut row = (row_of.load(Ordering::Relaxed) as usize).checked_sub(1);
        let Some(t) = t else {
            if let Some(r) = row {
                self.clear(r);
                row_of.store(0, Ordering::Relaxed);
                self.holder[r].store(0, Ordering::Release);
            }
            return;
        };
        if row.is_none() {
            row = self.claim(slot);
        }
        let Some(r) = row else {
            self.cut.store(true, Ordering::Relaxed);
            return;
        };
        row_of.store(r as u8 + 1, Ordering::Relaxed);
        self.put(r, &t);
    }

    fn claim(&self, slot: usize) -> Option<usize> {
        let me = slot as u32 + 1;
        (0..self.shape.n)
            .find(|&r| self.holder[r].compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed).is_ok())
    }

    /// TID goes to 0 before the other fields, and is written last, so a reader never mixes two tasks.
    /// A node with one writer cannot fail a write, so the result is not checked.
    fn put(&self, r: usize, t: &Task) {
        let n = &self.shape.rows[r];
        let fresh = self.shown[r].load(Ordering::Relaxed) != t.tid;
        if fresh {
            let _ = self.w.set_u64(n.tid, 0);
        }
        let len = t.name.iter().position(|c| *c == 0).unwrap_or(NAME);
        let _ = self.w.set_str(n.name, core::str::from_utf8(&t.name[..len]).unwrap_or("?"));
        let _ = self.w.set_str(n.state, core::str::from_utf8(&[t.state]).unwrap_or("?"));
        let _ = self.w.set_u64(n.priority, t.priority as u64);
        let _ = self.w.set_u64(n.parent, t.parent as u64);
        if fresh {
            let _ = self.w.set_u64(n.tid, t.tid as u64);
            self.shown[r].store(t.tid, Ordering::Relaxed);
        }
    }

    /// Take row `r` off the list.
    fn clear(&self, r: usize) {
        let n = &self.shape.rows[r];
        let _ = self.w.set_u64(n.tid, 0);
        self.shown[r].store(0, Ordering::Relaxed);
        let _ = self.w.set_str(n.name, "");
        let _ = self.w.set_str(n.state, "");
        let _ = self.w.set_u64(n.priority, 0);
        let _ = self.w.set_u64(n.parent, 0);
    }
}
