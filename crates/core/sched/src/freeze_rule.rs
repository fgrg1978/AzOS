// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Row 0 has no topology row, so a freeze always parks it.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// One bit per row. Row 0 is never set.
pub const ROW_WORDS: usize = (azos_limits::MAX_TASKS + 1).div_ceil(64);

pub type RowMask = [u64; ROW_WORDS];

pub const EMPTY: RowMask = [0; ROW_WORDS];

#[inline]
pub const fn has(m: &RowMask, row: u16) -> bool {
    let r = row as usize;
    r != 0 && r / 64 < ROW_WORDS && m[r / 64] & (1 << (r % 64)) != 0
}

#[inline]
pub fn add(m: &mut RowMask, row: u16) {
    let r = row as usize;
    if r != 0 && r / 64 < ROW_WORDS {
        m[r / 64] |= 1 << (r % 64);
    }
}

/// A task the freeze waits for: it returns to user mode, its row is frozen, and it runs or is about to. One that is blocked stops
/// by itself when it wakes. `caller`: the suspend's own.
pub const fn awaited(user: bool, thawed: bool, runnable: bool, caller: bool) -> bool {
    user && !thawed && runnable && !caller
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// `irq.<N>` or `msi.<k>` granted to the holder.
    Irq,
    /// Kernel input stream `input.events`.
    Input,
    /// Timer activity with `wakes = true`.
    Timer,
}

/// `set` is the root's signed closure plus the holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub holder: u16,
    pub root: u16,
    pub set: RowMask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Running or ready when the freeze began.
    None,
    Timer,
    /// Port, ring, or stream event.
    Event,
    /// Call from row `from`.
    Call { from: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Run,
    /// Wait until this row thaws.
    Park,
    /// Wake source `sources[i]` thaws its set.
    Thaw(usize),
    /// A thawed row called in: thaw this row too.
    Widen,
}

pub fn decide(row: u16, cause: Cause, sources: &[Source], thawed: &RowMask) -> Verdict {
    if has(thawed, row) {
        return Verdict::Run;
    }
    let source = match cause {
        Cause::Timer => sources.iter().position(|s| s.kind == SourceKind::Timer && s.holder == row),
        Cause::Event => sources.iter().position(|s| s.kind != SourceKind::Timer && s.holder == row),
        Cause::Call { from } if has(thawed, from) && !cfg!(feature = "freeze-no-widen-canary") => {
            return Verdict::Widen;
        }
        _ => None,
    };
    match source {
        Some(i) => Verdict::Thaw(i),
        None => Verdict::Park,
    }
}

pub fn source_set(closure: &RowMask, holder: u16) -> RowMask {
    let mut m = *closure;
    add(&mut m, holder);
    m
}

/// Low byte is the kind, the row sits in bits 8..
pub const fn cause_word(c: Cause) -> u32 {
    match c {
        Cause::None => 0,
        Cause::Timer => 1,
        Cause::Event => 2,
        Cause::Call { from } => 3 | (from as u32) << 8,
    }
}

pub const fn cause_of(w: u32) -> Cause {
    match w & 0xFF {
        1 => Cause::Timer,
        2 => Cause::Event,
        3 => Cause::Call { from: (w >> 8) as u16 },
        _ => Cause::None,
    }
}

/// One thaw, for the suspend sequence's records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Wake source rooted at `root`.
    Partial { root: u16 },
    /// A call added `row`.
    Widen { row: u16 },
}

pub const EVENTS: usize = 8;

/// The thaws the suspend sequence has not taken yet, oldest first. A push into a full list drops the oldest.
pub struct Events {
    list: [Option<Event>; EVENTS],
    n: usize,
}

impl Events {
    pub const fn new() -> Self {
        Events { list: [None; EVENTS], n: 0 }
    }

    pub fn any(&self) -> bool {
        self.n != 0
    }

    pub fn push(&mut self, e: Event) {
        if self.n == EVENTS {
            let _ = self.take();
        }
        self.list[self.n] = Some(e);
        self.n += 1;
    }

    /// Drops the thaws a call made and keeps those of a wake source, in order.
    pub fn forget_widens(&mut self) {
        let old = core::mem::replace(self, Self::new());
        for e in old.list.into_iter().flatten().filter(|e| matches!(e, Event::Partial { .. })) {
            self.push(e);
        }
    }

    pub fn take(&mut self) -> Option<Event> {
        let e = self.list[0].take()?;
        self.list.rotate_left(1);
        self.n -= 1;
        Some(e)
    }
}

/// The wake that ends a suspend whole, from the moment its caller is named: an interrupt between that and the freeze counts.
pub struct FullWake {
    /// The suspend's caller; 0: none.
    waker: AtomicU32,
    seen: AtomicBool,
}

impl FullWake {
    pub const fn new() -> Self {
        FullWake { waker: AtomicU32::new(0), seen: AtomicBool::new(false) }
    }

    /// Forgets the last suspend's wake first: one that comes in between is kept.
    pub fn arm(&self, tid: u32) {
        self.seen.store(false, Ordering::Release);
        self.waker.store(tid, Ordering::Release);
    }

    pub fn disarm(&self) {
        self.waker.store(0, Ordering::Release);
    }

    /// An interrupt reached `owner`'s port. Whether it is a full wake.
    /// Gate canary `freezer-irq-ignored-canary`: never.
    #[inline]
    pub fn delivered(&self, owner: u32) -> bool {
        let hit = owner != 0 && owner == self.waker.load(Ordering::Acquire) && !cfg!(feature = "freezer-irq-ignored-canary");
        if hit {
            self.ring();
        }
        hit
    }

    pub fn ring(&self) {
        self.seen.store(true, Ordering::Release);
    }

    pub fn seen(&self) -> bool {
        self.seen.load(Ordering::Acquire)
    }
}
