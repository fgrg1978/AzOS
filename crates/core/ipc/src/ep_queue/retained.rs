// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ceilings of calls whose callers withdrew while their server still works on them. Each server slot keeps up to [`KEPT`] of them, tied to the server's tid: a slot reused by another task never shows them. The server works under the lowest. A ceiling ends when the server answers its call, accepts its next call, or exits; with more withdrawn calls than [`KEPT`], the least urgent are forgotten.

use core::sync::atomic::{AtomicU32, Ordering};

use super::{SpinLock, RECS};

/// Withdrawn calls one server slot keeps a ceiling for.
pub const KEPT: usize = 4;

/// What a withdrawn call leaves its server: its handle and its ceiling in absolute nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Retained {
    /// The task that served the call.
    pub server: u32,
    /// The withdrawn call's handle.
    pub call: u64,
    /// Absolute nanoseconds.
    pub ceiling: u64,
}

#[derive(Clone, Copy)]
struct Pair {
    call: u64,
    ceiling: u64,
}

struct Entry {
    server: u32,
    /// The last task of this slot that exited: it keeps nothing, whatever a late withdrawal says.
    gone: u32,
    n: u8,
    pairs: [Pair; KEPT],
}

impl Entry {
    const EMPTY: Entry = Entry { server: 0, gone: 0, n: 0, pairs: [Pair { call: 0, ceiling: 0 }; KEPT] };

    fn clear(&mut self) {
        self.server = 0;
        self.n = 0;
    }

    fn live(&self) -> &[Pair] {
        &self.pairs[..self.n as usize]
    }
}

struct Slot {
    /// Pairs held: a slot with none costs a reader one load.
    used: AtomicU32,
    entry: SpinLock<Entry>,
}

impl Slot {
    const fn new() -> Self {
        Slot { used: AtomicU32::new(0), entry: SpinLock::new(Entry::EMPTY) }
    }
}

static SLOTS: [Slot; RECS] = [const { Slot::new() }; RECS];

/// Hold `r` for the server in `slot`. A call already held keeps the lower ceiling. Past [`KEPT`] calls the least urgent goes, which can be `r`.
/// Canary `ipc-retain-single-canary`: one call per server, as a lone entry would keep it.
/// Canary `ipc-retain-after-exit-canary`: a server that exited keeps one too.
pub fn keep(slot: usize, r: Retained) {
    if r.server == 0 || r.ceiling == 0 {
        return;
    }
    let Some(s) = SLOTS.get(slot) else { return };
    let mut e = s.entry.lock_irqsave();
    if e.gone == r.server && !cfg!(feature = "ipc-retain-after-exit-canary") {
        return;
    }
    if e.server != r.server {
        e.clear();
        e.server = r.server;
    }
    let room = if cfg!(feature = "ipc-retain-single-canary") { 1 } else { KEPT };
    let n = e.n as usize;
    let same = e.pairs[..n].iter().position(|p| p.call == r.call);
    if let Some(i) = same {
        e.pairs[i].ceiling = e.pairs[i].ceiling.min(r.ceiling);
    } else if n < room {
        e.pairs[n] = Pair { call: r.call, ceiling: r.ceiling };
        e.n += 1;
    } else if let Some(i) = (0..n).max_by_key(|&i| e.pairs[i].ceiling).filter(|&i| r.ceiling < e.pairs[i].ceiling) {
        e.pairs[i] = Pair { call: r.call, ceiling: r.ceiling };
    }
    s.used.store(u32::from(e.n), Ordering::Release);
}

/// The ceiling `tid` in `slot` still works under for a withdrawn call, 0 for none.
#[inline(always)]
pub fn ceiling(slot: usize, tid: u32) -> u64 {
    match SLOTS.get(slot) {
        Some(s) if s.used.load(Ordering::Acquire) != 0 => ceiling_slow(s, tid),
        _ => 0,
    }
}

#[inline(never)]
fn ceiling_slow(s: &Slot, tid: u32) -> u64 {
    let e = s.entry.lock_irqsave();
    if e.server != tid || tid == 0 {
        return 0;
    }
    e.live().iter().map(|p| p.ceiling).min().unwrap_or(0)
}

/// The server `tid` in `slot` answered, or tried to answer, `call`: only that withdrawn call's ceiling ends.
pub fn answered(slot: usize, tid: u32, call: u64) {
    let Some(s) = SLOTS.get(slot).filter(|s| s.used.load(Ordering::Acquire) != 0) else { return };
    let mut e = s.entry.lock_irqsave();
    if e.server != tid {
        return;
    }
    let n = e.n as usize;
    if let Some(i) = e.pairs[..n].iter().position(|p| p.call == call) {
        e.pairs[i] = e.pairs[n - 1];
        e.n -= 1;
        if e.n == 0 {
            e.server = 0;
        }
        s.used.store(u32::from(e.n), Ordering::Release);
    }
}

/// The server in `slot` took its next call: every ceiling it kept ends.
#[inline(always)]
pub fn end(slot: usize) {
    if let Some(s) = SLOTS.get(slot).filter(|s| s.used.load(Ordering::Acquire) != 0) {
        end_slow(s);
    }
}

#[inline(never)]
fn end_slow(s: &Slot) {
    let mut e = s.entry.lock_irqsave();
    e.clear();
    s.used.store(0, Ordering::Release);
}

/// The task `tid` in `slot` is exiting: its ceilings end and no call withdrawn after this leaves it one.
pub fn closed(slot: usize, tid: u32) {
    let Some(s) = SLOTS.get(slot) else { return };
    let mut e = s.entry.lock_irqsave();
    e.clear();
    e.gone = tid;
    s.used.store(0, Ordering::Release);
}

#[cfg(test)]
pub fn reset() {
    for s in SLOTS.iter() {
        *s.entry.lock_irqsave() = Entry::EMPTY;
        s.used.store(0, Ordering::Relaxed);
    }
}
