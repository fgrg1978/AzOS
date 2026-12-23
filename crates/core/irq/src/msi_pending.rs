// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IMSIC enable bits are reachable only from the owning hart (`siselect`/`sireg`).
//! A hart that is not up yet applies what was asked of it at bring-up. A hart that is up applies it when an IPI drains the mailbox.
//! Per identity the last request wins, enable or disable.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

/// A step of a request, a bring-up or a drain, where a test can run another hart's step in between.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Point {
    /// `request`/`cancel`: published, `up` not read yet.
    Requested,
    /// `hart_init`: `up` is set, the sweep has not read the words.
    Armed,
    /// `drain`: `dirty` is cleared, no word read yet.
    Cleared,
    /// `drain`: a word's requests are taken, their state not read yet and the file not written.
    Taken,
    /// `drain`: every word applied.
    Scanned,
}

/// How an accepted request reaches the hart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    /// The hart or the identity is unknown.
    Refused,
    /// The hart is not up: its bring-up applies the request.
    AtInit,
    /// The hart is up: the caller sends it an IPI, whose handler calls [`MsiPending::drain`].
    Ipi,
}

/// The identities of up to `WORDS * 64` per hart, below a limit the IMSIC's own count sets.
pub struct MsiPending<const HARTS: usize, const WORDS: usize> {
    /// The state asked for: the identities that are enabled once every request is applied.
    ids: [[AtomicU64; WORDS]; HARTS],
    /// The identities whose request the hart has not applied yet, enable or disable.
    work: [[AtomicU64; WORDS]; HARTS],
    /// The requests a drain took from `work` and has not written to the file yet.
    taken: [[AtomicU64; WORDS]; HARTS],
    /// Set after `work`, so [`drain`](Self::drain) on every IPI costs one load when nothing was asked.
    dirty: [AtomicBool; HARTS],
    up: [AtomicBool; HARTS],
    /// One past the highest identity a request may name.
    limit: AtomicU32,
}

impl<const HARTS: usize, const WORDS: usize> MsiPending<HARTS, WORDS> {
    /// Identities the tables hold per hart.
    pub const CAPACITY: u32 = WORDS as u32 * 64;

    pub const fn new() -> Self {
        MsiPending {
            ids: [const { [const { AtomicU64::new(0) }; WORDS] }; HARTS],
            work: [const { [const { AtomicU64::new(0) }; WORDS] }; HARTS],
            taken: [const { [const { AtomicU64::new(0) }; WORDS] }; HARTS],
            dirty: [const { AtomicBool::new(false) }; HARTS],
            up: [const { AtomicBool::new(false) }; HARTS],
            limit: AtomicU32::new(Self::CAPACITY),
        }
    }

    /// The IMSIC implements identities `1..limit` (`riscv,num-ids` + 1). Requests past it, or past [`CAPACITY`](Self::CAPACITY), are refused.
    pub fn set_limit(&self, limit: u32) {
        self.limit.store(limit.min(Self::CAPACITY), Ordering::Release);
    }

    /// One past the highest identity a request may name.
    pub fn limit(&self) -> u32 {
        self.limit.load(Ordering::Acquire)
    }

    /// Ask `hart` to enable `id`.
    pub fn request(&self, hart: u32, id: u32) -> Reach {
        self.set(hart, id, true, |_| {})
    }

    /// Ask `hart` to disable `id`, and to forget a request it has not applied.
    pub fn cancel(&self, hart: u32, id: u32) -> Reach {
        self.set(hart, id, false, |_| {})
    }

    /// [`request`](Self::request), calling `at` at each [`Point`].
    pub fn request_at(&self, hart: u32, id: u32, at: impl FnMut(Point)) -> Reach {
        self.set(hart, id, true, at)
    }

    /// [`cancel`](Self::cancel), calling `at` at each [`Point`].
    pub fn cancel_at(&self, hart: u32, id: u32, at: impl FnMut(Point)) -> Reach {
        self.set(hart, id, false, at)
    }

    /// Whether `hart` is up and has not applied the last request for `id`: its file may still differ from the state asked for.
    pub fn pending(&self, hart: u32, id: u32) -> bool {
        let h = hart as usize;
        let (Some(up), Some(work), Some(taken)) = (self.up.get(h), self.work.get(h), self.taken.get(h)) else { return false };
        if id >= self.limit() || !up.load(Ordering::SeqCst) {
            return false;
        }
        // `work` first: a drain marks `taken` before it clears `work`.
        let (w, bit) = ((id / 64) as usize, 1u64 << (id % 64));
        work[w].load(Ordering::SeqCst) & bit != 0 || taken[w].load(Ordering::SeqCst) & bit != 0
    }

    /// `hart` itself, interrupts off, puts `id` in its own file with `write`. The state asked for moves with it, so a request still
    /// queued and the sweep of a later bring-up agree with the file. An identity past the tables has no state to keep.
    pub fn set_own(&self, hart: u32, id: u32, on: bool, mut write: impl FnMut(u32, bool)) {
        // Canary `msi-own-write-unrecorded-canary`: the file is written behind the mailbox's back.
        if cfg!(feature = "msi-own-write-unrecorded-canary") || self.set(hart, id, on, |_| {}) == Reach::Refused {
            write(id, on);
        } else {
            self.drain(hart, write);
        }
    }

    fn set(&self, hart: u32, id: u32, on: bool, mut at: impl FnMut(Point)) -> Reach {
        let h = hart as usize;
        let (Some(ids), Some(work)) = (self.ids.get(h), self.work.get(h)) else { return Reach::Refused };
        if id == 0 || id >= self.limit() || (cfg!(feature = "msi-id-ceiling-canary") && id >= 256) {
            return Reach::Refused;
        }
        let (w, bit) = ((id / 64) as usize, 1u64 << (id % 64));
        if on {
            ids[w].fetch_or(bit, Ordering::AcqRel);
        } else {
            ids[w].fetch_and(!bit, Ordering::AcqRel);
        }
        if !(!on && cfg!(feature = "msi-remote-disable-lost-canary")) {
            work[w].fetch_or(bit, Ordering::AcqRel);
        }
        self.dirty[h].store(true, Ordering::Release);
        // Store buffering against `hart_init`: the request is visible before `up` is read, as `up` is before the sweep reads `ids`.
        fence(Ordering::SeqCst);
        at(Point::Requested);
        if self.up[h].load(Ordering::SeqCst) { Reach::Ipi } else { Reach::AtInit }
    }

    /// Runs on `hart` at its bring-up, and again after hotplug. `up` first, so a request after the sweep asks for an IPI. A race may
    /// ask for the IPI and still be swept, never the reverse. A disable asked meanwhile is applied by the [`drain`](Self::drain)
    /// that follows.
    pub fn hart_init(&self, hart: u32, enable: impl FnMut(u32)) {
        self.hart_init_at(hart, enable, |_| {});
    }

    /// [`hart_init`](Self::hart_init), calling `at` at each [`Point`].
    pub fn hart_init_at(&self, hart: u32, mut enable: impl FnMut(u32), mut at: impl FnMut(Point)) {
        let Some(words) = self.ids.get(hart as usize) else { return };
        self.up[hart as usize].store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        at(Point::Armed);
        for (w, word) in words.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let b = bits.trailing_zeros();
                enable(w as u32 * 64 + b);
                bits &= bits - 1;
            }
        }
    }

    /// Runs on `hart`: applies every request not yet applied, each to the state asked for last (`set(id, on)`). The IPI handler's call.
    #[inline]
    pub fn drain(&self, hart: u32, set: impl FnMut(u32, bool)) {
        self.drain_at(hart, set, |_| {});
    }

    /// [`drain`](Self::drain), calling `at` at each [`Point`].
    #[inline]
    pub fn drain_at(&self, hart: u32, mut set: impl FnMut(u32, bool), mut at: impl FnMut(Point)) {
        let h = hart as usize;
        let (Some(dirty), Some(work), Some(taken), Some(ids)) = (self.dirty.get(h), self.work.get(h), self.taken.get(h), self.ids.get(h))
        else {
            return;
        };
        if !dirty.load(Ordering::Acquire) {
            return;
        }
        // Cleared before the words are read: a request made after the read set `dirty` again, after its `work` bit.
        dirty.store(false, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        at(Point::Cleared);
        for (w, word) in work.iter().enumerate() {
            let mut bits = word.load(Ordering::SeqCst);
            // Canary `msi-pending-ends-early-canary`: a taken request reads as applied before the file is written.
            if bits != 0 && !cfg!(feature = "msi-pending-ends-early-canary") {
                taken[w].store(bits, Ordering::SeqCst);
            }
            word.fetch_and(!bits, Ordering::SeqCst);
            at(Point::Taken);
            while bits != 0 {
                let b = bits.trailing_zeros();
                set(w as u32 * 64 + b, ids[w].load(Ordering::Acquire) & (1 << b) != 0);
                bits &= bits - 1;
            }
            taken[w].store(0, Ordering::SeqCst);
        }
        at(Point::Scanned);
    }
}
