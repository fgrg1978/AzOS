// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Intrusive doubly linked FIFO per priority. One link array for every queue. A task is in at most one queue. [`Link`] names its list, so a removal also answers whether the task is there.
//! Stored values are slot ids. A list ends at `count`, not a sentinel, so an all-zero list is empty. `head`, `tail` and the last link mean something only while `count > 0`. Values are read sign-extended ([`rd`]), so one `< links.len()` compare range-checks them.
//! Every mutation runs under the owning CPU's lock. The atomics are `Relaxed` because the references are shared, not because a reader is lock-free. A walk stops at `count`, at `links.len()`, or at an out-of-range link.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

/// One slot's place in a list: all-zero is in none.
#[derive(Default)]
#[repr(C, align(16))]
pub struct Link {
    next: AtomicU32,
    prev: AtomicU32,
    /// The address of the [`ReadyList`] holding the slot, 0 for none. Written
    /// under that list's lock, so a holder of a list's lock reads a stable
    /// answer to "is it in this one" even while another list takes the slot.
    list: AtomicUsize,
}

impl Link {
    pub const fn new() -> Self {
        Self { next: AtomicU32::new(0), prev: AtomicU32::new(0), list: AtomicUsize::new(0) }
    }

    /// The successor word as it stands: for host tests that break a list.
    #[cfg(test)]
    pub fn set_next(&self, v: u32) {
        self.next.store(v, Relaxed);
    }
}

/// One priority level's ready queue on one CPU: 16 bytes, all-zero = empty.
/// Three words padded to 16 so that a CPU's level `p` is one shift from the
/// first (`p << 4`, where 12 bytes cost two shifts and an add on every
/// enqueue and dequeue).
#[derive(Default)]
#[repr(C, align(16))]
pub struct ReadyList {
    /// First slot (meaningful while `count > 0`).
    head: AtomicU32,
    /// Last slot (meaningful while `count > 0`).
    tail: AtomicU32,
    /// Entries in the list.
    count: AtomicU32,
}

/// The empty list.
#[allow(clippy::declare_interior_mutable_const, reason = "the constant is only an array initializer: every use makes a fresh value")]
pub const EMPTY: ReadyList = ReadyList { head: AtomicU32::new(0), tail: AtomicU32::new(0), count: AtomicU32::new(0) };

/// A stored slot as an index. Through `i32` because riscv64's `lw` already
/// sign-extends, where `as usize` (zero-extension) costs two shifts on every
/// read; a value past `i32::MAX` (never stored) becomes a huge index, which
/// the `get` that follows every read rejects.
#[inline(always)]
fn rd(v: u32) -> usize {
    v as i32 as isize as usize
}

impl ReadyList {
    /// Entries in the list. Sign-extended for the reason [`rd`] is: a count
    /// past `i32::MAX` (never stored) reads huge, i.e. full, and every walk
    /// clamps it to `links.len()`.
    #[inline(always)]
    pub fn count(&self) -> usize {
        rd(self.count.load(Relaxed))
    }

    #[inline(always)]
    fn addr(&self) -> usize {
        self as *const Self as usize
    }

    /// Append `slot`, given the `count` the caller has just read under the
    /// lock (so the hot path does not load it twice).
    ///
    /// The caller guarantees `slot < links.len()` and that `slot` is in no
    /// list (the `queued` claim). The new tail's own `next` is not written: the
    /// list ends at `count`.
    #[inline(always)]
    pub fn push_back(&self, links: &[Link], slot: usize, count: usize) {
        let Some(link) = links.get(slot) else { return };
        let s = slot as u32;
        if count == 0 {
            self.head.store(s, Relaxed);
        } else {
            let tail = self.tail.load(Relaxed);
            if let Some(t) = links.get(rd(tail)) {
                t.next.store(s, Relaxed);
            }
            link.prev.store(tail, Relaxed);
        }
        link.list.store(self.addr(), Relaxed);
        self.tail.store(s, Relaxed);
        self.count.store(count as u32 + 1, Relaxed);
    }

    /// Remove and return the first slot, given the nonzero `count` the caller
    /// has just read under the lock. `None` when the head is out of range (a
    /// broken invariant), in which case the list is reset to empty rather
    /// than left pointing nowhere.
    #[inline(always)]
    pub fn pop_front(&self, links: &[Link], count: usize) -> Option<usize> {
        let slot = rd(self.head.load(Relaxed));
        let Some(link) = links.get(slot) else {
            self.reset();
            return None;
        };
        // The last entry leaves `head` as it is: count 0 makes it meaningless.
        if count > 1 {
            self.head.store(link.next.load(Relaxed), Relaxed);
        }
        link.list.store(0, Relaxed);
        self.count.store(count.saturating_sub(1) as u32, Relaxed);
        Some(slot)
    }

    /// Remove `slot` wherever it is in the list, keeping the order of the
    /// rest. Returns the new count, or `None` (nothing written) when `slot`
    /// is not in the list or its neighbours do not name it back.
    pub fn remove(&self, links: &[Link], slot: usize) -> Option<usize> {
        let link = links.get(slot)?;
        let n = self.count();
        if link.list.load(Relaxed) != self.addr() || n == 0 {
            return None;
        }
        let want = slot as u32;
        let (next, prev) = (link.next.load(Relaxed), link.prev.load(Relaxed));
        let is_head = self.head.load(Relaxed) == want;
        let is_tail = self.tail.load(Relaxed) == want;
        let before = if is_head { None } else { Some(links.get(rd(prev)).filter(|p| p.next.load(Relaxed) == want)?) };
        let after = if is_tail { None } else { Some(links.get(rd(next)).filter(|a| a.prev.load(Relaxed) == want)?) };
        match before {
            None => self.head.store(next, Relaxed),
            Some(p) => p.next.store(next, Relaxed),
        }
        match after {
            None => self.tail.store(prev, Relaxed),
            Some(a) => a.prev.store(prev, Relaxed),
        }
        link.list.store(0, Relaxed);
        self.count.store(n as u32 - 1, Relaxed);
        Some(n - 1)
    }

    /// The slots in order, at most `count` and at most `links.len()` of them,
    /// stopping early at an out-of-range link.
    pub fn iter<'a>(&'a self, links: &'a [Link]) -> impl Iterator<Item = usize> + 'a {
        let mut cur = self.head.load(Relaxed);
        let mut left = self.count().min(links.len());
        core::iter::from_fn(move || {
            if left == 0 {
                return None;
            }
            let slot = rd(cur);
            let link = links.get(slot)?;
            left -= 1;
            cur = link.next.load(Relaxed);
            Some(slot)
        })
    }

    /// Back to the empty list (the links of former members are left as they
    /// are: `push_back` rewrites a member's link when it enters a list, and
    /// `remove` refuses one whose neighbours do not name it).
    pub fn reset(&self) {
        self.head.store(0, Relaxed);
        self.tail.store(0, Relaxed);
        self.count.store(0, Relaxed);
    }
}

#[cfg(test)]
#[test]
fn audit_walk_at_word_limits() {
    let links = [const { Link::new() }; 64];
    let list = EMPTY;
    list.count.store(u32::MAX, Relaxed);
    list.head.store(u32::MAX, Relaxed);
    assert_eq!(list.iter(&links).next(), None);

    list.head.store(63, Relaxed);
    links[63].set_next(63);
    assert_eq!(list.iter(&links).take(65).count(), links.len());
    list.count.store(0, Relaxed);
    assert_eq!(list.iter(&links).next(), None);
}
