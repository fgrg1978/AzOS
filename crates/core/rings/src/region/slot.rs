// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The producers and the readers of a record ring, over its words ([`record`](super::record) has the
//! layout): who may store into a slot, and what its stamp tells a reader. The record itself is the
//! caller's, by index.

use crate::word::Word;
use core::sync::atomic::Ordering;

/// In a stamp: the index it names holds no record.
const VOID: u64 = 1 << 63;

#[inline]
const fn storing(s: u64) -> u64 {
    2 * s + 1
}

#[inline]
pub(super) const fn whole(s: u64) -> u64 {
    storing(s) + 1
}

/// The stamp of a free slot whose index `s` was dropped.
#[inline]
pub(super) const fn dropped(s: u64) -> u64 {
    VOID | whole(s)
}

/// Take the slot for index `s`; the payload may be stored next. False when an older producer still
/// holds it (the stamp then says `s` was dropped) or when it already names a newer index.
#[inline]
pub(super) fn claim(stamp: &impl Word<V = u64>, s: u64) -> bool {
    // Canary: whoever holds the slot, or already took it.
    let steal = cfg!(feature = "canary-record-steal");
    let odd = storing(s);
    let mut cur = stamp.load(Ordering::Relaxed);
    while steal || (cur & !VOID) < odd {
        let free = steal || cur % 2 == 0;
        if !free && cfg!(feature = "canary-record-void-unmarked") {
            return false;
        }
        // Acquire pairs with the Release that freed the slot: the last holder's
        // stores come before this one's.
        match stamp.compare_exchange(cur, if free { odd } else { VOID | odd }, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => {
                // A reader that sees any of the payload sees the claim.
                if free && !cfg!(feature = "canary-no-fence") {
                    stamp.fence(Ordering::Release);
                }
                return free;
            }
            Err(now) => cur = now,
        }
    }
    false
}

/// The payload of `s` is stored: free the slot, whichever index the stamp names by now. False when
/// that is a newer one, so record `s` never became whole.
#[inline]
pub(super) fn finish(stamp: &impl Word<V = u64>, s: u64) -> bool {
    stamp.fetch_add(1, Ordering::Release) == storing(s)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Look {
    Whole,
    Dropped,
    Pending,
    /// The slot names a newer index.
    Lapped,
}

#[inline]
pub(super) fn look(stamp: &impl Word<V = u64>, c: u64) -> Look {
    let s = stamp.load(Ordering::Acquire);
    let at = s & !VOID;
    if at > whole(c) {
        Look::Lapped
    } else if s == whole(c) {
        Look::Whole
    } else if s & VOID != 0 && at >= storing(c) {
        Look::Dropped
    } else {
        Look::Pending
    }
}

/// After the copy: it is record `c`, no producer took the slot meanwhile.
#[inline]
pub(super) fn unchanged(stamp: &impl Word<V = u64>, c: u64) -> bool {
    if !cfg!(feature = "canary-no-fence") {
        stamp.fence(Ordering::Acquire);
    }
    cfg!(feature = "canary-no-recheck") || stamp.load(Ordering::Relaxed) == whole(c)
}

pub(super) trait Ring {
    fn entries(&self) -> u64;
    fn head(&self) -> impl Word<V = u64>;
    fn base(&self) -> impl Word<V = u64>;
    fn lapped(&self) -> impl Word<V = u64>;
    /// The stamp of the slot of index `i`.
    fn stamp(&self, i: u64) -> impl Word<V = u64>;
}

/// Store record `s`, whose index is taken. False when it did not become whole: `fill` may not have run.
#[inline]
pub(super) fn store(ring: &impl Ring, s: u64, fill: impl FnOnce()) -> bool {
    let stamp = ring.stamp(s);
    let kept = claim(&stamp, s) && {
        fill();
        finish(&stamp, s)
    };
    if !kept {
        ring.lapped().fetch_add(1, Ordering::Relaxed);
    }
    kept
}

/// Take the next index and store its record. `Err` has the index of one that did not become whole.
#[inline]
pub(super) fn publish(ring: &impl Ring, fill: impl FnOnce(u64)) -> Result<u64, u64> {
    let s = ring.head().fetch_add(1, Ordering::Relaxed);
    if store(ring, s, || fill(s)) { Ok(s) } else { Err(s) }
}

/// The oldest index the ring can still hold when `head` is the next one.
#[inline]
pub(super) fn oldest(ring: &impl Ring, head: u64) -> u64 {
    head.saturating_sub(ring.entries()).max(ring.base().load(Ordering::Relaxed))
}

pub(super) enum Got<R> {
    Record(R),
    Empty,
    Pending,
    /// That many records from the cursor on.
    Lost(u64),
}

/// The record at `cursor`, which moves past it, or past the records lost.
#[inline]
pub(super) fn read<R>(ring: &impl Ring, cursor: &mut u64, copy: impl FnOnce(u64) -> R) -> Got<R> {
    let c = *cursor;
    let head = ring.head().load(Ordering::Acquire);
    let first = oldest(ring, head);
    if c >= first {
        if c >= head {
            return Got::Empty;
        }
        let stamp = ring.stamp(c);
        match look(&stamp, c) {
            Look::Whole => {
                let r = copy(c);
                if unchanged(&stamp, c) {
                    *cursor = c + 1;
                    return Got::Record(r);
                }
            }
            Look::Pending => return Got::Pending,
            Look::Dropped => {
                *cursor = c + 1;
                return Got::Lost(1);
            }
            Look::Lapped => {}
        }
    }
    // Lapped. The head read above may be older than the stamp that says so.
    *cursor = oldest(ring, ring.head().load(Ordering::Acquire)).max(c + 1);
    Got::Lost(*cursor - c)
}
