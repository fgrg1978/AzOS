// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The producer of a trace ring and its reader, over the ring's words ([`trace`](super::trace) has the
//! layout). The payload is the caller's, by record index.

use crate::word::Word;
use core::sync::atomic::Ordering;

pub(super) trait Ring {
    /// `entries - 1`.
    fn mask(&self) -> u32;
    /// The `seq` of the slot of record `i`.
    fn seq(&self, i: u32) -> impl Word<V = u32>;
    fn tail(&self) -> impl Word<V = u32>;
    fn drops(&self) -> impl Word<V = u32>;
}

/// What the producer keeps to itself.
#[derive(Debug)]
pub(super) struct Put {
    /// Next index to write. A refused record does not move it.
    pub(super) head: u32,
    /// Reader tail from the last time it was loaded.
    pub(super) ctail: u32,
    /// Records refused, or unread records overwritten.
    pub(super) drops: u32,
}

impl Put {
    pub(super) const fn new(head: u32) -> Put {
        Put { head, ctail: head, drops: 0 }
    }
}

/// Whether the record was stored. Under overwrite it always is.
#[inline(always)]
pub(super) fn push<const OVERWRITE: bool>(ring: &impl Ring, p: &mut Put, fill: impl FnOnce(u32)) -> bool {
    let h = p.head;
    if h.wrapping_sub(p.ctail) > ring.mask() {
        // Cached tail says full, so load the real one. It is untrusted:
        // garbage looks full (`h - garbage` is large), not like free space.
        p.ctail = ring.tail().load(Ordering::Acquire);
        if h.wrapping_sub(p.ctail) > ring.mask() {
            p.drops = p.drops.wrapping_add(1);
            ring.drops().store(p.drops, Ordering::Relaxed);
            if !OVERWRITE {
                return false;
            }
        }
    }
    let seq = ring.seq(h);
    if OVERWRITE {
        // In progress. `h ^ 1` differs from `h` modulo every power of two at
        // least 2, so no reader is waiting for that value at this slot.
        seq.store(h ^ 1, Ordering::Relaxed);
        // A reader that sees any of the record sees this mark.
        seq.fence(Ordering::Release);
    }
    fill(h);
    seq.store(h, Ordering::Release);
    // The canary breaks the producer index: every record lands on one slot.
    p.head = if cfg!(feature = "trace-producer-canary") { h } else { h.wrapping_add(1) };
    true
}

pub(super) enum Take<R> {
    Rec(R),
    Empty,
    Lost(u32),
}

/// The record at `tail`. Its slot stays taken until [`release`].
#[inline]
pub(super) fn pop<R>(ring: &impl Ring, tail: &mut u32, overwrite: bool, copy: impl FnOnce(u32) -> R) -> Take<R> {
    let (t, mask, seq) = (*tail, ring.mask(), ring.seq(*tail));
    let mut q = seq.load(Ordering::Acquire);
    if q != t {
        if (q ^ t) & mask != 0 {
            // The mark of a record being written.
            q ^= 1;
        }
        if q.wrapping_sub(t) as i32 <= 0 {
            return Take::Empty;
        }
        // Lapped. Record `q` replaced `q - entries`, so the oldest that can
        // still be there is the one after that.
        *tail = q.wrapping_sub(mask);
        return Take::Lost(tail.wrapping_sub(t));
    }
    let got = copy(t);
    *tail = t.wrapping_add(1);
    if overwrite {
        seq.fence(Ordering::Acquire);
        // The producer started on the slot during the copy.
        if seq.load(Ordering::Relaxed) != t {
            return Take::Lost(1);
        }
    }
    Take::Rec(got)
}

/// Hand every slot before `tail` back to the producer.
#[inline]
pub(super) fn release(ring: &impl Ring, tail: u32) {
    ring.tail().store(tail, Ordering::Release);
}
