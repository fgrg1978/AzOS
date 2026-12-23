// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The writer and the readers of a [`Log`](crate::Log), over its words. A slot's stamp is `2s - 1`
//! while item `s` is stored and `2s` once it is there. The payload is the caller's, by slot.

use crate::word::Word;
use core::sync::atomic::Ordering;

pub(super) trait Slots {
    fn slots(&self) -> u64;
    fn head_word(&self) -> impl Word<V = u64>;
    fn stamp_word(&self, slot: usize) -> impl Word<V = u64>;
    /// One turn of a wait for the writer.
    fn pause(&self);
}

/// The one writer. Returns the item's number.
#[inline]
pub(super) fn publish(log: &impl Slots, fill: impl FnOnce(usize)) -> u64 {
    let s = log.head_word().load(Ordering::Relaxed) + 1;
    let slot = (s % log.slots()) as usize;
    let stamp = log.stamp_word(slot);
    stamp.store(2 * s - 1, Ordering::Relaxed);
    // A reader that sees any of the payload sees this stamp.
    stamp.fence(Ordering::Release);
    fill(slot);
    stamp.store(2 * s, Ordering::Release);
    log.head_word().store(s, Ordering::Release);
    s
}

enum Try<R> {
    Got(R),
    /// Not published yet.
    Empty,
    /// The slot has moved on to a newer item.
    Gone,
}

#[inline]
fn read<R>(log: &impl Slots, c: u64, copy: impl FnOnce(usize) -> R) -> Try<R> {
    let slot = (c % log.slots()) as usize;
    let stamp = log.stamp_word(slot);
    let (at, want) = (stamp.load(Ordering::Acquire), 2 * c);
    if at != want {
        return if at > want { Try::Gone } else { Try::Empty };
    }
    let got = copy(slot);
    if !cfg!(feature = "canary-no-fence") {
        stamp.fence(Ordering::Acquire);
    }
    // The copy is item `c` if the writer did not start on the slot meanwhile.
    if cfg!(feature = "canary-no-recheck") || stamp.load(Ordering::Relaxed) == want { Try::Got(got) } else { Try::Gone }
}

/// The newest item. With one slot it waits while the writer is mid-store.
#[inline]
pub(super) fn latest<R>(log: &impl Slots, mut copy: impl FnMut(usize) -> R) -> (u64, R) {
    loop {
        let h = log.head_word().load(Ordering::Acquire);
        if let Try::Got(v) = read(log, h, &mut copy) {
            return (h, v);
        }
        log.pause();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<T> {
    /// Not published yet, mid-store included.
    Empty,
    Item(T),
    /// That many items are gone. The cursor has moved past them.
    Overrun(u64),
}

/// The oldest item a log of `n` slots keeps when `head` is the newest.
#[inline]
pub(super) fn oldest(head: u64, n: u64) -> u64 {
    (head + 1).saturating_sub(n).max(1)
}

/// The item at `cursor`. Does not wait.
#[inline]
pub(super) fn next<R>(log: &impl Slots, cursor: &mut u64, copy: impl FnOnce(usize) -> R) -> Next<R> {
    match read(log, *cursor, copy) {
        Try::Got(v) => {
            *cursor += 1;
            Next::Item(v)
        }
        Try::Empty => Next::Empty,
        Try::Gone => {
            // The writer moves the head last, so it may not count the store that took this slot.
            let to = oldest(log.head_word().load(Ordering::Acquire), log.slots()).max(*cursor + 1);
            let lost = to - *cursor;
            *cursor = to;
            // Canary: skip ahead silently, the loss goes unreported.
            if cfg!(feature = "canary-no-overrun") { Next::Empty } else { Next::Overrun(lost) }
        }
    }
}
