// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The word an idle CPU waits on, so that a wake is one store and no interrupt. No scheduler state.

use core::sync::atomic::{AtomicU32, Ordering};

/// Nobody reads the word: a wake needs the doorbell.
pub const AWAKE: u32 = 0;
/// The CPU is idle and sees a store to the word.
pub const WATCHING: u32 = 1;
/// A waker stored: the CPU is on its way to its queue and its deferred list.
pub const ASKED: u32 = 2;

/// Waits shorter than this, in a row, that nobody asked to end: the instruction does not sleep here (an emulator or a hypervisor that
/// returns at once), and a watching CPU would burn instead of idling.
const SHORT_US: u64 = 10;
const SHORT_WAITS: u32 = 32;

#[repr(align(64))]
pub struct IdleWord {
    word: AtomicU32,
    /// Owner only. Waits cut short in a row; [`SHORT_WAITS`] and it stays there.
    short: AtomicU32,
}

impl IdleWord {
    pub const fn new() -> Self {
        Self { word: AtomicU32::new(AWAKE), short: AtomicU32::new(0) }
    }

    pub fn word(&self) -> &AtomicU32 {
        &self.word
    }

    /// Owner, before it waits.
    #[inline]
    pub fn watch(&self) {
        self.word.swap(WATCHING, Ordering::AcqRel);
    }

    /// Owner: did it announce that it watches and not take it back?
    #[inline(always)]
    pub fn is_watched(&self) -> bool {
        self.word.load(Ordering::Relaxed) != AWAKE
    }

    /// Owner, before it looks at its queue for the last time or runs anything else. `true`: a waker relied on the word, so its deferred
    /// list is this CPU's to drain. A waker after this finds [`AWAKE`] and rings.
    #[inline]
    #[must_use]
    pub fn leave(&self) -> bool {
        self.word.swap(AWAKE, Ordering::AcqRel) == ASKED
    }

    /// Waker, after its enqueue or its push: `true` when the store ends the wait and no doorbell is needed.
    #[inline]
    #[must_use]
    pub fn ask(&self) -> bool {
        // A stale AWAKE only costs a doorbell.
        self.word.load(Ordering::Relaxed) != AWAKE && matches!(
            self.word.compare_exchange(WATCHING, ASKED, Ordering::AcqRel, Ordering::Acquire),
            Ok(_) | Err(ASKED)
        )
    }

    /// Owner: one wait took `us`, and somebody `asked` it to end or not.
    #[inline]
    pub fn note(&self, us: u64, asked: bool) {
        if asked || !self.sleeps() {
            return;
        }
        let n = if us < SHORT_US { self.short.load(Ordering::Relaxed) + 1 } else { 0 };
        self.short.store(n, Ordering::Relaxed);
    }

    /// `false` once the wait instruction has shown that it returns at once.
    #[inline(always)]
    pub fn sleeps(&self) -> bool {
        self.short.load(Ordering::Relaxed) < SHORT_WAITS
    }
}

impl Default for IdleWord {
    fn default() -> Self {
        Self::new()
    }
}
