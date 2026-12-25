// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Made on first use outside every lock, then moved once into the lock that guards it. For tables too large to zero under a spinlock's hold bound.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

const EMPTY: u8 = 0;
const MAKING: u8 = 1;
const MADE: u8 = 2;
const TAKEN: u8 = 3;

/// `V` owns what was made: a `&'static mut` to a table, or a struct of them.
pub struct OnceObj<V> {
    state: AtomicU8,
    v: UnsafeCell<Option<V>>,
}

// SAFETY: only the caller that moves EMPTY to MAKING writes `v`, and only the one that moves MADE to TAKEN takes it out. It leaves on that caller's thread, hence `Send`.
unsafe impl<V: Send> Sync for OnceObj<V> {}

impl<V> OnceObj<V> {
    pub const fn new() -> Self {
        Self { state: AtomicU8::new(EMPTY), v: UnsafeCell::new(None) }
    }

    /// False if `source` refused. The next call tries again. Never with a spinlock held or from an IRQ: a concurrent first use waits.
    /// Nor from a task that outranks one that may be making the object: it would keep the maker off the CPU it waits on.
    #[inline]
    pub fn make(&self, source: impl FnOnce() -> Option<V>) -> bool {
        self.is_made() || self.make_first(source)
    }

    #[cold]
    fn make_first(&self, source: impl FnOnce() -> Option<V>) -> bool {
        while self.state.compare_exchange(EMPTY, MAKING, Ordering::Acquire, Ordering::Relaxed).is_err() {
            if self.is_made() {
                return true;
            }
            core::hint::spin_loop();
        }
        let v = source();
        let made = v.is_some();
        // SAFETY: this caller moved EMPTY to MAKING, so nobody else touches `v` until the store below.
        unsafe { *self.v.get() = v };
        self.state.store(if made { MADE } else { EMPTY }, Ordering::Release);
        made
    }

    /// The object, to the first caller after it was made. `None` to every other.
    pub fn take(&self) -> Option<V> {
        self.state.compare_exchange(MADE, TAKEN, Ordering::Acquire, Ordering::Relaxed).ok()?;
        // SAFETY: this caller alone moved MADE to TAKEN, and nobody writes `v` once it was made.
        unsafe { (*self.v.get()).take() }
    }

    /// Stays true after [`take`](Self::take).
    #[inline]
    pub fn is_made(&self) -> bool {
        self.state.load(Ordering::Acquire) >= MADE
    }
}
