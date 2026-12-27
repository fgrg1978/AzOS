// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Values a `static` shares without a sleeping lock. [`SetOnce`] is written once, then copied out or lent to every reader. [`TryCell`] has one holder at a time and turns the rest away.

use core::cell::{OnceCell, RefCell};

pub use crate::turns::TryGuard;
use crate::turns::Turns;

pub struct SetOnce<V>(Turns<OnceCell<V>>);

impl<V> SetOnce<V> {
    pub const fn new() -> Self {
        Self(Turns::new(OnceCell::new()))
    }
}

impl<V: Copy> SetOnce<V> {
    /// `Err` is the value an earlier caller put. It waits while that caller is still writing, so not from an interrupt.
    /// Nor from a task that outranks a caller that may be writing: it would keep that one off the CPU it waits on.
    pub fn try_put(&self, v: V) -> Result<(), V> {
        loop {
            if let Some(turn) = self.0.turn() {
                return turn.fill(v);
            }
            if let Some(there) = self.get() {
                return Err(there);
            }
            core::hint::spin_loop();
        }
    }

    #[track_caller]
    pub fn put(&self, v: V) {
        assert!(self.try_put(v).is_ok(), "hook registered twice");
    }

    #[inline]
    pub fn get(&self) -> Option<V> {
        self.0.get().copied()
    }
}

impl<V: Send + Sync> SetOnce<V> {
    /// `None` until a put has ended: a reader never sees a value half written.
    #[inline]
    pub fn get_ref(&self) -> Option<&V> {
        self.0.get()
    }

    /// The value of the first caller; `make` runs in that caller only. A `make` that panics leaves the cell empty.
    /// Waits as [`try_put`](SetOnce::try_put) does, with the same limits.
    pub fn get_or_put(&self, make: impl FnOnce() -> V) -> &V {
        loop {
            if let Some(v) = self.get_ref() {
                return v;
            }
            if let Some(turn) = self.0.turn() {
                let _ = turn.fill(make());
                break;
            }
            core::hint::spin_loop();
        }
        self.get_ref().expect("this caller's turn filled the cell")
    }
}

/// Leaves preemption and interrupts as they are, so a long hold delays nobody. A caller turned away leaves its work to the holder:
/// there is no waiting, because a waiter that outranks a preempted holder on its CPU waits for ever.
pub struct TryCell<T>(Turns<RefCell<T>>);

impl<T> TryCell<T> {
    pub const fn new(v: T) -> Self {
        Self(Turns::new(RefCell::new(v)))
    }

    pub fn try_lock(&self) -> Option<TryGuard<'_, T>> {
        self.0.turn()?.lend()
    }
}
