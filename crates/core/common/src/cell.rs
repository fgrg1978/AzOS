// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Values a `static` shares without a sleeping lock. [`SetOnce`] is written once and copied out. [`TryCell`] has one holder at a time and turns the rest away.

use core::cell::{OnceCell, RefCell};

pub use crate::turns::TryGuard;
use crate::turns::Turns;

pub struct SetOnce<V>(Turns<OnceCell<V>>);

impl<V: Copy> SetOnce<V> {
    pub const fn new() -> Self {
        Self(Turns::new(OnceCell::new()))
    }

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
        self.0.get()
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
