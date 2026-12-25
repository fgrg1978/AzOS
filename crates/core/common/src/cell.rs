// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Values a `static` shares without a sleeping lock. [`SetOnce`] is written once and copied out. [`TryCell`] has one holder at a time and turns the rest away.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const READY: u8 = 2;

pub struct SetOnce<V> {
    state: AtomicU8,
    v: UnsafeCell<Option<V>>,
}

// SAFETY: only the caller that moves EMPTY to WRITING writes `v`, and nobody reads it before READY or writes it after. Copies reach other threads, hence `Send`.
unsafe impl<V: Copy + Send> Sync for SetOnce<V> {}

impl<V: Copy> SetOnce<V> {
    pub const fn new() -> Self {
        Self { state: AtomicU8::new(EMPTY), v: UnsafeCell::new(None) }
    }

    /// `Err` is the value an earlier caller put. It waits while that caller is still writing, so not from an interrupt.
    /// Nor from a task that outranks a caller that may be writing: it would keep that one off the CPU it waits on.
    pub fn try_put(&self, v: V) -> Result<(), V> {
        while self.state.compare_exchange(EMPTY, WRITING, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            if let Some(there) = self.get() {
                return Err(there);
            }
            core::hint::spin_loop();
        }
        // SAFETY: this caller moved EMPTY to WRITING, so nobody else touches `v` until READY.
        unsafe { *self.v.get() = Some(v) };
        self.state.store(READY, Ordering::Release);
        Ok(())
    }

    #[track_caller]
    pub fn put(&self, v: V) {
        assert!(self.try_put(v).is_ok(), "hook registered twice");
    }

    #[inline]
    pub fn get(&self) -> Option<V> {
        if self.state.load(Ordering::Acquire) != READY {
            return None;
        }
        // SAFETY: READY was read with Acquire and pairs with the Release in `try_put`. `v` is not written again.
        unsafe { *self.v.get() }
    }
}

/// Leaves preemption and interrupts as they are, so a long hold delays nobody. A caller turned away leaves its work to the holder:
/// there is no waiting, because a waiter that outranks a preempted holder on its CPU waits for ever.
pub struct TryCell<T> {
    busy: AtomicBool,
    v: UnsafeCell<T>,
}

// SAFETY: `v` is reached only through a `TryGuard`, and `busy` admits one at a time.
unsafe impl<T: Send> Sync for TryCell<T> {}

#[must_use = "the cell is given back the instant the guard is dropped"]
pub struct TryGuard<'a, T> {
    cell: &'a TryCell<T>,
    _t: PhantomData<&'a mut T>,
}

impl<T> TryCell<T> {
    pub const fn new(v: T) -> Self {
        Self { busy: AtomicBool::new(false), v: UnsafeCell::new(v) }
    }

    pub fn try_lock(&self) -> Option<TryGuard<'_, T>> {
        match self.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => Some(TryGuard { cell: self, _t: PhantomData }),
            Err(_) => None,
        }
    }
}

impl<T> Deref for TryGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard is the one holder.
        unsafe { &*self.cell.v.get() }
    }
}

impl<T> DerefMut for TryGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as `deref`.
        unsafe { &mut *self.cell.v.get() }
    }
}

impl<T> Drop for TryGuard<'_, T> {
    fn drop(&mut self) {
        self.cell.busy.store(false, Ordering::Release);
    }
}
