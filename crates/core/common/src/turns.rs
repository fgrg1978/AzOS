// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What makes a cell of `core` fit for a `static`: the one claim behind [`crate::cell`].

use core::cell::{OnceCell, RefCell, RefMut};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU8, Ordering};

const FREE: u8 = 0;
const HELD: u8 = 1;
const OPEN: u8 = 2;

/// `cell` belongs to one [`Turn`] at a time. A turn that opens it is the last one: after it `cell` is only copied from.
pub(crate) struct Turns<C> {
    state: AtomicU8,
    cell: C,
}

// SAFETY: `state` admits one `Turn` at a time and none after OPEN, when `Turns::get` only reads. What is in `cell` moves between threads, hence `Send`.
// A `&V` that `get` lends crosses threads only through `SetOnce`'s `V: Sync` methods or a copy.
unsafe impl<C: Send> Sync for Turns<C> {}

impl<C> Turns<C> {
    pub(crate) const fn new(cell: C) -> Self {
        Self { state: AtomicU8::new(FREE), cell }
    }

    #[inline]
    pub(crate) fn turn(&self) -> Option<Turn<'_, C>> {
        self.state.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).ok()?;
        Some(Turn { of: self, leaves: FREE })
    }
}

impl<V> Turns<OnceCell<V>> {
    #[inline]
    pub(crate) fn get(&self) -> Option<&V> {
        if self.state.load(Ordering::Acquire) != OPEN {
            return None;
        }
        self.cell.get()
    }
}

pub(crate) struct Turn<'a, C> {
    of: &'a Turns<C>,
    leaves: u8,
}

impl<V> Turn<'_, OnceCell<V>> {
    /// The last turn: the value is there for everyone when it ends.
    pub(crate) fn fill(mut self, v: V) -> Result<(), V> {
        self.leaves = OPEN;
        self.of.cell.set(v)
    }
}

impl<'a, T> Turn<'a, RefCell<T>> {
    pub(crate) fn lend(self) -> Option<TryGuard<'a, T>> {
        Some(TryGuard { v: self.of.cell.try_borrow_mut().ok()?, _turn: self })
    }
}

impl<C> Drop for Turn<'_, C> {
    fn drop(&mut self) {
        self.of.state.store(self.leaves, Ordering::Release);
    }
}

/// Fields drop in order: the borrow ends while the turn still keeps everyone else out.
#[must_use = "the cell is given back the instant the guard is dropped"]
pub struct TryGuard<'a, T> {
    v: RefMut<'a, T>,
    _turn: Turn<'a, RefCell<T>>,
}

impl<T> Deref for TryGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.v
    }
}

impl<T> DerefMut for TryGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.v
    }
}

impl<T> TryGuard<'static, T> {
    /// Held for good: nobody is lent the value again and it never moves, so a device can be given its address.
    pub fn keep(mut self) -> core::ptr::NonNull<T> {
        let at = core::ptr::NonNull::from(&mut *self.v);
        core::mem::forget(self);
        at
    }
}
