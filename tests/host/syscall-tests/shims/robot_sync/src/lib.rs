// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `get_mut_unchecked` for `motor_stop_panic`. `cap_test_sync` has none. No test calls it: the panic path is compiled, not run.

use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

pub struct SpinLock<T> {
    held: Mutex<()>,
    data: UnsafeCell<T>,
}

// `held` serialises `data`, except through `get_mut_unchecked`.
unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

pub struct Guard<'a, T> {
    _held: MutexGuard<'a, ()>,
    data: &'a UnsafeCell<T>,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `_held` serialises every guard of this lock.
        unsafe { &*self.data.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, and `&mut self` makes this the only borrow.
        unsafe { &mut *self.data.get() }
    }
}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self { held: Mutex::new(()), data: UnsafeCell::new(data) }
    }

    /// Poison is recovered: a test that panics while holding the lock fails alone.
    pub fn lock(&self) -> Guard<'_, T> {
        Guard { _held: self.held.lock().unwrap_or_else(|e| e.into_inner()), data: &self.data }
    }

    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        use std::sync::TryLockError;
        let held = match self.held.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(Guard { _held: held, data: &self.data })
    }

    /// # Safety
    /// As the real one: the caller must ensure no concurrent access.
    pub unsafe fn get_mut_unchecked(&self) -> &mut T {
        &mut *self.data.get()
    }
}
