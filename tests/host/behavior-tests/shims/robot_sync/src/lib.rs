// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `motor_stop_panic` needs `get_mut_unchecked`, which `cap_test_sync` does not provide. No test calls it: that path is compiled, not run.
//! No `lock` or `try_lock`: a motor table taken with interrupts on does not compile here.

use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

pub struct SpinLock<T> {
    held: Mutex<()>,
    data: UnsafeCell<T>,
}

// Same bounds as the real `SpinLock`: access to `data` is serialised by `held`, except through `get_mut_unchecked`, whose caller takes that on.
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

    /// Poison is recovered, as in `cap_test_sync`: a test that panics while holding the lock fails alone instead of hanging the binary.
    pub fn lock_irqsave(&self) -> Guard<'_, T> {
        Guard { _held: self.held.lock().unwrap_or_else(|e| e.into_inner()), data: &self.data }
    }

    pub fn try_lock_irqsave(&self) -> Option<Guard<'_, T>> {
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
