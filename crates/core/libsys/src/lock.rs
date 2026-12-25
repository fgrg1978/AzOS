// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`LockGuard`] at a time (`held` is a compare-exchange). [`LockGuard::leak`] never clears it, so a later `lock` waits forever.
//! A contended `lock` yields. No queue and no priority inheritance. A program that needs those asks the kernel for a futex.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Yield-while-held lock. `const`-constructible, so a static can hold it.
#[repr(C)]
pub struct Lock<T> {
    held: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `data` is reached only through a `LockGuard` (or the reference a leaked guard returns), and `held` admits one at a time.
unsafe impl<T: Send> Sync for Lock<T> {}

pub struct LockGuard<'a, T> {
    lock: &'a Lock<T>,
    _t: PhantomData<&'a mut T>,
}

impl<T> Lock<T> {
    pub const fn new(v: T) -> Self {
        Self { held: AtomicBool::new(false), data: UnsafeCell::new(v) }
    }

    pub fn lock(&self) -> LockGuard<'_, T> {
        while self.held.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            super::yield_now();
        }
        LockGuard { lock: self, _t: PhantomData }
    }
}

impl<'a, T> LockGuard<'a, T> {
    /// Holds the lock for the lock's life (`'static` on a static). Later [`Lock::lock`] waits forever, so this reference stays the only one.
    pub fn leak(self) -> &'a mut T {
        let lock = self.lock;
        core::mem::forget(self);
        // SAFETY: the flag is held and is never cleared again (the guard's `Drop` does not run), so this is the one reference to `data`.
        unsafe { &mut *lock.data.get() }
    }
}

impl<T> Deref for LockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard holds the flag (`Lock::lock`).
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for LockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for LockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.held.store(false, Ordering::Release);
    }
}

/// A static value one caller takes for good. It never waits, so a program that only claims needs no yield in its call profile.
pub struct Claim<T>(Lock<T>);

impl<T> Claim<T> {
    pub const fn new(v: T) -> Self {
        Self(Lock::new(v))
    }

    /// `None` once it was taken.
    pub fn take(&'static self) -> Option<&'static mut T> {
        self.0.held.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
        Some(LockGuard { lock: &self.0, _t: PhantomData }.leak())
    }
}
