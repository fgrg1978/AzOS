// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`LockGuard`] at a time. A contended `lock` spins a little, then sleeps on the word, so a holder of any priority gets the CPU. An uncontended one makes no call.
//! [`LockGuard::leak`] never opens it, so a later `lock` sleeps forever. No priority inheritance: a program that needs it takes `PiLock`.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::AtomicU32;

use azos_abi::error::Status;
use azos_rt_core::lock::{Guard, Lock as Word, Park};

use super::futex;

/// How the threads of a native program sleep on the word of a lock.
pub struct Parked;

/// A request to stop stays pending, so every futex wait after it ends at once: the waiter sleeps this long between two tries instead.
const STOPPED_REST_MS: u64 = 10;

impl Park for Parked {
    fn wait(word: &AtomicU32, expected: u32) {
        if futex::wait(word, expected, futex::WAIT_FOREVER) == Err(Status::Interrupted) {
            super::sleep(STOPPED_REST_MS);
        }
    }

    fn wake(word: &AtomicU32) {
        let _ = futex::wake(word, 1);
    }
}

/// Sleep-while-held lock. `const`-constructible, so a static can hold it.
#[repr(C)]
pub struct Lock<T> {
    word: Word<Parked>,
    data: UnsafeCell<T>,
}

// SAFETY: `data` is reached only through a `LockGuard` (or the reference a leaked guard returns), and `word` admits one at a time.
unsafe impl<T: Send> Sync for Lock<T> {}

pub struct LockGuard<'a, T> {
    lock: &'a Lock<T>,
    _held: Guard<'a, Parked>,
    _t: PhantomData<&'a mut T>,
}

impl<T> Lock<T> {
    pub const fn new(v: T) -> Self {
        Self { word: Word::new(), data: UnsafeCell::new(v) }
    }

    pub fn lock(&self) -> LockGuard<'_, T> {
        self.guard(self.word.lock())
    }

    fn guard<'a>(&'a self, held: Guard<'a, Parked>) -> LockGuard<'a, T> {
        LockGuard { lock: self, _held: held, _t: PhantomData }
    }
}

impl<'a, T> LockGuard<'a, T> {
    /// Holds the lock for the lock's life (`'static` on a static). Later [`Lock::lock`] waits forever, so this reference stays the only one.
    pub fn leak(self) -> &'a mut T {
        let lock = self.lock;
        core::mem::forget(self);
        // SAFETY: the word is held and is never opened again (the guard's `Drop` does not run), so this is the one reference to `data`.
        unsafe { &mut *lock.data.get() }
    }
}

impl<T> Deref for LockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard holds the word (`Lock::lock`).
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for LockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`.
        unsafe { &mut *self.lock.data.get() }
    }
}

/// A static value one caller takes for good. It never waits, so a program that only claims needs no futex call in its call profile.
pub struct Claim<T>(Lock<T>);

impl<T> Claim<T> {
    pub const fn new(v: T) -> Self {
        Self(Lock::new(v))
    }

    /// `None` once it was taken.
    pub fn take(&'static self) -> Option<&'static mut T> {
        Some(self.0.guard(self.0.word.try_lock()?).leak())
    }
}
