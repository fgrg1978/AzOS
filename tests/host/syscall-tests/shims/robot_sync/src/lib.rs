// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `get_mut_unchecked` for `motor_stop_panic`. `cap_test_sync` has none. No test calls it: the panic path is compiled, not run.

use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, TryLockError};

/// Locks taken with interrupts left on.
static OPEN: AtomicU32 = AtomicU32::new(0);

pub fn shim_open_holds() -> u32 {
    OPEN.load(SeqCst)
}

/// This thread, never 0: a test thread is a CPU here.
fn me() -> usize {
    thread_local!(static CPU: u8 = const { 0 });
    CPU.with(|c| c as *const u8 as usize)
}

pub struct SpinLock<T> {
    held: Mutex<()>,
    /// [`me`] of the holder, 0 while free.
    holder: AtomicUsize,
    data: UnsafeCell<T>,
}

// `held` serialises `data`, except through `get_mut_unchecked`.
unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

pub struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
    _held: MutexGuard<'a, ()>,
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.holder.store(0, SeqCst);
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `_held` serialises every guard of this lock.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, and `&mut self` makes this the only borrow.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self { held: Mutex::new(()), holder: AtomicUsize::new(0), data: UnsafeCell::new(data) }
    }

    fn own<'a>(&'a self, held: MutexGuard<'a, ()>) -> Guard<'a, T> {
        self.holder.store(me(), SeqCst);
        Guard { lock: self, _held: held }
    }

    /// Poison is recovered: a test that panics while holding the lock fails alone. A thread that waits for itself panics: the kernel would spin for ever.
    pub fn lock_irqsave(&self) -> Guard<'_, T> {
        assert_ne!(self.holder.load(SeqCst), me(), "a wait for a lock this CPU holds");
        self.own(self.held.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn try_lock_irqsave(&self) -> Option<Guard<'_, T>> {
        match self.held.try_lock() {
            Ok(g) => Some(self.own(g)),
            Err(TryLockError::Poisoned(e)) => Some(self.own(e.into_inner())),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        OPEN.fetch_add(1, SeqCst);
        self.lock_irqsave()
    }

    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        OPEN.fetch_add(1, SeqCst);
        self.try_lock_irqsave()
    }

    /// # Safety
    /// As the real one: the caller must ensure no concurrent access.
    pub unsafe fn get_mut_unchecked(&self) -> &mut T {
        &mut *self.data.get()
    }
}
