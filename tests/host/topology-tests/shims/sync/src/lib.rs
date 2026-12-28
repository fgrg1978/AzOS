// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real `SpinLock` reads `sstatus` in inline asm. This is a `Mutex` with the same surface.

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

pub struct SpinLock<T> {
    inner: Mutex<T>,
}

pub struct Guard<'a, T> {
    inner: MutexGuard<'a, T>,
}

pub type SpinLockGuard<'a, T> = Guard<'a, T>;
pub type IrqSaveGuard<'a, T> = Guard<'a, T>;

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self { inner: Mutex::new(data) }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        Guard { inner: self.inner.lock().unwrap_or_else(|e| e.into_inner()) }
    }

    pub fn lock_irqsave(&self) -> Guard<'_, T> {
        self.lock()
    }

    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        match self.inner.try_lock() {
            Ok(g) => Some(Guard { inner: g }),
            Err(std::sync::TryLockError::Poisoned(e)) => {
                Some(Guard { inner: e.into_inner() })
            }
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    pub fn try_lock_irqsave(&self) -> Option<Guard<'_, T>> {
        self.try_lock()
    }
}

pub mod spinlock {
    pub use super::{Guard, IrqSaveGuard, SpinLock, SpinLockGuard};
}

// The real file: atomics only (the pulled cap_store.rs makes its tables with it).
#[path = "../../../../../../crates/core/sync/src/once_obj.rs"]
pub mod once_obj;

/// `folder.rs`, pulled with `file_cap.rs`, waits on a queue; the host yields instead of sleeping.
pub mod waitstat {
    #[derive(Clone, Copy)]
    pub enum Site {
        Claim,
    }
}
pub mod waitqueue {
    pub struct WaitQueue;
    impl WaitQueue {
        pub const fn new() -> Self { WaitQueue }
        pub fn wait_or_nap(&self, _site: crate::waitstat::Site, should_sleep: impl Fn() -> bool) {
            if should_sleep() { std::thread::yield_now(); }
        }
        pub fn wait_if_for_ns(&self, _site: crate::waitstat::Site, _max_ns: u64, should_sleep: impl Fn() -> bool) {
            if should_sleep() { std::thread::yield_now(); }
        }
        pub fn wait_if_up_to(&self, _ns: u64, should_sleep: impl Fn() -> bool) {
            if should_sleep() { std::thread::yield_now(); }
        }
        pub fn wake_all(&self) -> usize { 0 }
    }
}
