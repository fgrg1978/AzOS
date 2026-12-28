// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_sync`. The real `SpinLock` calls `azos_arch` inline asm from `lock_irqsave`, which the host cannot compile.
//! A panic while holding the lock recovers the inner value. A latched spinlock would hang the test binary.

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

pub struct SpinLock<T> {
    inner: Mutex<T>,
}

// Same guarantees the real guard offers, expressed over std's guard.
pub struct Guard<'a, T> {
    inner: MutexGuard<'a, T>,
}

/// The real crate has two guard types (plain and IRQ-saving). On the host
/// there are no interrupts to save, so both alias one implementation.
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

    /// No interrupts on the host — identical to `lock()`.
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

// NOTE: the real `SpinLock` also has `get_mut_unchecked()` (the panic-path
// escape hatch). It is deliberately absent here: none of the modules this
// suite compiles calls it, and a faithful stand-in would have to cast a
// shared reference to a mutable one, which is UB on the host and rejected by
// `invalid_reference_casting`. If a future module needs it, back this type
// with `UnsafeCell` instead of `Mutex` rather than casting.

/// The real crate exposes `azos_sync::spinlock::SpinLock` as well as the
/// root re-export; `cap_store.rs` uses the module path.
pub mod spinlock {
    pub use super::{Guard, IrqSaveGuard, SpinLock, SpinLockGuard};

    /// No interrupts on the host.
    pub fn irqs_masked<R>(f: impl FnOnce() -> R) -> R {
        f()
    }
}

// The real file: atomics only.
#[path = "../../../../../../crates/core/sync/src/once_obj.rs"]
pub mod once_obj;

/// The order tracker of the Domain's CPU ceiling, with no scheduler on the host.
pub mod lockdep {
    pub struct OrderClass;

    impl OrderClass {
        pub const fn raw() -> Self { Self }
        pub fn acquire<T>(&self, _word: &T) {}
        pub fn release<T>(&self, _word: &T) {}
    }
}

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
