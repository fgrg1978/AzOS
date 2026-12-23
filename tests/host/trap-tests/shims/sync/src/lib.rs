// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub mod spinlock {
    pub fn irqs_masked<R>(f: impl FnOnce() -> R) -> R {
        f()
    }

    pub struct SpinLock<T> {
        inner: std::sync::Mutex<T>,
    }

    impl<T> SpinLock<T> {
        pub const fn new(data: T) -> Self {
            Self { inner: std::sync::Mutex::new(data) }
        }

        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.inner.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}

/// The real one's surface (`crates/core/sync/src/lockdep_order.rs`), deaf.
pub mod lockdep {
    pub struct OrderClass;

    impl OrderClass {
        pub const fn raw() -> Self { OrderClass }
        pub fn acquire<T>(&self, _word: &T) {}
        pub fn release<T>(&self, _word: &T) {}
    }
}
