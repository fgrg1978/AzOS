// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `preempt_core` is the kernel's module. `preempt` is a double because `depth()` reads the hart id from `tp` with inline asm.

#[path = "../../../../../../crates/core/sync/src/preempt_core.rs"]
pub mod preempt_core;

/// The depth is a cell. The tests set it.
pub mod preempt {
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Nothing to hold off on the host.
    pub struct CriticalSection;

    pub fn critical_section() -> CriticalSection {
        CriticalSection
    }

    static DEPTH: AtomicU32 = AtomicU32::new(0);

    pub fn depth() -> u32 {
        DEPTH.load(Ordering::SeqCst)
    }

    /// Test-only control surface — not part of the real `azos_sync` API.
    pub fn set_depth(d: u32) {
        DEPTH.store(d, Ordering::SeqCst);
    }
}

/// `azos_sync::spinlock` as `domain.rs` names it, over a `std` mutex. Mutual
/// exclusion only (no interrupts, no preemption count on the host), and it
/// recovers from poison so one failed test cannot latch the lock for the rest.
pub mod spinlock {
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

        /// No interrupts on the host: the same exclusion as `lock`.
        pub fn lock_irqsave(&self) -> std::sync::MutexGuard<'_, T> {
            self.lock()
        }
    }
}

pub use spinlock::SpinLock;
