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

/// This thread is a CPU: the raw locks it holds, whether its interrupts are masked, and one interrupt that waits to land.
pub mod irq_model {
    use std::cell::{Cell, RefCell};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    std::thread_local! {
        static MASKED: Cell<bool> = const { Cell::new(false) };
        static HELD: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static WAITING: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        static HUNG: Cell<bool> = const { Cell::new(false) };
    }

    /// `f` runs as an interrupt at the end of this thread's next raw lock section, or once interrupts are on again.
    pub fn arm(f: impl FnOnce() + 'static) {
        HUNG.set(false);
        WAITING.with(|w| *w.borrow_mut() = Some(Box::new(f)));
    }

    /// The armed interrupt ran, and waited for no lock its own CPU held.
    pub fn landed_well() -> bool {
        WAITING.with(|w| w.borrow().is_none()) && !HUNG.get()
    }

    fn deliver() {
        if MASKED.get() {
            return;
        }
        let Some(f) = WAITING.with(|w| w.borrow_mut().take()) else { return };
        if catch_unwind(AssertUnwindSafe(f)).is_err() {
            HUNG.set(true);
        }
    }

    pub(crate) fn masked<R>(f: impl FnOnce() -> R) -> R {
        let was = MASKED.replace(true);
        let r = f();
        MASKED.set(was);
        deliver();
        r
    }

    pub(crate) fn acquire(word: usize) {
        assert!(!HELD.with(|h| h.borrow().contains(&word)), "a CPU waits for a lock it holds");
        HELD.with(|h| h.borrow_mut().push(word));
    }

    pub(crate) fn release(word: usize) {
        deliver();
        HELD.with(|h| h.borrow_mut().retain(|&w| w != word));
    }
}

/// `azos_sync::spinlock` as `domain.rs` names it, over a `std` mutex. Mutual
/// exclusion only (no interrupts, no preemption count on the host), and it
/// recovers from poison so one failed test cannot latch the lock for the rest.
pub mod spinlock {
    pub fn irqs_masked<R>(f: impl FnOnce() -> R) -> R {
        crate::irq_model::masked(f)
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

        /// No interrupts on the host: the same exclusion as `lock`.
        pub fn lock_irqsave(&self) -> std::sync::MutexGuard<'_, T> {
            self.lock()
        }
    }
}

pub use spinlock::SpinLock;

/// The real one's surface (`crates/core/sync/src/lockdep_order.rs`), over [`irq_model`].
pub mod lockdep {
    pub struct OrderClass;

    impl OrderClass {
        pub const fn raw() -> Self { OrderClass }
        pub fn acquire<T>(&self, word: &T) {
            crate::irq_model::acquire(word as *const T as usize);
        }
        pub fn release<T>(&self, word: &T) {
            crate::irq_model::release(word as *const T as usize);
        }
    }
}
