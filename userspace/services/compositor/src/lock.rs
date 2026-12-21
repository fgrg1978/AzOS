// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Spin lock shared by the compositor's three threads.
//!
//! Drop clears the word. If a thread unwinds inside the critical section, the
//! other two must not be left spinning on a word nobody will clear. The
//! painter holds the lock while it reads client memory.
//! `tests/host/compositor-tests` includes this file with `#[path]`.

use core::sync::atomic::{AtomicBool, Ordering};

pub struct Lock(AtomicBool);

struct Held<'a>(&'a AtomicBool);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Lock {
    pub const fn new() -> Self {
        Lock(AtomicBool::new(false))
    }

    /// Run `f` while the lock is held. `wait` is called between failed tries.
    pub fn with<R>(&self, mut wait: impl FnMut(), f: impl FnOnce() -> R) -> R {
        while self.0.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            wait();
        }
        let held = Held(&self.0);
        #[cfg(feature = "canary-lock-leaks-on-unwind")]
        {
            core::mem::forget(held);
            let r = f();
            self.0.store(false, Ordering::Release);
            r
        }
        #[cfg(not(feature = "canary-lock-leaks-on-unwind"))]
        {
            let r = f();
            drop(held);
            r
        }
    }
}
