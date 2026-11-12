// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lock the compositor's three threads share.
//!
//! A held lock is released when its guard is dropped, so a thread that unwinds
//! out of the critical section does not leave the other two spinning on a word
//! nobody will clear (the painter holds it while it reads client memory).
//! `tests/host/compositor-tests` pulls this file in with `#[path]`.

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

    /// Run `f` with the lock held; `wait` is called between two failed attempts.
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
