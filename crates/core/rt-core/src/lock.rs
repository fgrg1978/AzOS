// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lock word of native programs (`azos_libsys::Lock`, the allocators): a short spin while the holder runs, then a futex sleep, so a holder of any priority gets the CPU of its waiters.
//! The word is 0 free, 1 held, 2 held with sleepers; only an unlock that finds 2 enters the kernel.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, Ordering};

/// How a waiter sleeps and is woken, over the word of the lock.
pub trait Park {
    /// Sleep while `*word == expected`; may return early.
    fn wait(word: &AtomicU32, expected: u32);
    /// Wake one sleeper of `word`.
    fn wake(word: &AtomicU32);
    /// One step of the spin.
    fn relax() {
        core::hint::spin_loop();
    }
}

/// Spin steps before a waiter sleeps.
pub const SPIN: u32 = 128;

const FREE: u32 = 0;
const HELD: u32 = 1;
const SLEEPERS: u32 = 2;

#[repr(transparent)]
pub struct Lock<P: Park> {
    state: AtomicU32,
    park: PhantomData<fn() -> P>,
}

pub struct Guard<'a, P: Park>(&'a Lock<P>);

impl<P: Park> Lock<P> {
    pub const fn new() -> Self {
        Lock { state: AtomicU32::new(FREE), park: PhantomData }
    }

    #[inline]
    pub fn lock(&self) -> Guard<'_, P> {
        if self.state.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).is_err() {
            self.lock_contended();
        }
        Guard(self)
    }

    /// `None` while another holds it.
    pub fn try_lock(&self) -> Option<Guard<'_, P>> {
        self.state.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).ok()?;
        Some(Guard(self))
    }

    #[cold]
    fn lock_contended(&self) {
        #[cfg(not(feature = "lock-spin-only-canary"))]
        let steps = SPIN;
        #[cfg(feature = "lock-spin-only-canary")]
        let steps = u32::MAX;
        for _ in 0..steps {
            match self.state.load(Ordering::Relaxed) {
                FREE => {
                    if self.state.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                        return;
                    }
                }
                HELD => P::relax(),
                _ => break,
            }
        }
        // Taking the word as 2 makes the unlock wake the next sleeper, so a sleeper is never left behind.
        while self.state.swap(SLEEPERS, Ordering::Acquire) != FREE {
            P::wait(&self.state, SLEEPERS);
        }
    }
}

impl<P: Park> Drop for Guard<'_, P> {
    fn drop(&mut self) {
        if self.0.state.swap(FREE, Ordering::Release) == SLEEPERS {
            P::wake(&self.0.state);
        }
    }
}
