// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! State a record updates from any context: a syscall, an interrupt handler, a fault path.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

azos_common::ro_hook! {
    /// Runs its argument once with interrupts off on this CPU.
    static IRQS_OFF: fn(&mut dyn FnMut());
}

/// Install [`IRQS_OFF`] (the kernel, at boot, before the first task).
pub fn set_irqs_off(f: fn(&mut dyn FnMut())) {
    IRQS_OFF.set(f);
}

/// Looks at a taken flag before [`Short::with`] gives up. A holder keeps it for one pass over 32 slots.
const TRIES: u32 = 4096;

/// A value behind a flag that is held with interrupts off and waited for a bounded number of looks.
pub(crate) struct Short<T> {
    busy: AtomicBool,
    v: UnsafeCell<T>,
}

// SAFETY: `v` is touched only by the holder of `busy` (`with`).
unsafe impl<T: Send> Sync for Short<T> {}

impl<T> Short<T> {
    pub(crate) const fn new(v: T) -> Self {
        Self { busy: AtomicBool::new(false), v: UnsafeCell::new(v) }
    }

    /// `f` over the value. The holder is never interrupted or preempted, and a waiter keeps interrupts on between looks.
    /// `None`: an NMI over the holder, or a holder that stopped. The caller counts what it could not do.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let (mut f, mut out) = (Some(f), None);
        let mut left = TRIES;
        while left > 0 && out.is_none() {
            let mut look = || {
                if self.busy.load(Ordering::Relaxed) || self.busy.swap(true, Ordering::Acquire) {
                    return;
                }
                // SAFETY: `busy` was free and is ours until the store below.
                out = f.take().map(|f| f(unsafe { &mut *self.v.get() }));
                self.busy.store(false, Ordering::Release);
            };
            match IRQS_OFF.get() {
                Some(masked) if !cfg!(feature = "limiter-irqs-on-canary") => masked(&mut look),
                _ => look(),
            }
            if !cfg!(feature = "limiter-spins-canary") {
                left -= 1;
            }
            core::hint::spin_loop();
        }
        out
    }
}
