// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An unbound driver must report absence without touching registers.
//! The panic handler and watchdog timer use the lock-free base lookup.

use core::sync::atomic::{AtomicUsize, Ordering};

/// A zero, duplicate, or unavailable base leaves the window or slots unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken;

/// One register window; 0 is "unbound" (no controller sits at address 0).
pub struct Window(AtomicUsize);

impl Window {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// Bind `base`, rejecting zero or an already bound window.
    pub fn attach(&self, base: usize) -> Result<(), Taken> {
        if base == 0 {
            return Err(Taken);
        }
        self.0.compare_exchange(0, base, Ordering::AcqRel, Ordering::Relaxed).map(|_| ()).map_err(|_| Taken)
    }

    #[inline(always)]
    pub fn base(&self) -> Option<usize> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            b => Some(b),
        }
    }
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

/// Windows are numbered in attachment order; the first controller is bus 0.
pub struct Windows<const N: usize>([Window; N]);

impl<const N: usize> Windows<N> {
    pub const fn new() -> Self {
        Self([const { Window::new() }; N])
    }

    /// Bind the first free slot; reject zero, duplicate bases, or a full set.
    pub fn attach_next(&self, base: usize) -> Result<usize, Taken> {
        if base == 0 || self.0.iter().any(|w| w.base() == Some(base)) {
            return Err(Taken);
        }
        for (i, w) in self.0.iter().enumerate() {
            if w.attach(base).is_ok() {
                return Ok(i);
            }
        }
        Err(Taken)
    }

    /// Returns `None` for either an unbound slot or an out-of-range index.
    #[inline(always)]
    pub fn base(&self, i: usize) -> Option<usize> {
        self.0.get(i).and_then(Window::base)
    }
}

impl<const N: usize> Default for Windows<N> {
    fn default() -> Self {
        Self::new()
    }
}
