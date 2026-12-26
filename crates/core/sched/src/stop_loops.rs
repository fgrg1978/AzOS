// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which tasks are the stop class's loops, and how many of them wait on each CPU, so that a pick or a tick with none waiting walks no
//! list. No kernel state: the host suite includes this file.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

/// The loops in the band's lists of one CPU. Written under that CPU's run-queue lock. All-zero: none.
#[derive(Default)]
pub struct Waiting(AtomicU32);

impl Waiting {
    #[inline(always)]
    pub fn any(&self) -> bool {
        self.0.load(Relaxed) != 0
    }
}

/// For `T` task slots.
pub struct StopLoops<const T: usize> {
    marked: [AtomicBool; T],
    /// A [`Waiting`] counts the task. Written under the lock of the CPU it waits on.
    counted: [AtomicBool; T],
}

impl<const T: usize> StopLoops<T> {
    pub const fn new() -> Self {
        Self { marked: [const { AtomicBool::new(false) }; T], counted: [const { AtomicBool::new(false) }; T] }
    }

    #[inline(always)]
    pub fn has(&self, idx: usize) -> bool {
        self.marked.get(idx).is_some_and(|m| m.load(Relaxed))
    }

    /// The caller looks for `idx` in the lists of every CPU after this, each under its lock, and calls [`Self::join`] where it is: a list
    /// joined after that look sees the mark.
    pub fn mark(&self, idx: usize) {
        self.set(idx, true);
    }

    /// The slot is free, or has another task.
    pub fn forget(&self, idx: usize) {
        self.set(idx, false);
    }

    fn set(&self, idx: usize, on: bool) {
        if let Some(m) = self.marked.get(idx) {
            m.store(on, Relaxed);
        }
    }

    /// `idx` is in a band list of the CPU `on` belongs to, whose lock is held.
    #[inline(always)]
    pub fn join(&self, idx: usize, on: &Waiting) {
        if self.has(idx) && !self.counted[idx].load(Relaxed) {
            self.counted[idx].store(true, Relaxed);
            on.0.store(on.0.load(Relaxed).saturating_add(1), Relaxed);
        }
    }

    /// `idx` left a band list of the CPU `on` belongs to, whose lock is held.
    #[inline(always)]
    pub fn leave(&self, idx: usize, on: &Waiting) {
        if self.counted.get(idx).is_some_and(|c| c.load(Relaxed)) {
            self.counted[idx].store(false, Relaxed);
            on.0.store(on.0.load(Relaxed).saturating_sub(1), Relaxed);
        }
    }
}
