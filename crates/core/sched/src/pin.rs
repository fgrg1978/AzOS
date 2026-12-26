// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CPUs a task may run on: one, or any. No kernel state: the host suite includes this file.

use core::sync::atomic::{AtomicI8, Ordering};

/// The CPU, or -1 for any. One byte, so a reader on another CPU has the old answer or the new one.
#[derive(Default)]
#[repr(transparent)]
pub struct Pin(AtomicI8);

impl Pin {
    #[inline(always)]
    pub fn get(&self) -> i8 {
        self.0.load(Ordering::Relaxed)
    }

    /// One store: a task that moves from CPU to CPU is never seen free of both.
    #[inline(always)]
    pub fn set(&self, cpu: i8) {
        self.0.store(cpu, Ordering::Relaxed)
    }
}
