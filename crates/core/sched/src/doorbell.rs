// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When an enqueue on another CPU rings that CPU's doorbell. No scheduler state: the caller holds the target's queue lock and passes what it read.

use core::sync::atomic::{AtomicBool, Ordering};

/// "The running fair task's slice end is programmed on this CPU's timer." While it is up, a fair task queued here that does not take
/// the CPU is looked at by that interrupt, so its waker rings nothing.
///
/// The owner lowers it before the queue-lock section in which it picks, and raises it once the timer is programmed. A waker reads it
/// inside its own section on the same lock: if the pick came first the lock's release carries the lowered flag, and if the enqueue
/// came first the pick sees the task.
#[repr(align(64))]
pub struct Cover(AtomicBool);

impl Cover {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Owner only. Relaxed: the queue lock's release publishes it.
    #[inline(always)]
    pub fn lower(&self) {
        self.0.store(false, Ordering::Relaxed);
    }

    /// Owner only, after the timer write and the change of running task.
    #[inline(always)]
    pub fn raise(&self) {
        self.0.store(true, Ordering::Release);
    }

    #[inline(always)]
    pub fn is_up(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Default for Cover {
    fn default() -> Self {
        Self::new()
    }
}

/// What the waker read of the target under its queue lock.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    /// [`Cover::is_up`].
    pub covered: bool,
    /// The tick may be stopped there, and only the doorbell restarts it.
    pub tickless: bool,
    /// The hart shares a core under core scheduling: its pick depends on its siblings.
    pub core_scheduled: bool,
}

/// Does a task just queued need the doorbell? `fair`: it is a plain fair task. `wins`: it takes the CPU from the running fair task now.
#[inline]
pub fn must_ring(t: Target, fair: bool, wins: impl FnOnce() -> bool) -> bool {
    !t.covered || t.tickless || t.core_scheduled || !fair || wins()
}
