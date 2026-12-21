// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ticket owns the controller for the full request, including waits. The mutex covers ticket allocation and programming only (F1).
//! Beyond `WAITQUEUE_CAPACITY`, waiters recheck in a loop with `wait_if`.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;
use azos_sync::kmutex::Mutex;

/// Block until a wake or a deadline in timebase ticks.
/// Return false for a spin fallback when no scheduler is available or interrupts or preemption are off.
pub struct IrqHooks {
    pub tid: fn() -> u32,
    pub block_until: fn(u64) -> bool,
    pub wake: fn(u32),
}

pub struct DevQueue {
    lock: Mutex<()>,
    /// Take tickets under the queue lock. The atomic lets [`DevQueue::pending`] sample without that lock.
    next: AtomicU32,
    /// Only the owner advances this when its [`Turn`] drops. Waiters read it without the lock.
    serving: AtomicU32,
    turn: WaitQueue,
}

/// Dropping a turn hands the controller to the next ticket.
pub struct Turn<'a> {
    q: &'a DevQueue,
    ticket: u32,
}

impl DevQueue {
    pub const fn new() -> Self {
        DevQueue {
            lock: Mutex::new(()),
            next: AtomicU32::new(0),
            serving: AtomicU32::new(0),
            turn: WaitQueue::new(),
        }
    }

    /// Hold the lock only for ticket allocation. Wait for controller ownership with it released.
    pub fn submit(&self) -> Turn<'_> {
        let ticket = {
            let _g = self.lock.lock();
            self.next.fetch_add(1, Ordering::AcqRel)
        };
        while self.serving.load(Ordering::Acquire) != ticket {
            self.turn.wait_if_for(Site::DevQueue, || self.serving.load(Ordering::Acquire) != ticket);
            core::hint::spin_loop();
        }
        Turn { q: self, ticket }
    }

    /// Counts submitted requests through completion, including the controller's current owner.
    pub fn pending(&self) -> u32 {
        self.next.load(Ordering::Acquire).wrapping_sub(self.serving.load(Ordering::Acquire))
    }

    /// The F1 probe: whether the programming lock is free.
    pub fn lock_free(&self) -> bool {
        self.lock.try_lock().is_some()
    }
}

impl Default for DevQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl Turn<'_> {
    /// Run `f` with the programming lock held. `f` writes registers only.
    #[inline]
    pub fn program<R>(&self, f: impl FnOnce() -> R) -> R {
        let _g = self.q.lock.lock();
        f()
    }

    /// Run `f` with no lock held. The controller stays this request's.
    #[inline]
    pub fn wait<R>(&self, f: impl FnOnce() -> R) -> R {
        azos_sync::lockdep::might_wait_device("dev_queue wait");
        f()
    }

    pub fn ticket(&self) -> u32 {
        self.ticket
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.q.serving.store(self.ticket.wrapping_add(1), Ordering::Release);
        self.q.turn.wake_all();
    }
}
