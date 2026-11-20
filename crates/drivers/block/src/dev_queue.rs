// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A FIFO in front of one polled controller, split into submit and wait
//! (owner rule F1: no mutex across a device wait).
//!
//! The ticket taken at [`DevQueue::submit`] owns the controller for the whole
//! request, including device waits: a second caller must not program
//! `ARGUMENT`/`COMMAND` while a transfer is in flight, and waits on a
//! [`WaitQueue`] holding no lock. The [`Mutex`] covers only the ticket take
//! and [`Turn::program`]. [`Turn::wait`] runs with the lock released.
//!
//! A ticket is a `u32`. Past `WAITQUEUE_CAPACITY` a waiter re-checks in a
//! loop (`wait_if`).

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;
use azos_sync::kmutex::Mutex;

/// Sleep and wake for an interrupt-completed controller: the caller's TID,
/// block until a wake or `deadline` (timebase ticks; `false` means spin — no
/// scheduler, or interrupts or preemption off), and wake `tid`.
pub struct IrqHooks {
    pub tid: fn() -> u32,
    pub block_until: fn(u64) -> bool,
    pub wake: fn(u32),
}

/// One controller's request queue. Usable as a `static`.
pub struct DevQueue {
    lock: Mutex<()>,
    /// Next ticket. Taken under the lock; atomic so [`DevQueue::pending`]
    /// reads it without the lock.
    next: AtomicU32,
    /// Ticket that owns the controller. Written by the owner when its
    /// [`Turn`] drops; waiters read it without the lock.
    serving: AtomicU32,
    turn: WaitQueue,
}

/// Ownership of the controller for one request. Dropping it hands the
/// controller to the next ticket.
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

    /// Queue a request and return when this caller owns the controller.
    /// The lock is held only to take the ticket.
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

    /// Requests submitted and not finished, including the one being served.
    pub fn pending(&self) -> u32 {
        self.next.load(Ordering::Acquire).wrapping_sub(self.serving.load(Ordering::Acquire))
    }

    /// `true` when the programming lock is free (the F1 probe).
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

    /// This request's place in queue order.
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
