// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The waiter stores its TID, checks its condition, then blocks until the deadline.
//! Acquire/release does not order a store before a later load (x86 TSO reorders that pair, ARM and RISC-V more), so a `SeqCst` fence sits between the store and the load on each side.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Call once the wait seam is installed. `wake` runs on the receive path with no network lock held.
pub fn enable() {
    ENABLED.store(true, Ordering::Release);
}

static POLLER_RUNNING: AtomicBool = AtomicBool::new(false);

/// Hooks are installed at boot, before the poller runs, so this must not report it early.
pub fn note_poller_started() {
    POLLER_RUNNING.store(true, Ordering::Release);
}

pub fn poller_started() -> bool {
    POLLER_RUNNING.load(Ordering::Acquire)
}

/// Host tests put the waits back to the caller's `yield_fn`.
#[cfg(not(target_os = "none"))]
pub fn disable() {
    ENABLED.store(false, Ordering::Release);
}

/// `[blocked on an armed slot, fell back to yield_fn, notifies that woke a waiter]`.
static STATS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

pub fn stats() -> [u64; 3] {
    core::array::from_fn(|i| STATS[i].load(Ordering::Relaxed))
}

/// TIDs, 0 meaning free. A notify wakes every waiter. `armed` is one load when nobody is waiting.
pub struct WaitQueue<const N: usize> {
    slots: [AtomicU32; N],
    armed: AtomicU32,
}

impl<const N: usize> WaitQueue<N> {
    pub const fn new() -> Self {
        WaitQueue { slots: [const { AtomicU32::new(0) }; N], armed: AtomicU32::new(0) }
    }

    /// The caller stored the event first. This fence orders it before the `armed` load.
    pub fn notify(&self) {
        fence(Ordering::SeqCst);
        if self.armed.load(Ordering::Acquire) == 0 { return; }
        if !ENABLED.load(Ordering::Acquire) { return; }
        for s in &self.slots {
            let tid = s.load(Ordering::Acquire);
            if tid != 0 {
                azos_sync::wait_seam::wake(tid);
                STATS[2].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Register before checking the condition. Unarmed when no seam, no task, or no free slot.
    pub fn arm(&self) -> Armed<'_> {
        let none = Armed { slot: None, armed: &self.armed, tid: 0 };
        if !ENABLED.load(Ordering::Acquire) { return none; }
        let tid = azos_sync::wait_seam::current();
        if tid == 0 { return none; }
        for s in &self.slots {
            if s.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                // Publish the slot, then fence, so the caller's condition read cannot pass the registration.
                self.armed.fetch_add(1, Ordering::AcqRel);
                fence(Ordering::SeqCst);
                return Armed { slot: Some(s), armed: &self.armed, tid };
            }
        }
        none
    }
}

pub struct Armed<'a> {
    slot: Option<&'a AtomicU32>,
    armed: &'a AtomicU32,
    tid: u32,
}

impl Armed<'_> {
    /// Absolute tick. Unarmed, or if the task cannot block, run `fallback` once. The caller re-checks either way.
    pub fn wait<F: FnMut()>(&self, deadline: u64, fallback: &mut F) {
        if self.slot.is_some() {
            if azos_sync::wait_seam::block_until_killable(deadline) {
                STATS[0].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        STATS[1].fetch_add(1, Ordering::Relaxed);
        fallback();
    }

    pub fn is_armed(&self) -> bool { self.slot.is_some() }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if let Some(s) = self.slot {
            if s.compare_exchange(self.tid, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                self.armed.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

/// Past this many waiters on one kind, the rest fall back to `yield_fn`.
pub const NET_WAIT_SLOTS: usize = azos_limits::NET_WAIT_SLOTS;

pub static TCP_WAITERS: WaitQueue<NET_WAIT_SLOTS> = WaitQueue::new();

pub static ARP_WAITERS: WaitQueue<NET_WAIT_SLOTS> = WaitQueue::new();

/// One slot: one DNS query in flight.
pub static DNS_WAITERS: WaitQueue<1> = WaitQueue::new();
