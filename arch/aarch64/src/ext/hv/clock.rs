// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(super) struct VmClocks<const N: usize> {
    allocating: AtomicBool,
    entries: [(AtomicU64, AtomicU64); N],
}

impl<const N: usize> VmClocks<N> {
    pub(super) const fn new() -> Self {
        Self {
            allocating: AtomicBool::new(false),
            entries: [const { (AtomicU64::new(0), AtomicU64::new(0)) }; N],
        }
    }

    fn find(&self, key: u64) -> Option<u64> {
        let (_, off) = self.entries.iter().find(|(r, _)| r.load(Ordering::Acquire) == key)?;
        Some(off.load(Ordering::Relaxed))
    }

    /// Interrupts are masked by the caller while it installs the first epoch.
    pub(super) fn offset(&self, root: u64, counter: impl FnOnce() -> u64) -> Option<u64> {
        // Stage-2 roots are page-aligned. Reserve zero for a free entry.
        let key = root | 1;
        if let Some(off) = self.find(key) {
            return Some(off);
        }
        let now = counter();
        while self.allocating.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        let existing = self.find(key);
        #[cfg(test)]
        let existing = existing.filter(|_| !cfg!(feature = "vmclock-epoch-canary"));
        let offset = existing.or_else(|| {
            let (r, off) = self.entries.iter().find(|(r, _)| r.load(Ordering::Acquire) == 0)?;
            off.store(now, Ordering::Relaxed);
            r.store(key, Ordering::Release);
            Some(now)
        });
        self.allocating.store(false, Ordering::Release);
        offset
    }

    /// All of this VM's vCPUs have stopped.
    pub(super) fn release(&self, root: u64) {
        if let Some((r, _)) = self.entries.iter().find(|(r, _)| r.load(Ordering::Acquire) == (root | 1)) {
            r.store(0, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn concurrent_entries_share_epoch() {
        let clocks = VmClocks::<4>::new();
        let start = Barrier::new(2);
        thread::scope(|s| {
            let enter = |now| clocks.offset(0x1000, || {
                start.wait(); // both entrants have missed the lookup
                now
            }).unwrap();
            let first = s.spawn(move || enter(100));
            assert_eq!(enter(200), first.join().unwrap());
        });
        assert_eq!(clocks.entries.iter().filter(|(r, _)| r.load(Ordering::Relaxed) != 0).count(), 1);
        clocks.release(0x1000);
        assert_eq!(clocks.offset(0x1000, || 300), Some(300));
    }
}
