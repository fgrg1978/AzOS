// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The invariant mask and the entry count `probe` reports, the violation ring, and the one PSCI entry a resume may use. All of it is `.bss`, carved at link time.

use azos_hyp_api::{Ring, Violation, DENIED, DMA_STALE, INV_RO_DATA, OK};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Records held in the ring before the oldest is overwritten.
pub const RING_LEN: usize = 64;

pub struct Hyp {
    inv: AtomicU64,
    /// The one EL1 entry a `CPU_ON` or resume may use. 0 until set.
    legal_entry: AtomicU64,
    ring_lock: SpinLock,
    ring: UnsafeCell<Ring<RING_LEN>>,
    inited: AtomicBool,
}

// One thread per PE at init, and the ring is taken only under `ring_lock`.
unsafe impl Sync for Hyp {}

/// EL2 entries served on any PE. The trapped-TTBR0 fast path in `entry.rs` adds to it in asm.
#[cfg(feature = "entry-count")]
pub static ENTRIES: AtomicU64 = AtomicU64::new(0);

pub static HYP: Hyp = Hyp {
    inv: AtomicU64::new(0),
    legal_entry: AtomicU64::new(0),
    ring_lock: SpinLock::new(),
    ring: UnsafeCell::new(Ring::new()),
    inited: AtomicBool::new(false),
};

impl Hyp {
    /// Primary PE, once.
    pub fn init_once(&self) {
        self.inited.store(true, Ordering::Release);
    }

    pub fn set_invariant(&self, bit: u64) {
        self.inv.fetch_or(bit, Ordering::AcqRel);
    }

    pub fn clear_invariant(&self, bit: u64) {
        self.inv.fetch_and(!bit, Ordering::AcqRel);
    }

    pub fn invariants(&self) -> u64 {
        self.inv.load(Ordering::Acquire)
    }

    pub fn set_legal_entry(&self, entry: u64) {
        self.legal_entry.store(entry, Ordering::Release);
    }

    /// 0 until one is set.
    pub fn legal_entry(&self) -> u64 {
        self.legal_entry.load(Ordering::Acquire)
    }

    /// The entry the lock named, and nothing before the lock.
    pub fn accepts_entry(&self, entry: u64) -> bool {
        entry != 0 && entry == self.legal_entry()
    }

    /// Report `ro-data` once `protect` made the pages read-only and `invalidate` dropped every translation that still writes them, the devices' too.
    /// A refusal can be asked again.
    pub fn seal_ro_data(&self, protect: impl FnOnce() -> i64, invalidate: impl FnOnce() -> bool) -> i64 {
        if self.invariants() & INV_RO_DATA != 0 {
            return DENIED;
        }
        let status = protect();
        if status != OK {
            return status;
        }
        if !invalidate() && !cfg!(feature = "hyp-seal-stale-dma-canary") {
            return DMA_STALE;
        }
        self.set_invariant(INV_RO_DATA);
        OK
    }

    pub fn ring_push(&self, v: Violation) {
        self.ring_lock.lock();
        unsafe { (*self.ring.get()).push(v) };
        self.ring_lock.unlock();
    }

    pub fn ring_read(&self, cursor: u64) -> Option<(u64, Violation)> {
        self.ring_lock.lock();
        let r = unsafe { (*self.ring.get()).read(cursor) };
        self.ring_lock.unlock();
        r
    }
}

/// Test-and-set lock. EL2 runs with interrupts masked, so it is never held across a sleep.
pub struct SpinLock(AtomicBool);

impl SpinLock {
    pub const fn new() -> Self {
        SpinLock(AtomicBool::new(false))
    }

    pub fn lock(&self) {
        while self.0.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
    }

    pub fn unlock(&self) {
        self.0.store(false, Ordering::Release);
    }
}
