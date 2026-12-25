// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

pub mod caller_mem;
pub mod cell;
pub mod crc32c;
pub mod devgen;
pub mod envelope;
pub mod error;
pub mod hook;
pub mod order;
pub mod panic_policy;
pub mod path;
pub mod slot_ref;
pub mod window;
// 64-bit atomics only. AzOS-micro (riscv32imac) has neither the counters nor the parked-CPU mask.
#[cfg(target_has_atomic = "64")]
pub mod wcet;
pub mod zeroed;

#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, Ordering};

/// Set before actuators are made safe. Motor and watchdog paths then refuse a hart that did not panic.
static PANICKED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn set_panicked() {
    PANICKED.store(true, Ordering::SeqCst);
}

#[inline]
pub fn is_panicked() -> bool {
    PANICKED.load(Ordering::Relaxed)
}

/// One bit per CPU id below 64. The panicking CPU waits for the others (Kconfig `PANIC_QUIESCE`) before it prints.
#[cfg(target_has_atomic = "64")]
static PARKED: AtomicU64 = AtomicU64::new(0);

#[inline]
#[cfg(target_has_atomic = "64")]
pub fn note_parked(cpu: usize) {
    if cpu < 64 {
        PARKED.fetch_or(1 << cpu, Ordering::AcqRel);
    }
}

#[inline]
#[cfg(target_has_atomic = "64")]
pub fn parked_mask() -> u64 {
    PARKED.load(Ordering::Acquire)
}
