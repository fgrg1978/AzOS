// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

pub mod crc32c;
pub mod devgen;
pub mod envelope;
pub mod error;
pub mod hook;
pub mod panic_policy;
pub mod path;
pub mod slot_ref;
// Cycle counters and the parked-CPU mask are 64-bit atomics, so they exist
// only where the target has them. AzOS-micro (riscv32imac, one hart, no panic
// quiesce, no WCET table) has neither.
#[cfg(target_has_atomic = "64")]
pub mod wcet;

#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, Ordering};

/// The panic handler sets this before it puts the actuators in a safe state.
/// `motor_set`, `esc_set_throttle`, and the timer ISR then refuse to kick the
/// watchdog or command the motors on a hart that did not panic.
static PANICKED: AtomicBool = AtomicBool::new(false);

/// Latch the panic flag. A later call leaves it set.
#[inline]
pub fn set_panicked() {
    PANICKED.store(true, Ordering::SeqCst);
}

/// Whether any hart has entered the panic handler.
#[inline]
pub fn is_panicked() -> bool {
    PANICKED.load(Ordering::Relaxed)
}

/// One bit per CPU id (`Cpu::hart_id`). Ids from 64 up are not tracked. The
/// CPU sets its own bit in `azos_actuation::watchdog::halt_if_panicked`, from
/// its timer tick or the panic handler's stop IPI. The panicking CPU waits
/// until every other online CPU has a bit here before it prints (Kconfig
/// `PANIC_QUIESCE`). A CPU whose tick and a pending IPI both park it still
/// sets a single bit.
#[cfg(target_has_atomic = "64")]
static PARKED: AtomicU64 = AtomicU64::new(0);

/// This CPU is halting because the kernel panicked.
#[inline]
#[cfg(target_has_atomic = "64")]
pub fn note_parked(cpu: usize) {
    if cpu < 64 {
        PARKED.fetch_or(1 << cpu, Ordering::AcqRel);
    }
}

/// Bits set by [`note_parked`], one per CPU id.
#[inline]
#[cfg(target_has_atomic = "64")]
pub fn parked_mask() -> u64 {
    PARKED.load(Ordering::Acquire)
}
