// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use core::sync::atomic::{AtomicU32, Ordering};

pub static YIELD_WHILE_ATOMIC: AtomicU32 = AtomicU32::new(0);
/// Non-zero means something tried to sleep inside a spinlock.
pub static BLOCK_WHILE_ATOMIC: AtomicU32 = AtomicU32::new(0);
pub static EXIT_WHILE_ATOMIC: AtomicU32 = AtomicU32::new(0);
/// Must stay zero. A switch at depth != 0 means a gate above was skipped.
pub static SWITCH_WHILE_ATOMIC: AtomicU32 = AtomicU32::new(0);

pub static LAST_BLOCK_OFFENDER: AtomicU32 = AtomicU32::new(0);

/// Past this, the counter still rises and the console line stops, so a stuck hart cannot flood the UART.
pub const BLOCK_LOG_BUDGET: u32 = 8;

/// Saturating: a wrap back to zero would look like a clean board.
#[inline]
pub(crate) fn bump(c: &AtomicU32) {
    let _ = c.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_add(1))
    });
}

#[inline]
pub(crate) fn record_block_offender(tid: u32, depth: u32, reason_tag: u8) {
    let packed = (tid & 0xFFFF)
        | ((depth.min(0xFF)) << 16)
        | ((reason_tag as u32) << 24);
    LAST_BLOCK_OFFENDER.store(packed, Ordering::Relaxed);
}

pub fn read() -> (u32, u32, u32, u32, u32, u32, u32) {
    (
        azos_sync::preempt::deferred(),
        azos_sync::preempt::fired(),
        YIELD_WHILE_ATOMIC.load(Ordering::Relaxed),
        BLOCK_WHILE_ATOMIC.load(Ordering::Relaxed),
        EXIT_WHILE_ATOMIC.load(Ordering::Relaxed),
        SWITCH_WHILE_ATOMIC.load(Ordering::Relaxed),
        LAST_BLOCK_OFFENDER.load(Ordering::Relaxed),
    )
}
