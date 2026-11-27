// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use core::sync::atomic::{AtomicU32, Ordering};

/// A zero `SWITCHED` is ambiguous unless `CALLS` shows the function ran.
pub static CALLS: AtomicU32 = AtomicU32::new(0);
pub static SWITCHED: AtomicU32 = AtomicU32::new(0);
pub static BLOCK_SKIPPED: AtomicU32 = AtomicU32::new(0);
pub static BLOCK_SLEPT: AtomicU32 = AtomicU32::new(0);

pub static QUEUE_EMPTY_BLOCKED: AtomicU32 = AtomicU32::new(0);
pub static SELF_PICK_BLOCKED: AtomicU32 = AtomicU32::new(0);
/// Still `Running`: the empty-queue and self-pick cases are benign here.
pub static QUEUE_EMPTY_OK: AtomicU32 = AtomicU32::new(0);
pub static SELF_PICK_OK: AtomicU32 = AtomicU32::new(0);

/// Canary: missing `ipc-census` would make `read()` return a convincing row of zeros.
pub static CANARY: u32 = 0xC0FFEE;

pub fn call_split() -> (u32, u32) {
    (CALLS.load(Ordering::Relaxed), SWITCHED.load(Ordering::Relaxed))
}

pub fn block_split() -> (u32, u32) {
    (BLOCK_SKIPPED.load(Ordering::Relaxed), BLOCK_SLEPT.load(Ordering::Relaxed))
}

pub fn read() -> (u32, u32, u32, u32) {
    (QUEUE_EMPTY_BLOCKED.load(Ordering::Relaxed),
     SELF_PICK_BLOCKED.load(Ordering::Relaxed),
     QUEUE_EMPTY_OK.load(Ordering::Relaxed),
     SELF_PICK_OK.load(Ordering::Relaxed))
}

#[inline(always)]
pub fn bump(c: &AtomicU32) { c.fetch_add(1, Ordering::Relaxed); }
