// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Notify after completion so invalidated cache lines cannot refill stale bytes. Bypass writers must notify explicitly.
//! The observer may take the cache lock, so a cache owner holding it must use `blkdev::write_quiet`.

use azos_common::hook::AtomicFn;

static OBSERVER: AtomicFn<fn(u64, u32)> = AtomicFn::new();

pub fn set(f: fn(u64, u32)) {
    OBSERVER.set(Some(f));
}

pub fn clear() {
    OBSERVER.set(None);
    ACCOUNT.set(None);
    READ_OBSERVER.set(None);
    DIRTY_PROBE.set(None);
}

/// Notify after the device answers, including partial writes, to prevent stale cache refills.
#[inline]
pub fn notify(sector: u64, count: u32) {
    if let Some(f) = OBSERVER.get() {
        f(sector, count);
    }
}

static READ_OBSERVER: AtomicFn<fn(u64, u32)> = AtomicFn::new();

static DIRTY_PROBE: AtomicFn<fn(u64, u32) -> bool> = AtomicFn::new();

/// The read observer runs before non-owner reads. The dirty probe says whether it would write back.
/// The probe may take only the cache leaf lock and may never wait on the device.
pub fn set_read(f: fn(u64, u32), held: fn(u64, u32) -> bool) {
    READ_OBSERVER.set(Some(f));
    DIRTY_PROBE.set(Some(held));
}

/// Call this first if the caller cannot wait for the device.
/// Returns false when no read observer is installed.
#[inline]
pub fn read_would_wait(sector: u64, count: u32) -> bool {
    DIRTY_PROBE.get().is_some_and(|f| f(sector, count))
}

/// Call before a non-owner read with no lock held; the observer may wait on the device.
#[inline]
pub fn before_read(sector: u64, count: u32) {
    if let Some(f) = READ_OBSERVER.get() {
        f(sector, count);
    }
}

/// The write ledger's sink.
static ACCOUNT: AtomicFn<fn(u32, u64)> = AtomicFn::new();

/// The request-layer hart lock is held when calling `f(owner, bytes)`, so the sink may only use atomics.
pub fn set_account(f: fn(u32, u64)) {
    ACCOUNT.set(Some(f));
}

/// Account `bytes` once per successful write for Domain `owner` (`OWNER_KERNEL` for the kernel).
/// Failed writes may be partial; flush and discard are not writes.
#[inline]
pub fn account(owner: u32, bytes: u64) {
    if let Some(f) = ACCOUNT.get() {
        f(owner, bytes);
    }
}
