// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Notify after completion so invalidated cache lines cannot refill stale bytes. Bypass writers must notify explicitly.
//! The observer may take the cache lock, so a cache owner holding it must use `blkdev::write_quiet`.

use core::sync::atomic::{AtomicUsize, Ordering};

/// Write observer stored as a `fn(u64, u32)` address. Zero means none.
static OBSERVER: AtomicUsize = AtomicUsize::new(0);

pub fn set(f: fn(u64, u32)) {
    OBSERVER.store(f as usize, Ordering::Release);
}

pub fn clear() {
    OBSERVER.store(0, Ordering::Release);
    ACCOUNT.store(0, Ordering::Release);
    READ_OBSERVER.store(0, Ordering::Release);
    DIRTY_PROBE.store(0, Ordering::Release);
}

/// Notify after the device answers, including partial writes, to prevent stale cache refills.
#[inline]
pub fn notify(sector: u64, count: u32) {
    let f = OBSERVER.load(Ordering::Acquire);
    if f != 0 {
        // SAFETY: the only non-zero value stored is a `fn(u64, u32)` from `set`.
        // The cast round-trips; fn pointers are never null.
        let f: fn(u64, u32) = unsafe { core::mem::transmute::<usize, fn(u64, u32)>(f) };
        f(sector, count);
    }
}

/// Read observer stored as a `fn(u64, u32)` address. Zero means none.
static READ_OBSERVER: AtomicUsize = AtomicUsize::new(0);

/// Dirty probe stored as a `fn(u64, u32) -> bool` address. Zero means none.
static DIRTY_PROBE: AtomicUsize = AtomicUsize::new(0);

/// The read observer runs before non-owner reads. The dirty probe says whether it would write back.
/// The probe may take only the cache leaf lock and may never wait on the device.
pub fn set_read(f: fn(u64, u32), held: fn(u64, u32) -> bool) {
    READ_OBSERVER.store(f as usize, Ordering::Release);
    DIRTY_PROBE.store(held as usize, Ordering::Release);
}

/// Call this first if the caller cannot wait for the device.
/// Returns false when no read observer is installed.
#[inline]
pub fn read_would_wait(sector: u64, count: u32) -> bool {
    let f = DIRTY_PROBE.load(Ordering::Acquire);
    if f == 0 {
        return false;
    }
    // SAFETY: the only non-zero value stored is a `fn(u64, u32) -> bool` from `set_read`.
    let f: fn(u64, u32) -> bool = unsafe { core::mem::transmute::<usize, fn(u64, u32) -> bool>(f) };
    f(sector, count)
}

/// Call before a non-owner read with no lock held; the observer may wait on the device.
#[inline]
pub fn before_read(sector: u64, count: u32) {
    let f = READ_OBSERVER.load(Ordering::Acquire);
    if f != 0 {
        // SAFETY: the only non-zero value stored is a `fn(u64, u32)` from `set_read`.
        let f: fn(u64, u32) = unsafe { core::mem::transmute::<usize, fn(u64, u32)>(f) };
        f(sector, count);
    }
}

/// Write ledger sink stored as a `fn(u32, u64)` address. Zero means none.
static ACCOUNT: AtomicUsize = AtomicUsize::new(0);

/// The request-layer hart lock is held when calling `f(owner, bytes)`, so the sink may only use atomics.
pub fn set_account(f: fn(u32, u64)) {
    ACCOUNT.store(f as usize, Ordering::Release);
}

/// Account `bytes` once per successful write for Domain `owner` (`OWNER_KERNEL` for the kernel).
/// Failed writes may be partial; flush and discard are not writes.
#[inline]
pub fn account(owner: u32, bytes: u64) {
    let f = ACCOUNT.load(Ordering::Acquire);
    if f != 0 {
        // SAFETY: the only non-zero value stored is a `fn(u32, u64)` from `set_account`.
        let f: fn(u32, u64) = unsafe { core::mem::transmute::<usize, fn(u32, u64)>(f) };
        f(owner, bytes);
    }
}
