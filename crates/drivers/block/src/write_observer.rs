// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who is told that the boot medium was written.
//!
//! [`notify`] runs after the device answered a [`blkdev::write`](crate::blkdev::write),
//! so a cache drop cannot refill stale bytes. A writer that bypasses that
//! path calls [`notify`] itself. The observer may take the cache lock, so the
//! cache owner must not call `blkdev::write` while holding it (it uses
//! [`blkdev::write_quiet`](crate::blkdev::write_quiet)). This crate cannot
//! name `azos_fs`, hence the function pointer.
//!
//! [`account`] runs once per write the device completed, under the request
//! layer's hart lock, so the sink may only do atomics. [`before_read`] runs
//! before a read, with no lock held, and may wait on the device.

use core::sync::atomic::{AtomicUsize, Ordering};

/// Write observer as a `fn(u64, u32)` address; 0 = none.
static OBSERVER: AtomicUsize = AtomicUsize::new(0);

/// Install `f` as the observer of every medium write.
pub fn set(f: fn(u64, u32)) {
    OBSERVER.store(f as usize, Ordering::Release);
}

/// Remove the write observer, the read observer, its probe and the ledger sink.
pub fn clear() {
    OBSERVER.store(0, Ordering::Release);
    ACCOUNT.store(0, Ordering::Release);
    READ_OBSERVER.store(0, Ordering::Release);
    DIRTY_PROBE.store(0, Ordering::Release);
}

/// Sectors `[sector, sector + count)` were just written, possibly in part.
/// Call after the device answered: dropping a cache line earlier refills it
/// with the old bytes.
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

/// Read observer as a `fn(u64, u32)` address; 0 = none.
static READ_OBSERVER: AtomicUsize = AtomicUsize::new(0);

/// Dirty probe as a `fn(u64, u32) -> bool` address; 0 = none.
static DIRTY_PROBE: AtomicUsize = AtomicUsize::new(0);

/// Install `f`, called before a medium read that is not the cache owner's,
/// and `held`, which says whether that call would write back. `held` takes
/// the cache's leaf lock only and never waits for the device.
pub fn set_read(f: fn(u64, u32), held: fn(u64, u32) -> bool) {
    READ_OBSERVER.store(f as usize, Ordering::Release);
    DIRTY_PROBE.store(held as usize, Ordering::Release);
}

/// Would [`before_read`] of `[sector, sector + count)` wait for the device?
/// `false` with no observer. A caller that must not wait asks first.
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

/// Sectors `[sector, sector + count)` are about to be read by someone other
/// than the cache owner. Call before the read, with no lock held: the
/// observer may wait on the device.
#[inline]
pub fn before_read(sector: u64, count: u32) {
    let f = READ_OBSERVER.load(Ordering::Acquire);
    if f != 0 {
        // SAFETY: the only non-zero value stored is a `fn(u64, u32)` from `set_read`.
        let f: fn(u64, u32) = unsafe { core::mem::transmute::<usize, fn(u64, u32)>(f) };
        f(sector, count);
    }
}

/// Write-ledger sink as a `fn(u32, u64)` address; 0 = none.
static ACCOUNT: AtomicUsize = AtomicUsize::new(0);

/// Install `f` as the sink of [`account`]: `f(owner, bytes)`. It runs under
/// a request-layer spinlock, so it takes no lock and never waits.
pub fn set_account(f: fn(u32, u64)) {
    ACCOUNT.store(f as usize, Ordering::Release);
}

/// `bytes` of a completed write for Domain `owner` (`OWNER_KERNEL` for the
/// kernel). Once per success: a failed write may have landed in part, and a
/// flush or discard is not a write.
#[inline]
pub fn account(owner: u32, bytes: u64) {
    let f = ACCOUNT.load(Ordering::Acquire);
    if f != 0 {
        // SAFETY: the only non-zero value stored is a `fn(u32, u64)` from `set_account`.
        let f: fn(u32, u64) = unsafe { core::mem::transmute::<usize, fn(u32, u64)>(f) };
        f(owner, bytes);
    }
}
