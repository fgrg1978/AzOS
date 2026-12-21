// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Partition badge `n + 1` names relative sectors of partition `n`. Reject invalid or oversized tables whole to keep indices stable.
//! Keep swap and records reserved. A stale backup GPT blocks records writes but leaves ordinary partitions published.

pub use azos_drv_api::partition::*;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// At boot, before issuing disk capabilities, fill bounds with atomics and publish COUNT last with Release.
// Readers acquire COUNT before using the bounds.

static STARTS: [AtomicU64; MAX_PARTS] = [const { AtomicU64::new(0) }; MAX_PARTS];
static LENS: [AtomicU64; MAX_PARTS] = [const { AtomicU64::new(0) }; MAX_PARTS];
static COUNT: AtomicU32 = AtomicU32::new(0);
/// Swap partition index plus one. Zero means none.
static SWAP_AT: AtomicU32 = AtomicU32::new(0);
/// Records partition index plus one. Zero means none.
static RECORDS_AT: AtomicU32 = AtomicU32::new(0);
/// Once claimed at boot, the swap partition is reserved to the kernel.
static SWAP_CLAIMED: AtomicBool = AtomicBool::new(false);
static PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Publish only once so a partition index cannot change meaning under a holder.
pub fn publish(t: &Table) -> bool {
    if PUBLISHED.swap(true, Ordering::AcqRel) {
        return false;
    }
    for (i, p) in t.parts[..t.count].iter().enumerate() {
        STARTS[i].store(p.start, Ordering::Relaxed);
        LENS[i].store(p.sectors, Ordering::Relaxed);
    }
    SWAP_AT.store(t.swap_index().map_or(0, |i| i as u32 + 1), Ordering::Relaxed);
    RECORDS_AT.store(t.records_index().map_or(0, |i| i as u32 + 1), Ordering::Relaxed);
    COUNT.store(t.count as u32, Ordering::Release);
    true
}

/// Claim swap at boot before any disk capability; the claimed index is no longer visible through [`partition`].
pub fn claim_swap() -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    let at = SWAP_AT.load(Ordering::Relaxed);
    if at == 0 || at > n || SWAP_CLAIMED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let i = at as usize - 1;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// Return `(start, sectors)`, excluding claimed swap and records partitions.
pub fn partition(index: u32) -> Option<(u64, u64)> {
    if SWAP_CLAIMED.load(Ordering::Acquire) && index + 1 == SWAP_AT.load(Ordering::Relaxed) {
        return None;
    }
    if RECORDS_AT.load(Ordering::Acquire).checked_sub(1) == Some(index) {
        return None;
    }
    extent(index)
}

/// Return `(index, start, sectors)` or `None`. The regular [`partition`] lookup excludes records.
pub fn records() -> Option<(u32, u64, u64)> {
    let at = RECORDS_AT.load(Ordering::Acquire);
    let (start, sectors) = extent(at.checked_sub(1)?)?;
    Some((at - 1, start, sectors))
}

/// Return `(start, sectors)` even for claimed swap, which accounting must not treat as free.
pub fn extent(index: u32) -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    if index >= n {
        return None;
    }
    let i = index as usize;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// Number of published partitions, with zero before [`publish`].
pub fn count() -> u32 {
    COUNT.load(Ordering::Acquire)
}

/// Check one sector even when count is zero so an empty request cannot name an outside sector.
/// The syscall itself rejects zero-count I/O.
pub fn contains(index: u32, lba: u64, count: u64) -> bool {
    let (start, len) = match partition(index) {
        Some(p) => p,
        None => return false,
    };
    let end = match lba.checked_add(count.max(1)) {
        Some(e) => e,
        None => return false,
    };
    // `start + len` cannot overflow: `parse` checked it before publish.
    lba >= start && end <= start + len
}

/// Return an absolute LBA by adding the partition start to `rel` if [rel, rel + max(count, 1)) fits.
/// Overflow returns `None`.
pub fn resolve(index: u32, rel: u64, count: u64) -> Option<u64> {
    let (start, len) = partition(index)?;
    let end = rel.checked_add(count.max(1))?;
    if end > len {
        return None;
    }
    // `start + rel` fits: `parse` checked `start + len`, and `rel < end <= len`.
    Some(start + rel)
}

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    COUNT.store(0, Ordering::Release);
    SWAP_AT.store(0, Ordering::Relaxed);
    RECORDS_AT.store(0, Ordering::Relaxed);
    SWAP_CLAIMED.store(false, Ordering::Release);
    PUBLISHED.store(false, Ordering::Release);
}
