// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot disk's table. An index is the kernel's own: [`crate::registry`] names a partition to everybody else. Reject invalid or oversized tables whole to keep indices stable.
//! Keep records reserved. A stale backup GPT blocks records writes but leaves ordinary partitions published.

pub use azos_drv_api::partition::*;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// At boot, before issuing disk capabilities, fill bounds with atomics and publish COUNT last with Release.
// Readers acquire COUNT before using the bounds.

static STARTS: [AtomicU64; MAX_PARTS] = [const { AtomicU64::new(0) }; MAX_PARTS];
static LENS: [AtomicU64; MAX_PARTS] = [const { AtomicU64::new(0) }; MAX_PARTS];
/// Each partition's GUID as two words. Zero for an MBR entry.
static GUIDS: [[AtomicU64; 2]; MAX_PARTS] = [const { [const { AtomicU64::new(0) }; 2] }; MAX_PARTS];
static COUNT: AtomicU32 = AtomicU32::new(0);
/// Records partition index plus one. Zero means none.
static RECORDS_AT: AtomicU32 = AtomicU32::new(0);
static PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Publish only once so a partition index cannot change meaning under a holder.
pub fn publish(t: &Table) -> bool {
    if PUBLISHED.swap(true, Ordering::AcqRel) {
        return false;
    }
    for (i, p) in t.parts[..t.count].iter().enumerate() {
        STARTS[i].store(p.start, Ordering::Relaxed);
        LENS[i].store(p.sectors, Ordering::Relaxed);
        let g = u128::from_le_bytes(t.guids[i]);
        GUIDS[i][0].store(g as u64, Ordering::Relaxed);
        GUIDS[i][1].store((g >> 64) as u64, Ordering::Relaxed);
    }
    RECORDS_AT.store(t.records_index().map_or(0, |i| i as u32 + 1), Ordering::Relaxed);
    COUNT.store(t.count as u32, Ordering::Release);
    true
}

/// Return `(start, sectors)`, excluding the records partition.
pub fn partition(index: u32) -> Option<(u64, u64)> {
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

/// Return `(start, sectors)` even for records, which accounting must not treat as free.
pub fn extent(index: u32) -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    if index >= n {
        return None;
    }
    let i = index as usize;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// GUID of partition `index`. `None` for an MBR entry.
pub fn guid(index: u32) -> Option<Guid> {
    extent(index)?;
    let [lo, hi] = &GUIDS[index as usize];
    let g = (hi.load(Ordering::Relaxed) as u128) << 64 | lo.load(Ordering::Relaxed) as u128;
    (g != 0).then(|| g.to_le_bytes())
}

/// The one published partition with this GUID.
pub fn find(want: &Guid) -> Option<u32> {
    let mut at = (0..count()).filter(|&i| guid(i).as_ref() == Some(want));
    at.next().filter(|_| at.next().is_none())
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
    RECORDS_AT.store(0, Ordering::Relaxed);
    PUBLISHED.store(false, Ordering::Release);
}
