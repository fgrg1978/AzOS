// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Partition table parser (MBR and GPT) and the table the kernel publishes.
//!
//! A capability names one partition: badge `n + 1` is partition `n`, and the
//! holder names sectors relative to it ([`resolve`] adds the start). No
//! capability names the whole medium.
//!
//! The medium is attacker-writable, so every field is checked and a table that
//! is present but wrong publishes nothing: a capability to "partition 1" must
//! not change meaning because a neighbour was malformed.
//!
//! * No `0x55AA`, or LBA 0 is a FAT boot sector (superfloppy) → [`Scheme::None`].
//! * A classic MBR: four entries, status `0x00`/`0x80`, inside the medium,
//!   starting past LBA 0, not overlapping. Any other status byte is boot code.
//!   Extended partitions (`0x05`/`0x0F`/`0x85`) are not walked.
//! * A protective MBR (`0xEE`) → GPT at LBA 1: signature, header size and CRC,
//!   `my_lba == 1`, usable range, entry size 128..=512 and a multiple of 8, at
//!   most [`GPT_MAX_ENTRIES`], entry-array CRC, every used entry inside the
//!   usable range, no overlaps.
//! * More than [`MAX_PARTS`] used entries is refused, not truncated.
//!
//! An MBR type `0x82` or the Linux swap GPT GUID is the swap area.
//! [`claim_swap`] takes the first; afterwards [`partition`] (and so
//! [`contains`] and [`resolve`]) no longer names it, while [`extent`] still
//! does. Its index stays reserved.
//!
//! On GPT the kernel's records live in a partition of type [`GPT_RECORDS_GUID`]
//! (653ED7AA-51CA-43D8-9AF7-54775962C612). [`partition`] never names it;
//! [`extent`] and [`records`] do. Two of them refuse the whole table
//! ([`PartError::TwoRecords`]). Records are written only after [`verify_backup`]
//! matches the backup header and array to the primary; a stale backup still
//! publishes the other partitions.
//!
//! The decoder is `azos_drv_api::partition`; this file adds the published table.

pub use azos_drv_api::partition::*;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// Written once, at boot, before any task holds a disk capability. Atomics,
// no lock; `COUNT` is stored last with `Release`, so a reader that sees `n`
// partitions sees their bounds.

static STARTS: [AtomicU64; MAX_PARTS] = [const { AtomicU64::new(0) }; MAX_PARTS];
static LENS: [AtomicU64; MAX_PARTS] = [const { AtomicU64::new(0) }; MAX_PARTS];
static COUNT: AtomicU32 = AtomicU32::new(0);
/// Index of the swap partition plus one; 0 for none.
static SWAP_AT: AtomicU32 = AtomicU32::new(0);
/// Index of the records partition plus one; 0 for none.
static RECORDS_AT: AtomicU32 = AtomicU32::new(0);
/// Set by [`claim_swap`]: the swap partition is the kernel's.
static SWAP_CLAIMED: AtomicBool = AtomicBool::new(false);
static PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Publish `t`. Only the first call takes effect, so "partition n" cannot
/// change meaning under a holder. Returns whether this call published.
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

/// Take the swap partition for the kernel, as `(start, sectors)`. `None` when
/// there is none or it was taken. Call at boot, before any disk capability:
/// afterwards [`partition`] is `None` for that index.
pub fn claim_swap() -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    let at = SWAP_AT.load(Ordering::Relaxed);
    if at == 0 || at > n || SWAP_CLAIMED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let i = at as usize - 1;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// Partition `index` as `(start, sectors)`. `None` for a claimed swap
/// partition and always for the records partition: this is what capabilities,
/// disk syscalls and the filesystem scan see.
pub fn partition(index: u32) -> Option<(u64, u64)> {
    if SWAP_CLAIMED.load(Ordering::Acquire) && index + 1 == SWAP_AT.load(Ordering::Relaxed) {
        return None;
    }
    if RECORDS_AT.load(Ordering::Acquire).checked_sub(1) == Some(index) {
        return None;
    }
    extent(index)
}

/// The records partition as `(index, start, sectors)`, or `None`. [`partition`]
/// never names it.
pub fn records() -> Option<(u32, u64, u64)> {
    let at = RECORDS_AT.load(Ordering::Acquire);
    let (start, sectors) = extent(at.checked_sub(1)?)?;
    Some((at - 1, start, sectors))
}

/// Partition `index` as `(start, sectors)`, whoever owns it, claimed swap
/// included. Accounting of the medium must not treat that partition as free.
pub fn extent(index: u32) -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    if index >= n {
        return None;
    }
    let i = index as usize;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// How many partitions were published (0 before [`publish`]).
pub fn count() -> u32 {
    COUNT.load(Ordering::Acquire)
}

/// Is `[lba, lba + max(count, 1))` inside partition `index`?
///
/// A zero count is one sector, so a request cannot name a sector outside the
/// partition by asking for nothing. The syscall rejects a zero count itself.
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

/// Absolute LBA of relative sector `rel` of partition `index`, if
/// `[rel, rel + max(count, 1))` lies inside it.
///
/// A partition capability names sectors relative to the partition: the kernel
/// adds the start. `rel` 0 is the first sector. A run reaching `len`, or one
/// whose end overflows, is `None`. A zero count is one sector, as in
/// [`contains`].
pub fn resolve(index: u32, rel: u64, count: u64) -> Option<u64> {
    let (start, len) = partition(index)?;
    let end = rel.checked_add(count.max(1))?;
    if end > len {
        return None;
    }
    // `start + rel` fits: `parse` checked `start + len`, and `rel < end <= len`.
    Some(start + rel)
}

/// Host tests only: forget the published table.
#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    COUNT.store(0, Ordering::Release);
    SWAP_AT.store(0, Ordering::Relaxed);
    RECORDS_AT.store(0, Ordering::Relaxed);
    SWAP_CLAIMED.store(false, Ordering::Release);
    PUBLISHED.store(false, Ordering::Release);
}
