// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Partition table parser (MBR and GPT) and the table the kernel publishes
//! from it.
//!
//! A capability names ONE partition: the `block` endpoint's badge `n + 1` is
//! partition `n` of the table parsed here at boot, and its holder names
//! sectors relative to that partition ([`resolve`] adds the start); the block
//! entry refuses, and records, any run past its end. No capability names the
//! whole medium.
//!
//! # What is parsed, and what is refused
//!
//! The medium is attacker-writable (a removable SD card), so every field
//! is checked before it is used, all arithmetic is checked, and a table that
//! is present but wrong publishes NOTHING rather than the parts that looked
//! right: a capability to "partition 1" must not change meaning because a
//! neighbour was malformed.
//!
//! * No `0x55AA` at LBA 0, or LBA 0 is a FAT boot sector (the "superfloppy"
//!   layout `mkfs.fat` writes on a bare device, which is what every QEMU
//!   image in the tree is) → [`Scheme::None`], zero partitions.
//! * A classic MBR: four entries, status `0x00`/`0x80`, non-empty entries
//!   inside the medium, starting past LBA 0, not overlapping. A status byte
//!   outside those two means the sector is boot code, not a table →
//!   [`Scheme::None`]. Extended partitions (`0x05`/`0x0F`/`0x85`) are kept as
//!   the container they are and not walked.
//! * A protective MBR (`0xEE`) → GPT at LBA 1: signature, header size, header
//!   CRC32, `my_lba == 1`, usable range inside the medium, entry size 128..=
//!   512 and a multiple of 8, at most [`GPT_MAX_ENTRIES`] entries, entry
//!   array CRC32, every used entry inside the usable range, no overlaps.
//! * More than [`MAX_PARTS`] used entries → refused, not truncated.
//!
//! # The swap partition
//!
//! An MBR entry of type `0x82` or a GPT entry of the Linux swap type GUID is
//! the swap area (Kconfig `MM_SWAP_BACKEND`); a GPT entry carries it as
//! `mbr_type == 0x82` too, so one test names both ([`Partition::is_swap`]).
//! The kernel [`claim_swap`]s the first one at boot, and from then on the
//! partition is the kernel's: [`partition`] (and so [`contains`], [`resolve`],
//! the capability minter and the filesystem scan) no longer names it, while
//! [`extent`] still does, for the accounting of what lies where on the medium.
//! Its index stays reserved, so the other partitions keep their numbers.
//!
//! # The AzOS records partition
//!
//! On a GPT medium the kernel's own records (the companion-link key, the entropy
//! seed, the device record, the topology counter floor: `kernel/src/
//! reserved_tail.rs`) live in a small partition of type
//! [`GPT_RECORDS_GUID`], 653ED7AA-51CA-43D8-9AF7-54775962C612 (generated once,
//! at random, for AzOS; `tools/image/azos_records.py` carries the same bytes). A
//! GPT laid out to its end keeps its backup table where an MBR medium keeps
//! the reserved tail, so the tail cannot be used there (audit K2-M1). The
//! partition is the kernel's from the moment the table is published:
//! [`partition`] never names it, so no capability is minted for it and no
//! filesystem scan mounts it; [`extent`] and [`records`] still do. A table
//! naming two of them is refused whole ([`PartError::TwoRecords`]): which one
//! holds the key must not depend on entry order.
//!
//! The records are written only after [`verify_backup`] finds the backup
//! header and array equal to the primary ones. That check is the records'
//! alone: a GPT whose backup is stale (a resized disk) still publishes its
//! partitions, as before.
//!
//! The decoder is `azos_drv_api::partition`, which a volume reads its own
//! medium with; this file adds the published table. It names only `core` and
//! that crate, so the host test crates pull it with `#[path]`.

pub use azos_drv_api::partition::*;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// ── The published table ──────────────────────────────────────────────────────
//
// Written once, at boot, before any task can hold a disk capability; read by
// the capability minter (`crates/core/ipc/src/disk_cap.rs`) and by the disk
// syscalls' range check. Atomics rather than a lock so this file stays
// dependency-free; the count is stored last with `Release`, so a reader that
// sees `n` partitions sees their bounds.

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

/// Publish `t`. Only the first call takes effect: a capability minted for
/// "partition n" must not change meaning under its holder. Returns whether
/// this call published.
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

/// Take the swap partition for the kernel, as `(start, sectors)`: `None` when
/// the table has none, or it was taken already. Call it at boot, before any
/// task can hold a disk capability; afterwards [`partition`] answers `None`
/// for its index, so no capability can be minted for it and no disk syscall
/// reaches it.
pub fn claim_swap() -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    let at = SWAP_AT.load(Ordering::Relaxed);
    if at == 0 || at > n || SWAP_CLAIMED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let i = at as usize - 1;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// Partition `index` of the published table, as `(start, sectors)`. `None`
/// for the swap partition once the kernel has claimed it, and always for the
/// records partition: this is the view of everything that hands the medium
/// to someone (capabilities, the disk syscalls, the filesystem scan).
pub fn partition(index: u32) -> Option<(u64, u64)> {
    if SWAP_CLAIMED.load(Ordering::Acquire) && index + 1 == SWAP_AT.load(Ordering::Relaxed) {
        return None;
    }
    if RECORDS_AT.load(Ordering::Acquire).checked_sub(1) == Some(index) {
        return None;
    }
    extent(index)
}

/// The published records partition, as `(index, start, sectors)`; `None`
/// when the table has none (or is not published yet). Its contents are the
/// kernel's alone: [`partition`] never names it.
pub fn records() -> Option<(u32, u64, u64)> {
    let at = RECORDS_AT.load(Ordering::Acquire);
    let (start, sectors) = extent(at.checked_sub(1)?)?;
    Some((at - 1, start, sectors))
}

/// Partition `index` as `(start, sectors)` *whoever owns it*, the claimed swap
/// partition included. For the kernel's own accounting of what lies where on
/// the medium (the reserved tail past the last partition), which must not
/// treat the swap partition as free space.
pub fn extent(index: u32) -> Option<(u64, u64)> {
    let n = COUNT.load(Ordering::Acquire);
    if index >= n {
        return None;
    }
    let i = index as usize;
    Some((STARTS[i].load(Ordering::Relaxed), LENS[i].load(Ordering::Relaxed)))
}

/// How many partitions were published (0 before `publish`).
pub fn count() -> u32 {
    COUNT.load(Ordering::Acquire)
}

/// Is `[lba, lba + max(count, 1))` inside partition `index`?
///
/// A zero count is treated as one sector, so a request cannot name a sector
/// outside the partition just because it asked for nothing there; the
/// syscall rejects the zero count on its own afterwards.
pub fn contains(index: u32, lba: u64, count: u64) -> bool {
    let (start, len) = match partition(index) {
        Some(p) => p,
        None => return false,
    };
    let end = match lba.checked_add(count.max(1)) {
        Some(e) => e,
        None => return false,
    };
    // `start + len` cannot overflow: `parse` checked it before publishing.
    lba >= start && end <= start + len
}

/// The absolute LBA of sector `rel` of partition `index`, if the run
/// `[rel, rel + max(count, 1))` lies inside that partition.
///
/// **A partition capability names sectors RELATIVE to its partition** (owner
/// decision, round 23): the kernel adds the start, so a holder cannot even
/// spell an LBA outside it. `rel` 0 is the partition's first sector and
/// `len - 1` its last; a run reaching `len` or past it, or one whose end
/// overflows, is `None`. A zero count is treated as one sector, as in
/// [`contains`].
pub fn resolve(index: u32, rel: u64, count: u64) -> Option<u64> {
    let (start, len) = partition(index)?;
    let end = rel.checked_add(count.max(1))?;
    if end > len {
        return None;
    }
    // `start + len` fits (checked by `parse`), and `rel < end <= len`.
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
