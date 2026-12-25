// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot disk for `/fat`. The filesystem names only the class crate, so this hands it the block layer and the partition table.

use azos_drv_api::block::{BlockError, DiscardError, FlushError};
use azos_drv_block::{blkdev, boot_part, partition};
use azos_fs::fat32::{Place, VolDev};

struct BootDisk;

impl VolDev for BootDisk {
    #[inline]
    fn capacity_sectors(&self) -> u64 { blkdev::capacity_sectors() }
    #[inline]
    fn read_quiet(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        blkdev::read_quiet(sector, count, buf)
    }
    #[inline]
    fn write_quiet(&self, sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
        blkdev::write_quiet(sector, count, buf)
    }
    #[inline]
    fn write_run(&self, sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), BlockError> {
        // The filesystem writes a run that ended `Io` again, sector by sector: a sector the medium refuses is one of those.
        blkdev::write_run(sector, count, buf, preflush, fua).map_err(|e| match e {
            BlockError::Medium | BlockError::DataCheck | BlockError::Timeout => BlockError::Io,
            e => e,
        })
    }
    #[inline]
    fn flush(&self) -> Result<(), FlushError> { blkdev::flush() }
    #[inline]
    fn refused(&self) -> bool { blkdev::rt_io_check(blkdev::RT_OP_FLUSH, 0).is_err() }
    #[inline]
    fn fua_commit(&self) -> bool { blkdev::fua_commit() }
    #[inline]
    fn discard_supported(&self) -> bool { blkdev::DISCARD }
    #[inline]
    fn discard(&self, runs: &[(u64, u32)]) -> Result<(), DiscardError> {
        blkdev::discard(runs)
    }
    fn set_write_observer(&self, f: fn(u64, u32)) { blkdev::set_write_observer(f) }
    fn set_read_observer(&self, f: fn(u64, u32), held: fn(u64, u32) -> bool) { blkdev::set_read_observer(f, held) }
    fn partition_count(&self) -> u32 { partition::count() }
    fn partition(&self, index: u32) -> Option<(u64, u64)> { partition::partition(index) }
    /// The partition the loader booted from, when it named one.
    fn place(&self) -> Place {
        match boot_part::expected() {
            None => Place::Search,
            Some(b) => partition::find(&b.partition).map_or(Place::Absent, Place::Only),
        }
    }
}

static BOOT_DISK: &dyn VolDev = &BootDisk;

/// Install `/fat`'s device before any path can reach the volume. The block layer answers "no disk" until one binds.
pub(crate) fn install_boot_disk() {
    azos_fs::fat32::install_boot_disk(&BOOT_DISK);
}
