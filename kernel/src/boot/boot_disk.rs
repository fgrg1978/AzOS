// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot disk as the FAT32 volume `/fat` reads and writes it: the block
//! layer (`azos_drv_block::blkdev`) and the partition table it published,
//! handed to the filesystem, which names only the class crate.

use azos_drv_api::block::{DiscardError, FlushError};
use azos_drv_block::{blkdev, partition};
use azos_fs::fat32::VolDev;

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
    fn write_run(&self, sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), ()> {
        blkdev::write_run(sector, count, buf, preflush, fua)
    }
    #[inline]
    fn flush(&self) -> Result<(), FlushError> { blkdev::flush() }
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
}

static BOOT_DISK: &dyn VolDev = &BootDisk;

/// `/fat`'s device from now on: first thing at boot, before any path can
/// reach the volume (the block layer answers "no disk" until it binds one).
pub(crate) fn install_boot_disk() {
    azos_fs::fat32::install_boot_disk(&BOOT_DISK);
}
