// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The removable volume (Kconfig `USB_STORAGE_VOLUME`): the FAT32 filesystem
//! of a USB stick, mounted as a second volume beside `/fat`, never in its
//! place.
//!
//! # One driver, two volumes
//!
//! The stick is a second [`fat32::Vol`] ([`USB`]), run by the same FAT32
//! code as `/fat` ([`fat32::BOOT`]): every function of `fat32.rs` takes the
//! volume it works on, and the volume holds the state (its lock, its sector
//! cache, its open files, its journal) and its device. What differs is the
//! device and the knobs:
//!
//! - the device: the [`Disk`] the kernel attaches (the stick's request queue),
//!   and the stick's own partition table ([`azos_drv_api::partition::parse`]
//!   at attach; the boot disk's published table is not the stick's);
//! - write-through (no `FS_WRITEBACK`): a stick is pulled out without asking,
//!   and a write that returned is then on it, not in a cache waiting for the
//!   `fs-wb` task (which serves `/fat` alone, so this volume hands out no flush
//!   tickets either: an `fsync` syncs inline);
//! - a sector cache of its own size, Kconfig `USB_VOLUME_CACHE_KB` (the
//!   same cache code as the boot disk's `FS_BLOCK_CACHE_KB` one);
//! - no discard and no native FUA (the class driver has neither);
//! - its own identity ([`crate::vfs::FS_TYPE_FAT32_REMOVABLE`],
//!   [`crate::vfs::STAMP_FS_FAT32_REMOVABLE`]): the page cache, the write-back
//!   failure bit and the spawn cache never take one volume's file for the
//!   other's.
//!
//! # Life of a stick
//!
//! [`mount`] when the disk becomes ready (the kernel's `usb` glue, from a
//! task of its own: the stick's I/O is served by the `usb` task, which must
//! not wait for it). [`unplugged`] when it goes: from then on every device
//! call fails at once, the mount is retired (`vfs_unmount`: the path names
//! nothing, open descriptors on it fail their reads and writes) and the volume
//! state is reset for the next stick; a command the disk held when it left
//! already failed in the class driver. [`eject`] is the orderly way out (the
//! power-off): the page cache and the volume written back, the volume marked
//! clean, the stick's cache flushed (SYNCHRONIZE CACHE), then the same
//! retirement.
//!
//! # Authority
//!
//! None here. Ring 3 reaches the mount the way it reaches `/fat`: beneath a
//! `Cap<Dir>` tree the topology grants on the mount's path, read through the
//! root tree, written only through a write tree on the mount.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use azos_drv_api::block::FlushError;
use azos_drv_api::partition::{self as table, PartError, Table};
use azos_sync::SpinLock;

use crate::fat32::{self, VolDev};

/// A USB disk as this volume reads and writes it: 512-byte sectors.
pub trait Disk: Sync {
    /// The medium's size in sectors (0 while there is no medium).
    fn sectors(&self) -> u64;
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()>;
    /// `preflush`: every write that completed before this one is durable
    /// before it starts.
    fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()>;
    /// Every completed write durable (SYNCHRONIZE CACHE).
    fn flush(&self) -> Result<(), FlushError>;
}

/// The disk the volume is on: set by [`mount`], kept (it is the kernel's,
/// `'static`) until the next one. [`GONE`] says whether it may be used.
static DISK: SpinLock<Option<&'static dyn Disk>> = SpinLock::new(None);
/// The disk was unplugged: every device call fails without reaching it.
static GONE: AtomicBool = AtomicBool::new(true);
/// The stick's partition table, as [`mount`] read it.
static TABLE: SpinLock<Option<Table>> = SpinLock::new(None);
/// Where the volume is mounted, while [`STATE`] is [`MOUNTED`].
static AT: SpinLock<Option<MountPath>> = SpinLock::new(None);
/// Who has the volume: [`mount`] and [`retire`] each claim it for the whole
/// of their I/O (no lock is held across a device wait).
static STATE: AtomicU8 = AtomicU8::new(IDLE);
const IDLE: u8 = 0;
const MOUNTING: u8 = 1;
const MOUNTED: u8 = 2;
const RETIRING: u8 = 3;

#[derive(Clone, Copy)]
struct MountPath {
    bytes: [u8; 64],
    len: usize,
}

impl MountPath {
    fn of(at: &[u8]) -> Option<MountPath> {
        let mut bytes = [0u8; 64];
        bytes.get_mut(..at.len())?.copy_from_slice(at);
        Some(MountPath { bytes, len: at.len() })
    }
    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The disk, unless it is gone.
fn disk() -> Option<&'static dyn Disk> {
    if GONE.load(Ordering::Acquire) {
        return None;
    }
    *DISK.lock()
}

/// The stick, as the FAT32 code reads and writes it.
struct UsbDev;

impl VolDev for UsbDev {
    fn capacity_sectors(&self) -> u64 {
        disk().map_or(0, |d| d.sectors())
    }
    fn read_quiet(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        disk().ok_or(())?.read(sector, count, buf)
    }
    fn write_quiet(&self, sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
        disk().ok_or(())?.write(sector, count, buf, false)
    }
    /// No native FUA ([`VolDev::fua_commit`] is false), so `fua` is never asked.
    fn write_run(&self, sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), ()> {
        if fua {
            return Err(());
        }
        disk().ok_or(())?.write(sector, count, buf, preflush)
    }
    fn flush(&self) -> Result<(), FlushError> {
        disk().ok_or(FlushError::Io)?.flush()
    }
    fn fua_commit(&self) -> bool {
        false
    }
    fn discard_supported(&self) -> bool {
        false
    }
    fn discard(&self, _runs: &[(u64, u32)]) -> Result<(), fat32::DiscardError> {
        Err(fat32::DiscardError::Unsupported)
    }
    /// Nobody else reads or writes the stick behind the volume's back: there
    /// is nothing to observe.
    fn set_write_observer(&self, _f: fn(u64, u32)) {}
    fn set_read_observer(&self, _f: fn(u64, u32), _held: fn(u64, u32) -> bool) {}
    fn partition_count(&self) -> u32 {
        TABLE.lock().map_or(0, |t| t.count as u32)
    }
    fn partition(&self, index: u32) -> Option<(u64, u64)> {
        TABLE.lock().and_then(|t| t.get(index as usize)).map(|p| (p.start, p.sectors))
    }
}

static USB_DEV: &dyn VolDev = &UsbDev;

/// The stick's volume: the FAT32 code over [`UsbDev`].
pub static USB: fat32::Vol = fat32::Vol::new(
    &USB_DEV,
    fat32::Knobs {
        writeback: false,
        ticketed: false,
        fs_type: crate::vfs::FS_TYPE_FAT32_REMOVABLE,
        stamp: crate::vfs::STAMP_FS_FAT32_REMOVABLE,
    },
    &USB_FS,
    fat32::VolCache::Removable(&USB_CACHE),
);
/// [`USB`] as a VFS backend.
pub static USB_FS: fat32::Fat32Fs = fat32::Fat32Fs::of(&USB);
/// [`USB`]'s sector cache, Kconfig `USB_VOLUME_CACHE_KB`. All-zero until the
/// first mount configures it.
static USB_CACHE: SpinLock<fat32::RemovableCache> = SpinLock::new(fat32::RemovableCache::unconfigured());

/// Why [`mount`] did not mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A volume is mounted already.
    Busy,
    /// The mount path does not fit.
    Path,
    /// The partition table is present but refused.
    Table(PartError),
    /// No partition and no bare medium holds a FAT32 volume.
    NoFat32,
    /// The VFS refused the mount point.
    Vfs,
}

/// What was mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mounted {
    /// The volume's first sector on the stick (0: a bare medium).
    pub base: u64,
    /// Partitions the table holds.
    pub partitions: u32,
}

/// Mount the FAT32 volume of `disk` at `at`: the first partition of its table
/// that holds one, else the bare medium.
/// A stick unplugged while it was being mounted is retired by the mount
/// itself, once mounted ([`unplugged`] found nothing to retire yet): the
/// answer is then the one the I/O gave, or [`Why::NoFat32`].
pub fn mount(disk: &'static dyn Disk, at: &[u8]) -> Result<Mounted, Why> {
    let path = MountPath::of(at).ok_or(Why::Path)?;
    if STATE.compare_exchange(IDLE, MOUNTING, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return Err(Why::Busy);
    }
    *DISK.lock() = Some(disk);
    GONE.store(false, Ordering::Release);
    let r = attach(disk, at);
    match r {
        Ok(_) => {
            *AT.lock() = Some(path);
            STATE.store(MOUNTED, Ordering::Release);
            if GONE.load(Ordering::Acquire) {
                let _ = retire(false);
            }
        }
        Err(_) => {
            // Whatever the attempt published (geometry, a refusal) goes with
            // it: the next stick mounts afresh.
            let _ = fat32::fat32_unmount_on(&USB, fat32::Volume::assume_mounted());
            GONE.store(true, Ordering::Release);
            *TABLE.lock() = None;
            STATE.store(IDLE, Ordering::Release);
        }
    }
    r
}

fn attach(disk: &'static dyn Disk, at: &[u8]) -> Result<Mounted, Why> {
    let t = table::parse(disk.sectors(), &mut |lba, buf: &mut [u8; table::SECTOR]| disk.read(lba, 1, buf))
        .map_err(Why::Table)?;
    *TABLE.lock() = Some(t);
    fat32::fat32_mount_on(&USB).map_err(|()| Why::NoFat32)?;
    if crate::vfs::vfs_mount_fs(at, &USB_FS).is_err() {
        let _ = fat32::fat32_unmount_on(&USB, fat32::Volume::assume_mounted());
        return Err(Why::Vfs);
    }
    Ok(Mounted { base: fat32::fat32_volume_base_on(&USB), partitions: t.count as u32 })
}

/// Is a volume mounted?
pub fn mounted() -> bool {
    STATE.load(Ordering::Acquire) == MOUNTED
}

/// The stick went away: fail every device call from now on, retire the
/// mount, reset the volume for the next stick. Nothing waits for the device.
/// A no-op when nothing is mounted.
pub fn unplugged() {
    GONE.store(true, Ordering::Release);
    let _ = retire(false);
}

/// The orderly way out (the power-off): write the volume back and mark it
/// clean, flush the stick's cache, retire the mount. `Ok(None)` when nothing
/// was mounted; otherwise whether the stick confirmed it is durable (a stick
/// with no cache flush cannot).
pub fn eject() -> Option<Result<(), ()>> {
    let r = retire(true)?;
    // The unmount flushed already; once more for what it wrote last (the
    // clean flag), and so a stick that answered the flush wrongly is told.
    // A stick that cannot confirm a flush (`Unsupported`) has not confirmed
    // the eject: the caller does not tell its user it is safe to pull.
    Some(if r && UsbDev.flush().is_ok() { Ok(()) } else { Err(()) })
}

/// Retire the mount (`writeback`: the page cache's dirty pages go to the
/// volume first), unmount the volume. `None` when nothing is mounted; else
/// whether everything reached the stick.
fn retire(writeback: bool) -> Option<bool> {
    STATE.compare_exchange(MOUNTED, RETIRING, Ordering::AcqRel, Ordering::Acquire).ok()?;
    let at = AT.lock().take()?;
    let paged = crate::vfs::vfs_unmount(at.get(), writeback).is_ok();
    let unmounted = fat32::fat32_unmount_on(&USB, fat32::Volume::assume_mounted()).is_ok();
    *TABLE.lock() = None;
    STATE.store(IDLE, Ordering::Release);
    Some(paged && unmounted)
}
