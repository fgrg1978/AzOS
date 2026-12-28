// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! FAT32 on a USB stick (Kconfig `USB_STORAGE_VOLUME`), mounted beside `/fat`.
//! Write-through: a stick is pulled without asking, so a completed write is on the medium. No flush tickets, no discard, no native FUA.
//! Its own fs type and stamp, so the page cache never treats one volume's file as the other's.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use azos_drv_api::block::{BlockError, FlushError};
use azos_drv_api::partition::{self as table, Guid, PartError, Table};
use azos_sync::SpinLock;

use crate::fat32::{self, VolDev};

/// A USB disk as this volume reads and writes it: 512-byte sectors, whatever its logical block.
pub trait Disk: Sync {
    /// The medium's size in sectors (0 while there is no medium).
    fn sectors(&self) -> u64;
    /// Its logical block, as a power of two of bytes: what a partition table counts in.
    fn block_shift(&self) -> u8;
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()>;
    /// `preflush`: every write that completed before this one is durable before it starts.
    fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()>;
    /// The partition with this GUID is somebody else's by a signed row: it is not looked at for a volume.
    fn is_taken(&self, _guid: &Guid) -> bool {
        false
    }
    /// Every completed write durable (SYNCHRONIZE CACHE).
    fn flush(&self) -> Result<(), FlushError>;
}

/// The kernel's disk, `'static`, from [`mount`] until the next one.
static DISK: SpinLock<Option<&'static dyn Disk>> = SpinLock::new(None);
/// Unplugged. Device calls fail without reaching the disk.
static GONE: AtomicBool = AtomicBool::new(true);
static TABLE: SpinLock<Option<Table>> = SpinLock::new(None);
/// Mount path from the end of [`mount`] until [`retire`].
static AT: SpinLock<Option<MountPath>> = SpinLock::new(None);
/// Held across [`mount`] and [`retire`]. No lock is held across a device wait.
static STATE: AtomicU8 = AtomicU8::new(IDLE);
const IDLE: u8 = 0;
const MOUNTING: u8 = 1;
const MOUNTED: u8 = 2;
const RETIRING: u8 = 3;
/// Mounted for readers: [`check`] is owed or running.
const CHECKING: u8 = 4;
/// An eject came during the check. The task of the check retires the mount.
const STOPPING: u8 = 5;
/// [`check`] has not run since the last mount.
static OWED: AtomicBool = AtomicBool::new(false);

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

fn disk() -> Option<&'static dyn Disk> {
    if GONE.load(Ordering::Acquire) {
        return None;
    }
    *DISK.lock()
}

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
    fn write_run(&self, sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), BlockError> {
        if fua {
            return Err(BlockError::Unsupported);
        }
        // The disk does not say which half failed.
        let failed = if preflush { BlockError::PreFlush } else { BlockError::Io };
        disk().ok_or(failed)?.write(sector, count, buf, preflush).map_err(|()| failed)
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
    /// No other reader or writer, so there is nothing to observe.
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
pub static USB_FS: fat32::Fat32Fs = fat32::Fat32Fs::of(&USB);
/// Sector cache (`USB_VOLUME_CACHE_KB`), unconfigured until the first mount.
static USB_CACHE: SpinLock<fat32::RemovableCache> = SpinLock::new(fat32::RemovableCache::unconfigured());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Busy,
    Path,
    Table(PartError),
    /// No partition and no bare medium holds a FAT32 volume.
    NoFat32,
    /// A FAT32 volume whose check found damage (Kconfig `FS_CHECK_FAILED_REFUSE`). The console has said what to do.
    Damaged,
    /// The stick stopped answering: pulled during the mount.
    Gone,
    Vfs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mounted {
    /// The volume's first sector on the stick (0: a bare medium).
    pub base: u64,
    pub partitions: u32,
}

/// Mount the first FAT32 partition of `disk` at `at`, or the bare medium.
/// The same task then calls [`check`]: until that, an unclean volume is read-only.
/// A stick unplugged during the mount is retired here once it is up. The answer is the I/O's, or [`Why::Gone`].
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
            OWED.store(true, Ordering::Release);
            STATE.store(if fat32::fat32_checking_on(&USB) { CHECKING } else { MOUNTED }, Ordering::Release);
            if GONE.load(Ordering::Acquire) {
                let _ = retire(false);
            }
        }
        Err(_) => {
            // Drop what this attempt published. The next stick mounts clean.
            let _ = fat32::fat32_unmount_on(&USB, fat32::Volume::assume_mounted());
            GONE.store(true, Ordering::Release);
            *TABLE.lock() = None;
            STATE.store(IDLE, Ordering::Release);
        }
    }
    r
}

/// The table without the partitions that are taken.
pub(crate) fn free_of(mut t: Table, taken: impl Fn(&Guid) -> bool) -> Table {
    let all = core::mem::take(&mut t.count);
    for i in 0..all {
        if t.guids[i] == [0; 16] || !taken(&t.guids[i]) {
            (t.parts[t.count], t.guids[t.count]) = (t.parts[i], t.guids[i]);
            t.count += 1;
        }
    }
    t
}

/// Why the stick has no volume. Its first sector was read for the table.
fn why_not(disk: &'static dyn Disk) -> Why {
    if fat32::fat32_check_refused_on(&USB) {
        Why::Damaged
    } else if disk.read(0, 1, &mut [0u8; table::SECTOR]).is_err() {
        Why::Gone
    } else {
        Why::NoFat32
    }
}

fn attach(disk: &'static dyn Disk, at: &[u8]) -> Result<Mounted, Why> {
    let t = table::parse(disk.sectors(), disk.block_shift(), &mut |lba, buf: &mut [u8; table::SECTOR]| disk.read(lba, 1, buf))
        .map_err(Why::Table)?;
    let partitions = t.count as u32;
    *TABLE.lock() = Some(free_of(t, |guid| disk.is_taken(guid)));
    fat32::fat32_mount_on(&USB).map_err(|()| why_not(disk))?;
    if crate::vfs::vfs_mount_fs(at, &USB_FS).is_err() {
        let _ = fat32::fat32_unmount_on(&USB, fat32::Volume::assume_mounted());
        return Err(Why::Vfs);
    }
    Ok(Mounted { base: fat32::fat32_volume_base_on(&USB), partitions })
}

pub fn mounted() -> bool {
    matches!(STATE.load(Ordering::Acquire), MOUNTED | CHECKING)
}

/// What a mount left for later: the check of an unclean volume, which ends with the volume writable or says why not, and the names of files
/// an earlier mount could not save. Nothing to do after the first call. `pause` is asked before each request to the disk, with no lock held:
/// it may do other work, but neither [`mount`] nor [`unplugged`]. `false`: the disk went. The check ends there, and the caller retires it.
pub fn check(pause: fat32::Turn) {
    if !OWED.swap(false, Ordering::AcqRel) { return; }
    let turn = || pause() && mounted();
    // An eject that came first has the volume: writers do not get it any more.
    let ended = STATE.load(Ordering::Acquire) == MOUNTED
        || (fat32::fat32_check_late_on(&USB, &turn).is_ok()
            && STATE.compare_exchange(CHECKING, MOUNTED, Ordering::AcqRel, Ordering::Acquire).is_ok());
    if ended { fat32::fat32_check_ended_on(&USB, &turn); }
    if STATE.load(Ordering::Acquire) == STOPPING { let _ = retire(false); }
}

/// Fail device calls and retire the mount. Does not wait on the device. No-op if nothing is mounted.
pub fn unplugged() {
    GONE.store(true, Ordering::Release);
    let _ = retire(false);
}

/// How an eject left a stick that holds everything written to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ejected {
    Clean,
    /// Clusters nothing names, or a journal record, wait for the next mount's check.
    Dirty,
    /// Its check had not ended: nobody wrote to it, and the next mount checks it again.
    Unchecked,
}

/// Before power-off: write the volume back, flush the stick's cache, retire the mount. `None` if nothing is mounted. `Err`: a write may not be on the stick.
pub fn eject() -> Option<Result<Ejected, ()>> {
    // Not unmounted here, under the check. What a repair wrote is flushed.
    if STATE.compare_exchange(CHECKING, STOPPING, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        return Some(UsbDev.flush().map(|()| Ejected::Unchecked).map_err(|_| ()));
    }
    let left = retire(true)?;
    // Flush again for the flag the unmount just wrote. `Unsupported` has not confirmed the eject.
    Some(left.and_then(|e| UsbDev.flush().map(|()| e).map_err(|_| ())))
}

/// [`eject`] by the task that mounted the volume, outside [`check`]: no other task retires one whose check never came or was cut.
pub fn eject_own() -> Option<Result<Ejected, ()>> {
    let left = eject();
    if STATE.load(Ordering::Acquire) == STOPPING {
        OWED.store(false, Ordering::Release);
        let _ = retire(false);
    }
    left
}

/// `last`: the stick is there and the machine goes down, so dirty pages are sent first. `None` if nothing is mounted. `Err`: the pages or the volume did not reach the stick.
fn retire(last: bool) -> Option<Result<Ejected, ()>> {
    let from: &[u8] = if last { &[MOUNTED] } else { &[MOUNTED, CHECKING, STOPPING] };
    from.iter().find(|&&s| STATE.compare_exchange(s, RETIRING, Ordering::AcqRel, Ordering::Acquire).is_ok())?;
    let at = AT.lock().take()?;
    let paged = if last { crate::vfs::vfs_unmount_last(at.get()) } else { crate::vfs::vfs_unmount(at.get(), false) }.is_ok();
    let left = match fat32::fat32_unmount_on(&USB, fat32::Volume::assume_mounted()) {
        Ok(()) => Ok(Ejected::Clean),
        Err(fat32::FsError::LeftDirty) => Ok(Ejected::Dirty),
        Err(_) => Err(()),
    };
    *TABLE.lock() = None;
    STATE.store(IDLE, Ordering::Release);
    Some(if paged { left } else { Err(()) })
}
