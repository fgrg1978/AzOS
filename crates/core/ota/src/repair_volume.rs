// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`crate::repair`] for a volume of the VFS, with what this start holds: its keys, its record, the TPM's floors.

use azos_fs::usbvol;
use azos_fs::vfs::{self, FileSystem, ScratchFds};

use crate::pure::RepairRefusal;
use crate::repair::{self, At, Medium, Refused, Volume};
use crate::update::{IoErr, Source, Verified};
use crate::vfs_store::VfsStore;
use crate::{floor, floor_anchor, key_floor, slots};

/// The signed system set the recovery medium carries, beside its own kernel.
pub const SET_PATH: &[u8] = b"/fat/SYSTEM.AZU";

impl Volume for VfsStore<'_> {
    fn settle(&mut self) -> Result<(), IoErr> {
        usbvol::check(&|| true);
        // One with damage stays mounted, for readers alone.
        if usbvol::mounted() && !azos_fs::fat32::fat32_read_only_on(&usbvol::USB) { Ok(()) } else { Err(IoErr::Io) }
    }
    fn replace(&mut self, from: &[u8], to: &[u8]) -> Result<(), IoErr> {
        vfs::vfs_rename(from, to).map_err(|_| IoErr::Io)?;
        self.sync()
    }
}

/// A file read at any offset.
struct Bundle {
    fds: ScratchFds,
    fd: i32,
    len: u64,
}

impl Bundle {
    fn open(path: &[u8]) -> Option<Bundle> {
        let mut fds = ScratchFds::new();
        let fd = vfs::vfs_open(&mut fds, path, vfs::O_RDONLY);
        if fd < 0 {
            return None;
        }
        let end = vfs::vfs_lseek(&mut fds, fd, 0, vfs::SEEK_END);
        Some(Bundle { fds, fd, len: u64::try_from(end).unwrap_or(0) })
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        vfs::vfs_close(&mut self.fds, self.fd);
    }
}

impl Source for Bundle {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        let at = i64::try_from(off).map_err(|_| IoErr::Io)?;
        if vfs::vfs_lseek(&mut self.fds, self.fd, at, vfs::SEEK_SET) != at {
            return Err(IoErr::Io);
        }
        let n = vfs::vfs_read(&mut self.fds, self.fd, buf.as_mut_ptr(), buf.len());
        usize::try_from(n).map_err(|_| IoErr::Io)
    }
}

/// Is this start a recovery medium's: the recovery image, carried by the application the firmware started, with a set beside it?
#[must_use]
pub fn ota_can_repair() -> bool {
    slots::ota_runs_recovery() && slots::own_kernel_digest().is_some() && Bundle::open(SET_PATH).is_some()
}

/// Repair the system of the volume `fs`, mounted at `root`. `clock` is the wall clock in UTC seconds, 0 without one. `buf` is
/// what every copy goes through.
pub fn ota_repair_volume(fs: &dyn FileSystem, root: &[u8], clock: u32, buf: &mut [u8]) -> Result<Verified, Refused> {
    let keys = crate::trusted_keys();
    let kernel = slots::own_kernel_digest().filter(|_| slots::ota_runs_recovery()).ok_or(RepairRefusal::NotRecovery)?;
    let mut set = Bundle::open(SET_PATH).ok_or(RepairRefusal::OtherSystem)?;
    let mut work = slots::UPDATE_WORK.try_acquire().ok_or(RepairRefusal::Storage)?;
    let medium = Medium {
        keys: &keys,
        kernel,
        record: slots::ota_read_boot_meta(),
        sec_epoch: floor::lift(0),
        key_floors: key_floor::keys(),
        anchor: floor_anchor::anchor(),
        floor_unknown: floor::updates_refused() || floor_anchor::silent(),
        platform: crate::ota_current_platform(),
        clock,
    };
    let mut volume = VfsStore::new(fs);
    repair::repair(&mut At::new(&mut volume, root), &mut set, &medium, &mut work, buf)
}
