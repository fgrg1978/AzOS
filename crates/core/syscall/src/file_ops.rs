// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Core declares the trait. The kernel installs it. Nothing installed returns `-1`. `print` never consults this seam.

use azos_abi::fs::{DirItem, Place, RenameMode};
use azos_common::caller_mem::CallerMem;
use azos_sync::SpinLock;

pub use azos_common::path::ROOT_DIR;

/// Any root but `/`. Gate canary `beneath-default-open-canary`: the defaults drop the root and serve from `/`.
fn root_dropped(root: &[u8]) -> bool {
    root != azos_common::path::ROOT_DIR && !cfg!(feature = "beneath-default-open-canary")
}

/// Bytes one step of a read or write moves through the kernel's bounce buffer.
pub const IO_BOUNCE: usize = 4096;

/// Bytes one read or write call moves at most, whatever it was asked for (Kconfig `IO_CALL_MAX_KIB`).
pub const IO_CALL_MAX: usize = azos_limits::IO_CALL_MAX_KIB * 1024;

const _: () = assert!(IO_CALL_MAX >= IO_BOUNCE);

/// A file is the implementation's `i32`: the reference `open_at` answered, and what a `Cap<File>` stores. It stays good
/// until that descriptor closes, then answers `CapStale` even if the number is open again. Whoever holds a live one may
/// use it: no call asks which task that is. Success is non-negative, a failure is a `Status`.
pub trait FileOps: Sync {
    /// `path` is a name joined to `root` (`azos_common::path::join_beneath`): the bytes the caller's authority was asked about. The
    /// implementation refuses one that is not beneath `root`, and keeps a backend that follows links beneath it. There is no open by path alone.
    fn open_at(&self, root: &[u8], path: &[u8], flags: azos_abi::fs::OpenFlags) -> i64;

    fn close(&self, fd: i32) -> i64;

    /// Take `fd`, whose authority was taken back, from whoever holds it: no step of a transfer on it begins from here on.
    /// `false` when it is closed. Waits for no step.
    fn withdraw(&self, fd: i32) -> bool {
        let _ = self.close(fd);
        false
    }

    /// Close what [`withdraw`](Self::withdraw) took, by the index of its descriptor: `false` while a step of a transfer on it is under
    /// way. The close itself may wait for a device.
    fn close_withdrawn(&self, _at: u32) -> bool {
        true
    }

    /// One transfer at `place`; `Invalid` for a read at the end, or an offset through a descriptor opened to append.
    fn read(&self, fd: i32, place: Place, dst: &mut [u8]) -> i64;

    fn write(&self, fd: i32, place: Place, src: &[u8]) -> i64;

    /// One call's transfer of up to `total` (at least 1) bytes at `place` in steps of at most `bounce.len()`.
    /// A step copies straight between the file's memory and `direct` when the file has the bytes in memory; a page of the
    /// caller that is missing is resolved with no lock held. What follows is a step through `bounce`, for the rest.
    /// At the cursor or the end the description is held for the whole run, so two sharers of it never interleave
    /// their steps. At an offset nothing is held and no cursor moves.
    /// Read: each step reads into `bounce`, hands the bytes to `step`, which answers how many it took.
    /// Write: `step` fills `bounce` and answers how many bytes it holds, and those are written.
    /// `proceed` is asked before every step after the first; `false` ends the run.
    /// The run ends at the first short, empty or refused step and answers the bytes moved. The offset ends at
    /// its start plus the bytes taken by `step` (read) or written (write). A first step that moves nothing
    /// because `step` took 0 answers `Refused`, with the offset where it began. Otherwise the answer is the
    /// bytes moved, or the error or 0 of the first step. A read step that fails later ends the run: the next
    /// call starts at it and answers the error, never 0.
    /// The default is ONE step, with no offset to rewind: a copy that fails after a read at the cursor leaves
    /// the offset advanced.
    fn transfer_run(
        &self, fd: i32, place: Place, write: bool, total: usize,
        _direct: Option<&mut dyn CallerMem>, bounce: &mut [u8],
        _proceed: &mut dyn FnMut() -> bool, step: &mut dyn FnMut(&mut [u8]) -> usize,
    ) -> i64 {
        let len = total.min(bounce.len());
        if write {
            match step(&mut bounce[..len]) {
                0 => azos_abi::error::Status::Refused.to_syscall_ret(),
                held => self.write(fd, place, &bounce[..held]),
            }
        } else {
            match self.read(fd, place, &mut bounce[..len]) {
                n if n <= 0 => n,
                n => match step(&mut bounce[..(n as usize).min(len)]) {
                    0 => azos_abi::error::Status::Refused.to_syscall_ret(),
                    taken => taken as i64,
                },
            }
        }
    }

    fn dup(&self, fd: i32) -> i64;

    /// `root` rides along so a backend that follows links stays beneath the caller's directory.
    fn mkdir(&self, root: &[u8], path: &[u8]) -> i64;

    fn unlink(&self, root: &[u8], path: &[u8]) -> i64;

    /// The entries of the directory `path` from `cookie` on (0: the first), each handed to `each` until it answers
    /// `false`, which leaves that entry for a later call. `true` when the directory ended. A link that leaves
    /// `root` is not followed.
    fn list(&self, _root: &[u8], _path: &[u8], _cookie: u64, _each: &mut dyn FnMut(&DirItem<'_>) -> bool) -> Result<bool, i64> {
        Err(azos_abi::error::Status::Unsupported.to_syscall_ret())
    }

    /// Close what `tid` owns, at its exit. The table lives past this seam: return 0 rather than guess an owner.
    fn release_all(&self, tid: u32) -> usize;

    /// Whole file or 0. A prefix would be exec'd as a truncated ELF.
    fn read_whole(&self, path: &[u8], dst: &mut [u8]) -> usize;

    /// `sink` sees each run while it is still in cache. On 0 it may have seen a prefix.
    fn read_whole_with(&self, path: &[u8], dst: &mut [u8], sink: &mut dyn FnMut(&[u8])) -> usize {
        let n = self.read_whole(path, dst);
        if n != 0 { sink(&dst[..n]); }
        n
    }

    /// Equal stamps are the same bytes. `None` means do not cache.
    fn content_stamp(&self, _path: &[u8]) -> Option<ContentStamp> { None }

    fn stat(&self, _path: &[u8]) -> Result<azos_abi::fs::Stat, i64> { Err(azos_abi::error::Status::Unsupported.to_syscall_ret()) }

    fn stat_beneath(&self, root: &[u8], path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        if root_dropped(root) {
            return Err(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        self.stat(path)
    }

    /// The task whose exit closes the file and whose quota it counts in. Not authority: a reference stays good across it.
    /// Changes under the table lock, or not at all.
    fn set_owner(&self, _fd: i32, _from: u32, _to: u32) -> i64 { azos_abi::error::Status::Unsupported.to_syscall_ret() }

    /// [`FileOps::set_owner`] with the reason of a refusal, for a capability that moves: the file is `to`'s, counted in
    /// its quota, or nothing changed. `Stale`: the file closed. `MissingPerms`: it is not `from`'s to give. `NoSpace`: `to` holds as many as it may.
    fn restamp(&self, _file: i32, _from: u32, _to: u32) -> Result<(), azos_caps::cap::CapError> {
        Err(azos_caps::cap::CapError::MissingPerms)
    }

    /// Undo a [`FileOps::restamp`]: the file is `owner`'s again, over its quota too, for it was its own. One whose `owner` has ended
    /// ([`crate::ending::owner_ended`], asked under the table lock) is closed. `false`: it is not `owner`'s.
    fn give_back(&self, _file: i32, _holder: u32, _owner: u32) -> bool {
        false
    }

    fn rmdir(&self, _root: &[u8], _path: &[u8]) -> i64 { azos_abi::error::Status::Unsupported.to_syscall_ret() }

    /// Where the volume of `path` takes names that differ in case for one, as FAT does: the length of its mount's own path, which is
    /// compared as it is.
    fn names_fold(&self, _path: &[u8]) -> Option<usize> { None }

    fn rename(&self, _root: &[u8], _from: &[u8], _to: &[u8]) -> i64 { azos_abi::error::Status::Unsupported.to_syscall_ret() }

    /// [`Self::rename`] as `mode` says, in one step or not at all.
    fn rename_as(&self, root: &[u8], from: &[u8], to: &[u8], mode: RenameMode) -> i64 {
        if mode == RenameMode::Replace { self.rename(root, from, to) } else { azos_abi::error::Status::Unsupported.to_syscall_ret() }
    }

    /// Nanoseconds since the Unix epoch. `None` leaves that time as it is.
    fn set_times(&self, _root: &[u8], _path: &[u8], _atime: Option<u64>, _mtime: Option<u64>) -> i64 {
        azos_abi::error::Status::Unsupported.to_syscall_ret()
    }

    fn truncate(&self, _root: &[u8], _path: &[u8], _len: u64) -> i64 { azos_abi::error::Status::Unsupported.to_syscall_ret() }

    fn fsync(&self, _fd: i32) -> i64 { azos_abi::error::Status::Unsupported.to_syscall_ret() }

    /// The open file's record, its rights empty.
    fn stat_file(&self, _fd: i32) -> Result<azos_abi::fs::Stat, i64> { Err(azos_abi::error::Status::Unsupported.to_syscall_ret()) }

    /// Which open of the file this is (`None` once closed), and whether it only adds. Descriptors `dup` made of one open
    /// answer the same id; its low 16 bits are below `MAX_FDS`, and no two opens share one.
    fn open_mode(&self, _fd: i32) -> Option<(u64, bool)> { None }

    fn truncate_file(&self, _fd: i32, _len: u64) -> i64 { azos_abi::error::Status::Unsupported.to_syscall_ret() }

    /// Ticket only. The default syncs inline and answers 0.
    fn fsync_request(&self, fd: i32) -> Result<u64, i64> {
        match self.fsync(fd) { 0 => Ok(0), e => Err(e) }
    }

    /// `None` while it runs, `Some(0)` once durable, `Some(-errno)` on failure.
    fn fsync_done(&self, _ticket: u64) -> Option<i64> { Some(0) }

    fn sync_all(&self) -> SyncAllOut { SyncAllOut::default() }

    /// After [`Self::sync_all`], and only on the orderly path. The volume stays unusable afterwards.
    fn clean_unmount(&self) -> bool { false }

    fn statfs(&self, _path: &[u8]) -> Result<StatFsOut, i64> { Err(azos_abi::error::Status::Unsupported.to_syscall_ret()) }

    fn statfs_beneath(&self, root: &[u8], path: &[u8]) -> Result<StatFsOut, i64> {
        if root_dropped(root) {
            return Err(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        self.statfs(path)
    }

    fn map_source(&self, _fd: i32) -> Option<FileMapSource> { None }
}

#[derive(Clone, Copy)]
pub struct FileMapSource {
    /// One value per filesystem, so two opens of a file name the same backing.
    pub backing: &'static dyn azos_mm::pager::PageBacking,
    pub key: azos_mm::pager::PageKey,
    pub size: u64,
    /// Opened for writing on a backend that takes write-back.
    pub writable: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatFsOut {
    pub fs_type:     u32,
    pub block_size:  u32,
    pub blocks:      u64,
    pub blocks_free: u64,
    pub files:       u64,
    pub files_free:  u64,
    pub name_max:    u32,
}

impl StatFsOut {
    pub fn to_bytes(&self) -> [u8; azos_abi::syscall_nr::STATFS_BYTES] {
        use azos_abi::syscall_nr::*;
        let mut b = [0u8; STATFS_BYTES];
        b[STATFS_OFF_TYPE..STATFS_OFF_TYPE + 4].copy_from_slice(&self.fs_type.to_le_bytes());
        b[STATFS_OFF_BSIZE..STATFS_OFF_BSIZE + 4].copy_from_slice(&self.block_size.to_le_bytes());
        b[STATFS_OFF_BLOCKS..STATFS_OFF_BLOCKS + 8].copy_from_slice(&self.blocks.to_le_bytes());
        b[STATFS_OFF_BFREE..STATFS_OFF_BFREE + 8].copy_from_slice(&self.blocks_free.to_le_bytes());
        b[STATFS_OFF_FILES..STATFS_OFF_FILES + 8].copy_from_slice(&self.files.to_le_bytes());
        b[STATFS_OFF_FFREE..STATFS_OFF_FFREE + 8].copy_from_slice(&self.files_free.to_le_bytes());
        b[STATFS_OFF_NAMEMAX..STATFS_OFF_NAMEMAX + 4].copy_from_slice(&self.name_max.to_le_bytes());
        b
    }
}

/// Held equal to the VFS's `STAMP_FS_FAT32_REMOVABLE`.
pub const STAMP_FS_REMOVABLE: u32 = 2;

/// `epoch` never repeats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContentStamp {
    pub fs:    u32,
    pub epoch: u64,
    pub id:    u64,
    pub size:  u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncAllOut {
    pub volumes: u32,
    pub failed: u32,
    pub timed_out: u32,
}

/// A pointer copy. The FAT32 lock stays a `Mutex` on the kernel side of the seam.
static FILE_OPS: SpinLock<Option<&'static dyn FileOps>> = SpinLock::new(None);

pub fn set_file_ops(ops: &'static dyn FileOps) {
    *FILE_OPS.lock() = Some(ops);
}

/// Host tests must not leave a stand-in installed.
#[cfg(test)]
pub fn __file_ops_clear_for_tests() {
    *FILE_OPS.lock() = None;
}

/// The lock drops before the reference is used.
pub fn file_ops() -> Option<&'static dyn FileOps> {
    *FILE_OPS.lock()
}
