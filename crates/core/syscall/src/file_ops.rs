// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Core declares the trait. The kernel installs it. Nothing installed returns `-1`. `print` never consults this seam.

use azos_sync::SpinLock;

pub use azos_common::path::ROOT_DIR;


pub fn rel_to_root(path: &[u8]) -> &[u8] {
    let mut p = path;
    while p.first() == Some(&b'/') { p = &p[1..]; }
    p
}

/// Any root but `/`. Gate canary `beneath-default-open-canary`: the defaults drop the root and serve from `/`.
fn root_dropped(root: &[u8]) -> bool {
    root != azos_common::path::ROOT_DIR && !cfg!(feature = "beneath-default-open-canary")
}

/// Descriptors are the implementation's `i32`. Success is non-negative. Failure is `-1`.
pub trait FileOps: Sync {
    /// `rel` must not leave `root` (`..`, an absolute name). There is no open by path alone.
    fn open_at(&self, root: &[u8], rel: &[u8], flags: azos_abi::fs::OpenFlags) -> i64;

    fn close(&self, fd: i32) -> i64;

    fn read(&self, fd: i32, dst: &mut [u8]) -> i64;

    fn write(&self, fd: i32, src: &[u8]) -> i64;

    /// For `tid`, not the runner. The SQ poller is a kernel task every descriptor admits. Default refuses.
    fn read_as(&self, _tid: u32, _fd: i32, _dst: &mut [u8]) -> i64 { -1 }

    fn write_as(&self, _tid: u32, _fd: i32, _src: &[u8]) -> i64 { -1 }

    fn lseek(&self, fd: i32, offset: i64, whence: i32) -> i64;

    fn dup(&self, fd: i32) -> i64;

    /// `root` rides along so a backend that follows links stays beneath the caller's directory.
    fn mkdir(&self, root: &[u8], path: &[u8]) -> i64;

    fn unlink(&self, root: &[u8], path: &[u8]) -> i64;

    /// Name is NUL-padded to 64. A longer name fills the buffer with no NUL.
    fn readdir(&self, path: &[u8], index: u32) -> Option<([u8; azos_abi::syscall_nr::READDIR_NAME_BYTES], u32, bool)>;

    /// Default serves only `/`. A link that leaves `root` is not followed.
    fn readdir_beneath(&self, root: &[u8], path: &[u8], index: u32) -> Result<Option<([u8; azos_abi::syscall_nr::READDIR_NAME_BYTES], u32, bool)>, i64> {
        if root_dropped(root) {
            return Err(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        Ok(self.readdir(path, index))
    }

    /// The table lives past this seam. Return 0 rather than guess an owner.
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

    fn stat(&self, _path: &[u8]) -> Result<azos_abi::fs::Stat, i64> { Err(-1) }

    fn stat_beneath(&self, root: &[u8], path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        if root_dropped(root) {
            return Err(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        self.stat(path)
    }

    /// Owner changes under the table lock, or not at all.
    fn set_owner(&self, _fd: i32, _from: u32, _to: u32) -> i64 { -1 }

    fn rmdir(&self, _root: &[u8], _path: &[u8]) -> i64 { -1 }

    fn rename(&self, _root: &[u8], _from: &[u8], _to: &[u8]) -> i64 { -1 }

    fn truncate(&self, _root: &[u8], _path: &[u8], _len: u64) -> i64 { -1 }

    fn fsync(&self, _fd: i32) -> i64 { -1 }

    /// Ticket only. The default syncs inline and answers 0.
    fn fsync_request_as(&self, _tid: u32, fd: i32) -> Result<u64, i64> {
        match self.fsync(fd) { 0 => Ok(0), e => Err(e) }
    }

    /// `None` while it runs, `Some(0)` once durable, `Some(-errno)` on failure.
    fn fsync_done(&self, _ticket: u64) -> Option<i64> { Some(0) }

    fn sync_all(&self) -> SyncAllOut { SyncAllOut::default() }

    /// After [`Self::sync_all`], and only on the orderly path. The volume stays unusable afterwards.
    fn clean_unmount(&self) -> bool { false }

    fn statfs(&self, _path: &[u8]) -> Result<StatFsOut, i64> { Err(-1) }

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

/// A string with no NUL walks until it finds one. Kernel pointers only.
/// # Safety
/// `ptr` must point at a NUL-terminated byte string that stays valid for the lifetime of the returned slice.
pub unsafe fn cstr_to_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    if ptr.is_null() { return &[]; }
    let mut len = 0usize;
    while *ptr.add(len) != 0 { len += 1; }
    core::slice::from_raw_parts(ptr, len)
}

/// Kernel callers pass. `None` and the vacant-tid marker fail closed, so "no owner" never matches "no caller".
#[inline]
pub const fn fd_access_allowed(
    owner: Option<u32>,
    caller_tid: u32,
    caller_is_kernel: bool,
    no_owner_marker: u32,
) -> bool {
    if caller_is_kernel {
        return true;
    }
    if caller_tid == no_owner_marker {
        return false;
    }
    match owner {
        Some(o) => o == caller_tid,
        None => false,
    }
}

/// No kernel-caller pass. Asking [`fd_access_allowed`] about the SQ poller would admit every descriptor.
#[inline]
pub const fn fd_owned_by(owner: Option<u32>, tid: u32, no_owner_marker: u32) -> bool {
    if tid == no_owner_marker {
        return false;
    }
    match owner {
        Some(o) => o == tid,
        None => false,
    }
}
