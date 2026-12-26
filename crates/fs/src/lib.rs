// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

extern crate alloc;

pub mod bcache;
pub mod census;
pub mod vfs;
pub mod fat32;
/// Boot-volume device and knobs. `fat32.rs` reads this sibling so a host suite that pulls the file supplies its own disk.
mod fat32_dev {
    /// The boot volume's device until the kernel installs the boot disk.
    pub(crate) static BOOT_DISK: &dyn crate::fat32::VolDev = &crate::fat32::NoDisk;
    pub(crate) const WRITEBACK: bool = azos_limits::FS_WRITEBACK;
    pub(crate) const FS_TYPE: u32 = crate::vfs::FS_TYPE_FAT32;
    pub(crate) const STAMP_FS: u32 = crate::vfs::STAMP_FS_FAT32;
    /// The `fs-wb` task serves this volume's flush tickets.
    pub(crate) const TICKETED: bool = true;
}
pub mod tmpfs;
pub mod crash_log;
pub mod pstore;
pub mod pagecache;
pub mod probe;
pub mod azvol;
// The FAT32 volume of a USB stick, beside `/fat` (Kconfig `USB_STORAGE_VOLUME`).
#[cfg(feature = "usb-volume")]
pub mod usbvol;
// A mount a ring-3 file server serves (Kconfig `FS_EXT4_RING3`).
#[cfg(feature = "endpoint-fs")]
pub mod endpoint;
// Declared here so `azvol/mod.rs` stays `core` + `alloc`.
#[path = "azvol/mount.rs"]
pub mod azvol_mount;

// Re-exported either way: a no-op when `fs-inode-probe` is off.
pub use probe::inode_leak_probe;

#[cfg(feature = "ktest")]
pub use fat32::{fat32_ktest_with_wb_claim, fat32_ktest_wb_waiters};
pub use fat32::{
    fat32_mount, fat32_mount_report, MountReport, fat32_check, fat32_read_only, fat32_lookup_root, fat32_read_chain, fat32_mounted, fat32_ls_root,
    fat32_alloc_cluster, fat32_free_chain, fat32_sync,
    fat32_journal_idle, fat32_check_root_chain,
    fat32_locks_available, fat32_write_epoch,
    fat32_writeback_tick, fat32_writeback_hooks, fat32_writeback_period_ms, fat32_request_serves_record,
    fat32_writeback_dirty, fat32_set_writeback, fat32_writeback_now,
    fat32_flush_request, fat32_flush_done, fat32_flush_service,
    fat32_mount_volume, fat32_unmount,
    fat32_open, fat32_read, fat32_write, fat32_seek, fat32_fsync, fat32_close,
    fat32_file_stat,
    fat32_opendir, fat32_mkdir,
    Volume, Fat32File, Fat32DirIter, DirEntryInfo,
    FsError, SeekFrom, open_flags,
    FAT32_MAX_OPEN_FILES,
    Fat32Fs,
};

pub use tmpfs::{
    TMPFS_MAX_FILES, TMPFS_MAX_BYTES, TMPFS_NAME_LEN,
    TmpFs, TMPFS_ROOT, TMPFS_TMP, FS_TYPE_TMPFS,
};

pub use vfs::{
    FdTable, FdTableN, ScratchFds, SCRATCH_FDS, FileDesc, Inode,
    MAX_FILES, MAX_FDS, MAX_PATH,
    O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC, O_APPEND,
    SEEK_SET, SEEK_CUR, SEEK_END,
    FS_TYPE_FAT32,
    cstr_to_bytes,
    init,
    vfs_mount_fs,
    vfs_backend,
    FileSystem, InodeKey, InodeBacking, FileStat, StatFs, DirEnt, FsErr,
    NAME_MAX, S_IFREG, S_IFDIR, S_IFCHR,
    vfs_read_owned, vfs_read_whole, WholeFile,
    vfs_stat, vfs_statfs, vfs_readdir, vfs_mkdir, vfs_rmdir, vfs_rename, vfs_unlink,
    vfs_unmount, vfs_unmount_last,
    vfs_truncate, vfs_fsync,
    SyncAll, sync_volumes, vfs_block_mounts, vfs_sync_all,
    FsCheck, vfs_check,
    DeleteGate, DeleteOp, set_delete_gate, delete_admitted,
    NameGate, NameOp, set_name_gate,
    INODE_KEY_LEN, PATH_KEY_LEN, ZEROED_KEY, GONE_KEY, NO_BACKING, FAT32_FS,
    fd_alloc, fd_free, fd_get, fd_dup, fd_ref, fd_live, fd_withdraw, fd_step_under_way, fd_take_spent, fd_restart, fd_claim_with, FILE_REF,
    LoneFd, fd_streams, fd_lend, fd_settle, fd_adopt, fd_detach, fd_stream_transfer,
    fd_transfer, fd_transfer_run,
    FsyncWork, fd_fsync_begin, fd_fsync_finish, fd_file_backing,
    vfs_open_beneath, fd_open_file, fd_open_id, OpenFile, fd_set_owner, fd_restamp, Restamp, fd_give_back, GivenBack, fd_owner, fd_count_owned, fd_release_owned,
    FD_NO_OWNER, FDS_PER_TASK,
    vfs_open, vfs_close, vfs_read, vfs_write, vfs_lseek,
    vfs_fs_lock_available, vfs_writes_held_by, vfs_file_size,
    ContentStamp, STAMP_FS_FAT32, vfs_content_stamp,
    vfs_set_root_overlay,
    SectorRun, vfs_swapfile_open, vfs_swapfile_resize, vfs_swapfile_runs,
};

/// Claims of any mounted file system that `tid` holds. The panic path counts them with held mutexes: a contained task would never
/// give one back.
pub fn fs_claims_held_by(tid: u32) -> u32 {
    #[cfg(feature = "usb-volume")]
    let removable = fat32::fat32_claims_held_by_on(&usbvol::USB, tid);
    #[cfg(not(feature = "usb-volume"))]
    let removable = 0;
    vfs_writes_held_by(tid) + fat32::fat32_claims_held_by(tid) + removable
}

pub use crash_log::{
    CRASH_LOG_PATH, CRASH_LOG_OLD_PATH, CRASH_LOG_CAP,
    RotationPlan, WriteResult, RecordOutcome,
    plan_rotation, record_entry, record_entry_with_cap,
};

pub use pagecache::{backing_of, page_source, FsPageBacking, PageSource};
pub use vfs::{page_cache_installed, vfs_page_cache_hooks, PageCacheHooks};

pub use pstore::{
    PSTORE_MAGIC, PSTORE_VERSION, PSTORE_HEADER_LEN, PSTORE_LOG_PREFIX,
    Record as PstoreRecord, Reject as PstoreReject,
};

/// Panic with the VFS `FS` lock held so the handler skips `/fat/CRASH.LOG`. Only the RAM record reaches the next boot. Lives here because `vfs.rs` is `#[path]`-pulled into host tests.
#[cfg(feature = "pstore-smoke")]
pub fn pstore_smoke_panic_holding_fs_lock() -> ! {
    vfs::with_fs_lock_held(|| {
        panic!("pstore-smoke: deliberate panic with the VFS FS lock held");
    });
    // `with_fs_lock_held` returns only if its closure does; this one panics.
    loop { core::hint::spin_loop(); }
}

/// `vfs::vfs_mount`, plus the `crash-log-smoke` proof. The cfg lives here because `vfs.rs`, `fat32.rs` and `crash_log.rs` are `#[path]`-pulled into host tests that warn on an unknown cfg.
/// No `/fat/CRASH.LOG` yet: panic after the real mount so the handler's write lands. File already there: print its tail and continue.
#[cfg(feature = "crash-log-smoke")]
pub fn vfs_mount(path: &[u8], fs_type: u32) -> Result<(), ()> {
    let result = vfs::vfs_mount(path, fs_type);
    if result.is_ok() && fs_type == vfs::FS_TYPE_FAT32 {
        match vfs::vfs_file_size(crash_log::CRASH_LOG_PATH) {
            None => panic!(
                "crash-log-smoke: deliberate panic after /fat mount, \
                 no /fat/CRASH.LOG yet"
            ),
            Some(size) => {
                // The entry is capped at 512 B, so one read of the tail covers it.
                let mut fd_table = vfs::ScratchFds::new();
                let fd = vfs::vfs_open(&mut fd_table, crash_log::CRASH_LOG_PATH, vfs::O_RDONLY);
                let mut buf = [0u8; 512];
                let mut n = 0usize;
                if fd >= 0 {
                    let off = (size as usize).saturating_sub(buf.len());
                    if off > 0 {
                        vfs::vfs_lseek(&mut fd_table, fd, off as i64, vfs::SEEK_SET);
                    }
                    let r = vfs::vfs_read(&mut fd_table, fd, buf.as_mut_ptr(), buf.len());
                    if r > 0 { n = r as usize; }
                    vfs::vfs_close(&mut fd_table, fd);
                }
                let tail = core::str::from_utf8(&buf[..n]).unwrap_or("<non-utf8>");
                azos_records::kprintln!(
                    "[CRASH-SMOKE] /fat/CRASH.LOG holds {} bytes; tail: {}", size, tail
                );
            }
        }
    }
    result
}

#[cfg(not(feature = "crash-log-smoke"))]
pub use vfs::vfs_mount;
