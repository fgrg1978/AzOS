// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// Stream node (`NodeKind::Stream` from an endpoint server).
pub const S_IFCHR: u32 = 0o020000;

pub fn vfs_stat(path: &[u8]) -> Option<FileStat> {
    vfs_stat_beneath(ROOT_DIR, path).ok()
}

/// [`vfs_stat`] limited to directory `root`. A backend that follows links refuses one that leaves it.
pub fn vfs_stat_beneath(root: &[u8], path: &[u8]) -> Result<FileStat, FsErr> {
    let mut moved = [0u8; OVERLAY_PATH_MAX];
    let path = overlaid(path, &mut moved);
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    if sub.is_empty() {
        // The mount point itself: the backend's root directory.
        return Ok(FileStat::dir(0));
    }
    let key = backend.key_for_beneath(sub, floor_in(root, path, sub)).ok_or(FsErr::NotFound)?;
    backend.stat(&key)
}

pub fn vfs_statfs(path: &[u8]) -> Result<StatFs, FsErr> {
    vfs_statfs_beneath(ROOT_DIR, path)
}

pub fn vfs_statfs_beneath(root: &[u8], path: &[u8]) -> Result<StatFs, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    backend.statfs_beneath(sub, floor_in(root, path, sub))
}

/// [`FileSystem::check`] of the volume at `path`. Anything but the mount point is `NotFound`.
pub fn vfs_check(path: &[u8], scrub: bool) -> Result<FsCheck, FsErr> {
    match backend_for_path(path) {
        Some((backend, b"")) => backend.check(scrub),
        _ => Err(FsErr::NotFound),
    }
}

/// The directory entry at or after `cookie`.
pub fn vfs_readdir(path: &[u8], cookie: u64, out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
    vfs_readdir_beneath(ROOT_DIR, path, cookie, out)
}

pub fn vfs_readdir_beneath(root: &[u8], path: &[u8], cookie: u64, out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    backend.readdir_beneath(sub, floor_in(root, path, sub), cookie, out)
}

/// `Invalid` for a mount point, `NotFound` when no mount serves `path`.
fn backend_or_not_found(path: &[u8]) -> Result<(&'static dyn FileSystem, &[u8]), FsErr> {
    match backend_for_path(path) {
        Some((b, sub)) if !sub.is_empty() => Ok((b, sub)),
        Some(_) => Err(FsErr::Invalid),
        None => Err(FsErr::NotFound),
    }
}

/// `ReadOnly` before any stat. By name, a link-following backend beneath a floor is `Denied`.
/// Gate canary
/// `mutate-floor-canary` (never in a real build): neither check, and the
/// keys below are rooted at the mount.
fn mutate_checks(b: &'static dyn FileSystem, floor: usize, by_name: bool) -> Result<(), FsErr> {
    if cfg!(feature = "mutate-floor-canary") { return Ok(()); }
    if b.read_only() { return Err(FsErr::ReadOnly); }
    if by_name && floor > 0 && b.follows_links() { return Err(FsErr::Denied); }
    Ok(())
}

/// Key of `sub` under `floor`. `Invalid` if the backend cannot name it.
fn mutate_key(b: &'static dyn FileSystem, sub: &[u8], floor: usize) -> Result<InodeKey, FsErr> {
    let floor = if cfg!(feature = "mutate-floor-canary") { 0 } else { floor };
    b.key_for_beneath(sub, floor).ok_or(FsErr::Invalid)
}

pub fn vfs_mkdir(path: &[u8]) -> Result<(), FsErr> {
    vfs_mkdir_beneath(ROOT_DIR, path)
}

pub fn vfs_mkdir_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    // The mount point itself already exists.
    if sub.is_empty() { return Err(FsErr::Exists); }
    mutate_checks(b, floor_in(root, path, sub), true)?;
    b.mkdir(sub)
}

/// Unlink `path` after a stat: missing is `NotFound`, a directory is `IsDir`.
/// FAT32's unlink would free a directory chain while its entries are still listed. `Invalid` if no backend can name it, `Io` if the removal fails.
pub fn vfs_unlink(path: &[u8]) -> Result<(), FsErr> {
    vfs_unlink_beneath(ROOT_DIR, path)
}

/// [`vfs_unlink`] under `root`. A link that leaves it is `Denied` before the stat says whether it exists.
pub fn vfs_unlink_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), false)?;
    let key = mutate_key(b, sub, floor_in(root, path, sub))?;
    swapfile_guard(b, &key)?;
    let st = b.stat(&key)?;
    if st.is_dir { return Err(FsErr::IsDir); }
    delete_ok(b, DeleteOp::Unlink)?;
    // Again after the unlink: a write that raced the first drop would write the file back into existence.
    forget_name(b, &key);
    let r = b.unlink(&key);
    forget_name(b, &key);
    r
}

pub fn vfs_rmdir(path: &[u8]) -> Result<(), FsErr> {
    vfs_rmdir_beneath(ROOT_DIR, path)
}

pub fn vfs_rmdir_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), true)?;
    swapfile_guard_path(b, sub, true)?;
    b.rmdir(sub)
}

/// Rename within one mount. Across mounts is `Invalid`, POSIX `EXDEV`.
pub fn vfs_rename(from: &[u8], to: &[u8]) -> Result<(), FsErr> {
    vfs_rename_beneath(ROOT_DIR, from, to)
}

/// [`vfs_rename`] with both names under `root`.
pub fn vfs_rename_beneath(root: &[u8], from: &[u8], to: &[u8]) -> Result<(), FsErr> {
    let (bf, sf) = backend_or_not_found(from)?;
    let (bt, st) = backend_or_not_found(to)?;
    if !core::ptr::addr_eq(bf as *const dyn FileSystem, bt as *const dyn FileSystem) {
        return Err(FsErr::Invalid);
    }
    let (floor_f, floor_t) = (floor_in(root, from, sf), floor_in(root, to, st));
    mutate_checks(bf, floor_f.max(floor_t), true)?;
    // Flush before the name moves. Cached pages under either name are dropped after.
    swapfile_guard_path(bf, sf, true)?;
    swapfile_guard_path(bf, st, false)?;
    let keys = (mutate_key(bf, sf, floor_f).ok(), mutate_key(bf, st, floor_t).ok());
    // A rename onto a name that already holds a file deletes that file.
    if let Some(kt) = &keys.1 {
        if DELETE_GATE.is_set() && keys.0.as_ref() != Some(kt) && bf.stat(kt).is_ok() {
            delete_ok(bf, DeleteOp::Replace)?;
        }
    }
    if let Some(k) = &keys.0 {
        page_cache_flush_file(bf, k)?;
    }
    let r = bf.rename(sf, st);
    for k in [&keys.0, &keys.1].into_iter().flatten() {
        forget_name(bf, k);
    }
    r
}

/// Scratch name beside the target: 8.3 on every backend, and reserved.
/// One per directory is enough because replaces take [`REPLACE_LOCK`].
pub const REPLACE_TMP: &[u8] = b"AZREPL.TMP";

/// One replace at a time. A claim, not a `Mutex`: the holder waits on the device.
static REPLACE_LOCK: azos_sync::claim::Claim<()> = azos_sync::claim::Claim::new(());

/// Replace `path` (created if absent) so a power cut leaves the old contents or the new ones, whole. Never a mix and never an empty file in between.
/// `Invalid` for [`REPLACE_TMP`], `IsDir` for a directory, `NoSpace` on a short write. On failure the old file is untouched and the temp is removed.
pub fn vfs_replace_file(path: &[u8], data: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    // The kernel's own root: floor 0 is its authority.
    mutate_checks(b, 0, false)?;
    let key = b.key_for(sub).ok_or(FsErr::Invalid)?;
    if let Ok(st) = b.stat(&key) {
        if st.is_dir { return Err(FsErr::IsDir); }
    }
    let dir_len = sub.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
    let mut tmp = [0u8; 128];
    if dir_len + REPLACE_TMP.len() > tmp.len() { return Err(FsErr::NameTooLong); }
    tmp[..dir_len].copy_from_slice(&sub[..dir_len]);
    tmp[dir_len..dir_len + REPLACE_TMP.len()].copy_from_slice(REPLACE_TMP);
    let tmp = &tmp[..dir_len + REPLACE_TMP.len()];
    let tkey = b.key_for(tmp).ok_or(FsErr::Invalid)?;
    if tkey == key { return Err(FsErr::Invalid); }
    swapfile_guard(b, &key)?;
    // The temp name is unlinked, written and renamed onto `key`. A pinned swap file there would move under the pin.
    swapfile_guard(b, &tkey)?;

    let _one = REPLACE_LOCK.acquire();
    // Drop cached pages now and after the rename. A racing write would recreate the old file.
    forget_name(b, &key);
    if b.stat(&tkey).is_ok() {
        b.unlink(&tkey)?;
    }
    if cfg!(feature = "replace-in-place-canary") {
        // The non-atomic way: truncate the live name, write into it.
        let r = (|| -> Result<(), FsErr> {
            b.create(&key)?;
            b.truncate(&key, 0)?;
            if !data.is_empty() && b.write_at(&key, 0, data) != Ok(data.len()) { return Err(FsErr::Io); }
            b.fsync(&key)
        })();
        // The live name's bytes were rewritten in place behind the cache.
        page_cache_drop(b, Some(&key), 0);
        return r;
    }
    let staged = (|| -> Result<(), FsErr> {
        b.create(&tkey)?;
        if !data.is_empty() {
            match b.write_at(&tkey, 0, data) {
                Ok(n) if n == data.len() => {}
                Ok(_) => return Err(FsErr::NoSpace),
                Err(e) => return Err(e),
            }
        }
        if !cfg!(feature = "replace-no-fsync-canary") {
            b.fsync(&tkey)?;
        }
        b.rename(tmp, sub)
    })();
    if let Err(e) = staged {
        let _ = b.unlink(&tkey);
        return Err(e);
    }
    forget_name(b, &key);
    b.fsync(&key)
}

// While pinned, freeing, moving or rewriting the file or a directory above it returns `Busy`. Only [`vfs_swapfile_resize`] changes its blocks. Never unpinned.
struct SwapPin {
    fs: &'static dyn FileSystem,
    key: InodeKey,
}

static SWAPFILE: SpinLock<Option<SwapPin>> = SpinLock::new(None);
/// A swap file is pinned: the guards below skip the lock until one is.
static SWAPFILE_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// True if `key` is the pinned file, or (`tree`) a directory above it.
/// A rename or rmdir of a parent would take the file's name away.
fn swapfile_covers(fs: &'static dyn FileSystem, key: &InodeKey, tree: bool) -> bool {
    if !SWAPFILE_ON.load(core::sync::atomic::Ordering::Acquire) {
        return false;
    }
    let g = SWAPFILE.lock();
    let Some(p) = g.as_ref() else { return false };
    if !core::ptr::addr_eq(p.fs as *const dyn FileSystem, fs as *const dyn FileSystem) || p.fs.fs_type() != fs.fs_type() {
        return false;
    }
    if p.key == *key {
        return true;
    }
    let n = key.bytes.iter().position(|&c| c == 0).unwrap_or(INODE_KEY_LEN);
    tree && n != 0 && n < INODE_KEY_LEN && p.key.bytes[..n] == key.bytes[..n] && p.key.bytes[n] == b'/'
}

fn swapfile_guard(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    if swapfile_covers(b, key, false) { Err(FsErr::Busy) } else { Ok(()) }
}

pub(super) fn swapfile_guard_path(b: &'static dyn FileSystem, sub: &[u8], tree: bool) -> Result<(), FsErr> {
    if !SWAPFILE_ON.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    match b.key_for(sub) {
        Some(k) if swapfile_covers(b, &k, tree) => Err(FsErr::Busy),
        _ => Ok(()),
    }
}

/// Create or empty `path` and pin it. Emptied so the last boot's raw blocks are not under checksums.
/// `Unsupported` if the backend cannot map a file to sectors. `Busy` if one is already pinned.
pub fn vfs_swapfile_open(path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    let key = b.key_for(sub).ok_or(FsErr::Invalid)?;
    if let Ok(st) = b.stat(&key) {
        if st.is_dir { return Err(FsErr::IsDir); }
    }
    {
        let mut g = SWAPFILE.lock();
        if g.is_some() { return Err(FsErr::Busy); }
        *g = Some(SwapPin { fs: b, key });
        SWAPFILE_ON.store(true, core::sync::atomic::Ordering::Release);
    }
    let r = (|| -> Result<(), FsErr> {
        // Nothing of an older file under this name stays in the cache.
        page_cache_drop(b, Some(&key), 0);
        b.create(&key)?;
        b.truncate(&key, 0)?;
        b.swap_runs(&key, 0, &mut [])?;
        b.fsync(&key)
    })();
    if r.is_err() {
        *SWAPFILE.lock() = None;
        SWAPFILE_ON.store(false, core::sync::atomic::Ordering::Release);
    }
    r
}

/// The pinned file's backend and key (`NotFound`: none).
fn swapfile() -> Result<(&'static dyn FileSystem, InodeKey), FsErr> {
    let g = SWAPFILE.lock();
    g.as_ref().map(|p| (p.fs, p.key)).ok_or(FsErr::NotFound)
}

/// Grow or shrink the swap file to `len`, every block allocated and durable.
/// Blocks below `min(old, len)` stay put, so runs already read remain valid. One resize at a time, no lock held here.
pub fn vfs_swapfile_resize(len: u64) -> Result<(), FsErr> {
    let (b, key) = swapfile()?;
    let r = b.swap_resize(&key, len);
    // The backend moved blocks behind the cache; none of its pages is the file's.
    page_cache_drop(b, Some(&key), 0);
    r
}

/// Sector runs covering the swap file's first `len` bytes.
pub fn vfs_swapfile_runs(len: u64, out: &mut [SectorRun]) -> Result<usize, FsErr> {
    let (b, key) = swapfile()?;
    b.swap_runs(&key, len, out)
}

pub fn vfs_truncate(path: &[u8], len: u64) -> Result<(), FsErr> {
    vfs_truncate_beneath(ROOT_DIR, path, len)
}

pub fn vfs_truncate_beneath(root: &[u8], path: &[u8], len: u64) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), false)?;
    let key = mutate_key(b, sub, floor_in(root, path, sub))?;
    swapfile_guard(b, &key)?;
    // Only a cut below the file's size takes data away.
    if DELETE_GATE.is_set() && b.stat(&key).is_ok_and(|st| len < st.size) {
        delete_ok(b, DeleteOp::Truncate)?;
    }
    // FAT32 rewrites the head behind the cache and leaves cached pages past the new end.
    page_cache_flush_file(b, &key)?;
    let r = b.truncate(&key, len);
    page_cache_drop(b, Some(&key), 0);
    r
}

/// Make `fd` durable. A proxy's dirty buffer is written first, then the backend's `fsync`.
pub fn vfs_fsync<const N: usize>(table: &mut FdTableN<N>, fd: i32) -> Result<(), FsErr> {
    if fd < 0 || fd as usize >= N { return Err(FsErr::Invalid); }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return Err(FsErr::Invalid); }
    let idx = table.fds[fd as usize].inode_idx;
    if idx == NO_IDX || idx as usize >= MAX_FILES { return Err(FsErr::Invalid); }
    let (backing, data_ptr, size) = {
        let fs = FS.lock();
        let n = &fs.inodes[idx as usize];
        (n.backing, n.data, n.size)
    };
    let backend = match backing.fs { Some(b) => b, None => return Ok(()) };
    if backing.dirty {
        let slice: &[u8] = if size > 0 && !data_ptr.is_null() {
            // Safety: as in `vfs_close`, the descriptor keeps the inode alive.
            unsafe { core::slice::from_raw_parts(data_ptr, size as usize) }
        } else {
            &[]
        };
        backend.write_all(&backing.key, slice)?;
        FS.lock().inodes[idx as usize].backing.dirty = false;
    }
    // Cached pages reach the backend before it is made durable.
    page_cache_fsync(backend, &backing.key)?;
    backend.fsync(&backing.key)
}


/// [`vfs_fsync`] split so the table lock is not held across the device.
/// [`fd_fsync_begin`] lends the descriptor under the lock. [`fd_fsync_finish`] syncs outside it.
pub struct FsyncWork {
    lone: LoneFd,
}

/// Lend `fd` for [`fd_fsync_finish`]. `Err` if there is nothing to lend, or a proxy holds unwritten bytes.
pub fn fd_fsync_begin<const N: usize>(table: &FdTableN<N>, fd: i32) -> Result<FsyncWork, FsErr> {
    if fd < 0 || fd as usize >= N { return Err(FsErr::Invalid); }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return Err(FsErr::Invalid); }
    let idx = table.fds[fd as usize].inode_idx;
    if idx == NO_IDX || idx as usize >= MAX_FILES { return Err(FsErr::Invalid); }
    let (lone, _) = fd_lend(table, fd).ok_or(FsErr::Invalid)?;
    let mut work = FsyncWork { lone };
    let backing = FS.lock().inodes[idx as usize].backing;
    // Writable backends stream, so there is nothing to copy out. A proxy holding bytes does not. Writing it would wait under this lock, so fsync is refused.
    if backing.fs.is_some() && backing.dirty && !backing.streaming {
        fd_free(&mut work.lone, 0);
        return Err(FsErr::Unsupported);
    }
    Ok(work)
}

/// Finish [`fd_fsync_begin`] with the table lock released.
pub fn fd_fsync_finish(mut work: FsyncWork) -> Result<(), FsErr> {
    let idx = work.lone.fds[0].inode_idx;
    let backing = FS.lock().inodes[idx as usize].backing;
    let r = match backing.fs {
        None => Ok(()),
        Some(backend) => page_cache_fsync(backend, &backing.key)
            .and_then(|()| backend.fsync(&backing.key)),
    };
    // Last reference: the descriptor was closed during the sync, so close it here. Nothing else can reach the inode.
    let last = FS.lock().inodes[idx as usize].ref_count <= 1;
    if last {
        let _ = vfs_close(&mut work.lone, 0);
    } else {
        fd_free(&mut work.lone, 0);
    }
    r
}

/// What [`vfs_sync_all`] did: every distinct mounted backend was asked once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncAll {
    /// Backends asked. One volume mounted twice counts once.
    pub volumes: u32,
    /// Sync failed, including a flush the device could not confirm.
    pub failed: u32,
    /// Ticketed flush still running when `expired` fired. Left running, not waited for.
    pub timed_out: u32,
}

/// Distinct mounted backends in mount order, copied out under the table lock.
fn mounted_volumes(out: &mut [&'static dyn FileSystem; MAX_MOUNTS]) -> usize {
    let fs = FS.lock();
    let mut n = 0;
    for m in &fs.mounts[..fs.mount_count.min(MAX_MOUNTS)] {
        let Some(b) = m.fs.filter(|_| m.active) else { continue };
        let seen = out[..n].iter()
            .any(|o| core::ptr::addr_eq(*o as *const dyn FileSystem, b as *const dyn FileSystem));
        if !seen {
            out[n] = b;
            n += 1;
        }
    }
    n
}

/// Make each volume durable. A ticketed flush waits until `expired`, calling `pause` between looks.
/// Anything else syncs inline. Every volume is asked.
pub fn sync_volumes(
    volumes: &[&'static dyn FileSystem],
    expired: &dyn Fn() -> bool,
    pause: &dyn Fn(),
) -> SyncAll {
    let mut r = SyncAll { volumes: volumes.len() as u32, ..SyncAll::default() };
    for b in volumes {
        let ok = match b.flush_request() {
            None => b.sync().is_ok(),
            Some(t) => loop {
                match b.flush_done(t) {
                    Some(done) => break done.is_ok(),
                    None if expired() => {
                        r.timed_out += 1;
                        break true;
                    }
                    None => pause(),
                }
            },
        };
        if !ok {
            r.failed += 1;
        }
    }
    r
}

/// Mounted volumes on the block medium. An opener keeps the disk's driver from letting go.
pub fn vfs_block_mounts() -> usize {
    let fs = FS.lock();
    fs.mounts[..fs.mount_count.min(MAX_MOUNTS)]
        .iter()
        .filter(|m| m.active && matches!(m.fs_type, FS_TYPE_FAT32 | FS_TYPE_AZVOL))
        .count()
}

/// [`sync_volumes`] over the mount table, for power-off, reboot and `Power::sync`.
/// `expired` bounds ticketed flushes. An inline sync is bounded by the device.
pub fn vfs_sync_all(expired: &dyn Fn() -> bool, pause: &dyn Fn()) -> SyncAll {
    // The entries past `n` are filler, never read.
    let mut volumes: [&'static dyn FileSystem; MAX_MOUNTS] = [&FAT32_FS; MAX_MOUNTS];
    let n = mounted_volumes(&mut volumes);
    sync_volumes(&volumes[..n], expired, pause)
}
