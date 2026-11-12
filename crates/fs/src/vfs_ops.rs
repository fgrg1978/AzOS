// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ─── Path operations over the trait ──────────────────────────
//
// Each routes a path to the backend mounted under it. They
// are the VFS half of the trait methods above: the `*at` node ops reach them
// with the path their name joins to beneath a directory handle.

/// `S_IFCHR`: a stream node, what an endpoint server reports as
/// `NodeKind::Stream`.
pub const S_IFCHR: u32 = 0o020000;

/// Size, type and metadata of the file or directory at `path`.
pub fn vfs_stat(path: &[u8]) -> Option<FileStat> {
    vfs_stat_beneath(ROOT_DIR, path).ok()
}

/// [`vfs_stat`] for a caller whose authority is the directory `root`: a
/// backend that follows links itself refuses one that leaves it.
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

/// Capacity and free space of the filesystem `path` is on.
pub fn vfs_statfs(path: &[u8]) -> Result<StatFs, FsErr> {
    vfs_statfs_beneath(ROOT_DIR, path)
}

/// [`vfs_statfs`] for a caller whose authority is the directory `root`.
pub fn vfs_statfs_beneath(root: &[u8], path: &[u8]) -> Result<StatFs, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    backend.statfs_beneath(sub, floor_in(root, path, sub))
}

/// Check the volume mounted at `path` ([`FileSystem::check`]). `path` names
/// the mount point itself: a path inside a volume, or one that names no
/// mounted backend, is `NotFound`.
pub fn vfs_check(path: &[u8], scrub: bool) -> Result<FsCheck, FsErr> {
    match backend_for_path(path) {
        Some((backend, b"")) => backend.check(scrub),
        _ => Err(FsErr::NotFound),
    }
}

/// The entry of directory `path` at or after `cookie`; see
/// [`FileSystem::readdir`].
pub fn vfs_readdir(path: &[u8], cookie: u64, out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
    vfs_readdir_beneath(ROOT_DIR, path, cookie, out)
}

/// [`vfs_readdir`] for a caller whose authority is the directory `root`.
pub fn vfs_readdir_beneath(root: &[u8], path: &[u8], cookie: u64, out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    backend.readdir_beneath(sub, floor_in(root, path, sub), cookie, out)
}

/// The backend and in-mount path for `path`; `Invalid` for a mount point
/// itself, `NotFound` for a path no mount serves.
fn backend_or_not_found(path: &[u8]) -> Result<(&'static dyn FileSystem, &[u8]), FsErr> {
    match backend_for_path(path) {
        Some((b, sub)) if !sub.is_empty() => Ok((b, sub)),
        Some(_) => Err(FsErr::Invalid),
        None => Err(FsErr::NotFound),
    }
}

/// The checks every op that changes the tree makes before it stats or
/// changes anything, for a caller rooted `floor` components below the
/// mount: a volume that refuses every write is `ReadOnly` (before any stat,
/// so a refused caller learns nothing about what is there); a backend that
/// follows links (`FileSystem::follows_links`) is `Denied` beneath a floor
/// when the op reaches it by name, which carries no floor. Gate canary
/// `mutate-floor-canary` (never in a real build): neither check, and the
/// keys below are rooted at the mount.
fn mutate_checks(b: &'static dyn FileSystem, floor: usize, by_name: bool) -> Result<(), FsErr> {
    if cfg!(feature = "mutate-floor-canary") { return Ok(()); }
    if b.read_only() { return Err(FsErr::ReadOnly); }
    if by_name && floor > 0 && b.follows_links() { return Err(FsErr::Denied); }
    Ok(())
}

/// The key of `sub` for a caller rooted `floor` components below the
/// mount, for the ops that change the tree; `Invalid` for a name the backend
/// cannot give.
fn mutate_key(b: &'static dyn FileSystem, sub: &[u8], floor: usize) -> Result<InodeKey, FsErr> {
    let floor = if cfg!(feature = "mutate-floor-canary") { 0 } else { floor };
    b.key_for_beneath(sub, floor).ok_or(FsErr::Invalid)
}

/// Create a directory: the backend's `mkdir`, for the kernel's own root.
pub fn vfs_mkdir(path: &[u8]) -> Result<(), FsErr> {
    vfs_mkdir_beneath(ROOT_DIR, path)
}

/// [`vfs_mkdir`] for a caller whose authority is the directory `root`.
pub fn vfs_mkdir_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    // The mount point itself already exists.
    if sub.is_empty() { return Err(FsErr::Exists); }
    mutate_checks(b, floor_in(root, path, sub), true)?;
    b.mkdir(sub)
}

/// Remove the file at `path`: the backend's `unlink`, after a
/// stat so a missing entry answers `NotFound` and a directory `IsDir` (the
/// backend's `unlink` takes either; FAT32's would free a directory's chain
/// with its contents still listed). `Invalid` for a path no backend can name,
/// a failed removal `Io`.
pub fn vfs_unlink(path: &[u8]) -> Result<(), FsErr> {
    vfs_unlink_beneath(ROOT_DIR, path)
}

/// [`vfs_unlink`] for a caller whose authority is the directory `root`:
/// the stat and the removal carry its floor, so a backend that follows
/// links refuses (`Denied`) a link that leaves it before saying whether it
/// is there.
pub fn vfs_unlink_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), false)?;
    let key = mutate_key(b, sub, floor_in(root, path, sub))?;
    swapfile_guard(b, &key)?;
    let st = b.stat(&key)?;
    if st.is_dir { return Err(FsErr::IsDir); }
    delete_ok(b, DeleteOp::Unlink)?;
    // Before and after: a write that raced the first drop would leave
    // dirty pages whose write-back creates the file again.
    forget_name(b, &key);
    let r = b.unlink(&key);
    forget_name(b, &key);
    r
}

/// Remove an empty directory, for the kernel's own root.
pub fn vfs_rmdir(path: &[u8]) -> Result<(), FsErr> {
    vfs_rmdir_beneath(ROOT_DIR, path)
}

/// [`vfs_rmdir`] for a caller whose authority is the directory `root`.
pub fn vfs_rmdir_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), true)?;
    swapfile_guard_path(b, sub, true)?;
    b.rmdir(sub)
}

/// Rename within one mounted filesystem, for the kernel's own root. Across
/// mounts: `Invalid` (no cross-device rename, as POSIX's `EXDEV`).
pub fn vfs_rename(from: &[u8], to: &[u8]) -> Result<(), FsErr> {
    vfs_rename_beneath(ROOT_DIR, from, to)
}

/// [`vfs_rename`] for a caller whose authority is the directory `root`
/// (both names beneath it).
pub fn vfs_rename_beneath(root: &[u8], from: &[u8], to: &[u8]) -> Result<(), FsErr> {
    let (bf, sf) = backend_or_not_found(from)?;
    let (bt, st) = backend_or_not_found(to)?;
    if !core::ptr::addr_eq(bf as *const dyn FileSystem, bt as *const dyn FileSystem) {
        return Err(FsErr::Invalid);
    }
    let (floor_f, floor_t) = (floor_in(root, from, sf), floor_in(root, to, st));
    mutate_checks(bf, floor_f.max(floor_t), true)?;
    // The source's bytes reach the file before it moves; the pages cached
    // under either name are not the file's any more once it has.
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

/// The scratch name [`vfs_replace_file`] writes the new contents under: next
/// to the target (same directory, so the rename never crosses one), a valid
/// 8.3 name on every backend, and RESERVED: a target with this name is
/// refused. One name per directory is enough because replaces are serialised
/// ([`REPLACE_LOCK`]).
pub const REPLACE_TMP: &[u8] = b"AZREPL.TMP";

/// One replace at a time: they share [`REPLACE_TMP`]. A claim, not a `Mutex`:
/// the holder waits on the device.
static REPLACE_LOCK: azos_sync::claim::Claim<()> = azos_sync::claim::Claim::new(());

/// Replace the whole contents of the file at `path` (created if absent) with
/// `data` so that a power cut leaves the old contents or the new ones, whole,
/// never a mix and never an empty file in between. For the writers that keep
/// small state a restart must find intact (configuration, topology, boot
/// metadata, a log's rotated copy); in-crate only, there is no syscall for it.
///
/// The recipe, each step through the backend's own ordered paths:
///  1. any leftover [`REPLACE_TMP`] (an earlier cut, a failed replace) is
///     removed;
///  2. the new contents are written to [`REPLACE_TMP`]: its data, then its
///     FAT chain, then its directory entry (FAT32: `write_at`);
///  3. the temp file is made durable (`fsync`): data, chain and entry are on
///     the medium BEFORE the live name can point at them;
///  4. `rename` temp over the live name: one journaled step when the name
///     exists, one entry rewrite when it does not;
///  5. `fsync` again, so the new name is durable when this returns.
/// A cut before 4 lands leaves the old file (and possibly a temp file that
/// step 1 of the next replace removes); a cut after leaves the new one.
///
/// `path` must name a file the backend can rename within its directory (FAT32:
/// 8.3 names in any directory, as `rename`). `Invalid` for a path that is the
/// reserved temp name, `IsDir` for a directory; a short write is `NoSpace`.
/// On failure the old file is untouched and the temp is removed best effort.
pub fn vfs_replace_file(path: &[u8], data: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    // The kernel's own root: floor 0 is its authority.
    mutate_checks(b, 0, false)?;
    let key = b.key_for(sub).ok_or(FsErr::Invalid)?;
    if let Ok(st) = b.stat(&key) {
        if st.is_dir { return Err(FsErr::IsDir); }
    }
    // The temp name: `sub`'s directory part + REPLACE_TMP.
    let dir_len = sub.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
    let mut tmp = [0u8; 128];
    if dir_len + REPLACE_TMP.len() > tmp.len() { return Err(FsErr::NameTooLong); }
    tmp[..dir_len].copy_from_slice(&sub[..dir_len]);
    tmp[dir_len..dir_len + REPLACE_TMP.len()].copy_from_slice(REPLACE_TMP);
    let tmp = &tmp[..dir_len + REPLACE_TMP.len()];
    let tkey = b.key_for(tmp).ok_or(FsErr::Invalid)?;
    if tkey == key { return Err(FsErr::Invalid); }
    swapfile_guard(b, &key)?;
    // The temp name is unlinked, written and renamed over `key`: a pinned swap
    // file with that name would have its blocks freed or moved under the pin.
    swapfile_guard(b, &tkey)?;

    let _one = REPLACE_LOCK.acquire();
    // The live name's cached pages are about to be the old file's: gone with
    // the rename (dropped again after it, for a write that raced this one).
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

// ── The swap file (Kconfig `MM_SWAP_BACKEND_FILE`) ───────────────────────────
//
// The swap layer (`crates/core/mm/src/swap.rs`) writes a file's blocks
// directly, by sector, as the partition backend writes its partition: the file
// is a run table plus the promise that the filesystem never moves a block of
// it. The promise is the pin: while a file is the swap file, every path that
// could free, move or rewrite it answers `Busy` (the way a running executable
// answers `ETXTBSY`): open, unlink, truncate, rename of it or of a directory
// above it, replace. Only [`vfs_swapfile_resize`] changes its blocks. One swap
// file per boot; it is never unpinned (swap does not turn off).

/// The pinned swap file: its backend and key.
struct SwapPin {
    fs: &'static dyn FileSystem,
    key: InodeKey,
}

static SWAPFILE: SpinLock<Option<SwapPin>> = SpinLock::new(None);
/// A swap file is pinned: the guards below skip the lock until one is.
static SWAPFILE_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Does `key` on `fs` name the pinned file, or (`tree`) a directory above it?
/// A backend whose rename of a directory copies the tree, azvol, would free
/// the blocks the swap layer writes, so a rename and an rmdir ask for the tree.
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

/// `Busy` when `key` on `b` is the swap file.
fn swapfile_guard(b: &'static dyn FileSystem, key: &InodeKey) -> Result<(), FsErr> {
    if swapfile_covers(b, key, false) { Err(FsErr::Busy) } else { Ok(()) }
}

/// `Busy` when the in-mount path `sub` on `b` is the swap file, or (`tree`) a
/// directory above it.
pub(super) fn swapfile_guard_path(b: &'static dyn FileSystem, sub: &[u8], tree: bool) -> Result<(), FsErr> {
    if !SWAPFILE_ON.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    match b.key_for(sub) {
        Some(k) if swapfile_covers(b, &k, tree) => Err(FsErr::Busy),
        _ => Ok(()),
    }
}

/// Make the file at `path` the swap file: created if absent, emptied if not
/// (swap does not survive a reboot, and an empty start is what leaves nothing
/// of the last boot's raw blocks under the filesystem's checksums), and
/// pinned. A backend that cannot map a file to sectors answers `Unsupported`.
/// `Busy` when a swap file is already pinned. Boot-time, before any task.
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

/// Make the swap file `len` bytes long, every block allocated, and durable:
/// a grow appends zeroed blocks, a shrink frees the tail. Waits on the
/// device; the caller holds no lock and runs one resize at a time (the swap
/// layer's `resizing` flag). The old blocks keep their place, so runs
/// already read for the first `min(old, len)` bytes stay valid.
pub fn vfs_swapfile_resize(len: u64) -> Result<(), FsErr> {
    let (b, key) = swapfile()?;
    let r = b.swap_resize(&key, len);
    // The backend moved blocks behind the cache; none of its pages is the file's.
    page_cache_drop(b, Some(&key), 0);
    r
}

/// The sector runs under the swap file's first `len` bytes (see
/// [`FileSystem::swap_runs`]).
pub fn vfs_swapfile_runs(len: u64, out: &mut [SectorRun]) -> Result<usize, FsErr> {
    let (b, key) = swapfile()?;
    b.swap_runs(&key, len, out)
}

/// Set the size of the file at `path` under a mount, for the kernel's own
/// root.
pub fn vfs_truncate(path: &[u8], len: u64) -> Result<(), FsErr> {
    vfs_truncate_beneath(ROOT_DIR, path, len)
}

/// [`vfs_truncate`] for a caller whose authority is the directory `root`.
pub fn vfs_truncate_beneath(root: &[u8], path: &[u8], len: u64) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), false)?;
    let key = mutate_key(b, sub, floor_in(root, path, sub))?;
    swapfile_guard(b, &key)?;
    // Only a cut below the file's size takes data away.
    if DELETE_GATE.is_set() && b.stat(&key).is_ok_and(|st| len < st.size) {
        delete_ok(b, DeleteOp::Truncate)?;
    }
    // The truncate reads the file's bytes behind the cache (FAT32 keeps the
    // head and rewrites it) and leaves the cached tail past the new end.
    page_cache_flush_file(b, &key)?;
    let r = b.truncate(&key, len);
    page_cache_drop(b, Some(&key), 0);
    r
}

/// Make the writes through descriptor `fd` durable. A proxy inode's dirty
/// buffer is written first (as a close would), then the backend's `fsync`.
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
    // The cached pages of the file reach the backend, then it is made durable.
    page_cache_fsync(backend, &backing.key)?;
    backend.fsync(&backing.key)
}


/// [`vfs_fsync`] in two halves, for a table whose lock must not be held
/// across the device. Under the lock, [`fd_fsync_begin`]
/// lends the descriptor (its inode stays alive); outside it,
/// [`fd_fsync_finish`] asks the backend to make the file durable.
pub struct FsyncWork {
    lone: LoneFd,
}

/// First half of [`vfs_fsync`] (see [`FsyncWork`]): `Err` when there is
/// nothing to lend, or the file is a proxy holding unwritten bytes.
pub fn fd_fsync_begin<const N: usize>(table: &FdTableN<N>, fd: i32) -> Result<FsyncWork, FsErr> {
    if fd < 0 || fd as usize >= N { return Err(FsErr::Invalid); }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return Err(FsErr::Invalid); }
    let idx = table.fds[fd as usize].inode_idx;
    if idx == NO_IDX || idx as usize >= MAX_FILES { return Err(FsErr::Invalid); }
    let (lone, _) = fd_lend(table, fd).ok_or(FsErr::Invalid)?;
    let mut work = FsyncWork { lone };
    let backing = FS.lock().inodes[idx as usize].backing;
    // No heap copy of the file. Every writable backend streams
    // (FAT32's writes go in place through its write-back cache, tmpfs is
    // RAM), so the fsync below has nothing to carry: `backend.fsync` writes
    // the cache back and flushes. A proxy with bytes held back is a backend
    // that does not stream; writing it would mean waiting on the device
    // under this table's lock (F1), so its fsync is refused instead.
    if backing.fs.is_some() && backing.dirty && !backing.streaming {
        fd_free(&mut work.lone, 0);
        return Err(FsErr::Unsupported);
    }
    Ok(work)
}

/// Second half of [`vfs_fsync`], with the table's lock released.
pub fn fd_fsync_finish(mut work: FsyncWork) -> Result<(), FsErr> {
    let idx = work.lone.fds[0].inode_idx;
    let backing = FS.lock().inodes[idx as usize].backing;
    let r = match backing.fs {
        None => Ok(()),
        Some(backend) => page_cache_fsync(backend, &backing.key)
            .and_then(|()| backend.fsync(&backing.key)),
    };
    // The lent reference. If it is the last one (the descriptor was closed
    // during the sync), its close runs here; nobody else can reach the
    // inode any more, so it needs no lock.
    let last = FS.lock().inodes[idx as usize].ref_count <= 1;
    if last {
        let _ = vfs_close(&mut work.lone, 0);
    } else {
        fd_free(&mut work.lone, 0);
    }
    r
}

// ─── Every volume made durable (orderly power-off, `Power::sync`) ────────────

/// What [`vfs_sync_all`] did: every distinct mounted backend was asked once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncAll {
    /// Backends asked (a backend mounted at two points is one volume).
    pub volumes: u32,
    /// Of those, the ones whose sync failed (the device could not confirm the
    /// flush included).
    pub failed: u32,
    /// Of those, the ones whose ticketed flush had not completed when
    /// `expired` said the time was up: left running, not waited for.
    pub timed_out: u32,
}

/// Every mounted backend once, in mount order: copied out under the table's
/// lock, which no backend call is made under.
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

/// Make each of `volumes` durable: a backend with a ticketed flush
/// ([`FileSystem::flush_request`], FAT32's `fs-wb` task does the I/O) is
/// waited for, calling `pause` between looks, until it answers or `expired`
/// says the time is up; any other backend is synced inline
/// ([`FileSystem::sync`], which for FAT32 also writes the page cache back).
/// Every volume is asked, whatever an earlier one answered.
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

/// Mounted volumes that live on the block medium (azvol): an opener
/// that keeps the disk's driver from letting go of it.
pub fn vfs_block_mounts() -> usize {
    let fs = FS.lock();
    fs.mounts[..fs.mount_count.min(MAX_MOUNTS)]
        .iter()
        .filter(|m| m.active && matches!(m.fs_type, FS_TYPE_FAT32 | FS_TYPE_AZVOL))
        .count()
}

/// Make every mounted volume durable ([`sync_volumes`] over the mount table):
/// the kernel's orderly power-off and reboot, and the `Power` interface's
/// `sync`. Bounded by `expired` for the backends that flush on a task of their
/// own; an inline sync is bounded by the device's own command budgets.
pub fn vfs_sync_all(expired: &dyn Fn() -> bool, pause: &dyn Fn()) -> SyncAll {
    // The entries past `n` are filler, never read.
    let mut volumes: [&'static dyn FileSystem; MAX_MOUNTS] = [&FAT32_FS; MAX_MOUNTS];
    let n = mounted_volumes(&mut volumes);
    sync_volumes(&volumes[..n], expired, pause)
}
