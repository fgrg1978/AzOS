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
    entry_from(backend, sub, floor_in(root, path, sub), cookie, out)
}

/// The one entry of `dir` on `b` at `cookie` and the cookie after it.
pub fn entry_from(b: &dyn FileSystem, dir: &[u8], floor: usize, cookie: u64, out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
    let mut after = None;
    b.readdir_each_beneath(dir, floor, cookie, &mut |e, next| {
        if after.is_some() { return false; }
        *out = *e;
        after = Some(next);
        true
    })?;
    Ok(after)
}

/// The entries of `path` from `cookie` on, in one pass ([`FileSystem::readdir_each`]).
pub fn vfs_readdir_each(root: &[u8], path: &[u8], cookie: u64, each: DirEach<'_>) -> Result<bool, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    backend.readdir_each_beneath(sub, floor_in(root, path, sub), cookie, each)
}

/// What [`vfs_read_whole`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WholeFile {
    /// No file of that name.
    Absent,
    /// The name or the bytes could not be read: neither absent nor empty.
    Failed,
    /// It does not fit the buffer.
    TooLarge,
    /// This many bytes, all of the file.
    Read(usize),
}

/// All of `path` into `dst`, in reads of at most `run` bytes, each handed to `sink`. `sink` may have seen a prefix of a file
/// that then fails or does not fit.
pub fn vfs_read_whole(path: &[u8], dst: &mut [u8], run: usize, sink: &mut dyn FnMut(&[u8])) -> WholeFile {
    let mut table = ScratchFds::new();
    let fd = vfs_open(&mut table, path, O_RDONLY);
    if fd < 0 {
        return match vfs_stat_beneath(ROOT_DIR, path) {
            Err(FsErr::NotFound | FsErr::NotDir) => WholeFile::Absent,
            _ => WholeFile::Failed,
        };
    }
    let mut n = 0usize;
    let found = loop {
        let room = &mut dst[n..];
        if room.is_empty() {
            let mut probe = [0u8; 1];
            break match vfs_read(&mut table, fd, probe.as_mut_ptr(), 1) {
                0 => WholeFile::Read(n),
                r if r < 0 => WholeFile::Failed,
                _ => WholeFile::TooLarge,
            };
        }
        let want = room.len().min(run.max(1));
        match vfs_read(&mut table, fd, room.as_mut_ptr(), want) {
            0 => break WholeFile::Read(n),
            r if r < 0 && !cfg!(feature = "whole-read-prefix-canary") => break WholeFile::Failed,
            r if r < 0 => break WholeFile::Read(n),
            r => {
                let got = (r as usize).min(want);
                sink(&room[..got]);
                n += got;
            }
        }
    };
    vfs_close(&mut table, fd);
    found
}

/// [`vfs_read_whole`] of at most `max` bytes into a buffer of its own, which then holds the file, or the first `max` bytes of
/// one that is too large, or nothing. A heap with no room for the buffer is a failed read.
pub fn vfs_read_owned(path: &[u8], max: usize) -> (WholeFile, alloc::vec::Vec<u8>) {
    let mut buf = alloc::vec::Vec::new();
    if buf.try_reserve_exact(max).is_err() {
        return (WholeFile::Failed, buf);
    }
    buf.resize(max, 0);
    let found = vfs_read_whole(path, &mut buf, usize::MAX, &mut |_| {});
    buf.truncate(match found {
        WholeFile::Read(n) => n,
        WholeFile::TooLarge => max,
        WholeFile::Absent | WholeFile::Failed => 0,
    });
    (found, buf)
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
    name_ok(b, sub, NameOp::Mkdir)?;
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
    name_ok(b, sub, NameOp::Unlink)?;
    let key = mutate_key(b, sub, floor_in(root, path, sub))?;
    swapfile_guard(b, &key)?;
    let st = b.stat(&key)?;
    if st.is_dir { return Err(FsErr::IsDir); }
    delete_ok(b, DeleteOp::Unlink)?;
    let _turn = writers::hold_name(b, &key);
    forget_name(b, &key);
    let r = b.unlink(&key);
    // Again: a mapping can dirty a page in between.
    forget_name(b, &key);
    if r.is_ok() { rekey_open(b, &|k| (*k == key).then_some(GONE_KEY)); }
    r
}

/// Give the open files and cached objects of `b` the key `to` answers for the one they have. The names' turns are the caller's.
/// Canary `gone-name-comes-back-canary`: they keep the path, and answer for whatever file has it next.
fn rekey_open(b: &'static dyn FileSystem, to: &dyn Fn(&InodeKey) -> Option<InodeKey>) {
    if b.keys_follow_file() || cfg!(feature = "gone-name-comes-back-canary") { return; }
    for n in FS.lock().inodes.iter_mut() {
        if n.backing.fs.is_some_and(|f| same_backend(f, b)) {
            if let Some(k) = to(&n.backing.key) { n.backing.key = k; }
        }
    }
    cache::rekey(b, to);
}

/// The key of `k`, a file under the directory `from`, once that is `to`. [`GONE_KEY`] when the new path is too long to be one.
fn key_moved_under(from: &InodeKey, to: &InodeKey, k: &InodeKey) -> Option<InodeKey> {
    let text = |k: &'_ InodeKey| k.bytes.iter().position(|&c| c == 0).unwrap_or(INODE_KEY_LEN);
    let (f, t, n) = (text(from), text(to), text(k));
    if f == 0 || n <= f || k.bytes[..f] != from.bytes[..f] || k.bytes[f] != b'/' { return None; }
    let rest = &k.bytes[f..n];
    if t + rest.len() >= PATH_KEY_LEN { return Some(GONE_KEY); }
    let mut moved = ZEROED_KEY;
    moved.bytes[..t].copy_from_slice(&to.bytes[..t]);
    moved.bytes[t..t + rest.len()].copy_from_slice(rest);
    Some(moved)
}

/// Open files after `from` became `to`: it and what was under it go along, and what `to` named is gone. Whether it was a directory is
/// not asked: the caller only knows what it was before it waited, and a file has nothing under it.
fn rekey_renamed(b: &'static dyn FileSystem, from: &InodeKey, to: &InodeKey) {
    if from == to { return; }
    rekey_open(b, &|k| match k {
        k if k == from => Some(*to),
        k if k == to => Some(GONE_KEY),
        _ => key_moved_under(from, to, k),
    });
}

pub fn vfs_rmdir(path: &[u8]) -> Result<(), FsErr> {
    vfs_rmdir_beneath(ROOT_DIR, path)
}

pub fn vfs_rmdir_beneath(root: &[u8], path: &[u8]) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    mutate_checks(b, floor_in(root, path, sub), true)?;
    name_ok(b, sub, NameOp::Rmdir)?;
    swapfile_guard_path(b, sub, true)?;
    b.rmdir(sub)
}

/// Rename within one mount, replacing a file. Across mounts is `CrossDevice`.
pub fn vfs_rename(from: &[u8], to: &[u8]) -> Result<(), FsErr> {
    vfs_rename_beneath(ROOT_DIR, from, to)
}

/// [`vfs_rename`] with both names under `root`.
pub fn vfs_rename_beneath(root: &[u8], from: &[u8], to: &[u8]) -> Result<(), FsErr> {
    vfs_rename_as(root, from, to, RenameMode::Replace)
}

/// [`vfs_rename_beneath`] as `mode` says ([`FileSystem::rename_as`]).
pub fn vfs_rename_as(root: &[u8], from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), FsErr> {
    let (bf, sf) = backend_or_not_found(from)?;
    let (bt, st) = backend_or_not_found(to)?;
    if !core::ptr::addr_eq(bf as *const dyn FileSystem, bt as *const dyn FileSystem) {
        return Err(FsErr::CrossDevice);
    }
    let (floor_f, floor_t) = (floor_in(root, from, sf), floor_in(root, to, st));
    mutate_checks(bf, floor_f.max(floor_t), true)?;
    name_ok(bf, sf, NameOp::Rename)?;
    name_ok(bf, st, NameOp::Rename)?;
    // Flush before the name moves. Cached pages under either name are dropped after.
    swapfile_guard_path(bf, sf, true)?;
    swapfile_guard_path(bf, st, mode == RenameMode::Exchange)?;
    let keys = (mutate_key(bf, sf, floor_f).ok(), mutate_key(bf, st, floor_t).ok());
    // A rename onto a name that already holds a file deletes that file.
    if let Some(kt) = keys.1.as_ref().filter(|_| mode == RenameMode::Replace) {
        if DELETE_GATE.is_set() && keys.0.as_ref() != Some(kt) && bf.stat(kt).is_ok() {
            delete_ok(bf, DeleteOp::Replace)?;
        }
    }
    let dir = keys.0.as_ref().is_some_and(|k| bf.stat(k).is_ok_and(|st| st.is_dir));
    let _turns = match &keys {
        (Some(f), Some(t)) => Some(writers::hold_rename(bf, f, t, dir)),
        _ => None,
    };
    if let Some(k) = &keys.0 {
        page_cache_flush_file(bf, k)?;
    }
    // The bytes under a replaced name are dropped. Under a kept one they are the file's.
    if let Some(k) = keys.1.as_ref().filter(|_| mode != RenameMode::Replace) {
        page_cache_flush_file(bf, k)?;
    }
    let r = bf.rename_as(sf, st, mode);
    for k in [&keys.0, &keys.1].into_iter().flatten() {
        forget_name(bf, k);
    }
    if let (Ok(()), (Some(f), Some(t))) = (&r, &keys) { rekey_renamed(bf, f, t); }
    r
}

/// Set the times of `path` beneath `root` ([`FileSystem::set_times`]). Written bytes go out first, so their write-back does not stamp over them.
pub fn vfs_set_times_beneath(root: &[u8], path: &[u8], atime: Option<u64>, mtime: Option<u64>) -> Result<(), FsErr> {
    let (b, sub) = backend_or_not_found(path)?;
    let floor = floor_in(root, path, sub);
    mutate_checks(b, floor, false)?;
    let key = mutate_key(b, sub, floor)?;
    swapfile_guard(b, &key)?;
    page_cache_flush_file(b, &key)?;
    b.set_times(&key, atime, mtime)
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
    name_ok(b, sub, NameOp::Write)?;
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
        let _turns = writers::hold_rename(b, &tkey, &key, false);
        b.rename(tmp, sub)?;
        forget_name(b, &key);
        rekey_renamed(b, &tkey, &key);
        Ok(())
    })();
    if let Err(e) = staged {
        let _ = b.unlink(&tkey);
        return Err(e);
    }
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
    name_ok(b, sub, NameOp::Write)?;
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
    name_ok(b, sub, NameOp::Truncate)?;
    let key = mutate_key(b, sub, floor_in(root, path, sub))?;
    // A writer that read the old size must not write there after the cut.
    let _turn = writers::hold_name(b, &key);
    set_size_in_turn(b, &key, len)
}

/// The caller has the file's turn, and read `key` in it.
fn set_size_in_turn(b: &'static dyn FileSystem, key: &InodeKey, len: u64) -> Result<(), FsErr> {
    swapfile_guard(b, key)?;
    // Only a cut below the file's size takes data away.
    if DELETE_GATE.is_set() && b.stat(key).is_ok_and(|st| len < st.size) {
        delete_ok(b, DeleteOp::Truncate)?;
    }
    // FAT32 rewrites the head behind the cache and leaves cached pages past the new end.
    page_cache_flush_file(b, key)?;
    let r = b.truncate(key, len);
    page_cache_drop(b, Some(key), 0);
    r
}

/// What an open descriptor names, for a call that may wait on the device with no lock of the table. Not the file's name, which can
/// change meanwhile: where to read it. `Stale` once the last descriptor of the open is closed.
#[derive(Clone, Copy)]
pub struct OpenFile {
    idx: u32,
    ino: u64,
    /// The size of a file whose bytes are held here, not on a backend.
    held: Option<u64>,
    appends: bool,
}

/// The next open has at least this number.
#[cfg(test)]
pub fn vfs_opens_reach(n: u64) {
    let mut fs = FS.lock();
    fs.last_ino = fs.last_ino.max(n as _);
}

/// `None` for a descriptor that is not open.
pub fn fd_open_file<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<OpenFile> {
    let e = fd_get(table, fd)?;
    if e.inode_idx == NO_IDX || e.inode_idx as usize >= MAX_FILES { return None; }
    let fs = FS.lock();
    let n = &fs.inodes[e.inode_idx as usize];
    Some(OpenFile { idx: e.inode_idx, ino: n.ino, held: (!n.backing.streaming).then_some(u64::from(n.size)), appends: e.flags & O_APPEND != 0 })
}

/// One open of a file, the same for every descriptor [`fd_dup`] made of it (a forked child's too) and another for each open.
/// The low 16 bits are its slot in the table. Canary `open-id-per-fd-canary`: each duplicate is an open of its own.
pub fn fd_open_id<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<u64> {
    let e = fd_get(table, fd)?;
    let slot = if cfg!(feature = "open-id-per-fd-canary") { fd as u16 } else { e.desc };
    table.descs.get(e.desc as usize).map(|d| u64::from(d.opens) << 16 | u64::from(slot))
}

impl OpenFile {
    fn now(&self) -> Option<InodeBacking> {
        let fs = FS.lock();
        let n = &fs.inodes[self.idx as usize];
        (n.ino == self.ino).then_some(n.backing)
    }

    pub fn only_adds(&self) -> bool {
        self.appends
    }

    pub fn stat(&self) -> Result<FileStat, FsErr> {
        if let Some(size) = self.held { return Ok(FileStat::file(size, 0)); }
        writers::look_open(|| self.now(), |b| b.fs.ok_or(FsErr::Invalid)?.stat(&b.key))
    }

    /// `Invalid` for a descriptor opened to append. Its holder may only add.
    pub fn set_size(&self, len: u64) -> Result<(), FsErr> {
        if self.appends && !cfg!(feature = "file-append-rewrites-canary") { return Err(FsErr::Invalid); }
        if self.held.is_some() { return Err(FsErr::Unsupported); }
        let (file, _turn) = writers::hold_open(|| self.now())?;
        let b = file.fs.ok_or(FsErr::Unsupported)?;
        mutate_checks(b, 0, false)?;
        set_size_in_turn(b, &file.key, len)
    }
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
