// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ─── The inode pool ───────────────────────────────────────────────────────────

/// Take a free inode from the pool and install `backing` under the same lock
/// hold. Returns its index, or `NO_IDX` when the pool is full. It is freed
/// when its last descriptor closes.
fn inode_alloc(backing: InodeBacking) -> u32 {
    let mut fs = FS.lock();
    for i in 0..MAX_FILES {
        if fs.inodes[i].ino == 0 {
            let ino = fs.next_ino;
            fs.next_ino += 1;
            fs.inodes[i] = ZEROED_INODE;
            fs.inodes[i].ino     = ino;
            fs.inodes[i].backing = backing;
            return i as u32;
        }
    }
    NO_IDX
}

/// Free an inode and release its proxy buffer.
pub(super) fn inode_free(idx: u32) {
    if idx == NO_IDX || idx as usize >= MAX_FILES { return; }

    // Atomically zero the inode slot and capture what to free.
    let (data, cap, backing) = {
        let mut fs = FS.lock();
        let n = &mut fs.inodes[idx as usize];
        if n.ino == 0 { return; }   // Already free
        let taken = (n.data, n.capacity, n.backing);
        *n = ZEROED_INODE;
        taken
    };

    // Free heap memory after releasing the lock.
    unsafe { dealloc_raw(data, cap as usize); }
    if let (Some(fs), true) = (backing.fs, backing.streaming && !backing.ro_stream) {
        if fs.released(&backing.key) {
            // Nothing is left to write the pages back to.
            page_cache_drop(fs, Some(&backing.key), 0);
        }
    }
}

/// Resize a proxy inode's data buffer.
/// Only grows the allocation; shrinking is only done when `new_size == 0`.
pub(super) fn inode_resize(idx: u32, new_size: u32) -> Result<(), ()> {
    if idx == NO_IDX || idx as usize >= MAX_FILES { return Err(()); }

    let (old_data, old_cap, old_size) = {
        let fs = FS.lock();
        let n = &fs.inodes[idx as usize];
        (n.data, n.capacity, n.size)
    };

    if new_size == 0 {
        unsafe { dealloc_raw(old_data, old_cap as usize); }
        let mut fs = FS.lock();
        let n = &mut fs.inodes[idx as usize];
        n.data = ptr::null_mut();
        n.size = 0;
        n.capacity = 0;
        return Ok(());
    }

    if new_size <= old_cap {
        // Buffer already large enough — just update the logical size.
        FS.lock().inodes[idx as usize].size = new_size;
        return Ok(());
    }

    // Need to grow: allocate a new buffer.
    let new_data = unsafe { alloc_raw(new_size as usize) };
    if new_data.is_null() { return Err(()); }

    unsafe {
        // Copy existing content.
        if !old_data.is_null() && old_size > 0 {
            ptr::copy_nonoverlapping(old_data, new_data, old_size as usize);
        }
        // Zero the newly added region.
        if new_size > old_size {
            ptr::write_bytes(
                new_data.add(old_size as usize),
                0,
                (new_size - old_size) as usize,
            );
        }
        dealloc_raw(old_data, old_cap as usize);
    }

    let mut fs = FS.lock();
    let n = &mut fs.inodes[idx as usize];
    n.data     = new_data;
    n.size     = new_size;
    n.capacity = new_size;
    Ok(())
}

/// Register a filesystem mount point by type tag.
///
/// Unchanged in behaviour: an unknown `fs_type` still registers an active
/// mount and returns `Ok`, exactly as before — it simply has no backend, and
/// so behaves as it always did (nothing was ever served through it).
pub fn vfs_mount(path: &[u8], fs_type: u32) -> Result<(), ()> {
    vfs_mount_inner(path, fs_type, backend_for_type(fs_type))
}

/// Register a mount point served by `fs`.
///
/// The entry point: which filesystem answers for a path becomes an
/// argument. A backend that reached its storage over IPC rather than over the
/// block driver would be mounted through this call and nothing else in this
/// file would change.
///
/// [`init`], the azvol mount (`azvol::mount`) and the tests mount with it.
pub fn vfs_mount_fs(path: &[u8], fs: &'static dyn FileSystem) -> Result<(), ()> {
    let fs_type = fs.fs_type();
    vfs_mount_inner(path, fs_type, Some(fs))
}

fn vfs_mount_inner(
    path: &[u8],
    fs_type: u32,
    backend: Option<&'static dyn FileSystem>,
) -> Result<(), ()> {
    let mut fs = FS.lock();
    let count = fs.mount_count.min(MAX_MOUNTS);
    // A path that does not fit used to be truncated into a DIFFERENT mount
    // point; refused now. So is a second mount on a path already mounted:
    // `backend_for_path` answers with the first match, so the second would
    // be unreachable while counting against `MAX_MOUNTS`.
    let path = trim_nul(path);
    if path.is_empty() || path.len() > 63 { return Err(()); }
    for m in &fs.mounts[..count] {
        if m.active && trim_nul(&m.path) == path { return Err(()); }
    }
    // A path [`vfs_unmount`] retired takes its slot back (a stick plugged in
    // again is the same mount, with the same index), so plugging and
    // unplugging does not run the table out.
    let idx = match fs.mounts[..count].iter().position(|m| !m.active && trim_nul(&m.path) == path) {
        Some(i) => i,
        None if count >= MAX_MOUNTS => return Err(()),
        None => {
            fs.mount_count += 1;
            count
        }
    };
    let mp = &mut fs.mounts[idx];
    let n = path.len();
    mp.path[..n].copy_from_slice(&path[..n]);
    mp.path[n] = 0;
    mp.fs_type = fs_type;
    mp.active  = true;
    mp.fs_idx  = 0;
    mp.fs      = backend;
    Ok(())
}

/// What the inodes of a retired mount are served by ([`vfs_unmount`]):
/// nothing. Every call fails, and a read or write of a descriptor on it
/// returns an error rather than an end of file. Not zero-sized, so its
/// address is its own.
struct GoneFs { _not_zero_sized: u8 }
static GONE_FS: GoneFs = GoneFs { _not_zero_sized: 0 };
/// [`FileSystem::fs_type`] of [`GONE_FS`]: no backend's.
const FS_TYPE_GONE: u32 = u32::MAX;

impl FileSystem for GoneFs {
    fn fs_type(&self) -> u32 { FS_TYPE_GONE }
    fn mount(&self) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn sync(&self) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn key_for(&self, _name: &[u8]) -> Option<InodeKey> { None }
    fn stat(&self, _key: &InodeKey) -> Result<FileStat, FsErr> { Err(FsErr::NotFound) }
    fn read_all(&self, _key: &InodeKey, _st: &FileStat, _dst: &mut [u8]) -> Result<usize, FsErr> { Ok(0) }
    fn write_all(&self, _key: &InodeKey, _src: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, _key: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn read_at(&self, _key: &InodeKey, _offset: u64, _dst: &mut [u8]) -> Result<usize, FsErr> { Ok(0) }
    fn write_at(&self, _key: &InodeKey, _offset: u64, _src: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
}

/// Is `b` the backend of a retired mount?
pub(super) fn is_gone(b: &dyn FileSystem) -> bool {
    b.fs_type() == FS_TYPE_GONE
}

/// Retire the mount at `path`: a removable volume that went away (a USB stick
/// pulled out) or one being ejected. The path names nothing from now on, and
/// every inode the mount's backend serves (an open descriptor, a proxy) is
/// handed to [`GONE_FS`], so its reads and writes fail. They must not reach
/// the backend again: a path-keyed backend would answer them from whatever
/// medium is mounted next. Then the page cache drops the backend's pages:
/// with `writeback` (an orderly eject) its dirty ones are written to the
/// backend first, after the retirement, so no write can dirty another page
/// behind it; without (the medium is gone) they are lost. `Err` when no
/// backend is mounted at `path`, or the write-back failed (the mount is
/// retired either way).
pub fn vfs_unmount(path: &[u8], writeback: bool) -> Result<(), ()> {
    let backend = {
        let mut fs = FS.lock();
        let path = trim_nul(path);
        let count = fs.mount_count.min(MAX_MOUNTS);
        let i = fs.mounts[..count].iter().position(|m| m.active && trim_nul(&m.path) == path).ok_or(())?;
        let b = fs.mounts[i].fs.ok_or(())?;
        fs.mounts[i].active = false;
        for n in fs.inodes.iter_mut() {
            if n.backing.fs.is_some_and(|f| same_backend(f, b)) && !cfg!(feature = "usb-volume-stale-fd-canary") {
                n.backing.fs = Some(&GONE_FS);
            }
        }
        b
    };
    let r = if writeback { page_cache_flush_fs(backend).map_err(|_| ()) } else { Ok(()) };
    page_cache_drop(backend, None, 0);
    r
}

/// The same backend: the one value, and the same tag (the page cache's test).
pub(super) fn same_backend(a: &dyn FileSystem, b: &dyn FileSystem) -> bool {
    core::ptr::addr_eq(a as *const dyn FileSystem, b as *const dyn FileSystem) && a.fs_type() == b.fs_type()
}

/// [`FileSystem::content_stamp`] of the file at `path`, through the same
/// mount match an open uses. `None` for a backend with no stamps.
pub fn vfs_content_stamp(path: &[u8]) -> Option<ContentStamp> {
    if cfg!(feature = "content-stamp-off-canary") { return None; }
    let mut moved = [0u8; OVERLAY_PATH_MAX];
    let path = overlaid(path, &mut moved);
    let (backend, sub) = backend_for_path(path)?;
    let key = backend.key_for(sub)?;
    // A stamp names the bytes on the backend: dirty pages go there first, or
    // an image digest cached under the stamp would outlive its bytes.
    page_cache_flush_file(backend, &key).ok()?;
    backend.content_stamp(&key)
}

// ─── The root overlay: a system set's files under their root names ──────────

/// The longest set directory the overlay takes (`/fat/PKG/SYS_B` is 14).
pub const OVERLAY_DIR_MAX: usize = 32;
/// The longest name the overlay takes: an 8.3 name.
pub const OVERLAY_NAME_MAX: usize = 12;
/// How many names the overlay takes.
pub const OVERLAY_NAMES_MAX: usize = 32;
/// Where the overlay applies: a file directly under `/fat`.
const OVERLAY_ROOT: &[u8] = b"/fat/";
pub(super) const OVERLAY_PATH_MAX: usize = OVERLAY_DIR_MAX + 1 + OVERLAY_NAME_MAX;

struct Overlay {
    dir: [u8; OVERLAY_DIR_MAX],
    dir_len: usize,
    names: [[u8; OVERLAY_NAME_MAX]; OVERLAY_NAMES_MAX],
    count: usize,
}

static OVERLAY: SpinLock<Overlay> = SpinLock::new(Overlay {
    dir: [0; OVERLAY_DIR_MAX],
    dir_len: 0,
    names: [[0; OVERLAY_NAME_MAX]; OVERLAY_NAMES_MAX],
    count: 0,
});
/// Whether `OVERLAY` names anything: the whole cost of the overlay on a boot
/// that has none is this load.
static OVERLAY_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Make the files of a system set (an atomic whole-system update, `azos_ota`)
/// the ones the root of the FAT volume names: from now on `/fat/<NAME>` opens,
/// stats and stamps `<dir>/<NAME>` for every `NAME` in `names`, and every other
/// path is what it was. Reads, stats and stamps are the set's, so the image the
/// shell starts, the topology the boot reads and the configuration it loads are
/// the set's, and the files of the previous system, still at the root, are not
/// seen; an open that may write is not redirected, so a write to a root name can
/// never rewrite a file the set signed. Names are compared as FAT does: by
/// 8.3 key, so case and a trailing dot do not tell two names apart.
///
/// Called once, by the boot, after the volume is mounted and before any file of
/// the set is read; no names switches the overlay off. Returns `false`, and
/// changes nothing, when the directory or the names do not fit.
pub fn vfs_set_root_overlay<'a>(dir: &[u8], names: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut next = Overlay {
        dir: [0; OVERLAY_DIR_MAX],
        dir_len: 0,
        names: [[0; OVERLAY_NAME_MAX]; OVERLAY_NAMES_MAX],
        count: 0,
    };
    for name in names {
        if next.count == OVERLAY_NAMES_MAX || name.is_empty() || name.len() > OVERLAY_NAME_MAX || name.contains(&b'/') {
            return false;
        }
        next.names[next.count][..name.len()].copy_from_slice(name);
        next.count += 1;
    }
    if next.count > 0 {
        if dir.is_empty() || dir.len() > OVERLAY_DIR_MAX {
            return false;
        }
        next.dir[..dir.len()].copy_from_slice(dir);
        next.dir_len = dir.len();
    }
    let on = next.count > 0;
    *OVERLAY.lock() = next;
    OVERLAY_ON.store(on, core::sync::atomic::Ordering::Release);
    true
}

/// `path` with the overlay applied: the set's file when it is `/fat/<NAME>` for
/// a `NAME` the set carries, `path` itself otherwise. Rewritten into `buf`.
pub(super) fn overlaid<'a>(path: &'a [u8], buf: &'a mut [u8; OVERLAY_PATH_MAX]) -> &'a [u8] {
    if !OVERLAY_ON.load(core::sync::atomic::Ordering::Acquire) {
        return path;
    }
    let trimmed = trim_nul(path);
    let Some(name) = trimmed.strip_prefix(OVERLAY_ROOT) else { return path };
    // Doubled slashes name the same root file.
    let name = &name[name.iter().position(|&b| b != b'/').unwrap_or(name.len())..];
    if name.is_empty() || name.contains(&b'/') {
        return path;
    }
    // FAT names a file by its 8.3 key, so two spellings of one key (a trailing
    // dot, another case) are one file: the set's own spelling is the target.
    let key = crate::fat32::component_to_83(name);
    let o = OVERLAY.lock();
    let carried = o.names[..o.count].iter().find_map(|n| {
        let len = n.iter().position(|&b| b == 0).unwrap_or(OVERLAY_NAME_MAX);
        let n = &n[..len];
        let same = if cfg!(feature = "overlay-raw-compare-canary") {
            n.eq_ignore_ascii_case(name)
        } else {
            n.eq_ignore_ascii_case(name) || key.is_some() && crate::fat32::component_to_83(n) == key
        };
        same.then_some(n)
    });
    let Some(set_name) = carried else { return path };
    if o.dir_len + 1 + set_name.len() > OVERLAY_PATH_MAX {
        return path;
    }
    buf[..o.dir_len].copy_from_slice(&o.dir[..o.dir_len]);
    buf[o.dir_len] = b'/';
    buf[o.dir_len + 1..o.dir_len + 1 + set_name.len()].copy_from_slice(set_name);
    &buf[..o.dir_len + 1 + set_name.len()]
}

/// The mounted backend serving `path` (the one a write of it lands on), or
/// [`GONE_FS`] when no mount does: a backend whose every call fails, so a
/// caller that syncs it is told so.
pub fn vfs_backend(path: &[u8]) -> &'static dyn FileSystem {
    backend_for_path(path).map_or(&GONE_FS, |(b, _)| b)
}

/// Find the mounted backend serving `path`, and the backend's own name for the
/// file: `path` with the mount prefix and its slash removed.
///
/// One function where there were two identical copies of the same scan, one
/// inside the open path and one inside the create path — with the FAT32 tag
/// hard-coded in both.
pub(super) fn backend_for_path(path: &[u8]) -> Option<(&'static dyn FileSystem, &[u8])> {
    let path = trim_nul(path);

    // Scanned in place under the lock: the loop only compares
    // paths and never calls into a backend, and copying the whole mount
    // table out first was most of what matching a mount cost. The result
    // borrows `path` and a `'static` backend, never the table.
    //
    // The longest mount prefix wins; `/` matches every absolute path, so it
    // answers only when no other mount does.
    let fs = FS.lock();
    let mut best: Option<(&'static dyn FileSystem, usize, usize)> = None;
    for i in 0..fs.mount_count.min(MAX_MOUNTS) {
        let mp = &fs.mounts[i];
        if !mp.active { continue; }
        let backend = match mp.fs {
            Some(b) => b,
            None    => continue,
        };
        let mp_path = trim_nul(&mp.path);
        if let Some(end) = mount_end(path, mp_path) {
            if best.is_none_or(|(_, _, len)| mp_path.len() > len) {
                best = Some((backend, end, mp_path.len()));
            }
        }
    }
    best.map(|(backend, end, _)| {
        let mut after = &path[end..];
        while let Some(rest) = after.strip_prefix(b"/") { after = rest; }
        (backend, after)
    })
}

/// Where the mount `mp` ends in `path`, `None` when `path` is not under it.
/// Compared component by component with empty ones skipped, as the tree
/// check does (`azos_caps::file_cap`): `//tmp/x` is under `/tmp`, `/tmpx` is
/// not. `/` is under no component, so it ends at 0 for any absolute path.
fn mount_end(path: &[u8], mp: &[u8]) -> Option<usize> {
    if path.first() != Some(&b'/') { return None; }
    let mut at = 0;
    for m in mp.split(|&c| c == b'/').filter(|c| !c.is_empty()) {
        while path.get(at) == Some(&b'/') { at += 1; }
        if !path[at..].starts_with(m) { return None; }
        at += m.len();
        if !matches!(path.get(at), None | Some(&b'/')) { return None; }
    }
    Some(at)
}

/// Try to open a file from a mounted backend as a proxy inode.
///
/// Creates a temporary inode with the file content loaded from the backend;
/// it is freed when its last descriptor closes.
pub(super) fn try_backend_open(path: &[u8], floor: usize) -> u32 {
    let (backend, sub) = match backend_for_path(path) {
        Some(v) => v,
        None    => return NO_IDX,
    };

    // The backend's naming rules — 8.3 conversion, path depth — used to be
    // open-coded here. They are now the backend's own business.
    let key = match backend.key_for_beneath(sub, floor) {
        Some(k) => k,
        None    => return NO_IDX,
    };

    let t_stat = crate::census::now();
    let st = match backend.stat(&key) {
        Ok(s) => s,
        Err(_) => return NO_IDX,
    };
    let t_alloc = crate::census::now();
    crate::census::add(crate::census::STAT, t_stat, t_alloc);
    let file_size = st.size;

    // The size comes from the backend's directory entry, which for FAT32 is
    // attacker-writable (the volume is on a removable card), and
    // it reaches `alloc_raw` below with nothing between. A single ring-3
    // `open("/fat/NAME.EXT")` on an entry claiming ~4 GiB asked the kernel
    // heap for ~4 GiB — the allocator returns null and the open fails, so it
    // is not a reset, but every other subsystem's allocations fail while it is
    // attempted. Refusing an impossible size costs one comparison.
    //
    // The bound is the proxy-inode cap, not a filesystem limit: a larger file
    // is simply not loadable through this whole-file proxy path, which is what
    // `MAX_FAT32_PROXY_BYTES`'s own doc says. It stays on this side of the
    // seam because it bounds the VFS's allocation, not the backend's file.
    if file_size > MAX_FAT32_PROXY_BYTES as u64 {
        return NO_IDX;
    }
    // Fits: the ceiling is 8 MiB.
    let file_size = file_size as u32;

    // Tagged with the backing filesystem so writes are flushed to it on close.
    let inode_idx = inode_alloc(InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: false, size: 0,
        ro_stream: false, handle: 0,
    });
    if inode_idx == NO_IDX { return NO_IDX; }

    if file_size > 0 {
        if inode_resize(inode_idx, file_size).is_err() {
            inode_free(inode_idx);
            return NO_IDX;
        }
        let data_ptr = FS.lock().inodes[inode_idx as usize].data;
        // Safety: inode_resize guarantees data != null and capacity >= file_size.
        let buf = unsafe { core::slice::from_raw_parts_mut(data_ptr, file_size as usize) };
        let t_fill = crate::census::now();
        crate::census::add(crate::census::ALLOC, t_alloc, t_fill);
        let _ = backend.read_all(&key, &st, buf);
        crate::census::add(crate::census::FILL, t_fill, crate::census::now());
    }
    inode_idx
}

/// Does a mounted backend already hold a file at `path`?
///
/// One directory scan, and the only thing that separates "there is no such
/// file" from "there is one, and the proxy could not load it" — a distinction
/// [`vfs_open`]'s `O_CREAT|O_APPEND` path has to make before it is allowed to
/// create anything. Deliberately does NOT allocate: it is called on the paths
/// where the allocation is what failed.
pub(super) fn backend_file_exists(path: &[u8], floor: usize) -> bool {
    match backend_for_path(path) {
        Some((backend, sub)) => {
            backend.key_for_beneath(sub, floor).is_some_and(|k| backend.stat(&k).is_ok())
        }
        None => false,
    }
}

/// The size of the file at `path` under a mounted backend, or `None` if it
/// does not exist (or the path is not under any mount).
///
/// The other half of [`backend_file_exists`]'s reason to exist: a caller that
/// needs a SIZE, not a boolean, and must not pay for [`try_backend_open`]'s
/// whole-file proxy load to get it. `FileSystem::stat` is one directory scan
/// with no allocation — `crates/fs/src/crash_log.rs` calls this on every
/// panic to decide whether `/fat/CRASH.LOG` needs to rotate before an
/// `O_APPEND` open would load the file it is about to decide NOT to load.
pub fn vfs_file_size(path: &[u8]) -> Option<u64> {
    let (backend, sub) = backend_for_path(path)?;
    let key = backend.key_for(sub)?;
    backend.stat(&key).ok().map(|st| st.size)
}

/// Try to create a new empty backend-backed proxy inode for a file under a
/// mounted backend.  Used by `vfs_open` when `O_CREAT` is set.
///
/// Returns `Some(inode_idx)` if the path falls under a mounted backend and
/// that backend can name the file; `None` otherwise.
pub(super) fn try_backend_create(path: &[u8], floor: usize) -> Option<u32> {
    let (backend, sub) = backend_for_path(path)?;
    let key = backend.key_for_beneath(sub, floor)?;

    let inode_idx = inode_alloc(InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: false, size: 0,
        ro_stream: false, handle: 0,
    });
    if inode_idx == NO_IDX { return None; }
    Some(inode_idx)
}

/// Open `path` on a [`FileSystem::streaming`] backend: an inode that holds no
/// data, whose reads and writes go to the backend at the descriptor's offset.
/// Nothing is loaded on open and nothing is rewritten on
/// close — the property the proxy path cannot have.
///
/// `None` when `path` is not under a streaming backend (the caller goes on
/// to the proxy path); `Some(NO_IDX)` when it is and the open failed.
pub(super) fn try_backend_stream_open_at(
    (backend, sub): (&'static dyn FileSystem, &[u8]),
    flags: u32,
    floor: usize,
) -> Option<u32> {
    let writes = flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) != 0;
    if !backend.streaming() || (!writes && backend.ro_handles()) {
        return try_backend_ro_stream_open(backend, sub, flags, floor);
    }
    let mut key = match backend.key_for_beneath(sub, floor) {
        Some(k) => k,
        None => return Some(NO_IDX),
    };
    let size = match backend.stat(&key).ok() {
        Some(st) if st.is_dir && !cfg!(feature = "dir-opens-as-file-canary") => return Some(NO_IDX),
        Some(st) => st.size,
        None => {
            if flags & O_CREAT == 0 { return Some(NO_IDX); }
            if backend.create(&key).is_err() { return Some(NO_IDX); }
            // The file is there now, under the key it keeps.
            key = match backend.key_for_beneath(sub, floor) {
                Some(k) => k,
                None => return Some(NO_IDX),
            };
            0
        }
    };
    let key = match backend.handle_key(&key) {
        Ok(k) => k,
        Err(_) => return Some(NO_IDX),
    };
    let size = if flags & O_TRUNC != 0 && size != 0 {
        // An open that truncates a file is a cut to zero like `vfs_truncate`'s.
        if delete_ok(backend, DeleteOp::Truncate).is_err() { return Some(NO_IDX); }
        // The truncated bytes are not the file's: their dirty pages are not
        // written back over what is written next.
        page_cache_drop(backend, Some(&key), 0);
        if backend.truncate(&key, 0).is_err() { return Some(NO_IDX); }
        0
    } else {
        size
    };
    let idx = inode_alloc(InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: true, size, ro_stream: false, handle: 0,
    });
    if idx != NO_IDX { backend.opened(&key); }
    Some(idx)
}

/// A read-only open on a [`FileSystem::stream_reads`] backend: an
/// inode that holds no data and serves reads in place, so `open` + `read 64 B`
/// costs the directory lookup and the bytes read, not a load of the whole
/// file into the heap. `None` (the proxy path, as before) for any flag that
/// may write, a directory, or a name the backend does not have.
fn try_backend_ro_stream_open(backend: &'static dyn FileSystem, sub: &[u8], flags: u32, floor: usize) -> Option<u32> {
    if cfg!(feature = "ro-stream-off-canary") { return None; }
    if flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) != 0 || !backend.stream_reads() {
        return None;
    }
    let t_k = crate::census::now();
    let key = backend.key_for_beneath(sub, floor)?;
    let t_stat = crate::census::now();
    crate::census::add(crate::census::KEY, t_k, t_stat);
    let (size, is_dir, cookie) = backend.stat_brief(&key).ok()?;
    crate::census::add(crate::census::STAT, t_stat, crate::census::now());
    if is_dir && !cfg!(feature = "dir-opens-as-file-canary") { return None; }
    let handle = backend.read_handle(cookie);
    let t_inode = crate::census::now();
    let backing = InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: true, size, ro_stream: true, handle,
    };
    let inode_idx = inode_alloc(backing);
    crate::census::add(crate::census::INODE, t_inode, crate::census::now());
    Some(inode_idx)
}
