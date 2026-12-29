// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// Install `backing` under the pool lock. `NO_IDX` when the pool is full. Freed on the last close.
fn inode_alloc(backing: InodeBacking) -> u32 {
    let mut fs = FS.lock();
    for i in 0..MAX_FILES {
        if fs.inodes[i].ino == 0 {
            fs.last_ino += 1;
            let ino = fs.last_ino;
            fs.inodes[i] = ZEROED_INODE;
            fs.inodes[i].ino     = ino;
            fs.inodes[i].backing = backing;
            return i as u32;
        }
    }
    NO_IDX
}

pub(super) fn inode_free(idx: u32) {
    if idx == NO_IDX || idx as usize >= MAX_FILES { return; }

    let (data, cap, backing) = {
        let mut fs = FS.lock();
        let n = &mut fs.inodes[idx as usize];
        if n.ino == 0 { return; }
        let taken = (n.data, n.capacity, n.backing);
        *n = ZEROED_INODE;
        taken
    };

    // The heap free waits until the pool lock is released.
    unsafe { dealloc_raw(data, cap as usize); }
    if let (Some(fs), true) = (backing.fs, backing.streaming && !backing.ro_stream) {
        if fs.released(&backing.key) {
            // Nothing is left to write the pages back to.
            page_cache_drop(fs, Some(&backing.key), 0);
        }
    }
}

/// Grow the proxy buffer. The allocation shrinks only when `new_size` is 0.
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
        FS.lock().inodes[idx as usize].size = new_size;
        return Ok(());
    }

    let new_data = unsafe { alloc_raw(new_size as usize) };
    if new_data.is_null() { return Err(()); }

    unsafe {
        if !old_data.is_null() && old_size > 0 {
            ptr::copy_nonoverlapping(old_data, new_data, old_size as usize);
        }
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

/// Register a mount by type tag. An unknown tag still registers, with no backend.
pub fn vfs_mount(path: &[u8], fs_type: u32) -> Result<(), ()> {
    vfs_mount_inner(path, fs_type, backend_for_type(fs_type))
}

/// Register a mount served by `fs`.
pub fn vfs_mount_fs(path: &[u8], fs: &'static dyn FileSystem) -> Result<(), ()> {
    let fs_type = fs.fs_type();
    // A write-back that ended after an earlier unmount is not this mount's failure.
    let _ = cache::wb_take_failed(fs);
    vfs_mount_inner(path, fs_type, Some(fs))
}

fn vfs_mount_inner(
    path: &[u8],
    fs_type: u32,
    backend: Option<&'static dyn FileSystem>,
) -> Result<(), ()> {
    let mut fs = FS.lock();
    let count = fs.mount_count.min(MAX_MOUNTS);
    // A second mount on a taken path is unreachable (`backend_for_path` keeps the first) and still uses a slot.
    let path = trim_nul(path);
    if path.is_empty() || path.len() > 63 { return Err(()); }
    for m in &fs.mounts[..count] {
        if m.active && trim_nul(&m.path) == path { return Err(()); }
    }
    // A path [`vfs_unmount`] retired takes its slot back, so the table does not fill with dead mounts.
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

/// Backend of a retired mount. Calls fail. A read or write is an error, not end of file.
/// Not zero-sized, so its address is its own.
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
    fn read_all(&self, _key: &InodeKey, _st: &FileStat, _dst: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_all(&self, _key: &InodeKey, _src: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, _key: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn read_at(&self, _key: &InodeKey, _offset: u64, _dst: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_at(&self, _key: &InodeKey, _offset: u64, _src: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_inside(&self, _key: &InodeKey, _offset: u64, _src: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
}

pub(super) fn is_gone(b: &dyn FileSystem) -> bool {
    b.fs_type() == FS_TYPE_GONE
}

azos_common::ro_hook! {
    static UNMOUNT_HOOK: fn(&[u8], bool);
}

/// `f` hears of every mount that is retired, after nothing is opened there any more and before another volume can take the place. It
/// may wait for calls that are using it, not for long when it hears `true`: the machine goes down and no volume comes after. Boot, once.
pub fn set_unmount_hook(f: fn(&[u8], bool)) {
    UNMOUNT_HOOK.set(f);
}

/// Retire the mount at `path`. Its inodes go to [`GONE_FS`], so a path-keyed backend cannot answer them from the next medium.
/// Dirty pages are written first when `writeback` is set, after the retirement. `Err` if nothing is mounted there or the write-back failed. The mount is retired either way.
pub fn vfs_unmount(path: &[u8], writeback: bool) -> Result<(), ()> {
    unmount(path, writeback, false)
}

/// [`vfs_unmount`] with the write-back, for the last time before power-off.
pub fn vfs_unmount_last(path: &[u8]) -> Result<(), ()> {
    unmount(path, true, true)
}

fn unmount(path: &[u8], writeback: bool, last: bool) -> Result<(), ()> {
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
    if let Some(f) = UNMOUNT_HOOK.get() {
        f(trim_nul(path), last);
    }
    let r = if writeback { page_cache_flush_fs(backend).map_err(|_| ()) } else { Ok(()) };
    page_cache_drop(backend, None, 0);
    let _ = cache::wb_take_failed(backend);
    r
}

/// Same value and same tag.
pub(super) fn same_backend(a: &dyn FileSystem, b: &dyn FileSystem) -> bool {
    core::ptr::addr_eq(a as *const dyn FileSystem, b as *const dyn FileSystem) && a.fs_type() == b.fs_type()
}

/// [`FileSystem::content_stamp`] of `path`, through the mount an open uses. `None` when the backend has no stamps.
pub fn vfs_content_stamp(path: &[u8]) -> Option<ContentStamp> {
    if cfg!(feature = "content-stamp-off-canary") { return None; }
    let mut moved = [0u8; OVERLAY_PATH_MAX];
    let path = overlaid(path, &mut moved);
    let (backend, sub) = backend_for_path(path)?;
    let key = backend.key_for(sub)?;
    // A stamp names the bytes on the backend. Dirty pages go there first, or a cached digest would outlive them.
    page_cache_flush_file(backend, &key).ok()?;
    backend.content_stamp(&key)
}

/// Longest set directory the overlay takes (`/fat/PKG/SYS_B` is 14).
pub const OVERLAY_DIR_MAX: usize = 32;
/// The longest name the overlay takes: an 8.3 name.
pub const OVERLAY_NAME_MAX: usize = 12;
pub const OVERLAY_NAMES_MAX: usize = 64;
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
/// Whether `OVERLAY` names anything. A boot with none pays this load and nothing else.
static OVERLAY_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Serve `/fat/<NAME>` reads, stats and stamps from `<dir>/<NAME>`. An open that may write is not redirected, so it cannot rewrite a signed file.
/// Names match as an 8.3 key. No names turns the overlay off. `false`, and no change, when the directory or a name does not fit.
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

/// `path` with the overlay applied, rewritten into `buf`. Anything but a carried `/fat/<NAME>` is unchanged.
pub(super) fn overlaid<'a>(path: &'a [u8], buf: &'a mut [u8; OVERLAY_PATH_MAX]) -> &'a [u8] {
    if !OVERLAY_ON.load(core::sync::atomic::Ordering::Acquire) {
        return path;
    }
    let trimmed = trim_nul(path);
    let Some(name) = trimmed.strip_prefix(OVERLAY_ROOT) else { return path };
    // Doubled slashes name the same file.
    let name = &name[name.iter().position(|&b| b != b'/').unwrap_or(name.len())..];
    if name.is_empty() || name.contains(&b'/') {
        return path;
    }
    // FAT names a file by its 8.3 key, so case and a trailing dot are the same file. The set's spelling is the target.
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

/// Where the volume of `path`, a normal path, takes names that differ in case for one: the length of the mount's own path, which is
/// looked up byte for byte.
pub fn vfs_names_fold(path: &[u8]) -> Option<usize> {
    let (backend, sub) = backend_for_path(path)?;
    let mount = &path[..path.len() - sub.len()];
    backend.names_fold().then(|| mount.strip_suffix(b"/").unwrap_or(mount).len())
}

/// Backend a write of `path` lands on, or [`GONE_FS`] when no mount does.
pub fn vfs_backend(path: &[u8]) -> &'static dyn FileSystem {
    backend_for_path(path).map_or(&GONE_FS, |(b, _)| b)
}

/// Backend for `path`, and the path with the mount prefix removed.
pub(super) fn backend_for_path(path: &[u8]) -> Option<(&'static dyn FileSystem, &[u8])> {
    let path = trim_nul(path);

    // Compared under the lock. The loop never calls a backend, and the result borrows `path`, not the table.
    // The longest prefix wins. `/` matches every absolute path, so it answers only when nothing else does.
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

/// Where `mp` ends in `path`. Empty components are skipped: `//tmp/x` is under `/tmp`, `/tmpx` is not.
/// `/` has no component, so it ends at 0 for any absolute path.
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

/// Open `path` as a proxy inode with the file loaded in. Freed on the last close.
pub(super) fn try_backend_open(path: &[u8], floor: usize) -> Result<u32, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    let key = backend.key_for_beneath(sub, floor).ok_or(FsErr::NotFound)?;

    let t_stat = crate::census::now();
    let st = backend.stat(&key)?;
    if st.is_dir && !cfg!(feature = "dir-opens-as-file-canary") { return Err(FsErr::IsDir); }
    let t_alloc = crate::census::now();
    crate::census::add(crate::census::STAT, t_stat, t_alloc);
    let file_size = st.size;

    // The size comes from the directory entry. On FAT32 that entry is attacker-writable and reaches `alloc_raw` with nothing between.
    // The cap bounds this allocation, not the file. A larger file is not loaded through the proxy.
    if file_size > MAX_FAT32_PROXY_BYTES as u64 {
        return Err(FsErr::Unsupported);
    }
    let file_size = file_size as u32;

    // The backing filesystem is what close flushes the writes to.
    let inode_idx = inode_alloc(InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: false, size: 0,
        ro_stream: false, handle: 0,
    });
    if inode_idx == NO_IDX { return Err(FsErr::TableFull); }

    if file_size > 0 {
        if inode_resize(inode_idx, file_size).is_err() {
            inode_free(inode_idx);
            return Err(FsErr::NoMemory);
        }
        let data_ptr = FS.lock().inodes[inode_idx as usize].data;
        // Safety: inode_resize guarantees data != null and capacity >= file_size.
        let buf = unsafe { core::slice::from_raw_parts_mut(data_ptr, file_size as usize) };
        let t_fill = crate::census::now();
        crate::census::add(crate::census::ALLOC, t_alloc, t_fill);
        let filled = backend.read_all(&key, &st, buf);
        crate::census::add(crate::census::FILL, t_fill, crate::census::now());
        // Bytes that could not be read are not zeros: a close would write them over the file.
        if let Err(e) = filled.and_then(|n| if n == file_size as usize { Ok(()) } else { Err(FsErr::Io) }) {
            inode_free(inode_idx);
            return Err(e);
        }
    }
    Ok(inode_idx)
}

/// Size of `path`, or `None` if it is missing or under no mount. One stat, no proxy load.
pub fn vfs_file_size(path: &[u8]) -> Option<u64> {
    let (backend, sub) = backend_for_path(path)?;
    let key = backend.key_for(sub)?;
    backend.stat(&key).ok().map(|st| st.size)
}

/// Empty proxy inode for a file a mounted backend can name.
pub(super) fn try_backend_create(path: &[u8], floor: usize) -> Result<u32, FsErr> {
    let (backend, sub) = backend_for_path(path).ok_or(FsErr::NotFound)?;
    let key = backend.key_for_beneath(sub, floor).ok_or(FsErr::Invalid)?;

    let inode_idx = inode_alloc(InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: false, size: 0,
        ro_stream: false, handle: 0,
    });
    if inode_idx == NO_IDX { return Err(FsErr::TableFull); }
    Ok(inode_idx)
}

/// Open on a [`FileSystem::streaming`] backend. The inode holds no data. Reads and writes hit the backend at the descriptor's offset.
/// `None` when the backend does not stream.
pub(super) fn try_backend_stream_open_at(
    (backend, sub): (&'static dyn FileSystem, &[u8]),
    flags: u32,
    floor: usize,
) -> Option<Result<u32, FsErr>> {
    let writes = flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) != 0;
    if !backend.streaming() || (!writes && backend.ro_handles()) {
        return try_backend_ro_stream_open(backend, sub, flags, floor);
    }
    Some(stream_open(backend, sub, flags, floor))
}

fn stream_open(backend: &'static dyn FileSystem, sub: &[u8], flags: u32, floor: usize) -> Result<u32, FsErr> {
    // A name the backend cannot hold names no file, and none can be made by it.
    let unnamed = if flags & O_CREAT == 0 { FsErr::NotFound } else { FsErr::Invalid };
    let named = || backend.key_for_beneath(sub, floor).ok_or(unnamed);
    let mut key = named()?;
    // Where an open file is known by its path, an unlink may not come between the file found or made here and the descriptor that is
    // to hear of it. Never beside the cut's turn below: one that has a turn and waits for another stops a directory's rename.
    let turn = if backend.handle_key(&key).is_ok_and(|k| k == key) { writers::hold(backend, &key) } else { None };
    let size = match backend.stat(&key) {
        Ok(_) if flags & O_EXCL != 0 => return Err(FsErr::Exists),
        Ok(st) if st.is_dir && !cfg!(feature = "dir-opens-as-file-canary") => return Err(FsErr::IsDir),
        Ok(st) => st.size,
        Err(e) if flags & O_CREAT == 0 => return Err(e),
        // Only a name that is absent may be created. One that could not be read may be there.
        Err(e) if e != FsErr::NotFound && !cfg!(feature = "create-on-stat-error-canary") => return Err(e),
        Err(_) => {
            if flags & O_EXCL != 0 { backend.create_new(&key)? } else { backend.create(&key)? }
            // The file exists now, under the key it keeps.
            key = named()?;
            0
        }
    };
    let key = backend.handle_key(&key)?;
    let size = if flags & O_TRUNC != 0 && size != 0 {
        // Truncating the open cuts the file to zero.
        delete_ok(backend, DeleteOp::Truncate)?;
        let _cut = if turn.is_none() { writers::hold(backend, &key) } else { None };
        // Those bytes are not the file. Their dirty pages must not be written back over what is written next.
        page_cache_drop(backend, Some(&key), 0);
        backend.truncate(&key, 0)?;
        0
    } else {
        size
    };
    let idx = inode_alloc(InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: true, size, ro_stream: false, handle: 0,
    });
    if idx == NO_IDX { return Err(FsErr::TableFull); }
    backend.opened(&key);
    Ok(idx)
}

/// Read-only open on a [`FileSystem::stream_reads`] backend. The inode holds no bytes, so a short read does not load the file.
/// `None` for a flag that may write, a directory, or a name the backend does not have.
fn try_backend_ro_stream_open(backend: &'static dyn FileSystem, sub: &[u8], flags: u32, floor: usize) -> Option<Result<u32, FsErr>> {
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
    // Looked at twice: a handle made after the file went would name the next owner of its cluster. 0 names nothing.
    let handle = match backend.read_handle(cookie) {
        h if h != 0 && backend.stat_brief(&key) != Ok((size, is_dir, cookie)) => 0,
        h => h,
    };
    let t_inode = crate::census::now();
    let backing = InodeBacking {
        fs: Some(backend), dirty: false, key, streaming: true, size, ro_stream: true, handle,
    };
    let inode_idx = inode_alloc(backing);
    crate::census::add(crate::census::INODE, t_inode, crate::census::now());
    Some(if inode_idx == NO_IDX { Err(FsErr::TableFull) } else { Ok(inode_idx) })
}
