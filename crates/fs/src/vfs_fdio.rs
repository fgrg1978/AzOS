// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// First descriptor handed out. No number is reserved for a console. Canary `fd-skip-stdio-canary`: 0, 1 and 2 are skipped again.
const FD_FIRST: usize = if cfg!(feature = "fd-skip-stdio-canary") { 3 } else { 0 };

/// Lowest free descriptor, or -1.
pub fn fd_alloc<const N: usize>(table: &mut FdTableN<N>, inode_idx: u32, flags: u32) -> i32 {
    for fd in FD_FIRST..N {
        if !table.fds[fd].in_use {
            let Some(desc) = table.desc_alloc(0) else { return -1 };
            table.fds[fd] = FileDesc {
                inode_idx, desc, flags, in_use: true, owner_task: FD_NO_OWNER,
            };
            if inode_idx != NO_IDX && (inode_idx as usize) < MAX_FILES {
                FS.lock().inodes[inode_idx as usize].ref_count += 1;
            }
            return fd as i32;
        }
    }
    -1
}

pub fn fd_free<const N: usize>(table: &mut FdTableN<N>, fd: i32) {
    if fd < 0 || fd as usize >= N { return; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return; }

    let inode_idx = table.fds[fd as usize].inode_idx;
    table.fds[fd as usize].in_use = false;
    // The last reference frees the description.
    let d = table.fds[fd as usize].desc as usize;
    if d < N && table.descs[d].refs > 0 {
        table.descs[d].refs -= 1;
    }

    if inode_idx != NO_IDX && (inode_idx as usize) < MAX_FILES {
        let rc = {
            let mut fs = FS.lock();
            let n = &mut fs.inodes[inode_idx as usize];
            if n.ref_count > 0 { n.ref_count -= 1; }
            n.ref_count
        };
        if rc == 0 {
            inode_free(inode_idx);
        }
    }
}

/// One descriptor, slot 0, taken out of a table for the device part of an operation.
pub type LoneFd = FdTableN<1>;

/// Whether `fd` names a streaming file on a device-backed backend, whose reads and writes wait.
pub fn fd_streams<const N: usize>(table: &FdTableN<N>, fd: i32) -> bool {
    if fd < 0 || fd as usize >= N { return false; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = &table.fds[fd];
    if !e.in_use || e.inode_idx == NO_IDX || e.inode_idx as usize >= MAX_FILES { return false; }
    let fs = FS.lock();
    let n = &fs.inodes[e.inode_idx as usize];
    n.backing.streaming && n.backing.fs.map_or(false, |b| b.device_backed())
}

/// Backing of the file `fd` names, and whether it was opened for writing. `None` if closed or a pipe.
pub fn fd_file_backing<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<(InodeBacking, bool)> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = &table.fds[fd];
    if !e.in_use || e.inode_idx == NO_IDX || e.inode_idx as usize >= MAX_FILES { return None; }
    let writes = e.flags & (O_WRONLY | O_RDWR) != 0;
    Some((FS.lock().inodes[e.inode_idx as usize].backing, writes))
}

/// Copy of open `fd` as slot 0 of a [`LoneFd`], with its own inode reference (drop with `fd_free(&mut lone, 0)`).
/// Also the description index, for [`fd_settle`].
pub fn fd_lend<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<(LoneFd, u16)> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = table.fds[fd];
    if !e.in_use { return None; }
    let mut lone = LoneFd::new();
    lone.fds[0] = FileDesc { desc: 0, ..e };
    lone.descs[0] = OpenDesc { offset: table.off(fd as i32), refs: 1 };
    if e.inode_idx != NO_IDX && (e.inode_idx as usize) < MAX_FILES {
        FS.lock().inodes[e.inode_idx as usize].ref_count += 1;
    }
    Some((lone, e.desc))
}

/// Publish the lent offset back to `fd` if it still names the same description and inode.
/// A close or `dup` in between moved it, and then the offset belongs to nobody.
pub fn fd_settle<const N: usize>(table: &mut FdTableN<N>, fd: i32, desc: u16, lone: &LoneFd) {
    if fd < 0 || fd as usize >= N { return; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = table.fds[fd];
    let d = desc as usize;
    if e.in_use && e.desc == desc && e.inode_idx == lone.fds[0].inode_idx
        && d < N && table.descs[d].refs > 0
    {
        table.descs[d].offset = lone.descs[0].offset;
    }
}

/// Per-description position lock (Linux `f_pos_lock`, 3.14) so two sharers of one description never transfer at the same offset.
/// A claim, so no `Mutex` is held across the device wait. Never held while waiting for the descriptor table, and the table is never held while waiting for it.
static DESC_POS: [azos_sync::claim::Claim<()>; MAX_FDS] =
    [const { azos_sync::claim::Claim::new(()) }; MAX_FDS];

/// Read (`write` false) or write `len` bytes at `buf` through a device-backed streaming descriptor, without holding the table lock across the device.
/// `around_io()`'s value stays alive across the transfer (a gate canary's hook; `|| ()` otherwise). -1 when `fd` is not open.
pub fn fd_stream_transfer<const N: usize, G>(
    with_table: &dyn Fn(&mut dyn FnMut(&mut FdTableN<N>)),
    around_io: impl Fn() -> G,
    fd: i32, write: bool, buf: *mut u8, len: usize,
) -> i64 {
    if fd < 0 || fd as usize >= N { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    let mut desc = None;
    with_table(&mut |t| {
        if t.fds[fd as usize].in_use { desc = Some(t.fds[fd as usize].desc); }
    });
    let Some(desc) = desc else { return -1 };
    // Gate canary `fd-pos-lock-canary`: no position lock (two sharers may transfer at one offset).
    let _pos = if cfg!(feature = "fd-pos-lock-canary") {
        None
    } else {
        Some(DESC_POS[desc as usize % MAX_FDS].acquire())
    };
    let mut lent = None;
    with_table(&mut |t| {
        let e = &t.fds[fd as usize];
        if e.in_use && e.desc == desc { lent = fd_lend(t, fd); }
    });
    let Some((mut lone, desc)) = lent else { return -1 };
    let n = {
        let _io = around_io();
        if write {
            vfs_write(&mut lone, 0, buf as *const u8, len)
        } else {
            vfs_read(&mut lone, 0, buf, len)
        }
    };
    with_table(&mut |t| {
        fd_settle(t, fd, desc, &lone);
        // The lent inode reference (no device access).
        fd_free(&mut lone, 0);
    });
    n as i64
}

/// Move `sfd` from `from` into a free slot of `table`, with a new description at the same offset.
/// The inode reference moves with it. -1, and `from` untouched, when `table` has no free slot or description.
pub fn fd_adopt<const N: usize, const M: usize>(table: &mut FdTableN<N>, from: &mut FdTableN<M>, sfd: i32) -> i32 {
    if sfd < 0 || sfd as usize >= M || !from.fds[sfd as usize].in_use { return -1; }
    let e = from.fds[sfd as usize];
    let off = from.off(sfd);
    for fd in FD_FIRST..N {
        if !table.fds[fd].in_use {
            let Some(desc) = table.desc_alloc(off) else { return -1 };
            table.fds[fd] = FileDesc { desc, owner_task: FD_NO_OWNER, ..e };
            from.fds[sfd as usize].in_use = false;
            let d = e.desc as usize;
            if d < M && from.descs[d].refs > 0 { from.descs[d].refs -= 1; }
            return fd as i32;
        }
    }
    -1
}

/// Close `fd`. `Some` when it was the last descriptor on the inode, so the caller flushes outside the lock.
/// `None` when others remain. A flush outside the lock could see the proxy buffer reallocated under another writer.
pub fn fd_detach<const N: usize>(table: &mut FdTableN<N>, fd: i32) -> Option<LoneFd> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    let e = table.fds[fd as usize];
    if !e.in_use { return None; }
    let last = e.inode_idx != NO_IDX && (e.inode_idx as usize) < MAX_FILES
        && FS.lock().inodes[e.inode_idx as usize].ref_count <= 1;
    if !last {
        fd_free(table, fd);
        return None;
    }
    let mut lone = LoneFd::new();
    lone.fds[0] = FileDesc { desc: 0, ..e };
    lone.descs[0] = OpenDesc { offset: table.off(fd), refs: 1 };
    // The slot and its description share, without the inode reference. It moved to `lone`.
    table.fds[fd as usize].in_use = false;
    let d = e.desc as usize;
    if d < N && table.descs[d].refs > 0 { table.descs[d].refs -= 1; }
    Some(lone)
}

/// Most descriptors one ring-3 task may hold. `MAX_FDS` is the machine-wide table.
/// Half of it, as with `MAX_SOCKETS_PER_TASK`, so one task cannot take every slot.
pub const FDS_PER_TASK: usize = MAX_FDS / 2;

/// How many descriptors `tid` holds.
/// Count and allocate under the same lock, or two of the task's threads can both pass and both allocate.
pub fn fd_count_owned<const N: usize>(table: &FdTableN<N>, tid: u32) -> usize {
    if tid == FD_NO_OWNER { return 0; }
    table.fds.iter().filter(|e| e.in_use && e.owner_task == tid).count()
}

/// Owner of `fd`, or `None` when it is out of range or unused. This crate does not know the scheduler, so the kernel compares it.
pub fn fd_owner<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<u32> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    let e = &table.fds[fd as usize];
    if e.in_use { Some(e.owner_task) } else { None }
}

/// Stamp `fd` as `tid`'s, so it is reclaimed when that task dies.
/// Separate from allocation. This crate does not know who is running, and the kernel stamps it right after open.
pub fn fd_set_owner<const N: usize>(table: &mut FdTableN<N>, fd: i32, tid: u32) {
    if fd < 0 || fd as usize >= N { return; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return; }
    table.fds[fd as usize].owner_task = tid;
}

/// Close every descriptor owned by `tid`. Returns how many.
/// Goes through `fd_free`, so the inode reference drops as an explicit close would. Zeroing the slot would leak the inode.
pub fn fd_release_owned<const N: usize>(table: &mut FdTableN<N>, tid: u32) -> usize {
    if tid == FD_NO_OWNER { return 0; }
    let mut freed = 0usize;
    for fd in 0..N {
        if table.fds[fd].in_use && table.fds[fd].owner_task == tid {
            fd_free(table, fd as i32);
            freed += 1;
        }
    }
    freed
}

pub fn fd_get<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<&FileDesc> {
    if fd < 0 || fd as usize >= N {
        return None;
    }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use {
        return None;
    }
    Some(&table.fds[fd as usize])
}

/// Duplicate `old_fd` onto the lowest free descriptor, or -1.
pub fn fd_dup<const N: usize>(table: &mut FdTableN<N>, old_fd: i32) -> i32 {
    if old_fd < 0 || old_fd as usize >= N {
        return -1;
    }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let old_fd = azos_limits::nospec::array_index_nospec(old_fd as usize, N) as i32;
    if !table.fds[old_fd as usize].in_use {
        return -1;
    }
    let entry = table.fds[old_fd as usize];
    for fd in 0..N {
        if !table.fds[fd].in_use {
            // The duplicate names the same description, so they share one offset.
            let Some(desc) = table.desc_for_dup(&entry) else { return -1 };
            table.fds[fd] = FileDesc {
                inode_idx: entry.inode_idx, desc,
                flags: entry.flags, in_use: true,
                // Inherits the owner's task, so `dup` cannot move the descriptor out of that task's reach.
                owner_task: entry.owner_task,
            };
            if entry.inode_idx != NO_IDX && (entry.inode_idx as usize) < MAX_FILES {
                FS.lock().inodes[entry.inode_idx as usize].ref_count += 1;
            }
            return fd as i32;
        }
    }
    -1
}

pub use azos_common::path::ROOT_DIR;

/// Join `rel` onto `root` into `out` without leaving `root` (Linux `RESOLVE_BENEATH`).
/// Lexical is exact here. The namespace has no symlinks and no bind mounts a `..` could cross.
pub fn join_beneath(root: &[u8], rel: &[u8], out: &mut [u8; MAX_PATH]) -> Result<usize, FsErr> {
    azos_common::path::join_beneath(root, rel, out).map_err(|e| match e {
        azos_common::path::JoinError::Invalid => FsErr::Invalid,
        azos_common::path::JoinError::TooLong => FsErr::NameTooLong,
    })
}

/// Open `rel` beneath `root`. The fd, or -1 on an escape, a bad name, or a failed open.
pub fn vfs_open_at<const N: usize>(table: &mut FdTableN<N>, root: &[u8], rel: &[u8], flags: u32) -> i32 {
    let mut joined = [0u8; MAX_PATH];
    match join_beneath(root, rel, &mut joined) {
        Ok(n) => open_resolved(table, &joined[..n], flags, root),
        Err(_) => -1,
    }
}

/// Components of `sub` (the path below its mount) that `root` covers: how far down the caller's authority is rooted.
pub(super) fn floor_in(root: &[u8], path: &[u8], sub: &[u8]) -> usize {
    let n = |p: &[u8]| trim_nul(p).split(|&c| c == b'/').filter(|c| !c.is_empty()).count();
    let mount = n(path).saturating_sub(n(sub));
    n(root).saturating_sub(mount).min(n(sub))
}

/// Open `path` from the kernel's own root ([`ROOT_DIR`]), with the leading `/` removed.
/// The root itself is an empty name and returns -1. Ring 3 opens only through [`vfs_open_at`].
pub fn vfs_open<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32) -> i32 {
    let mut rel = trim_nul(path);
    while rel.first() == Some(&b'/') { rel = &rel[1..]; }
    vfs_open_at(table, ROOT_DIR, rel, flags)
}

fn open_resolved<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32, root: &[u8]) -> i32 {
    if !cfg!(feature = "file-census") {
        return vfs_open_inner(table, path, flags, root);
    }
    let t0 = crate::census::now();
    let fd = vfs_open_inner(table, path, flags, root);
    if census_backend_fd(table, fd) {
        crate::census::add(crate::census::OPEN, t0, crate::census::now());
        crate::census::open_done();
    }
    fd
}

/// `file-census` only: does `fd` name an inode a mounted backend owns?
fn census_backend_fd<const N: usize>(table: &FdTableN<N>, fd: i32) -> bool {
    if fd < 0 || fd as usize >= N || !table.fds[fd as usize].in_use { return false; }
    let idx = table.fds[fd as usize].inode_idx;
    idx != NO_IDX && FS.lock().inodes[idx as usize].backing.fs.is_some()
}

fn vfs_open_inner<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32, root: &[u8]) -> i32 {
    // A read is the set's. A write of a root name stays at the root, where it cannot rewrite a file the set signed.
    let writes = flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) != 0;
    let mut moved = [0u8; OVERLAY_PATH_MAX];
    let path = if writes { path } else { overlaid(path, &mut moved) };
    let t_path = crate::census::now();
    let Some(mounted) = backend_for_path(path) else { return -1 };
    // The swap file is the kernel's: no descriptor names it.
    if swapfile_guard_path(mounted.0, mounted.1, false).is_err() { return -1; }
    if writes && mounted.0.read_only() && !cfg!(feature = "ro-open-canary") { return -1; }
    crate::census::add(crate::census::PATH, t_path, crate::census::now());

    // A streaming backend opens in place, for any flags. Create and truncate are its own, so the proxy hazards below do not apply.
    let floor = floor_in(root, path, mounted.1);
    if let Some(idx) = try_backend_stream_open_at(mounted, flags, floor) {
        if idx == NO_IDX { return -1; }
        let t_fd = crate::census::now();
        let fd = fd_alloc(table, idx, flags);
        crate::census::add(crate::census::FD, t_fd, crate::census::now());
        if fd < 0 { inode_free(idx); }
        return fd;
    }
    let inode_idx;
    if flags & O_CREAT == 0 {
        inode_idx = try_backend_open(path, floor);
        if inode_idx == NO_IDX { return -1; }
    } else {
        // `O_CREAT` must not build an empty proxy over a file that is already there. Close would write that proxy over the file.
        // `O_TRUNC` still truncates. Only a non-truncating append reuses the existing bytes, and `O_APPEND` then writes at that size.
        if flags & O_APPEND != 0 && flags & O_TRUNC == 0 {
            let existing = try_backend_open(path, floor);
            if existing != NO_IDX {
                return fd_alloc(table, existing, flags);
            }
            // `try_backend_open` returns `NO_IDX` when the file is absent, larger than `MAX_FAT32_PROXY_BYTES`, or the heap cannot hold it.
            // Only absence may fall through to create. The other two describe a file that exists, and an empty proxy would destroy it.
            if backend_file_exists(path, floor) { return -1; }
        }

        let Some(proxy_idx) = try_backend_create(path, floor) else { return -1 };
        // `O_TRUNC` on a new inode is a no-op at size 0, but mark it dirty so close flushes an explicit truncate.
        if flags & O_TRUNC != 0 {
            FS.lock().inodes[proxy_idx as usize].backing.dirty = true;
        }
        return fd_alloc(table, proxy_idx, flags);
    }

    // `O_TRUNC` cuts an existing proxy. Close writes the cut back.
    if flags & O_TRUNC != 0 {
        let _ = inode_resize(inode_idx, 0);
        FS.lock().inodes[inode_idx as usize].backing.dirty = true;
    }

    fd_alloc(table, inode_idx, flags)
}

/// Close `fd`. Flushes a dirty backend-backed inode first. 0, or -1 when the flush failed.
/// The descriptor is released either way, so -1 is not a retry. `dirty` stays set and another descriptor's close tries the write again.
pub fn vfs_close<const N: usize>(table: &mut FdTableN<N>, fd: i32) -> i32 {
    if !cfg!(feature = "file-census") || !census_backend_fd(table, fd) {
        return vfs_close_inner(table, fd);
    }
    let t0 = crate::census::now();
    let r = vfs_close_inner(table, fd);
    crate::census::add(crate::census::CLOSE, t0, crate::census::now());
    r
}

fn vfs_close_inner<const N: usize>(table: &mut FdTableN<N>, fd: i32) -> i32 {
    if fd < 0 || fd as usize >= N { return 0; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return 0; }

    let inode_idx = table.fds[fd as usize].inode_idx;
    let mut flush_failed = false;

    if inode_idx != NO_IDX && (inode_idx as usize) < MAX_FILES {
        // Snapshot the backing under the lock, then drop it before the I/O. The backend takes its own lock.
        let (backing, data_ptr, size) = {
            let fs = FS.lock();
            let n  = &fs.inodes[inode_idx as usize];
            (n.backing, n.data, n.size)
        };

        if let (Some(backend), true) = (backing.fs, backing.dirty) {
            // Safety: data_ptr is heap-allocated and the inode is kept alive until fd_free() below. The backend does not acquire FS lock.
            let slice: &[u8] = if size > 0 && !data_ptr.is_null() {
                unsafe { core::slice::from_raw_parts(data_ptr, size as usize) }
            } else {
                &[]
            };
            match backend.write_all(&backing.key, slice) {
                Ok(())  => { FS.lock().inodes[inode_idx as usize].backing.dirty = false; }
                // Leave `dirty` set. Another descriptor's close retries instead of assuming this write landed.
                Err(_) => { flush_failed = true; }
            }
        }
    }

    fd_free(table, fd);
    if flush_failed { -1 } else { 0 }
}

/// Bytes read, or `CapStale` or -1 ([`transfer_err`]).
pub fn vfs_read<const N: usize>(table: &mut FdTableN<N>, fd: i32, buf: *mut u8, count: usize) -> i32 {
    if !cfg!(feature = "file-census") || !census_backend_fd(table, fd) {
        return vfs_read_inner(table, fd, buf, count);
    }
    let t0 = crate::census::now();
    let r = vfs_read_inner(table, fd, buf, count);
    crate::census::add(crate::census::READ, t0, crate::census::now());
    r
}

fn vfs_read_inner<const N: usize>(table: &mut FdTableN<N>, fd: i32, buf: *mut u8, count: usize) -> i32 {
    if fd < 0 || fd as usize >= N { return -1; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return -1; }

    let fd_ent  = table.fds[fd as usize];
    let inode_idx = fd_ent.inode_idx;
    if inode_idx == NO_IDX { return -1; }

    let (data_ptr, size, backing) = {
        let fs = FS.lock();
        let n  = &fs.inodes[inode_idx as usize];
        (n.data, n.size, n.backing)
    };

    let offset = table.off(fd);

    // Streaming: read at the descriptor's offset. The count is clamped to `i32::MAX` so the return cannot wrap.
    if let (Some(backend), true) = (backing.fs, backing.streaming) {
        // A retired mount's file is an error, not end of file.
        if is_gone(backend) { return -1; }
        let want = count.min(i32::MAX as usize);
        // Safety: the caller hands a buffer of `count` writable bytes, the same contract the proxy copy below relies on.
        let dst = unsafe { core::slice::from_raw_parts_mut(buf, want) };
        let n = match cache_read(backend, &backing.key, backing.ro_stream.then_some(backing.handle), offset, dst) {
            Some(n) => n,
            None if backing.ro_stream => {
                backend.read_at_handle(&backing.key, backing.handle, backing.size, offset, dst).unwrap_or(0)
            }
            None => match backend.read_at(&backing.key, offset, dst) {
                Ok(n) => n,
                Err(e) => return transfer_err(e),
            },
        }.min(want);
        table.set_off(fd, offset.saturating_add(n as u64));
        return n as i32;
    }

    let available = (size as u64).saturating_sub(offset) as usize;
    let to_read   = count.min(available);

    if to_read > 0 {
        unsafe { ptr::copy_nonoverlapping(data_ptr.add(offset as usize), buf, to_read); }
    }
    table.set_off(fd, offset + to_read as u64);
    to_read as i32
}

/// `CapStale` when the file is gone (the handle's object was freed), `-1` for any other failure.
fn transfer_err(e: FsErr) -> i32 {
    match e {
        FsErr::Stale => azos_abi::error::Status::CapStale.to_syscall_ret() as i32,
        _ => -1,
    }
}

/// Bytes written, or `CapStale` or -1 ([`transfer_err`]).
pub fn vfs_write<const N: usize>(table: &mut FdTableN<N>, fd: i32, buf: *const u8, count: usize) -> i32 {
    if !cfg!(feature = "file-census") || !census_backend_fd(table, fd) {
        return vfs_write_inner(table, fd, buf, count);
    }
    let t0 = crate::census::now();
    let r = vfs_write_inner(table, fd, buf, count);
    crate::census::add(crate::census::WRITE, t0, crate::census::now());
    crate::census::write_done();
    r
}

fn vfs_write_inner<const N: usize>(table: &mut FdTableN<N>, fd: i32, buf: *const u8, count: usize) -> i32 {
    if fd < 0 || fd as usize >= N { return -1; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return -1; }

    let fd_ent    = table.fds[fd as usize];
    let inode_idx = fd_ent.inode_idx;
    if inode_idx == NO_IDX { return -1; }

    // Streaming: write in place. Nothing is marked dirty, because nothing is held back.
    let backing = FS.lock().inodes[inode_idx as usize].backing;
    if backing.ro_stream { return -1; }
    if let (Some(backend), true) = (backing.fs, backing.streaming) {
        let offset = if fd_ent.flags & O_APPEND != 0 {
            // The size the backend reports now, not the cached one. Another descriptor may have grown the file.
            backend.stat(&backing.key).map_or(backing.size, |st| st.size)
        } else {
            table.off(fd)
        };
        let want = count.min(i32::MAX as usize);
        // Safety: the caller hands `count` readable bytes.
        let src = unsafe { core::slice::from_raw_parts(buf, want) };
        let wrote = match cache_write(backend, &backing.key, offset, src) {
            Some(r) => r,
            None => backend.write_at(&backing.key, offset, src),
        };
        let n = match wrote {
            Ok(n) => n.min(want),
            Err(e) => return transfer_err(e),
        };
        let end = offset.saturating_add(n as u64);
        table.set_off(fd, end);
        let mut fs = FS.lock();
        let b = &mut fs.inodes[inode_idx as usize].backing;
        if end > b.size { b.size = end; }
        return n as i32;
    }

    if fd_ent.flags & O_APPEND != 0 {
        let size = FS.lock().inodes[inode_idx as usize].size;
        table.set_off(fd, size as u64);
    }

    // The proxy is `u32`-sized. An offset past it is refused. A streaming file can be seeked there, but it does not come through here.
    let offset = match u32::try_from(table.off(fd)) {
        Ok(o) => o,
        Err(_) => return -1,
    };

    // Inode sizes are `u32`. Truncating `count` or wrapping `offset + count` would copy past the buffer. In-kernel callers pass their own lengths.
    let count_u32 = match u32::try_from(count) {
        Ok(c)  => c,
        Err(_) => return -1,
    };
    let new_size = match offset.checked_add(count_u32) {
        Some(v) => v,
        None    => return -1,
    };

    let cap = FS.lock().inodes[inode_idx as usize].capacity;
    if new_size > cap {
        if inode_resize(inode_idx, new_size).is_err() { return -1; }
    } else {
        let mut fs = FS.lock();
        if new_size > fs.inodes[inode_idx as usize].size {
            fs.inodes[inode_idx as usize].size = new_size;
        }
    }

    // Capacity again after the resize. A resize can return Ok with a smaller buffer, and the copy must not pass it.
    let (data_ptr, cap_now) = {
        let fs = FS.lock();
        let n  = &fs.inodes[inode_idx as usize];
        (n.data, n.capacity)
    };
    let writable = cap_now.saturating_sub(offset) as usize;
    let to_write = count.min(writable);
    if to_write > 0 {
        unsafe { ptr::copy_nonoverlapping(buf, data_ptr.add(offset as usize), to_write); }
    }
    // `offset + to_write` is at most `new_size`, already checked.
    table.set_off(fd, (offset + to_write as u32) as u64);

    // Mark a backend-backed inode dirty so close flushes it.
    {
        let mut fs = FS.lock();
        if fs.inodes[inode_idx as usize].backing.fs.is_some() {
            fs.inodes[inode_idx as usize].backing.dirty = true;
        }
    }

    // Return the bytes copied, which can be fewer than asked.
    to_write as i32
}

/// New offset, or -1.
/// A proxy cannot be seeked past its end. A streaming file can, up to `i64::MAX`. A later write there grows it, as POSIX allows.
pub fn vfs_lseek<const N: usize>(table: &mut FdTableN<N>, fd: i32, offset: i64, whence: i32) -> i64 {
    if fd < 0 || fd as usize >= N { return -1; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return -1; }

    let inode_idx = table.fds[fd as usize].inode_idx;
    if inode_idx == NO_IDX { return -1; }

    let (size, streaming) = {
        let fs = FS.lock();
        let n = &fs.inodes[inode_idx as usize];
        if n.backing.streaming { (n.backing.size, true) } else { (n.size as u64, false) }
    };
    let cur = table.off(fd);

    let base = match whence {
        SEEK_SET => 0i64,
        SEEK_CUR => cur as i64,
        SEEK_END => size as i64,
        _        => return -1,
    };
    let new_offset = match base.checked_add(offset) {
        Some(v) if v >= 0 => v as u64,
        _ => return -1,
    };
    if !streaming && new_offset > size { return -1; }

    table.set_off(fd, new_offset);
    new_offset as i64
}
