// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ─── FD table operations — port of `fd_table_init / fd_alloc / fd_free / fd_get` ──

/// The first descriptor a table hands out. Every descriptor is a file: no
/// number is kept for a console. Canary `fd-skip-stdio-canary`: 0, 1 and 2
/// are skipped again.
const FD_FIRST: usize = if cfg!(feature = "fd-skip-stdio-canary") { 3 } else { 0 };

/// Allocate a file descriptor in a table: the lowest free one. Returns the
/// fd, or -1 on failure.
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

/// Release a file descriptor.
pub fn fd_free<const N: usize>(table: &mut FdTableN<N>, fd: i32) {
    if fd < 0 || fd as usize >= N { return; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return; }

    let inode_idx = table.fds[fd as usize].inode_idx;
    table.fds[fd as usize].in_use = false;
    // One reference fewer on the description; the last one frees it.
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


// ─── Descriptor I/O without the table's lock ───────
//
// The machine-wide table is a `Mutex` (kernel/src/boot/seams.rs
// `KERNEL_FD_TABLE`): real-time tasks use it for RAM-resident and device files, so
// it keeps priority inheritance, and so it must not be held across a device
// wait. The helpers below let its owner do the device part of an operation
// on a copy of ONE descriptor, outside the lock, and publish the result
// under it:
//
// * `open`: every device access (the backend lookup, the proxy load, the
//   create) happens before `fd_alloc`, so the seam opens into a
//   `ScratchFds` and [`fd_adopt`] moves the descriptor into the table.
// * `read`/`write` on a device-backed streaming file ([`fd_streams`],
//   [`fd_stream_transfer`]): under the description's position lock
//   ([`DESC_POS`], Linux's `f_pos_lock`) the descriptor is lent
//   ([`fd_lend`]: a one-slot table holding its own inode reference, so a
//   concurrent close cannot free the inode under the I/O) and its offset is
//   published back by [`fd_settle`].
// * `close` of the last descriptor naming an inode ([`fd_detach`]): the
//   flush of a dirty proxy runs on the detached copy. A close that leaves
//   other descriptors on the inode does not flush: the last close does
//   (another descriptor may be writing into the proxy's buffer, which a
//   flush outside the lock could see reallocated).

/// A table of one descriptor (slot 0) taken out of a table for the device
/// part of an operation.
pub type LoneFd = FdTableN<1>;

/// Does descriptor `fd` name a streaming file of a device-backed backend
/// (whose reads and writes wait on the device)?
pub fn fd_streams<const N: usize>(table: &FdTableN<N>, fd: i32) -> bool {
    if fd < 0 || fd as usize >= N { return false; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = &table.fds[fd];
    if !e.in_use || e.inode_idx == NO_IDX || e.inode_idx as usize >= MAX_FILES { return false; }
    let fs = FS.lock();
    let n = &fs.inodes[e.inode_idx as usize];
    n.backing.streaming && n.backing.fs.map_or(false, |b| b.device_backed())
}

/// What the page cache needs to map the file open descriptor `fd` names: the
/// inode's backing and whether the descriptor was opened for writing. `None`
/// for a descriptor that is closed or a pipe.
pub fn fd_file_backing<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<(InodeBacking, bool)> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = &table.fds[fd];
    if !e.in_use || e.inode_idx == NO_IDX || e.inode_idx as usize >= MAX_FILES { return None; }
    let writes = e.flags & (O_WRONLY | O_RDWR) != 0;
    Some((FS.lock().inodes[e.inode_idx as usize].backing, writes))
}

/// A copy of open descriptor `fd` as slot 0 of a [`LoneFd`], with its
/// description's offset and a reference of its own on the inode (dropped by
/// `fd_free(&mut lone, 0)`). Also the description index, for [`fd_settle`].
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

/// Publish a lent descriptor's offset to `fd`'s description, if `fd` still
/// names the same description and inode (a close or `dup` in between
/// moved it: then the offset belongs to nobody).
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

/// Position locks, one per open file description index (Linux `f_pos_lock`,
/// 3.14): a read or write of a device-backed streaming file holds its
/// description's lock from taking the offset to publishing the new one, so
/// two threads sharing one description never transfer at the same offset.
/// A claim (`azos_sync::claim`: no `Mutex` is held across the device wait,
/// owner rule F1, and a contender boosts nobody); only non-RT tasks take it,
/// since real-time tasks do no block I/O. Never held while waiting for the descriptor table, and the
/// table is never held while waiting for it. Indexed by description slot;
/// a slot reused while a transfer holds its lock only waits for it.
static DESC_POS: [azos_sync::claim::Claim<()>; MAX_FDS] =
    [const { azos_sync::claim::Claim::new(()) }; MAX_FDS];

/// Read (`write` false) or write `len` bytes at `buf` through descriptor
/// `fd` of a device-backed streaming file ([`fd_streams`]) without holding
/// the table's lock across the device: `with_table` runs a closure under
/// that lock. Under the description's position lock ([`DESC_POS`]) the
/// descriptor is lent ([`fd_lend`]), transferred with `around_io()`'s value
/// alive (a gate canary's hook; `|| ()` otherwise) and settled
/// ([`fd_settle`]). -1 when `fd` is not open.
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
    // Gate canary `fd-pos-lock-canary`: no position lock (two sharers may
    // transfer at one offset).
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

/// Move descriptor `sfd` of `from` into a free slot of `table` (with a new
/// description at its offset, owner `FD_NO_OWNER`). The inode reference
/// moves with it. -1 (and `from` untouched) when `table` has no free slot
/// or description.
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

/// Close `fd` in `table` and hand back what must still happen outside the
/// lock: `Some(lone)` when this was the last descriptor on its inode (the
/// caller runs `vfs_close(&mut lone, 0)`: the flush of a dirty proxy, then
/// the inode reference); `None` when it is already done (other
/// descriptors still name the inode; no flush — see above).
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
    // The slot and its description share, without the inode reference
    // (it moved to `lone`).
    table.fds[fd as usize].in_use = false;
    let d = e.desc as usize;
    if d < N && table.descs[d].refs > 0 { table.descs[d].refs -= 1; }
    Some(lone)
}

/// Most descriptors ONE ring-3 task may hold at once.
///
/// `MAX_FDS` is the size of the table for the whole machine, not per task:
/// without this ceiling one userspace program opening files in a loop could
/// take every slot and deny them to everyone.
///
/// That is not a fairness question here. Sockets got this ceiling because the
/// e-stop arrives over TCP and "another program used up the sockets" is a
/// crash; descriptors are what the flight recorder's rotation and the ELF
/// loader need, so the shape of the failure is the same.
///
/// Half the table, mirroring `MAX_SOCKETS_PER_TASK`: enough for a program that
/// holds a config file, a log and a couple of data files, and never enough for
/// one task to lock everyone else out.
pub const FDS_PER_TASK: usize = MAX_FDS / 2;

/// How many descriptors `tid` currently holds.
///
/// The counting half of the quota. It must be called under the same lock that
/// allocates — checking the count and then taking the lock would let two of a
/// task's own threads both pass and both allocate, which is the bug this is
/// meant to stop one level down.
pub fn fd_count_owned<const N: usize>(table: &FdTableN<N>, tid: u32) -> usize {
    if tid == FD_NO_OWNER { return 0; }
    table.fds.iter().filter(|e| e.in_use && e.owner_task == tid).count()
}

/// Who owns descriptor `fd`, or `None` if it is out of range or unused.
///
/// The read half of [`fd_set_owner`]. It existed only as a write: the owner
/// was stamped at `open` and read at task death, and **nothing consulted it in
/// between** — so every other syscall on the descriptor path (`read`, `write`,
/// `close`, `lseek`, `dup`) operated on any of the machine-wide slots
/// regardless of who opened it. `crates/fs` cannot make the comparison itself
/// (it deliberately knows nothing about the scheduler), so this hands the
/// value to the kernel, which does.
pub fn fd_owner<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<u32> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    let e = &table.fds[fd as usize];
    if e.in_use { Some(e.owner_task) } else { None }
}

/// Stamp `fd` as belonging to `tid`, so it is reclaimed when that task dies.
///
/// Separate from `fd_alloc` deliberately: this crate has no dependency on the
/// scheduler and must not grow one just to learn who is running. The caller —
/// the kernel, the only place that both holds the table and knows the current
/// TID — stamps it immediately after the open.
pub fn fd_set_owner<const N: usize>(table: &mut FdTableN<N>, fd: i32, tid: u32) {
    if fd < 0 || fd as usize >= N { return; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use { return; }
    table.fds[fd as usize].owner_task = tid;
}

/// Close every descriptor owned by `tid`. Returns how many were reclaimed.
///
/// Called when a task exits by ANY route — including the routes that are not a
/// clean `exit`: killed by the watchdog, aborted on a fault, reaped as a
/// zombie. Those are exactly the paths on which the task never got to call
/// `close` itself, and exactly the paths a leak accumulates on.
///
/// Goes through `fd_free` rather than clearing the slot, so the inode's
/// reference count drops exactly as an explicit `close` would drop it. Zeroing
/// the entry directly would reclaim the descriptor and leak the inode instead —
/// trading a bounded table for an unbounded one.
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

/// Get a reference to a file descriptor entry.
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

/// Duplicate a file descriptor.  Returns the new fd (lowest available), or -1.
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
    // Find the lowest free fd (starting from 0)
    for fd in 0..N {
        if !table.fds[fd].in_use {
            // Round 48: the duplicate names the SAME description (one offset).
            let Some(desc) = table.desc_for_dup(&entry) else { return -1 };
            table.fds[fd] = FileDesc {
                inode_idx: entry.inode_idx, desc,
                flags: entry.flags, in_use: true,
                // A duplicate inherits the original's owner, so both are
                // reclaimed together. Leaving it unowned would make `dup` a
                // way to launder a descriptor out of its own task's reach.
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

// ─── VFS I/O — accepts explicit FdTable (C used task_current() which is Phase 7) ─

// ─── Directory-relative opens (Storage L12, `Cap<Dir>`) ───────────────────────
//
// Every open names a file relative to a directory, and the join of the two
// cannot leave the directory (Linux `RESOLVE_BENEATH`). The directory is a
// `Cap<Dir>` for ring 3 (a tree `Cap<File>`, minted from the task's signed
// row: its root path is interned in `azos_caps::file_cap`); for the kernel's own
// boot-time reads it is [`ROOT_DIR`]. There is no open by absolute path:
// [`vfs_open`] is `vfs_open_at(ROOT_DIR, ..)`.
//
// The join is lexical, which is exact here: the native namespace has no
// symlinks and no bind mounts a `..` could cross, so a path that stays beneath
// the root lexically stays beneath it on the volume.

pub use azos_common::path::ROOT_DIR;

/// Join `rel` onto the directory `root` into `out` without leaving `root`:
/// [`azos_common::path::join_beneath`], the one join the syscall layer checks
/// authority against too.
pub fn join_beneath(root: &[u8], rel: &[u8], out: &mut [u8; MAX_PATH]) -> Result<usize, FsErr> {
    azos_common::path::join_beneath(root, rel, out).map_err(|e| match e {
        azos_common::path::JoinError::Invalid => FsErr::Invalid,
        azos_common::path::JoinError::TooLong => FsErr::NameTooLong,
    })
}

/// Open `rel` beneath the directory `root` ([`join_beneath`]). Returns fd on
/// success, -1 on an escape, a malformed name or a failed open.
pub fn vfs_open_at<const N: usize>(table: &mut FdTableN<N>, root: &[u8], rel: &[u8], flags: u32) -> i32 {
    let mut joined = [0u8; MAX_PATH];
    match join_beneath(root, rel, &mut joined) {
        Ok(n) => open_resolved(table, &joined[..n], flags, root),
        Err(_) => -1,
    }
}

/// The components of `sub` (the path below its mount) that the directory
/// `root` covers: how far down the caller's authority is rooted at.
pub(super) fn floor_in(root: &[u8], path: &[u8], sub: &[u8]) -> usize {
    let n = |p: &[u8]| trim_nul(p).split(|&c| c == b'/').filter(|c| !c.is_empty()).count();
    let mount = n(path).saturating_sub(n(sub));
    n(root).saturating_sub(mount).min(n(sub))
}

/// Open `path` from the kernel's own root ([`ROOT_DIR`]): `vfs_open_at` with
/// the leading `/` taken off. For the kernel's boot, recovery and spawn reads;
/// ring 3 reaches the VFS only through [`vfs_open_at`] with its own `Cap<Dir>`.
///
/// `path` names a file: the root itself (`/`, empty) is an empty name, which
/// [`join_beneath`] refuses, and answers -1. No kernel caller opens a
/// directory this way (every one passes a file under `/fat`, a boot image or a
/// crash-log path); a directory is reached through a name that joins to it
/// (`.`, `a/..`).
pub fn vfs_open<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32) -> i32 {
    let mut rel = trim_nul(path);
    while rel.first() == Some(&b'/') { rel = &rel[1..]; }
    vfs_open_at(table, ROOT_DIR, rel, flags)
}

/// Open the resolved absolute path. Returns fd on success, -1 on error.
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
    // A read is the set's; a write to a root name stays at the root, where it
    // cannot rewrite a file the set signed.
    let writes = flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) != 0;
    let mut moved = [0u8; OVERLAY_PATH_MAX];
    let path = if writes { path } else { overlaid(path, &mut moved) };
    let t_path = crate::census::now();
    let Some(mounted) = backend_for_path(path) else { return -1 };
    // The swap file is the kernel's: no descriptor names it.
    if swapfile_guard_path(mounted.0, mounted.1, false).is_err() { return -1; }
    if writes && mounted.0.read_only() && !cfg!(feature = "ro-open-canary") { return -1; }
    crate::census::add(crate::census::PATH, t_path, crate::census::now());

    // A streaming backend is opened in place, whatever the flags: no
    // proxy load, and `O_CREAT`/`O_TRUNC` are the backend's own
    // `create`/`truncate`, so none of the proxy-path hazards below apply.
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
        // The proxy of a backend that does not stream.
        inode_idx = try_backend_open(path, floor);
        if inode_idx == NO_IDX { return -1; }
    } else {
        // **`O_CREAT` on a backend path must not destroy an existing
        // file.**
        //
        // Taking the create branch unconditionally built an EMPTY proxy for a
        // file that was already there, and `vfs_close` wrote that proxy over
        // the whole file. Every `O_CREAT` open of an existing backend-mounted
        // file lost its contents.
        //
        // For `O_APPEND` that is not a corner case, it is the entire
        // point of the flag: `kernel/src/panic.rs` opens
        // `/fat/CRASH.LOG` with `O_WRONLY|O_CREAT|O_APPEND` on every
        // panic, so the log held exactly one record — the most recent —
        // and the one that explains a cascade is the first.
        //
        // `O_TRUNC` still wins: a caller asking for a truncation gets
        // one. Only a non-truncating append reuses the existing file,
        // which is why the shell's redirect, `cp` and the OTA writer (all
        // `O_WRONLY|O_CREAT|O_TRUNC`) are untouched.
        // The proxy `try_backend_open` returns carries the file's bytes
        // and its real size, and `vfs_write`'s own `O_APPEND` case seeks
        // to that size — so the write lands at the end rather than at 0.
        if flags & O_APPEND != 0 && flags & O_TRUNC == 0 {
            let existing = try_backend_open(path, floor);
            if existing != NO_IDX {
                return fd_alloc(table, existing, flags);
            }
            // `try_backend_open` answers `NO_IDX` for three different
            // reasons, and only ONE of them may fall through to the
            // create path: the file is not there. The other two — the
            // file is larger than `MAX_FAT32_PROXY_BYTES`, or the heap
            // could not hold it — describe a file that EXISTS, and
            // creating an empty proxy for it is the same destruction
            // this branch exists to prevent, on the path where the
            // history is worth most. Refuse the open instead: a panic
            // that is not recorded is recoverable, a panic log that is
            // erased is not.
            if backend_file_exists(path, floor) { return -1; }
        }

        let Some(proxy_idx) = try_backend_create(path, floor) else { return -1 };
        // O_TRUNC on a freshly created inode is a no-op (size==0),
        // but mark it dirty so vfs_close flushes an explicit truncate.
        if flags & O_TRUNC != 0 {
            FS.lock().inodes[proxy_idx as usize].backing.dirty = true;
        }
        return fd_alloc(table, proxy_idx, flags);
    }

    // Truncate an existing proxy on O_TRUNC; its close writes the cut back.
    if flags & O_TRUNC != 0 {
        let _ = inode_resize(inode_idx, 0);
        FS.lock().inodes[inode_idx as usize].backing.dirty = true;
    }

    fd_alloc(table, inode_idx, flags)
}

/// Close a file descriptor.
///
/// If the underlying inode is backed by a mounted filesystem and dirty, the
/// inode data is flushed to that filesystem before the descriptor is released.
///
/// Returns `0`, or **`-1` if that flush failed**.
///
/// **A failed flush used to be silent.** The `write_all` result was dropped
/// with `let _ =`, so a write that never reached the device was
/// indistinguishable from one that did: `close()` answered 0 either way. The
/// return value is the observable, and it reaches ring 3 unchanged —
/// `sys_close` in `kernel/src/boot/seams.rs` already returns whatever this
/// function returns, so a program that writes a file and closes it now learns
/// that its data is gone. A counter was the alternative and is worse here:
/// nothing would read it without adding a poller, and the task that lost the
/// data is the one that needs to know.
///
/// **What -1 means, and what it does not.** It means the bytes did not reach
/// the filesystem. It is not a retry signal: the descriptor is released either
/// way (reporting an error by leaking a slot out of a table this small would
/// trade data loss for a denial of service), and a proxy inode with no other
/// reference is freed with it, so the data is no longer anywhere to resend.
/// `backing.dirty` is left SET on failure, so if another descriptor still
/// holds the same inode its own close retries the write rather than assuming
/// the first one succeeded.
///
/// A close with nothing to flush — a read-only descriptor, a streamed file, a
/// clean inode — still returns 0.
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

    // Flush dirty backend-backed inodes.
    if inode_idx != NO_IDX && (inode_idx as usize) < MAX_FILES {
        // Snapshot backing state + data pointer under the lock, then release
        // before doing slow I/O — the backend takes its own lock.
        let (backing, data_ptr, size) = {
            let fs = FS.lock();
            let n  = &fs.inodes[inode_idx as usize];
            (n.backing, n.data, n.size)
        };

        if let (Some(backend), true) = (backing.fs, backing.dirty) {
            // Safety: data_ptr is heap-allocated and the inode is kept alive
            // until fd_free() below.  The backend does not acquire FS lock.
            let slice: &[u8] = if size > 0 && !data_ptr.is_null() {
                unsafe { core::slice::from_raw_parts(data_ptr, size as usize) }
            } else {
                &[]
            };
            match backend.write_all(&backing.key, slice) {
                Ok(())  => { FS.lock().inodes[inode_idx as usize].backing.dirty = false; }
                // Leave `dirty` set: if another descriptor still references
                // this inode, its close retries instead of assuming this one
                // wrote the file.
                Err(_) => { flush_failed = true; }
            }
        }
    }

    fd_free(table, fd);
    if flush_failed { -1 } else { 0 }
}

/// Read from a file descriptor.
/// Returns bytes read on success, `CapStale` or -1 on error ([`transfer_err`]).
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

    // Streaming backend: read in place at the descriptor's offset. The
    // count is clamped to `i32::MAX` so the return value cannot wrap.
    if let (Some(backend), true) = (backing.fs, backing.streaming) {
        // A retired mount's file: an error, not an end of file.
        if is_gone(backend) { return -1; }
        let want = count.min(i32::MAX as usize);
        // Safety: the caller hands a buffer of `count` writable bytes, the
        // same contract the proxy copy below relies on.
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

/// What a failed streaming read or write returns: `CapStale` for a
/// descriptor whose file is gone (the handle's object was freed), `-1` for
/// any other failure.
fn transfer_err(e: FsErr) -> i32 {
    match e {
        FsErr::Stale => azos_abi::error::Status::CapStale.to_syscall_ret() as i32,
        _ => -1,
    }
}

/// Write to a file descriptor.
/// Returns bytes written on success, `CapStale` or -1 on error ([`transfer_err`]).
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

    // Streaming backend: write in place; nothing is marked dirty because
    // nothing is held back.
    let backing = FS.lock().inodes[inode_idx as usize].backing;
    if backing.ro_stream { return -1; }
    if let (Some(backend), true) = (backing.fs, backing.streaming) {
        let offset = if fd_ent.flags & O_APPEND != 0 {
            // The size the backend reports now, not the cached one: another
            // descriptor may have grown the file.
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

    // Append mode: seek to end.
    if fd_ent.flags & O_APPEND != 0 {
        let size = FS.lock().inodes[inode_idx as usize].size;
        table.set_off(fd, size as u64);
    }

    // The proxy buffer is `u32`-sized; an offset past it (reachable
    // only by seeking a streaming file, which does not come here) is refused.
    let offset = match u32::try_from(table.off(fd)) {
        Ok(o) => o,
        Err(_) => return -1,
    };

    // `count` is a usize but every size/offset in the inode table is a u32.
    // `count as u32` silently truncated: a 4 GiB + 1 write sized the buffer
    // for 1 byte and then `copy_nonoverlapping` below copied the full usize,
    // smashing the heap past the allocation. The `offset + count` addition was
    // also unchecked, so with `overflow-checks = true` a large offset aborted
    // the kernel instead. `sys_write` clamps to 4096 so ring 3 cannot reach
    // this, but in-kernel callers pass their own lengths.
    let count_u32 = match u32::try_from(count) {
        Ok(c)  => c,
        Err(_) => return -1,
    };
    let new_size = match offset.checked_add(count_u32) {
        Some(v) => v,
        None    => return -1,
    };

    // Grow data buffer if necessary.
    let cap = FS.lock().inodes[inode_idx as usize].capacity;
    if new_size > cap {
        if inode_resize(inode_idx, new_size).is_err() { return -1; }
    } else {
        // Just update the logical size if needed.
        let mut fs = FS.lock();
        if new_size > fs.inodes[inode_idx as usize].size {
            fs.inodes[inode_idx as usize].size = new_size;
        }
    }

    // Re-read the capacity after the (possible) resize and clamp the copy to
    // what the allocation actually holds, so a resize that returned Ok with a
    // smaller-than-requested buffer still cannot be overrun.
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
    // `offset + to_write <= offset + count == new_size`, already checked above.
    table.set_off(fd, (offset + to_write as u32) as u64);

    // Mark backend-backed inodes dirty so vfs_close flushes them.
    //
    // This is the whole of the write path's contact with the abstraction: a
    // field test and a field store, no call through the trait. `vfs_read` does
    // not touch it at all.
    {
        let mut fs = FS.lock();
        if fs.inodes[inode_idx as usize].backing.fs.is_some() {
            fs.inodes[inode_idx as usize].backing.dirty = true;
        }
    }

    // Report what was actually copied, not what was asked for.
    to_write as i32
}

/// Seek within a file. Returns the new offset, or -1 on error.
///
/// `i64` offsets. A proxy file cannot be seeked past
/// its end; a streaming file can (a later write there grows it, as POSIX
/// allows), up to `i64::MAX`.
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
