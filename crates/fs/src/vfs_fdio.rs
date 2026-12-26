// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use azos_abi::fs::Place;

/// First descriptor handed out. No number is reserved for a console. Canary `fd-skip-stdio-canary`: 0, 1 and 2 are skipped again.
const FD_FIRST: usize = if cfg!(feature = "fd-skip-stdio-canary") { 3 } else { 0 };

/// Lowest free descriptor, or -1.
pub fn fd_alloc<const N: usize>(table: &mut FdTableN<N>, inode_idx: u32, flags: u32) -> i32 {
    let Some(fd) = free_slot(table, FD_FIRST) else { return -1 };
    let Some(desc) = table.desc_alloc(0) else { return -1 };
    table.fds[fd] = FileDesc {
        generation: table.fds[fd].reopened(),
        inode_idx, desc, flags, in_use: true, owner_task: FD_NO_OWNER,
    };
    if inode_idx != NO_IDX && (inode_idx as usize) < MAX_FILES {
        FS.lock().inodes[inode_idx as usize].ref_count += 1;
    }
    fd as i32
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

/// Backing of the file `fd` names, and whether it may write anywhere in it: a descriptor opened to append may not. `None` if closed, a pipe or a file whose name is gone.
pub fn fd_file_backing<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<(InodeBacking, bool)> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let e = &table.fds[fd];
    if !e.in_use || e.inode_idx == NO_IDX || e.inode_idx as usize >= MAX_FILES { return None; }
    let writes = e.flags & (O_WRONLY | O_RDWR) != 0 && e.flags & O_APPEND == 0;
    let backing = FS.lock().inodes[e.inode_idx as usize].backing;
    (backing.key != GONE_KEY).then_some((backing, writes))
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
    lone.descs[0] = OpenDesc { offset: table.off(fd as i32), refs: 1, position_held: false, opens: 0 };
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
    if e.in_use && e.generation == lone.fds[0].generation && e.desc == desc && e.inode_idx == lone.fds[0].inode_idx
        && d < N && table.descs[d].refs > 0
    {
        table.descs[d].offset = lone.descs[0].offset;
    }
}

/// Per-description position lock (Linux `f_pos_lock`, 3.14) so two sharers of one description never transfer at the same offset.
/// The table is released before waiting for this claim or for a device.
static DESC_POS: [azos_sync::claim::Claim<()>; MAX_FDS] =
    [const { azos_sync::claim::Claim::new(()) }; MAX_FDS];

/// Gate canary `fd-pos-lock-canary`: no position lock (two sharers may transfer at one offset).
fn pos_claim(desc: u16) -> Option<azos_sync::claim::ClaimGuard<'static, ()>> {
    (!cfg!(feature = "fd-pos-lock-canary")).then(|| DESC_POS[desc as usize % MAX_FDS].acquire())
}

/// What an open descriptor names. A number closed and opened again, given to another task or with other flags, is not the same.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Named {
    desc: u16,
    generation: u64,
    inode: u32,
    flags: u32,
    owner: u32,
}

/// A descriptor and what it named when the transfer began. `streams`: its I/O runs with the table released.
#[derive(Clone, Copy)]
struct Target {
    fd: i32,
    at: Named,
    streams: bool,
}

/// `fd` in range and masked (Spectre v1, `azos_limits::nospec`), or `None`.
fn fd_index<const N: usize>(fd: i32) -> Option<i32> {
    if fd < 0 || fd as usize >= N { return None; }
    Some(azos_limits::nospec::array_index_nospec(fd as usize, N) as i32)
}

fn named<const N: usize>(t: &FdTableN<N>, fd: i32) -> Option<Named> {
    let e = &t.fds[fd_index::<N>(fd)? as usize];
    let d = e.desc as usize;
    (e.in_use && d < N && t.descs[d].refs > 0)
        .then_some(Named { desc: e.desc, generation: e.generation, inode: e.inode_idx, flags: e.flags, owner: e.owner_task })
}

fn target<const N: usize>(t: &FdTableN<N>, fd: i32) -> Option<Target> {
    Some(Target { fd, at: named(t, fd)?, streams: fd_streams(t, fd) })
}

/// Keep the description slot alive if the fd closes during device I/O or copy-out.
/// Other descriptors sharing it still own the accepted offset.
fn at_position<const N: usize>(
    with_table: &dyn Fn(&mut dyn FnMut(&mut FdTableN<N>)), to: Target, run: impl FnOnce() -> i64,
) -> i64 {
    let _pos = pos_claim(to.at.desc);
    let mut pinned = false;
    with_table(&mut |t| {
        if named(t, to.fd) == Some(to.at) {
            let desc = &mut t.descs[to.at.desc as usize];
            desc.refs += 1;
            desc.position_held = true;
            pinned = true;
        }
    });
    if !pinned { return GONE; }
    let result = run();
    with_table(&mut |t| {
        let desc = &mut t.descs[to.at.desc as usize];
        desc.position_held = false;
        desc.refs -= 1;
    });
    result
}

/// The answer for a descriptor that is not the open one the transfer began on.
const GONE: i64 = FsErr::Stale.errno();

/// The other end of one transfer.
pub(super) enum Io<'a> {
    /// A read's kernel buffer.
    To(&'a mut [u8]),
    /// A write's.
    From(&'a [u8]),
    /// The caller's own memory, where a copy may stop short.
    Caller(&'a mut Move<'a>),
}

impl Io<'_> {
    /// `len` bytes at `buf`, for the entry points that take a pointer.
    fn at(write: bool, buf: *mut u8, len: usize) -> Self {
        match (len, write) {
            (0, false) => Io::To(&mut []),
            (0, true) => Io::From(&[]),
            // SAFETY: those entry points' contract: `len` bytes at `buf`, writable for a read, untouched by others for the call.
            (_, false) => Io::To(unsafe { core::slice::from_raw_parts_mut(buf, len) }),
            // SAFETY: the same, readable for a write.
            (_, true) => Io::From(unsafe { core::slice::from_raw_parts(buf, len) }),
        }
    }

    /// File bytes to the other end, `at` bytes into the transfer.
    pub(super) fn deliver(&mut self, at: usize, part: &mut [u8]) -> usize {
        match self {
            Io::To(b) => b[at..at + part.len()].copy_from_slice(part),
            Io::From(_) => return 0,
            Io::Caller(m) => return m(at, part),
        }
        part.len()
    }

    /// Bytes of the other end into the file's memory.
    pub(super) fn collect(&mut self, at: usize, part: &mut [u8]) -> usize {
        match self {
            Io::From(b) => part.copy_from_slice(&b[at..at + part.len()]),
            Io::To(_) => return 0,
            Io::Caller(m) => return m(at, part),
        }
        part.len()
    }

    /// `len` bytes at `offset` from the backend itself. `None`: it only fills a buffer, and this is not one. Nothing moved.
    fn read_raw(&mut self, b: &dyn FileSystem, backing: &InodeBacking, offset: u64, len: usize) -> Result<Option<usize>, FsErr> {
        match self {
            Io::To(dst) => {
                let (key, dst) = (&backing.key, &mut dst[..len]);
                let whole = if backing.ro_stream {
                    b.read_at_handle(key, backing.handle, backing.size, offset, dst)
                } else {
                    b.read_at(key, offset, dst)
                };
                // A bad place fails the call that starts there, not one that has bytes before it.
                match whole {
                    Err(FsErr::Io) => b.read_before_error(key, offset, dst),
                    r => r,
                }.map(Some)
            }
            Io::Caller(_) if backing.ro_stream => Ok(None),
            Io::From(_) => Err(FsErr::Invalid),
            Io::Caller(m) => b.read_with(&backing.key, offset, len, &mut **m).transpose(),
        }
    }

    /// [`read_raw`](Self::read_raw) the other way, for the bytes `from..len` of a transfer that began at `offset`.
    pub(super) fn write_raw(&mut self, b: &dyn FileSystem, key: &InodeKey, offset: u64, from: usize, len: usize) -> Result<Option<usize>, FsErr> {
        let at = offset + from as u64;
        match self {
            Io::From(src) => b.write_at(key, at, &src[from..len]).map(Some),
            Io::To(_) => Err(FsErr::Invalid),
            Io::Caller(m) => b.write_with(key, at, len - from, &mut |k, part| m(from + k, part)).transpose(),
        }
    }
}

/// `None` as [`Io::read_raw`]'s.
fn vfs_io<const N: usize>(t: &mut FdTableN<N>, fd: i32, write: bool, io: &mut Io<'_>, len: usize) -> Option<i64> {
    let r = if write { write_typed(t, fd, io, len) } else { read_typed(t, fd, io, len) };
    r.map_or_else(|e| Some(e.errno()), |n| n.map(|n| n as i64))
}

/// What one step came to.
enum Step {
    /// The descriptor is no longer the one the transfer began on.
    Gone,
    /// The file takes only a kernel buffer. Nothing moved.
    Unserved,
    /// The answer, and the offset before it.
    Did(i64, u64),
}

impl Step {
    fn of(done: Option<(Option<i64>, u64)>) -> Self {
        match done {
            None => Step::Gone,
            Some((None, _)) => Step::Unserved,
            Some((Some(n), off)) => Step::Did(n, off),
        }
    }

    /// For a transfer through a kernel buffer, which every file takes.
    fn answer(self) -> i64 {
        match self {
            Step::Did(n, _) => n,
            Step::Gone | Step::Unserved => GONE,
        }
    }
}

/// One read or write at `place` through `to.fd` if it still names `to.at`.
/// Streaming: on a lent copy with the table released, `around_io()`'s value alive across it. Otherwise under the table lock.
/// Only [`Place::Cursor`] moves the description's offset.
fn io_at<const N: usize, G>(
    with_table: &dyn Fn(&mut dyn FnMut(&mut FdTableN<N>)),
    around_io: &impl Fn() -> G,
    to: Target, place: Place, write: bool, io: &mut Io<'_>, len: usize,
) -> Step {
    let Target { fd, at, streams } = to;
    let moves = place == Place::Cursor || cfg!(feature = "file-place-moves-cursor-canary");
    let (mut lent, mut done) = (None, None);
    with_table(&mut |t| {
        if named(t, fd) != Some(at) { return; }
        if !streams && place == Place::Cursor {
            let off = t.off(fd);
            done = Some((vfs_io(t, fd, write, io, len), off));
            return;
        }
        let Some((mut lone, desc)) = fd_lend(t, fd) else { return };
        match place {
            Place::At(o) => lone.set_off(0, o),
            Place::End => lone.fds[0].flags |= O_APPEND,
            Place::Cursor => {}
        }
        if streams {
            t.steps[fd as usize] += 1;
            lent = Some((lone, desc));
            return;
        }
        let off = lone.off(0);
        done = Some((vfs_io(&mut lone, 0, write, io, len), off));
        if moves { t.descs[desc as usize].offset = lone.off(0); }
        fd_free(&mut lone, 0);
    });
    let Some((mut lone, desc)) = lent else { return Step::of(done) };
    let off = lone.off(0);
    let n = {
        let _io = around_io();
        vfs_io(&mut lone, 0, write, io, len)
    };
    with_table(&mut |t| {
        t.steps[fd as usize] -= 1;
        if moves { t.descs[desc as usize].offset = lone.off(0); }
        // The lent inode reference (no device access).
        fd_free(&mut lone, 0);
    });
    Step::of(Some((n, off)))
}

/// Read (`write` false) or write `len` bytes at `buf` through a device-backed streaming descriptor, without holding the table lock across the device.
/// `around_io()`'s value stays alive across the transfer (a gate canary's hook; `|| ()` otherwise). `CapStale` when `fd` is not open.
pub fn fd_stream_transfer<const N: usize, G>(
    with_table: &dyn Fn(&mut dyn FnMut(&mut FdTableN<N>)),
    around_io: impl Fn() -> G,
    fd: i32, write: bool, buf: *mut u8, len: usize,
) -> i64 {
    let Some(fd) = fd_index::<N>(fd) else { return GONE };
    let mut at = None;
    with_table(&mut |t| at = named(t, fd));
    let Some(at) = at else { return GONE };
    let to = Target { fd, at, streams: true };
    at_position(with_table, to, || io_at(with_table, &around_io, to, Place::Cursor, write, &mut Io::at(write, buf, len), len).answer())
}

/// One read or write at `place` through `fd`, given the table locked as `t`, by the rules of [`fd_transfer_run`].
/// At the cursor, a descriptor that does not stream stays under `t` and takes no claim unless a [`fd_transfer_run`] holds the description: then it releases `t`,
/// waits for the claim and runs under the table again, so it never lands between two steps of the run.
pub fn fd_transfer<const N: usize, G, T: core::ops::DerefMut<Target = FdTableN<N>>>(
    mut t: T,
    with_table: &dyn Fn(&mut dyn FnMut(&mut FdTableN<N>)),
    around_io: impl Fn() -> G,
    fd: i32, place: Place, write: bool, buf: *mut u8, len: usize,
) -> i64 {
    let Some(fd) = fd_index::<N>(fd) else { return GONE };
    let Some(to) = target(&t, fd) else { return GONE };
    if refuses(to, place, write) { return FsErr::Invalid.errno(); }
    if place == Place::Cursor && !to.streams && !t.descs[to.at.desc as usize].position_held {
        return vfs_io(&mut *t, fd, write, &mut Io::at(write, buf, len), len).unwrap_or(GONE);
    }
    drop(t);
    let step = || io_at(with_table, &around_io, to, place, write, &mut Io::at(write, buf, len), len).answer();
    if let Place::At(_) = place { step() } else { at_position(with_table, to, step) }
}

/// A read has no end to start from, and a descriptor opened to append only adds.
fn refuses(to: Target, place: Place, write: bool) -> bool {
    match place {
        Place::At(_) => write && to.at.flags & O_APPEND != 0 && !cfg!(feature = "file-append-rewrites-canary"),
        Place::End => !write,
        Place::Cursor => false,
    }
}

/// Times in a row a missing page is resolved without a byte moved, before the step goes through the kernel's buffer.
const RESOLVE_ROUNDS: u32 = 3;

/// Up to `total` bytes at `place` through `fd` in steps of `bounce.len()`. At the end or the cursor the run is ONE hold of the description's
/// position, so no other such transfer on it lands between steps. At an offset it takes no hold and moves no cursor.
/// `Invalid` for a read at the end, and for a write at an offset through a descriptor opened to append.
/// Each step moves between the file's memory and `direct` where the file allows it. A page that is not there ends the step short: it is resolved
/// with no lock held and the run goes on from that byte. One taken back [`RESOLVE_ROUNDS`] times with nothing moved goes through `bounce`, and so does a
/// file that only fills a buffer (what [`FileSystem::read_with`] and [`FileSystem::write_with`] answer `None` for).
/// An append always does: a step cut at a missing page would let another writer's record in between its two halves.
/// A step through `bounce` runs with no table lock held: a read fills it and `step` takes what it can, a write has `step` fill it first.
/// `proceed()` is asked before every step but the first. The run ends at a short step, a refused step or when `fd` no longer names what it began on.
/// Bytes moved, or the first step's answer when nothing moved: 0, an [`FsErr`]'s word, or -1 for a step that took nothing.
/// The cursor of a read ends after the bytes `step` took.
/// A read step the file system fails ends the run too: the bytes delivered before it are the answer, and the call that starts there answers the error.
pub fn fd_transfer_run<const N: usize, G, T: core::ops::DerefMut<Target = FdTableN<N>>>(
    table: T,
    with_table: &dyn Fn(&mut dyn FnMut(&mut FdTableN<N>)),
    around_io: impl Fn() -> G,
    fd: i32, place: Place, write: bool, total: usize,
    direct: Option<&mut dyn CallerMem>,
    bounce: &mut [u8],
    proceed: &mut dyn FnMut() -> bool,
    step: &mut dyn FnMut(&mut [u8]) -> usize,
) -> i64 {
    let Some(fd) = fd_index::<N>(fd) else { return GONE };
    let Some(to) = target(&table, fd) else { return GONE };
    drop(table);
    if refuses(to, place, write) { return FsErr::Invalid.errno(); }
    if total == 0 || bounce.is_empty() { return 0; }
    // Canary `file-io-bounce-always-canary`: every step is copied twice.
    let appends = write && (place == Place::End || to.at.flags & O_APPEND != 0);
    let mut direct = direct.filter(|_| !appends && !cfg!(feature = "file-io-bounce-always-canary"));
    let mut steps = || {
        let mut moved = 0usize;
        let mut rounds = 0;
        while moved < total {
            if moved > 0 && !proceed() { break; }
            let want = (total - moved).min(bounce.len());
            if let Some(mem) = direct.as_deref_mut().filter(|_| rounds < RESOLVE_ROUNDS) {
                // The byte whose page was not there.
                let mut missing = None;
                let mut copy = |k: usize, part: &mut [u8]| {
                    let n = mem.copy(moved + k, part).min(part.len());
                    if n < part.len() { missing = Some(moved + k + n); }
                    n
                };
                let did = io_at(with_table, &around_io, to, place.after(moved), write, &mut Io::Caller(&mut copy), want);
                match did {
                    Step::Gone => return if moved == 0 { GONE } else { moved as i64 },
                    Step::Unserved => direct = None,
                    Step::Did(n, _) if n < 0 => return if moved == 0 { n } else { moved as i64 },
                    Step::Did(n, _) => {
                        let n = n as usize;
                        moved += n;
                        mem.settle(moved);
                        let Some(at) = missing else {
                            // The cache took the bytes inside the file, and the rest may be a backend's that only fills a buffer.
                            if n < want && write && n > 0 { direct = None; continue; }
                            if n < want { return moved as i64; }
                            rounds = 0;
                            continue;
                        };
                        rounds = if n == 0 { rounds + 1 } else { 0 };
                        if !mem.resolve(at) { break; }
                        continue;
                    }
                }
            }
            rounds = 0;
            let buf = &mut bounce[..want];
            if write {
                let filled = step(buf).min(want);
                if filled == 0 { break; }
                let Step::Did(w, _) = io_at(with_table, &around_io, to, place.after(moved), true, &mut Io::From(&buf[..filled]), filled) else {
                    return if moved == 0 { GONE } else { moved as i64 };
                };
                if w <= 0 { return if moved == 0 { w } else { moved as i64 }; }
                moved += w as usize;
                if (w as usize) < want { break; }
            } else {
                let Step::Did(n, off) = io_at(with_table, &around_io, to, place.after(moved), false, &mut Io::To(buf), want) else {
                    return if moved == 0 { GONE } else { moved as i64 };
                };
                if n <= 0 { return if moved == 0 { n } else { moved as i64 }; }
                let n = n as usize;
                let took = step(&mut buf[..n]).min(n);
                if took < n && place == Place::Cursor {
                    with_table(&mut |t| {
                        t.descs[to.at.desc as usize].offset = off.saturating_add(took as u64);
                    });
                }
                moved += took;
                // A short read ends the run: a second read of a stream could wait with bytes already read and undelivered.
                if took < n || n < want { break; }
            }
        }
        if moved == 0 { -1 } else { moved as i64 }
    };
    if let Place::At(_) = place { steps() } else { at_position(with_table, to, steps) }
}

/// Move `sfd` from `from` into a free slot of `table`, with a new description at the same offset.
/// The inode reference moves with it. -1, and `from` untouched, when `table` has no free slot or description.
pub fn fd_adopt<const N: usize, const M: usize>(table: &mut FdTableN<N>, from: &mut FdTableN<M>, sfd: i32) -> i32 {
    if sfd < 0 || sfd as usize >= M || !from.fds[sfd as usize].in_use { return -1; }
    let e = from.fds[sfd as usize];
    let off = from.off(sfd);
    let Some(fd) = free_slot(table, FD_FIRST) else { return -1 };
    let Some(desc) = table.desc_alloc(off) else { return -1 };
    table.fds[fd] = FileDesc { generation: table.fds[fd].reopened(), desc, owner_task: FD_NO_OWNER, ..e };
    from.fds[sfd as usize].in_use = false;
    let d = e.desc as usize;
    if d < M && from.descs[d].refs > 0 { from.descs[d].refs -= 1; }
    fd as i32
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
    lone.descs[0] = OpenDesc { offset: table.off(fd), refs: 1, position_held: false, opens: 0 };
    // The slot and its description share, without the inode reference. It moved to `lone`.
    table.fds[fd as usize].in_use = false;
    let d = e.desc as usize;
    if d < N && table.descs[d].refs > 0 { table.descs[d].refs -= 1; }
    Some(lone)
}

/// Most descriptors one ring-3 task may hold. `MAX_FDS` is the machine-wide table.
/// Half of it, as with `MAX_SOCKETS_PER_TASK`, so one task cannot take every slot.
pub const FDS_PER_TASK: usize = MAX_FDS / 2;

/// What [`fd_restamp`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Restamp {
    Moved,
    /// The reference names no open: it closed.
    Closed,
    /// The descriptor is not `from`'s to give: another task's, or the kernel's.
    NotOwned,
    /// `to` already holds [`FDS_PER_TASK`].
    OverQuota,
}

/// Give the open `file` ([`fd_ref`]) from `from` to `to`: whose exit closes it and whose quota it counts in, checked and changed under the one lock the caller holds. The reference stays good.
/// Canary `file-restamp-quota-canary`: a full `to` takes it.
pub fn fd_restamp<const N: usize>(table: &mut FdTableN<N>, file: i32, from: u32, to: u32) -> Restamp {
    let fd = match given_by(table, file, from, to) {
        Ok(fd) => fd,
        Err(why) => return why,
    };
    if from != to && fd_count_owned(table, to) >= FDS_PER_TASK && !cfg!(feature = "file-restamp-quota-canary") {
        return Restamp::OverQuota;
    }
    fd_set_owner(table, fd, to);
    Restamp::Moved
}

/// The descriptor of `file`, `from`'s to give to `to`.
fn given_by<const N: usize>(table: &FdTableN<N>, file: i32, from: u32, to: u32) -> Result<i32, Restamp> {
    let fd = fd_live(table, file).ok_or(Restamp::Closed)?;
    let its = from != FD_NO_OWNER && to != FD_NO_OWNER && fd_owner(table, fd) == Some(from);
    if its { Ok(fd) } else { Err(Restamp::NotOwned) }
}

/// What [`fd_give_back`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GivenBack {
    /// It is `owner`'s again.
    Back,
    /// `owner` has ended and no exit closes this descriptor: the caller does, under the lock it holds.
    Orphan(i32),
    /// It closed, or it is not `holder`'s: nothing changed.
    Not,
}

/// Undo an [`fd_restamp`]: `file` is `owner`'s again. No quota: it was `owner`'s. `ended` is asked under the lock `owner`'s exit
/// takes to close what is its own, after it was marked: either that exit finds the file, or this finds the exit. Stamped after
/// it, the file would be the next task's with the number.
pub fn fd_give_back<const N: usize>(
    table: &mut FdTableN<N>, file: i32, holder: u32, owner: u32, ended: impl FnOnce(u32) -> bool,
) -> GivenBack {
    let Ok(fd) = given_by(table, file, holder, owner) else { return GivenBack::Not };
    if ended(owner) {
        return GivenBack::Orphan(fd);
    }
    fd_set_owner(table, fd, owner);
    GivenBack::Back
}

/// How many descriptors `tid` holds.
/// Count and allocate under the same lock, or two of the task's threads can both pass and both allocate.
pub fn fd_count_owned<const N: usize>(table: &FdTableN<N>, tid: u32) -> usize {
    if tid == FD_NO_OWNER { return 0; }
    table.fds.iter().filter(|e| e.in_use && e.owner_task == tid).count()
}

/// Owner of `fd`, or `None` when it is out of range or unused.
pub fn fd_owner<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<u32> {
    if fd < 0 || fd as usize >= N { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    let e = &table.fds[fd as usize];
    if e.in_use { Some(e.owner_task) } else { None }
}

/// Stamp `fd` as `tid`'s, so it is reclaimed when that task dies.
/// Separate from allocation. This crate does not know who is running, and the kernel stamps it right after open.
/// A reference to `fd` stays good. Canary `file-tid-authority-canary`: it dies, so the descriptor answers its first owner alone.
pub fn fd_set_owner<const N: usize>(table: &mut FdTableN<N>, fd: i32, tid: u32) {
    if fd < 0 || fd as usize >= N { return; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N);
    let entry = &mut table.fds[fd];
    if entry.in_use && entry.owner_task != tid {
        entry.generation = if cfg!(feature = "file-tid-authority-canary") {
            entry.reopened()
        } else {
            (entry.generation & !u64::from(u32::MAX)) | u64::from((entry.generation as u32).wrapping_add(1))
        };
        entry.owner_task = tid;
    }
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
    let Some(fd) = free_slot(table, 0) else { return -1 };
    // The duplicate names the same description, so they share one offset. The owner is the same task until it is stamped.
    let Some(desc) = table.desc_for_dup(&entry) else { return -1 };
    table.fds[fd] = FileDesc { generation: table.fds[fd].reopened(), desc, ..entry };
    if entry.inode_idx != NO_IDX && (entry.inode_idx as usize) < MAX_FILES {
        FS.lock().inodes[entry.inode_idx as usize].ref_count += 1;
    }
    fd as i32
}

pub use azos_common::path::ROOT_DIR;

/// Join `rel` onto `root` into `out` without leaving `root` (Linux `RESOLVE_BENEATH`).
/// Lexical is exact here. The namespace has no symlinks and no bind mounts a `..` could cross.
pub fn join_beneath(root: &[u8], rel: &[u8], out: &mut [u8]) -> Result<usize, FsErr> {
    azos_common::path::join_beneath(root, rel, out).map_err(|e| match e {
        azos_common::path::JoinError::Invalid => FsErr::Invalid,
        azos_common::path::JoinError::TooLong => FsErr::NameTooLong,
    })
}

/// Longest name the kernel's own code joins here, on its stack. Ring 3's names arrive joined ([`vfs_open_beneath`]).
pub const OWN_PATH_MAX: usize = 256;

/// Open `path`, already joined to `root` by [`join_beneath`]: the fd, or why not (`Invalid` for a path that is not such a
/// join). The path the caller authorised is the path opened: nothing is resolved again here.
pub fn vfs_open_beneath<const N: usize>(table: &mut FdTableN<N>, root: &[u8], path: &[u8], flags: u32) -> Result<i32, FsErr> {
    if !azos_common::path::is_beneath(root, path) && !cfg!(feature = "open-unchecked-join-canary") {
        return Err(FsErr::Invalid);
    }
    open_resolved(table, path, flags, root)
}

/// Open `rel` beneath `root`, for the kernel's own short names. The fd, or -1 on an escape, a bad name, a join over [`OWN_PATH_MAX`], or a failed open.
pub fn vfs_open_at<const N: usize>(table: &mut FdTableN<N>, root: &[u8], rel: &[u8], flags: u32) -> i32 {
    let mut joined = [0u8; OWN_PATH_MAX];
    match join_beneath(root, rel, &mut joined) {
        Ok(n) => open_resolved(table, &joined[..n], flags, root).unwrap_or(-1),
        Err(_) => -1,
    }
}

/// Components of `sub` (the path below its mount) that `root` covers: how far down the caller's authority is rooted.
pub(super) fn floor_in(root: &[u8], path: &[u8], sub: &[u8]) -> usize {
    let n = |p: &[u8]| trim_nul(p).split(|&c| c == b'/').filter(|c| !c.is_empty()).count();
    let mount = n(path).saturating_sub(n(sub));
    n(root).saturating_sub(mount).min(n(sub))
}

/// Open `path` from the kernel's own root ([`ROOT_DIR`]), with the leading `/` removed. A path already normal is opened as it is, whatever its length.
/// The root itself is an empty name and returns -1. Ring 3 opens only through [`vfs_open_beneath`].
pub fn vfs_open<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32) -> i32 {
    let mut rel = trim_nul(path);
    if rel != ROOT_DIR && azos_common::path::is_beneath(ROOT_DIR, rel) {
        return open_resolved(table, rel, flags, ROOT_DIR).unwrap_or(-1);
    }
    while rel.first() == Some(&b'/') { rel = &rel[1..]; }
    vfs_open_at(table, ROOT_DIR, rel, flags)
}

fn open_resolved<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32, root: &[u8]) -> Result<i32, FsErr> {
    if !cfg!(feature = "file-census") {
        return vfs_open_inner(table, path, flags, root);
    }
    let t0 = crate::census::now();
    let fd = vfs_open_inner(table, path, flags, root)?;
    if census_backend_fd(table, fd) {
        crate::census::add(crate::census::OPEN, t0, crate::census::now());
        crate::census::open_done();
    }
    Ok(fd)
}

/// A descriptor on the inode `idx`, just made for it and dropped when the table is full.
fn fd_on<const N: usize>(table: &mut FdTableN<N>, idx: u32, flags: u32) -> Result<i32, FsErr> {
    let fd = fd_alloc(table, idx, flags);
    if fd < 0 {
        inode_free(idx);
        return Err(FsErr::TableFull);
    }
    Ok(fd)
}

/// `file-census` only: does `fd` name an inode a mounted backend owns?
fn census_backend_fd<const N: usize>(table: &FdTableN<N>, fd: i32) -> bool {
    if fd < 0 || fd as usize >= N || !table.fds[fd as usize].in_use { return false; }
    let idx = table.fds[fd as usize].inode_idx;
    idx != NO_IDX && FS.lock().inodes[idx as usize].backing.fs.is_some()
}

fn vfs_open_inner<const N: usize>(table: &mut FdTableN<N>, path: &[u8], flags: u32, root: &[u8]) -> Result<i32, FsErr> {
    // A read is the set's. A write of a root name stays at the root, where it cannot rewrite a file the set signed.
    let writes = flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) != 0;
    let mut moved = [0u8; OVERLAY_PATH_MAX];
    let path = if writes { path } else { overlaid(path, &mut moved) };
    let t_path = crate::census::now();
    let mounted = backend_for_path(path).ok_or(FsErr::NotFound)?;
    // The swap file is the kernel's: no descriptor names it.
    swapfile_guard_path(mounted.0, mounted.1, false)?;
    if writes && mounted.0.read_only() && !cfg!(feature = "ro-open-canary") { return Err(FsErr::ReadOnly); }
    if writes { name_ok(mounted.0, mounted.1, NameOp::Write)?; }
    crate::census::add(crate::census::PATH, t_path, crate::census::now());

    // A streaming backend opens in place, for any flags. Create and truncate are its own, so the proxy hazards below do not apply.
    let floor = floor_in(root, path, mounted.1);
    if let Some(opened) = try_backend_stream_open_at(mounted, flags, floor) {
        let idx = opened?;
        let t_fd = crate::census::now();
        let fd = fd_on(table, idx, flags);
        crate::census::add(crate::census::FD, t_fd, crate::census::now());
        return fd;
    }
    if flags & O_EXCL != 0 { return Err(FsErr::Unsupported); }
    let inode_idx;
    if flags & O_CREAT == 0 {
        inode_idx = try_backend_open(path, floor)?;
    } else {
        // `O_CREAT` must not build an empty proxy over a file that is already there. Close would write that proxy over the file.
        // `O_TRUNC` still truncates. Only a non-truncating append reuses the existing bytes, and `O_APPEND` then writes at that size.
        if flags & O_APPEND != 0 && flags & O_TRUNC == 0 {
            match try_backend_open(path, floor) {
                Ok(existing) => return fd_on(table, existing, flags),
                // Only absence falls through to create. Over a file that is there but did not load, an empty proxy would destroy it.
                Err(FsErr::NotFound) => {}
                Err(e) => return Err(e),
            }
        }

        let proxy_idx = try_backend_create(path, floor)?;
        // `O_TRUNC` on a new inode is a no-op at size 0, but mark it dirty so close flushes an explicit truncate.
        if flags & O_TRUNC != 0 {
            FS.lock().inodes[proxy_idx as usize].backing.dirty = true;
        }
        return fd_on(table, proxy_idx, flags);
    }

    // `O_TRUNC` cuts an existing proxy. Close writes the cut back.
    if flags & O_TRUNC != 0 {
        let _ = inode_resize(inode_idx, 0);
        FS.lock().inodes[inode_idx as usize].backing.dirty = true;
    }

    fd_on(table, inode_idx, flags)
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

        // A proxy of a name that is gone has nowhere to go.
        if backing.dirty && backing.key == GONE_KEY {
            flush_failed = true;
        } else if let (Some(backend), true) = (backing.fs, backing.dirty) {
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
    read_typed(table, fd, &mut Io::at(false, buf, count), count).map_or_else(transfer_err, |n| n.unwrap_or(0) as i32)
}

fn read_typed<const N: usize>(table: &mut FdTableN<N>, fd: i32, io: &mut Io<'_>, count: usize) -> Result<Option<usize>, FsErr> {
    if !cfg!(feature = "file-census") || !census_backend_fd(table, fd) {
        return vfs_read_inner(table, fd, io, count);
    }
    let t0 = crate::census::now();
    let r = vfs_read_inner(table, fd, io, count);
    crate::census::add(crate::census::READ, t0, crate::census::now());
    r
}

/// `None` as [`Io::read_raw`]'s.
fn vfs_read_inner<const N: usize>(table: &mut FdTableN<N>, fd: i32, io: &mut Io<'_>, count: usize) -> Result<Option<usize>, FsErr> {
    let fd = fd_index::<N>(fd).ok_or(FsErr::Invalid)?;
    let fd_ent  = table.fds[fd as usize];
    let inode_idx = fd_ent.inode_idx;
    if !fd_ent.in_use || inode_idx == NO_IDX { return Err(FsErr::Invalid); }

    let (data_ptr, size, backing) = {
        let fs = FS.lock();
        let n  = &fs.inodes[inode_idx as usize];
        (n.data, n.size, n.backing)
    };

    let offset = table.off(fd);

    // Streaming: read at the descriptor's offset. The count is clamped to `i32::MAX` so the return cannot wrap.
    if let (Some(backend), true) = (backing.fs, backing.streaming) {
        // A retired mount's file is an error, not end of file.
        if is_gone(backend) { return Err(FsErr::Io); }
        if backing.key == GONE_KEY { return Err(FsErr::Stale); }
        let want = count.min(i32::MAX as usize);
        let handle = backing.ro_stream.then_some(backing.handle);
        let n = match cache_read(backend, &backing.key, handle, offset, want, &mut |at, part| io.deliver(at, part))? {
            Some(n) => n,
            None => match io.read_raw(backend, &backing, offset, want) {
                Ok(Some(n)) => n,
                Ok(None) => return Ok(None),
                Err(_) if cfg!(feature = "vfs-read-error-eof-canary") => 0,
                Err(e) => return Err(e),
            },
        }.min(want);
        table.set_off(fd, offset.saturating_add(n as u64));
        return Ok(Some(n));
    }

    let available = (size as u64).saturating_sub(offset) as usize;
    let to_read   = count.min(available);

    let mut n = 0;
    if to_read > 0 {
        // SAFETY: `offset + to_read <= size` bytes of the proxy's buffer, which the table's lock keeps from being resized.
        n = io.deliver(0, unsafe { core::slice::from_raw_parts_mut(data_ptr.add(offset as usize), to_read) });
    }
    table.set_off(fd, offset + n as u64);
    Ok(Some(n))
}

/// For the kernel's own callers, `CapStale` when the file is gone (the handle's object was freed), `-1` for any other failure.
fn transfer_err(e: FsErr) -> i32 {
    match e {
        FsErr::Stale => e.errno() as i32,
        _ => -1,
    }
}

/// Bytes written, or `CapStale` or -1 ([`transfer_err`]).
pub fn vfs_write<const N: usize>(table: &mut FdTableN<N>, fd: i32, buf: *const u8, count: usize) -> i32 {
    write_typed(table, fd, &mut Io::at(true, buf as *mut u8, count), count).map_or_else(transfer_err, |n| n.unwrap_or(0) as i32)
}

fn write_typed<const N: usize>(table: &mut FdTableN<N>, fd: i32, io: &mut Io<'_>, count: usize) -> Result<Option<usize>, FsErr> {
    if !cfg!(feature = "file-census") || !census_backend_fd(table, fd) {
        return vfs_write_inner(table, fd, io, count);
    }
    let t0 = crate::census::now();
    let r = vfs_write_inner(table, fd, io, count);
    crate::census::add(crate::census::WRITE, t0, crate::census::now());
    crate::census::write_done();
    r
}

/// `None` as [`Io::write_raw`]'s.
fn vfs_write_inner<const N: usize>(table: &mut FdTableN<N>, fd: i32, io: &mut Io<'_>, count: usize) -> Result<Option<usize>, FsErr> {
    let fd = fd_index::<N>(fd).ok_or(FsErr::Invalid)?;
    let fd_ent    = table.fds[fd as usize];
    let inode_idx = fd_ent.inode_idx;
    if !fd_ent.in_use || inode_idx == NO_IDX { return Err(FsErr::Invalid); }

    // Streaming: write in place. Nothing is marked dirty, because nothing is held back.
    let backing_now = || FS.lock().inodes[inode_idx as usize].backing;
    let backing = backing_now();
    if backing.ro_stream { return Err(FsErr::Denied); }
    if backing.fs.is_some() && backing.streaming {
        let append = fd_ent.flags & O_APPEND != 0;
        let (backing, turn) = writers::hold_open(|| Some(backing_now()))?;
        let backend = backing.fs.ok_or(FsErr::Stale)?;
        let offset = if append {
            // The size the backend reports now, not the cached one. Another descriptor may have grown the file.
            backend.stat(&backing.key)?.size
        } else {
            table.off(fd)
        };
        let want = count.min(i32::MAX as usize);
        let mut dirtied = false;
        let wrote = cache_write(backend, &backing.key, offset, want, io, &mut dirtied);
        drop(turn);
        // Other files' pages go back in nobody's turn.
        if dirtied { page_cache_throttle(); }
        let Some(n) = wrote? else { return Ok(None) };
        let n = n.min(want);
        let end = offset.saturating_add(n as u64);
        table.set_off(fd, end);
        if n == 0 { return Ok(Some(0)); }
        let mut fs = FS.lock();
        let b = &mut fs.inodes[inode_idx as usize].backing;
        if end > b.size { b.size = end; }
        return Ok(Some(n));
    }

    // A proxy grows to the whole write before the copy, which must then not stop short.
    let Io::From(src) = io else { return Ok(None) };

    if fd_ent.flags & O_APPEND != 0 {
        let size = FS.lock().inodes[inode_idx as usize].size;
        table.set_off(fd, size as u64);
    }

    // The proxy is `u32`-sized. An offset past it is refused. A streaming file can be seeked there, but it does not come through here.
    let offset = u32::try_from(table.off(fd)).map_err(|_| FsErr::NoSpace)?;

    // Inode sizes are `u32`. Truncating `count` or wrapping `offset + count` would copy past the buffer. In-kernel callers pass their own lengths.
    let new_size = u32::try_from(count).ok().and_then(|c| offset.checked_add(c)).ok_or(FsErr::NoSpace)?;

    let cap = FS.lock().inodes[inode_idx as usize].capacity;
    if new_size > cap {
        inode_resize(inode_idx, new_size).map_err(|()| FsErr::NoMemory)?;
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
        // SAFETY: `offset + to_write <= cap_now` bytes of the proxy's buffer, which the table's lock keeps from being resized.
        unsafe { core::slice::from_raw_parts_mut(data_ptr.add(offset as usize), to_write) }.copy_from_slice(&src[..to_write]);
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
    Ok(Some(to_write))
}

/// The size a streaming file has now. The one its inode keeps is only what this open last learned: another open may have written or cut the file since.
fn stream_end(inode_idx: u32) -> Option<i64> {
    let now = || Some(FS.lock().inodes[inode_idx as usize].backing);
    if cfg!(feature = "seek-end-cached-canary") { return i64::try_from(now()?.size).ok(); }
    let st = writers::look_open(now, |b| b.fs.ok_or(FsErr::Invalid)?.stat(&b.key)).ok()?;
    i64::try_from(st.size).ok()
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

    let (backing, size) = {
        let fs = FS.lock();
        let n = &fs.inodes[inode_idx as usize];
        (n.backing, u64::from(n.size))
    };
    let cur = table.off(fd);

    let base = match whence {
        SEEK_SET => 0i64,
        SEEK_CUR => cur as i64,
        SEEK_END if backing.streaming => match stream_end(inode_idx) {
            Some(end) => end,
            None => return -1,
        },
        SEEK_END => size as i64,
        _        => return -1,
    };
    let new_offset = match base.checked_add(offset) {
        Some(v) if v >= 0 => v as u64,
        _ => return -1,
    };
    if !backing.streaming && new_offset > size { return -1; }

    table.set_off(fd, new_offset);
    new_offset as i64
}

#[cfg(test)]
mod spent {
    use super::*;

    /// **Canary.** Drop the incarnation test from `free_slot`: the first open takes descriptor 0, whose next reference would
    /// repeat an old one.
    #[test]
    fn spent_descriptor_waits_for_sweep() {
        let mut t = FdTableN::<2>::new();
        t.spend(0);
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), 1, "the one with incarnations left");
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), -1);

        assert_eq!(fd_take_spent(&mut t), Some(0));
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), -1, "not while its index is swept");
        assert_eq!(fd_take_spent(&mut t), None, "one sweep at a time");
        fd_restart(&mut t, 1);
        assert!(fd_live(&t, fd_ref(&t, 1)).is_some(), "an open descriptor does not restart");

        fd_restart(&mut t, 0);
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), 0);
        assert_eq!(fd_ref(&t, 0), FILE_REF.pack(0, 1) as i32);
    }

    /// **A spent descriptor starts again only after the sweep that revokes the capabilities naming it, and the sweep runs with the
    /// table released.** While it runs the index is for nobody; afterwards the claim gets it, from incarnation 1, and the reference
    /// an old capability holds is dead. A table nobody admits, or with no slot to give, is refused with no sweep.
    ///
    /// Mutants `fd-claim-sweep-skipped`, `fd-claim-restart-before-sweep`, `fd-claim-never-restarts`.
    #[test]
    fn spent_descriptor_restarts_after_sweep() {
        use std::sync::Mutex;
        let table = Mutex::new(FdTableN::<2>::new());
        {
            let mut t = table.lock().unwrap();
            t.spend(0);
            t.spend(1);
        }
        let old = FILE_REF.pack(0, FILE_REF.gen_max()) as i32;
        let mut swept = Vec::new();
        let (t, got) = fd_claim_with(
            &|| table.lock().unwrap(),
            &|_| true,
            &mut |t| fd_alloc(t, NO_IDX, 0),
            &mut |spent| {
                assert!(table.try_lock().is_ok(), "the sweep holds the table");
                assert_eq!(fd_alloc(&mut table.lock().unwrap(), NO_IDX, 0), -1, "the index is for nobody while it is swept");
                swept.push(spent);
                1
            },
        );
        assert_eq!((got, swept.as_slice()), (Some(0), &[0][..]));
        assert_eq!(fd_ref(&t, 0), FILE_REF.pack(0, 1) as i32, "it starts again");
        assert_eq!(fd_live(&t, old), None, "the old reference is dead");
        drop(t);

        let busy = Mutex::new(FdTableN::<2>::new());
        let none = fd_claim_with(&|| busy.lock().unwrap(), &|_| false, &mut |_| panic!("an unadmitted table is not asked"), &mut |_| panic!("no sweep")).1;
        assert_eq!(none, None);
        {
            let mut t = busy.lock().unwrap();
            assert!(fd_alloc(&mut t, NO_IDX, 0) >= 0 && fd_alloc(&mut t, NO_IDX, 0) >= 0);
        }
        let none = fd_claim_with(&|| busy.lock().unwrap(), &|_| true, &mut |t| fd_alloc(t, NO_IDX, 0), &mut |_| panic!("nothing is spent")).1;
        assert_eq!(none, None, "a full table gives nothing");
    }

    #[test]
    fn last_incarnation_is_a_reference() {
        let mut t = FdTableN::<2>::new();
        t.fds[1].generation = u64::from(FILE_REF.gen_max() - 1) << 32;
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), 0);
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), 1);
        let r = fd_ref(&t, 1);
        assert!(r > 0, "a reference is never read as a refusal");
        assert_eq!(fd_live(&t, r), Some(1));
        fd_free(&mut t, 1);
        assert_eq!(fd_live(&t, r), None);
        assert_eq!(fd_alloc(&mut t, NO_IDX, 0), -1, "spent");
    }
}
