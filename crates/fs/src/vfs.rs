// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A path goes to the longest matching mount prefix, and that [`FileSystem`] does the work.
//! One inode-pool slot per open file, streamed in place or held as a whole-file proxy, under one spinlock.

use azos_abi::fs::RenameMode;
use alloc::alloc::{alloc, dealloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use azos_common::caller_mem::{CallerMem, Move};
use azos_sync::SpinLock;
pub use azos_limits::MAX_FDS;

pub const MAX_FILES:    usize = azos_limits::VFS_MAX_FILES;
/// Longest name through the trait, in bytes. 255, ext4's `EXT4_NAME_LEN` and POSIX `NAME_MAX`.
pub const NAME_MAX:     usize = 255;
/// Longest path. The same number the system-call layer refuses a name at, so no path is authorised and then cut here.
pub const MAX_PATH:     usize = azos_common::path::MAX_PATH;
const _: () = assert!(MAX_PATH == azos_abi::syscall_nr::PATH_MAX_BYTES);
pub const MAX_MOUNTS:   usize = azos_limits::VFS_MAX_MOUNTS;

/// Largest file the FAT32 whole-file proxy will load. The on-disk size is an allocation request. The ceiling sits above `KERNEL_HEAP_SIZE` and bounds that request. `fat32_read` is not bounded by it.
pub const MAX_FAT32_PROXY_BYTES: usize = 8 * 1024 * 1024;

pub const O_RDONLY: u32 = 0x0;
pub const O_WRONLY: u32 = 0x1;
pub const O_RDWR:   u32 = 0x2;
pub const O_CREAT:  u32 = 0x40;
/// With `O_CREAT`: a name that is taken is [`FsErr::Exists`].
pub const O_EXCL:   u32 = 0x80;
pub const O_TRUNC:  u32 = 0x200;
pub const O_APPEND: u32 = 0x400;

pub fn native_open_word(f: azos_abi::fs::OpenFlags) -> u32 {
    use azos_abi::fs::OpenFlags as F;
    let access = match (f.contains(F::READ), f.contains(F::WRITE)) {
        (true, true) => O_RDWR,
        (false, true) => O_WRONLY,
        _ => O_RDONLY,
    };
    let bit = |b: F, v: u32| if f.contains(b) { v } else { 0 };
    access | bit(F::CREATE, O_CREAT) | bit(F::TRUNCATE, O_TRUNC) | bit(F::APPEND, O_APPEND) | bit(F::NEW, O_EXCL)
}

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

pub const FS_TYPE_FAT32: u32 = 1;
/// Native volume (`azvol`). 2 is tmpfs. 3 is unused.
pub const FS_TYPE_AZVOL: u32 = 4;
/// USB-stick FAT32, same format as `/fat`, a separate backend. `statfs` still says [`FS_TYPE_FAT32`]. This tag is the backend.
pub const FS_TYPE_FAT32_REMOVABLE: u32 = 5;
/// ext4, read-only from ring 3. Its `statfs` says this same number.
pub const FS_TYPE_EXT4: u32 = 6;

/// Opaque backend identity in a generic inode. The VFS never looks inside. 72 bytes holds a tmpfs key. FAT32 stores a canonical path and refuses one that does not fit.
pub const INODE_KEY_LEN: usize = 72;

pub const PATH_KEY_LEN: usize = 64;
const _: () = assert!(PATH_KEY_LEN <= INODE_KEY_LEN);

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct InodeKey {
    pub bytes: [u8; INODE_KEY_LEN],
}

/// Backend, write epoch at lookup, file identity, and size. The epoch never repeats. Any write, mount, or unmount moves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentStamp {
    pub fs: u32,
    pub epoch: u64,
    pub id: u64,
    pub size: u64,
}

pub const STAMP_FS_FAT32: u32 = 1;
/// Removable FAT32. A file there never stamps like one on `/fat`. Both number their clusters and epochs alike.
pub const STAMP_FS_FAT32_REMOVABLE: u32 = 2;

pub const ZEROED_KEY: InodeKey = InodeKey { bytes: [0u8; INODE_KEY_LEN] };

/// The key of an open file whose name is gone, on a backend that knows files by their path. No name has it, so nothing done through it
/// reaches a later file of that name.
pub const GONE_KEY: InodeKey = InodeKey { bytes: [0xFF; INODE_KEY_LEN] };

/// What [`FileSystem::stat`] reports. `cookie` is the backend's locator, so open does not scan twice. `mode` is POSIX type and permission bits the kernel does not check. Times are Unix seconds, or 0.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct FileStat {
    pub size:   u64,
    pub is_dir: bool,
    pub cookie: u32,
    pub mode:   u32,
    pub uid:    u32,
    pub gid:    u32,
    pub nlink:  u32,
    pub atime:  u64,
    pub mtime:  u64,
    pub ctime:  u64,
}

pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;

impl FileStat {
    pub const fn file(size: u64, cookie: u32) -> Self {
        FileStat {
            size, is_dir: false, cookie, mode: S_IFREG | 0o644,
            uid: 0, gid: 0, nlink: 1, atime: 0, mtime: 0, ctime: 0,
        }
    }
    pub const fn dir(size: u64) -> Self {
        FileStat {
            size, is_dir: true, cookie: 0, mode: S_IFDIR | 0o755,
            uid: 0, gid: 0, nlink: 1, atime: 0, mtime: 0, ctime: 0,
        }
    }

    /// Kind, size, and times. Rights stay `NONE`. The syscall layer has the caller's trees.
    pub fn native(&self) -> azos_abi::fs::Stat {
        use azos_abi::fs::NodeKind;
        let kind = if self.is_dir {
            NodeKind::Dir
        } else if self.mode & 0o170000 == S_IFCHR {
            NodeKind::Stream
        } else {
            NodeKind::File
        };
        azos_abi::fs::Stat {
            size: self.size,
            kind,
            rights: azos_abi::cap::CapPerms::NONE,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
        }
    }
}

/// What [`FileSystem::statfs`] reports. `files` and `files_free` of 0 mean the backend has no inode table to count.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct StatFs {
    pub fs_type:     u32,
    pub block_size:  u32,
    pub blocks:      u64,
    pub blocks_free: u64,
    pub files:       u64,
    pub files_free:  u64,
    pub name_max:    u32,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct FsCheck {
    /// Damage: a chain or tree that leaves the volume, two owners of one block, a record that names what is not there, or a scan stopped by a read error. 0 on a sound volume.
    pub problems: u32,
    /// Allocated space nothing names. Leaked, not damage. FAT32 counts lost clusters. azvol reports 1 when there are some.
    pub leaked: u64,
    /// Redundant copies that differ (FAT32's FATs). The next unclean mount makes them agree.
    pub mismatched: u32,
    /// Files and directories the walk counted. 0 if the backend does not count them.
    pub items: u64,
    /// Data blocks read against their checksum.
    pub scrubbed: u64,
    /// The walk reached the whole volume.
    pub complete: bool,
    /// Served read-only because the mount-time check failed.
    pub read_only: bool,
}

#[derive(Copy, Clone)]
pub struct DirEnt {
    pub name:     [u8; NAME_MAX],
    pub name_len: usize,
    pub is_dir:   bool,
    pub size:     u64,
}

impl DirEnt {
    pub const fn new() -> Self {
        DirEnt { name: [0u8; NAME_MAX], name_len: 0, is_dir: false, size: 0 }
    }
    pub fn name(&self) -> &[u8] { &self.name[..self.name_len.min(NAME_MAX)] }
    /// Fill in `name`. `false`, and nothing written, when it exceeds `NAME_MAX`.
    pub fn set(&mut self, name: &[u8], is_dir: bool, size: u64) -> bool {
        if name.len() > NAME_MAX { return false; }
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len();
        self.is_dir = is_dir;
        self.size = size;
        true
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum FsErr {
    Unsupported,
    NotFound,
    Exists,
    NotEmpty,
    NotDir,
    /// The operation does not apply to a directory (POSIX `EISDIR`). An `unlink` of one, or a rename of a file onto one.
    IsDir,
    NoSpace,
    Io,
    Invalid,
    NameTooLong,
    Busy,
    /// Mounted read-only (`read_only = true` in its topology row). Refused before anything was written.
    ReadOnly,
    /// The caller's `delete` envelope row refused this ([`DeleteGate`]). Nothing changed, and the refusal is recorded.
    Denied,
    /// The open file is gone (unlinked, replaced, or its slot reused). Never served as end of file, nor as the bytes the name holds now.
    Stale,
    /// No free descriptor or inode for the open.
    TableFull,
    NoMemory,
    /// The two names are on different mounts (POSIX `EXDEV`).
    CrossDevice,
}

impl FsErr {
    /// The word a file call answers for this failure: the one table from the VFS to a caller's status.
    pub const fn errno(self) -> i64 {
        use azos_abi::error::Status;
        match self {
            FsErr::Unsupported => Status::Unsupported,
            FsErr::NotFound => Status::NotFound,
            FsErr::Exists => Status::Exists,
            FsErr::NotEmpty => Status::NotEmpty,
            FsErr::NotDir => Status::NotDir,
            FsErr::IsDir => Status::IsDir,
            FsErr::NoSpace => Status::NoSpace,
            FsErr::Io => Status::Io,
            FsErr::Invalid => Status::Invalid,
            FsErr::NameTooLong => Status::NameTooLong,
            FsErr::Busy => Status::Busy,
            FsErr::ReadOnly => Status::ReadOnly,
            FsErr::Denied => Status::Denied,
            FsErr::Stale => Status::CapStale,
            FsErr::TableFull => Status::TableFull,
            FsErr::NoMemory => Status::NoMemory,
            FsErr::CrossDevice => Status::CrossDevice,
        }
        .to_syscall_ret()
    }
}

/// What takes the entries of a listing: the entry and the cookie after it. `false` when it had no room for that one.
pub type DirEach<'a> = &'a mut dyn FnMut(&DirEnt, u64) -> bool;

/// A run of consecutive 512-byte sectors ([`FileSystem::swap_runs`]).
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct SectorRun {
    /// First sector, absolute on the medium.
    pub lba: u64,
    pub sectors: u32,
}

/// Would a `*_beneath` default refuse a caller rooted below the mount?
/// Yes when the backend follows links and has not implemented the op with the floor. The default then
/// refuses. Gate canary `beneath-default-open-canary` (never in a real
/// build): the defaults drop it as if the names were lexical.
fn floor_dropped(follows_links: bool, floor: usize) -> bool {
    floor > 0 && follows_links && !cfg!(feature = "beneath-default-open-canary")
}

/// One mountable filesystem. `Sync` because these are `&'static` handles shared by every hart, with state behind their own lock.
pub trait FileSystem: Sync {
    fn fs_type(&self) -> u32;

    /// Bring the volume online. Not called by [`vfs_mount`]: the kernel already mounted, and calling this too would mount twice.
    fn mount(&self) -> Result<(), FsErr>;

    fn sync(&self) -> Result<(), FsErr>;

    /// Path relative to the mount, as this backend's name. `None` if it cannot name that file.
    fn key_for(&self, name: &[u8]) -> Option<InodeKey>;

    /// `true` (the default) when the backend resolves links, so a name can leave the caller's root. `*_beneath` then refuses a floor unless the backend implements it. Lexical names answer `false`.
    fn follows_links(&self) -> bool { true }

    /// [`key_for`](Self::key_for) for a caller rooted at the first `floor` components. A link-following backend keeps the floor and resolves every link at it. The default names nothing when [`floor_dropped`].
    fn key_for_beneath(&self, name: &[u8], floor: usize) -> Option<InodeKey> {
        if floor_dropped(self.follows_links(), floor) {
            return None;
        }
        self.key_for(name)
    }

    /// `NotFound` if the file is absent. A backend that follows links says `Denied` when it leaves the key's root directory.
    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr>;

    /// Read the whole file into `dst`. Returns bytes copied, fewer than `st.size` only when `dst` is shorter. FAT32 locates by the cookie from `stat`. A name-only backend uses `key`.
    fn read_all(&self, key: &InodeKey, st: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr>;

    fn write_all(&self, key: &InodeKey, src: &[u8]) -> Result<(), FsErr>;

    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr>;

    /// Bytes copied: fewer than asked only at the end of the file, 0 at or past it. A read the medium or a server fails is `Err`, however much moved before.
    fn read_at(&self, key: &InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr>;

    /// After [`read_at`](Self::read_at) failed on `dst` with `Io`: the bytes before the first that does not read, `Err` when `offset` is that one.
    /// The default knows no better than the whole.
    fn read_before_error(&self, _key: &InodeKey, _offset: u64, _dst: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }

    /// Never makes a file: a name that is gone is `NotFound`. [`create`](Self::create) makes one.
    fn write_at(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr>;

    /// The write-back of a cached page. It never lengthens a file and never makes one: what lies past the end the file has NOW is dropped
    /// and counts as written, so a cut that came first stands, and a file that is gone is `NotFound` or `Stale`. The size and the write are
    /// one step against this backend's own cuts and unlinks. No default: a caller of `write_at` cannot do that from outside.
    fn write_inside(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr>;

    /// [`read_at`](Self::read_at) of `len` bytes, each run handed to `put` where it lies, so nothing goes through a kernel buffer. A short `put` ends
    /// the read with what it took. `None`: the bytes only come out whole into a buffer, so the caller brings one.
    fn read_with(&self, _key: &InodeKey, _offset: u64, _len: usize, _put: &mut Move<'_>) -> Option<Result<usize, FsErr>> { None }

    /// [`write_at`](Self::write_at) of `len` bytes that `take` gives where they are to lie. A short `take` ends the write with what it gave, maybe less.
    /// `None`: nothing written, and the caller brings a buffer.
    fn write_with(&self, _key: &InodeKey, _offset: u64, _len: usize, _take: &mut Move<'_>) -> Option<Result<usize, FsErr>> { None }

    // A default still occupies a `dyn` vtable slot.

    /// `true` when I/O uses `read_at`/`write_at`, with no whole-file load or rewrite. `false` (the default, and FAT32) keeps the proxy.
    fn streaming(&self) -> bool { false }

    /// `true` (the default) when I/O waits on a device. Streaming I/O then drops the descriptor-table lock and takes the position lock. RAM (tmpfs) keeps the table lock.
    fn device_backed(&self) -> bool { true }

    /// Whose turn it is to write each file ([`Turns`]). A device that others outlive (a stick, a slow server) has its own.
    fn turns(&self) -> &'static Turns { shared_turns() }

    /// Read-only opens may use [`read_at_handle`](Self::read_at_handle) even when the backend is not [`streaming`](Self::streaming). Writes keep the proxy. Defaults to `streaming()`.
    fn stream_reads(&self) -> bool { self.streaming() }

    /// Read-only opens of a streaming backend still take the read-handle path. Writable opens stream. FAT32's read-only opens keep the start-cluster handle. Default `false`.
    fn ro_handles(&self) -> bool { false }

    /// File data goes through the page cache once one is installed ([`vfs_page_cache_hooks`]). `read_at`/`write_at` stay the raw backing. `false` when a key does not address the bytes (azvol).
    fn page_cached(&self) -> bool { false }

    fn read_handle(&self, _cookie: u32) -> u64 { 0 }

    /// Does `cookie` still name the bytes `handle` opened? `false` once another file replaced the name. Reads then use [`read_at_handle`](Self::read_at_handle), not the page cache. Default `true`.
    fn handle_names(&self, _handle: u64, _cookie: u32) -> bool { true }

    /// Identity of the bytes `key` names, for a cache of what was verified (SPAWNCACHE). Equal stamps mean the same bytes. `None` caches nothing.
    fn content_stamp(&self, _key: &InodeKey) -> Option<ContentStamp> { None }

    fn stat_brief(&self, key: &InodeKey) -> Result<(u64, bool, u32), FsErr> {
        self.stat(key).map(|st| (st.size, st.is_dir, st.cookie))
    }

    fn read_at_handle(&self, key: &InodeKey, _handle: u64, _size: u64, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        self.read_at(key, offset, dst)
    }

    /// Create an empty file if none exists. An existing file is left alone. Ask `key_for` again for the new file's key.
    fn create(&self, _key: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// [`create`](Self::create) for a name that has to be free: `Exists` when it is not, in the same step that makes the file.
    fn create_new(&self, _key: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Key an open descriptor keeps. Own identity follows a rename and answers [`FsErr::Stale`] once the file is gone. The default keeps the path, and the VFS
    /// gives the descriptor the new path at a rename and [`GONE_KEY`] at an unlink or a replace, which has the same two answers.
    fn handle_key(&self, key: &InodeKey) -> Result<InodeKey, FsErr> { Ok(*key) }

    /// `true` when a key names the file, not its path (tmpfs): unlink and rename leave its cached pages. `false` (the default) forgets them when the name changes hands.
    fn keys_follow_file(&self) -> bool { false }

    /// Names that differ in case are one name, and so are one with and without a last dot.
    fn names_fold(&self) -> bool { false }

    fn opened(&self, _key: &InodeKey) {}

    /// The open [`opened`](Self::opened) counted has ended. `true` when the file was unlinked and this was its last open: it is destroyed, and its cache is not worth keeping.
    fn released(&self, _key: &InodeKey) -> bool { false }

    /// Set the size to `len`, dropping or zero-filling the tail.
    fn truncate(&self, _key: &InodeKey, _len: u64) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    fn fsync(&self, _key: &InodeKey) -> Result<(), FsErr> {
        self.sync()
    }

    /// io_ring `OP_FSYNC` without waiting. Ticket for a flush of writes so far. `None` (the default): the caller uses [`fsync`](Self::fsync).
    fn flush_request(&self) -> Option<u64> { None }

    /// Has ticket `t` completed? `None` while it runs, `Some(Ok)` once durable. A backend that hands out no ticket returns `Unsupported`, never `Ok`.
    fn flush_done(&self, _t: u64) -> Option<Result<(), FsErr>> { Some(Err(FsErr::Unsupported)) }

    fn mkdir(&self, _name: &[u8]) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Remove the empty directory at `name`.
    fn rmdir(&self, _name: &[u8]) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    fn rename(&self, _from: &[u8], _to: &[u8]) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// [`rename`](Self::rename) as `mode` says, in one step. A backend that would need two refuses (`Unsupported`).
    fn rename_as(&self, from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), FsErr> {
        if mode == RenameMode::Replace { self.rename(from, to) } else { Err(FsErr::Unsupported) }
    }

    /// Set the times given, in nanoseconds since the Unix epoch. One the backend does not keep is dropped.
    fn set_times(&self, _key: &InodeKey, _atime: Option<u64>, _mtime: Option<u64>) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    fn statfs(&self) -> Result<StatFs, FsErr> { Err(FsErr::Unsupported) }

    /// [`statfs`](Self::statfs) for a caller rooted `floor` components down `name`. A link out is `Denied`. The default is `Denied` when [`floor_dropped`]. Others answer for the whole volume.
    fn statfs_beneath(&self, name: &[u8], floor: usize) -> Result<StatFs, FsErr> {
        let _ = name;
        if floor_dropped(self.follows_links(), floor) {
            return Err(FsErr::Denied);
        }
        self.statfs()
    }

    /// Refusing every write (FAT32 whose mount-time check failed), so a write-intent open fails before a cached write can be reported as landed. Per-change refusal keeps the default.
    fn read_only(&self) -> bool { false }

    /// Count only. Nothing is repaired or written. `scrub` reads data blocks against their checksum. `Busy` while work is waiting that the check would have to commit.
    fn check(&self, _scrub: bool) -> Result<FsCheck, FsErr> { Err(FsErr::Unsupported) }

    /// Entries of `dir` (`""` is the mount root) from `cookie` on, each handed to `each` with the cookie after it, until it answers `false`, which leaves that entry for a later call.
    /// `true` when the directory ended. 0 is the start. A cookie is opaque and any caller's word may arrive as one. An entry there throughout is listed once, whatever is made or removed meanwhile.
    fn readdir_each(&self, _dir: &[u8], _cookie: u64, _each: DirEach<'_>) -> Result<bool, FsErr> {
        Err(FsErr::Unsupported)
    }

    fn readdir_each_beneath(&self, dir: &[u8], floor: usize, cookie: u64, each: DirEach<'_>) -> Result<bool, FsErr> {
        if floor_dropped(self.follows_links(), floor) {
            return Err(FsErr::Denied);
        }
        self.readdir_each(dir, cookie, each)
    }

    /// Make the swap file `len` bytes, fully allocated, the new tail zeros, and durable. Bytes below `len` are not touched. Only [`vfs_swapfile_resize`] calls it, and the file is pinned.
    fn swap_resize(&self, _key: &InodeKey, _len: u64) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Device sectors of the first `len` bytes, in order, adjacent blocks joined. `NoSpace` above `out.len()` runs. `Invalid` if not fully allocated. Holds only while pinned and `swap_resize` is not called.
    fn swap_runs(&self, _key: &InodeKey, _len: u64, _out: &mut [SectorRun]) -> Result<usize, FsErr> {
        Err(FsErr::Unsupported)
    }
}

#[derive(Copy, Clone)]
pub struct InodeBacking {
    /// `None` only on a free slot.
    pub fs:    Option<&'static dyn FileSystem>,
    /// Set by `vfs_write` / `O_TRUNC`. Cleared only by a successful flush in `vfs_close`. A failed flush stays set, so another descriptor retries.
    pub dirty: bool,
    /// Backend-defined. Meaningless when `fs` is `None`.
    pub key:   InodeKey,
    /// [`FileSystem::streaming`]: no bytes held here, I/O uses the descriptor offset, and `dirty` is never set.
    pub streaming: bool,
    /// Size last learned from the backend, or grown by a write. `u64` because the inode's own `size` is the proxy buffer and stays `u32`.
    pub size:  u64,
    /// Read-only stream over a backend that is not [`FileSystem::streaming`] ([`FileSystem::stream_reads`]). Writes refuse it.
    pub ro_stream: bool,
    /// What [`FileSystem::read_handle`] returned at open. Passed to [`FileSystem::read_at_handle`] on every read.
    pub handle: u64,
}

pub const NO_BACKING: InodeBacking = InodeBacking {
    fs: None, dirty: false, key: ZEROED_KEY, streaming: false, size: 0,
    ro_stream: false, handle: 0,
};

/// An open file: streamed (no bytes held) or a whole-file proxy (`data` holds the bytes). Raw pointers so it can live in a `static` and be `Copy`.
#[derive(Copy, Clone)]
pub struct Inode {
    /// One more at each open, never one that was before: what tells an open file from a later one in its slot. 0 is a free slot.
    pub ino:         u64,
    pub size:        u32,
    // Proxy data (heap-allocated)
    pub data:        *mut u8,
    pub capacity:    u32,
    pub ref_count:   u32,
    /// Flushed on close when dirty.
    pub backing:     InodeBacking,
}

const ZEROED_INODE: Inode = Inode {
    ino: 0, size: 0, data: ptr::null_mut(), capacity: 0, ref_count: 0,
    backing: NO_BACKING,
};

// Safety: all Inode access is serialised by the FS spinlock.
unsafe impl Send for Inode {}

impl<const N: usize> FdTableN<N> {
    /// The description a new descriptor for `entry` names: `entry`'s own,
    /// shared (round 48), or under the gate canary `fd-private-offset-canary`
    /// a private copy of its offset (what `dup` did before).
    fn desc_for_dup(&mut self, entry: &FileDesc) -> Option<u16> {
        if cfg!(feature = "fd-private-offset-canary") {
            let off = self.descs.get(entry.desc as usize).map_or(0, |d| d.offset);
            return self.desc_alloc(off);
        }
        let d = entry.desc as usize;
        if d >= N || self.descs[d].refs == 0 {
            return None;
        }
        self.descs[d].refs += 1;
        Some(entry.desc)
    }
}

pub const SCRATCH_FDS: usize = 8;

/// A kernel-internal table, dropped on return. It lives on the kernel stack, so it is not `MAX_FDS` wide. 256 slots are about 5 KiB, and two fill a 16 KiB stack.
pub type ScratchFds = FdTableN<SCRATCH_FDS>;

/// [`FileSystem::read_before_error`] by halves: `read(at, dst)` again on smaller pieces, down to the `granule` that does not read.
/// `Err` when `offset` lies in it.
pub fn read_by_halves(
    offset: u64, dst: &mut [u8], granule: usize, mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, FsErr>,
) -> Result<usize, FsErr> {
    let granule = granule.max(1);
    let (mut done, mut step) = (0, dst.len().div_ceil(2));
    while done < dst.len() {
        let at = offset.saturating_add(done as u64);
        let in_granule = granule - (at % granule as u64) as usize;
        let n = step.min(dst.len() - done);
        match read(at, &mut dst[done..done + n]) {
            Ok(0) => break,
            Ok(got) => done += got,
            Err(FsErr::Io) if n > in_granule => step = (n / 2).max(in_granule),
            Err(e) => return if done == 0 { Err(e) } else { Ok(done) },
        }
    }
    Ok(done)
}

pub use azos_common::envelope::DeleteOp;

/// Asked before a device-backed delete, in the caller's context. `volume` is the mount index, or the first eight uuid bytes. `false`: the `delete` envelope holds the Domain, the refusal is recorded, and nothing changes.
pub type DeleteGate = fn(op: DeleteOp, volume: u64) -> bool;

azos_common::ro_hook! {
    static DELETE_GATE: DeleteGate;
}

/// Install the delete gate (boot, once). Unset, every delete is admitted.
pub fn set_delete_gate(f: DeleteGate) {
    DELETE_GATE.set(f);
}

#[cfg(not(target_os = "none"))]
pub fn clear_delete_gate_for_test() {
    DELETE_GATE.clear_for_tests();
}

pub fn delete_admitted(op: DeleteOp, volume: u64) -> bool {
    // Gate canary (host suites only): no envelope check, every delete goes.
    if cfg!(feature = "envelope-delete-canary") {
        return true;
    }
    match DELETE_GATE.get() {
        Some(f) => f(op, volume),
        None => true,
    }
}

/// A change to a name on a device-backed volume, as [`NameGate`] is asked about it.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum NameOp {
    /// Open for write or create.
    Write = 1,
    Truncate = 2,
    /// Asked for each of the two names.
    Rename = 3,
    Unlink = 4,
    Rmdir = 5,
    Mkdir = 6,
}

/// Asked before a change to `path` (below its mount) on a device-backed volume. `false`: the name is reserved, nothing changes, and the gate has recorded the refusal. Reading is never asked.
pub type NameGate = fn(path: &[u8], op: NameOp) -> bool;

azos_common::ro_hook! {
    static NAME_GATE: NameGate;
}

/// Install the name gate (boot, once). Unset, every name is open to change.
pub fn set_name_gate(f: NameGate) {
    NAME_GATE.set(f);
}

#[cfg(not(target_os = "none"))]
pub fn clear_name_gate_for_test() {
    NAME_GATE.clear_for_tests();
}

/// `Denied` when the gate reserves `sub` on the boot volume against `op`. The gate is asked with the name the backend resolves (FAT reads `LOG.` as `LOG`), not the typed text. RAM (tmpfs) and other volumes are not gated. Checked before any side effect, so a refusal changes nothing.
pub(crate) fn name_ok(b: &'static dyn FileSystem, sub: &[u8], op: NameOp) -> Result<(), FsErr> {
    if !b.device_backed() || cfg!(feature = "name-gate-canary") {
        return Ok(());
    }
    let Some(admit) = NAME_GATE.get() else { return Ok(()) };
    let boot: &'static dyn FileSystem = vfs_backend(b"/fat");
    if !core::ptr::addr_eq(b as *const dyn FileSystem, boot as *const dyn FileSystem) {
        return Ok(());
    }
    // A name the backend cannot resolve is not asked about: it fails here, whatever the gate would say of its text.
    let key = b.key_for(sub).ok_or(FsErr::Invalid)?;
    let named = &key.bytes[..key.bytes[..PATH_KEY_LEN].iter().position(|&c| c == 0).unwrap_or(PATH_KEY_LEN)];
    if admit(named, op) { Ok(()) } else { Err(FsErr::Denied) }
}

fn mount_index(b: &'static dyn FileSystem) -> u64 {
    let fs = FS.lock();
    for i in 0..fs.mount_count.min(MAX_MOUNTS) {
        if let Some(m) = fs.mounts[i].fs {
            if core::ptr::addr_eq(m as *const dyn FileSystem, b as *const dyn FileSystem) {
                return i as u64;
            }
        }
    }
    u64::MAX
}

/// Gate for a delete on `b`. RAM (tmpfs) is not gated. After the checks that there is something to delete, and before any side effect, so a refusal changes nothing and a missing file leaves no receipt.
fn delete_ok(b: &'static dyn FileSystem, op: DeleteOp) -> Result<(), FsErr> {
    if !b.device_backed() || !DELETE_GATE.is_set() {
        return Ok(());
    }
    if delete_admitted(op, mount_index(b)) { Ok(()) } else { Err(FsErr::Denied) }
}

#[derive(Copy, Clone)]
pub struct MountPoint {
    pub path:    [u8; 64],
    pub fs_type: u32,
    pub active:  bool,
    pub fs_idx:  u32,   // Backend-defined sub-volume index. Always 0.
    /// Backend for this mount, or `None` when no backend is registered for the tag. Nothing is served through it.
    pub fs:      Option<&'static dyn FileSystem>,
}

const ZEROED_MOUNT: MountPoint = MountPoint {
    path: [0u8; 64], fs_type: 0, active: false, fs_idx: 0, fs: None,
};

/// The FAT32 backend. A handle to that module's volume, not a second copy of it.
pub use crate::fat32::FAT32_FS;

fn backend_for_type(fs_type: u32) -> Option<&'static dyn FileSystem> {
    match fs_type {
        FS_TYPE_FAT32 => Some(&FAT32_FS),
        _             => None,
    }
}

struct FsGlobal {
    inodes:      [Inode; MAX_FILES],
    /// Number of the newest open; 0 is no open, so the table starts all zero and the image does not carry it.
    last_ino:    u64,
    mounts:      [MountPoint; MAX_MOUNTS],
    mount_count: usize,
}

const ZEROED_FS: FsGlobal = FsGlobal {
    inodes:      [ZEROED_INODE; MAX_FILES],
    last_ino:    0,
    mounts:      [ZEROED_MOUNT; MAX_MOUNTS],
    mount_count: 0,
};

// Safety: all access is serialised by the SpinLock.
unsafe impl Send for FsGlobal {}

static FS: SpinLock<FsGlobal> = SpinLock::new(ZEROED_FS);

/// Whether `FS` is free and nobody writes `files`, for a caller that must not block. A holder that hit `panic = abort` never releases either.
/// Racy: `vfs_open`, `vfs_write`, and `vfs_close` each take `FS` more than once.
pub fn vfs_fs_lock_available(files: &[&[u8]]) -> bool {
    let free = FS.try_lock().is_some();
    free && files.iter().all(|path| {
        backend_for_path(path).is_none_or(|(b, sub)| b.key_for(sub).is_none_or(|k| writers::free_now(b, &k)))
    })
}

/// Run `f` with `FS` held. `pstore-smoke` panics inside `f` so the panic handler meets a held lock.
pub fn with_fs_lock_held<R>(f: impl FnOnce() -> R) -> R {
    let _held = FS.lock();
    f()
}

fn trim_nul(s: &[u8]) -> &[u8] {
    if let Some(n) = s.iter().position(|&c| c == 0) { &s[..n] } else { s }
}

/// Convert a C-string pointer to a Rust byte slice (without NUL terminator).
/// # Safety
/// `ptr` must be a valid, non-null, NUL-terminated byte string.
pub unsafe fn cstr_to_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    if ptr.is_null() { return &[]; }
    let mut len = 0usize;
    while *ptr.add(len) != 0 { len += 1; }
    core::slice::from_raw_parts(ptr, len)
}

unsafe fn alloc_raw(size: usize) -> *mut u8 {
    if size == 0 { return ptr::null_mut(); }
    alloc(Layout::from_size_align(size, 1).unwrap())
}

unsafe fn dealloc_raw(ptr: *mut u8, size: usize) {
    if !ptr.is_null() && size > 0 {
        dealloc(ptr, Layout::from_size_align(size, 1).unwrap());
    }
}

#[path = "fd_table.rs"]
mod table;
#[path = "vfs_mount.rs"]
mod mount;
#[path = "vfs_fdio.rs"]
mod fdio;
#[path = "vfs_ops.rs"]
mod ops;
#[path = "vfs_cache.rs"]
mod cache;
#[path = "vfs_writers.rs"]
mod writers;
pub use table::*;
pub use mount::*;
pub use fdio::*;
pub use ops::*;
pub use cache::*;
pub use writers::*;
