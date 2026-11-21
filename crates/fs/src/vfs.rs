// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VFS — Virtual Filesystem
//!
//! A mount table and a router: a path goes to the longest mount prefix that
//! matches it, and the [`FileSystem`] mounted there does the work. `/` and
//! `/tmp` are RAM file systems (`tmpfs`), `/fat` and the volumes are the
//! disks'.
//!
//! The inode pool is the open-file table: one inode per file opened (a backend
//! file streamed in place, or a whole-file proxy of a backend that does not
//! stream), in a fixed static array protected by a global spinlock.

use alloc::alloc::{alloc, dealloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use azos_sync::SpinLock;
pub use azos_limits::MAX_FDS;

// ─── Constants ────────────────────────────────────────────────────────────────

/// Kconfig `VFS_MAX_FILES` (default 128).
pub const MAX_FILES:    usize = azos_limits::VFS_MAX_FILES;
/// Longest name a mounted filesystem's entry can carry through the trait
/// ([`DirEnt`], the path given to `key_for`/`mkdir`/`rename`), in bytes:
/// 255, ext4's `EXT4_NAME_LEN` and POSIX's usual `NAME_MAX`.
pub const NAME_MAX:     usize = 255;
/// Longest path, NUL included. 512 so that a `NAME_MAX` name still fits
/// under a mount point and a few directories (was 256, which a single
/// 255-byte name under `/fat/` already overflowed).
pub const MAX_PATH:     usize = azos_common::path::MAX_PATH;
/// Kconfig `VFS_MAX_MOUNTS` (default 6).
pub const MAX_MOUNTS:   usize = azos_limits::VFS_MAX_MOUNTS;

/// Largest FAT32 file the whole-file proxy path will load into a kernel inode.
///
/// `try_fat32_open` reads the entire file into the kernel heap so the VFS can
/// serve it as an ordinary inode. That makes the on-disk size field an
/// allocation request from a volume anyone with USB access can write, so it
/// needs a ceiling. 8 MiB comfortably covers every image the tree ships (the
/// largest, `captest.elf`, is 27 KiB, and `POLICY.GGF` is read through a 4 KiB
/// buffer).
///
/// **Not "far below the heap" — the opposite.** `config/limits/Kconfig.limits`'
/// `KERNEL_HEAP_SIZE` is 32 KiB on the default profile (512 KiB on the
/// largest documented one); this ceiling is 8 MiB either way, 16×-256×
/// LARGER than the heap it allocates from. The allocation simply fails
/// (`alloc_raw` returns null, `try_backend_open`/`inode_resize` propagate
/// `Err`) long before 8 MiB is reached — this constant bounds what a
/// crafted directory entry can ASK for, not what the heap can grant. Both
/// still matter: without this ceiling, a ~4 GiB claimed size (the only
/// larger cap that exists, `u32::MAX`) is the request the allocator sees;
/// with it, the request is at most 8 MiB, which fails faster and leaves a
/// clearer error than a multi-gigabyte one would.
///
/// This is a limit of the PROXY, not of the filesystem: `fat32_read` streams
/// with its own clamp and is not bounded by this.
pub const MAX_FAT32_PROXY_BYTES: usize = 8 * 1024 * 1024;

pub const O_RDONLY: u32 = 0x0;
pub const O_WRONLY: u32 = 0x1;
pub const O_RDWR:   u32 = 0x2;
pub const O_CREAT:  u32 = 0x40;
pub const O_TRUNC:  u32 = 0x200;
pub const O_APPEND: u32 = 0x400;

/// The VFS word of a native open: the one place the native flags meet the
/// filesystem's own numbers.
pub fn native_open_word(f: azos_abi::fs::OpenFlags) -> u32 {
    use azos_abi::fs::OpenFlags as F;
    let access = match (f.contains(F::READ), f.contains(F::WRITE)) {
        (true, true) => O_RDWR,
        (false, true) => O_WRONLY,
        _ => O_RDONLY,
    };
    let bit = |b: F, v: u32| if f.contains(b) { v } else { 0 };
    access | bit(F::CREATE, O_CREAT) | bit(F::TRUNCATE, O_TRUNC) | bit(F::APPEND, O_APPEND)
}

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

pub const FS_TYPE_FAT32: u32 = 1;
/// The native volume (`azvol`): mounted from a topology `[volume.NAME]` row by
/// `kernel/src/boot/azvol.rs`, served by `azvol::mount::AzvolFs`. 2 is tmpfs
/// (its own file names it); 3 is not used.
pub const FS_TYPE_AZVOL: u32 = 4;
/// The FAT32 volume of a USB stick (`usbvol`, Kconfig `USB_STORAGE_VOLUME`):
/// the same format as `/fat`, a second, separate backend. Its `statfs` still
/// says [`FS_TYPE_FAT32`] (the format); this tag is the backend's identity
/// (the write-back failure bit, the page cache's key).
pub const FS_TYPE_FAT32_REMOVABLE: u32 = 5;
/// An ext4 volume, served read-only from ring 3 (`EXT4D.ELF`) and reached
/// through `endpoint::EndpointFs` (Kconfig `FS_EXT4_RING3`). Its `statfs`
/// says the same number.
pub const FS_TYPE_EXT4: u32 = 6;

/// Null sentinel for inode indices (equivalent to C's NULL pointer).
pub const NO_IDX: u32 = u32::MAX;

// ─── The filesystem abstraction ───────────────────────────────────────────────
//
// `crates/core/sched` puts five policy backends behind one `Policy`. This crate had
// three filesystems behind nothing at all, and the
// generic inode carried three fields named after one of them
// (`fat32_backed`, `fat32_dirty`, `fat32_name`). The VFS therefore could not
// be told about a filesystem; it could only be told about FAT32.
//
// [`FileSystem`] is the interface those three already share **in the code**,
// not the one a filesystem is supposed to have: name a file, ask its size,
// read it whole, write it whole, remove it, enumerate, flush, mount. Nothing
// here mentions clusters, sectors, generators or the heap.
//
// The operations are named by what they do, not by where they
// run. A backend that answered these eight calls over IPC instead of over a
// block device would be a different value passed to [`vfs_mount_fs`] — a
// configuration change — and no code in this file would move. This commit does
// not do that; it only stops the code from making it impossible.

/// Bytes of opaque, backend-defined identity the generic inode carries for a
/// file that lives on a mounted filesystem.
///
/// The VFS never looks inside: it is produced by [`FileSystem::key_for`] and
/// handed back to `stat` / `write_all` / `unlink` unchanged. 72 bytes holds
/// tmpfs's key, an entry's slot and id (6 bytes) plus a leaf name of up to
/// `TMPFS_NAME_LEN - 1` bytes (was 11, FAT32's 8.3
/// name, which made every tmpfs name longer than 11 bytes unreachable through
/// a mount). FAT32's key is the canonical path of the file
/// (`PKG/SYS_B/KERN.BIN`) and refuses a path that does not fit
/// (`key_of_path` in `fat32.rs`).
pub const INODE_KEY_LEN: usize = 72;

/// The longest canonical path FAT32 and azvol put in a key (the path-keyed
/// backends), in bytes: what a path may be to be named at all on them.
pub const PATH_KEY_LEN: usize = 64;
const _: () = assert!(PATH_KEY_LEN <= INODE_KEY_LEN);

/// A backend's private name for a file, carried by the generic inode.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct InodeKey {
    pub bytes: [u8; INODE_KEY_LEN],
}

/// [`FileSystem::content_stamp`]: which backend, its write epoch when the
/// file was looked up (it never repeats: any write, mount or unmount moves
/// it), the file's identity on the backend and its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentStamp {
    pub fs: u32,
    pub epoch: u64,
    pub id: u64,
    pub size: u64,
}

/// [`ContentStamp::fs`] of the FAT32 volume.
pub const STAMP_FS_FAT32: u32 = 1;
/// [`ContentStamp::fs`] of the removable FAT32 volume: a file there never
/// stamps like one on `/fat` (both number their clusters and epochs alike).
pub const STAMP_FS_FAT32_REMOVABLE: u32 = 2;

/// The key of an inode that has no backing filesystem.
pub const ZEROED_KEY: InodeKey = InodeKey { bytes: [0u8; INODE_KEY_LEN] };

/// What [`FileSystem::stat`] reports, and what [`FileSystem::read_all`]
/// consumes.
///
/// `cookie` exists so an open costs ONE directory scan, exactly as it did
/// before this trait: FAT32's lookup already returns the start cluster next to
/// the size, and re-deriving it inside `read_all` would be a second scan of the
/// same directory. Its meaning is the backend's business; the VFS only carries
/// it from one call to the next.
///
/// Sizes are `u64` (a file of 4 GiB or more is a normal
/// ext4 file). `mode` carries the POSIX type and permission bits (`S_IF*`
/// and `0o7777`); `uid`/`gid`/`nlink` and the three times (seconds since
/// the Unix epoch, 0 when the backend does not keep one) are metadata only:
/// capabilities stay the authority, nothing in the kernel checks `mode`.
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

/// `S_IFMT` type bits, as POSIX numbers them.
pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;

impl FileStat {
    /// A regular file of `size` bytes, `0644`, one link, no times.
    pub const fn file(size: u64, cookie: u32) -> Self {
        FileStat {
            size, is_dir: false, cookie, mode: S_IFREG | 0o644,
            uid: 0, gid: 0, nlink: 1, atime: 0, mtime: 0, ctime: 0,
        }
    }
    /// A directory, `0755`, one link, no times.
    pub const fn dir(size: u64) -> Self {
        FileStat {
            size, is_dir: true, cookie: 0, mode: S_IFDIR | 0o755,
            uid: 0, gid: 0, nlink: 1, atime: 0, mtime: 0, ctime: 0,
        }
    }

    /// The native record of this entry: what it is, its size and times. No
    /// rights: they are the caller's trees', which the syscall layer knows.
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

/// What [`FileSystem::statfs`] reports. Counts of 0 in `files`/`files_free`
/// mean the backend has no inode table to count.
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

/// What [`FileSystem::check`] found, in the terms every backend shares (the
/// `Volume` interface's answer, `azos_devif::volume::Report`).
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct FsCheck {
    /// Damage: a chain or tree that leaves the volume, two owners of one
    /// block, a record that names what is not there, a scan stopped by a read
    /// error. 0 on a sound volume.
    pub problems: u32,
    /// Allocated space nothing names: leaked, not damage. FAT32 counts its
    /// lost clusters; azvol only knows there are some (1).
    pub leaked: u64,
    /// Redundant copies that differ (FAT32's FAT copies): the next unclean
    /// mount makes them agree.
    pub mismatched: u32,
    /// Files and directories the walk accounted for (0: the backend does not
    /// count them).
    pub items: u64,
    /// Data blocks read against their checksum (a scrub).
    pub scrubbed: u64,
    /// The walk reached the whole volume.
    pub complete: bool,
    /// The volume is served read-only because its mount-time check failed.
    pub read_only: bool,
}

/// One entry [`FileSystem::readdir`] yields.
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
    /// Fill in `name`; `false` (and nothing written) when it exceeds
    /// `NAME_MAX`.
    pub fn set(&mut self, name: &[u8], is_dir: bool, size: u64) -> bool {
        if name.len() > NAME_MAX { return false; }
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len();
        self.is_dir = is_dir;
        self.size = size;
        true
    }
}

/// Why a filesystem operation failed. The syscall layer maps these to
/// errno values; the VFS itself only passes them on.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum FsErr {
    /// This backend does not implement the operation (the default of every
    /// optional trait method).
    Unsupported,
    NotFound,
    Exists,
    NotEmpty,
    NotDir,
    /// The operation does not apply to a directory (POSIX `EISDIR`): an
    /// `unlink` of one, or a rename of a file onto one.
    IsDir,
    NoSpace,
    Io,
    Invalid,
    NameTooLong,
    Busy,
    /// The volume is mounted read-only (`read_only = true` in its topology
    /// row): the change was refused before anything was written.
    ReadOnly,
    /// The caller's Domain is held by an `[envelope.NAME]` row of kind
    /// `delete` that does not let this delete through ([`DeleteGate`]):
    /// refused before anything changed, with a decision record.
    Denied,
    /// The open file this handle named is gone: unlinked, replaced by a
    /// rename, or its slot reused by another file ([`FileSystem::handle_key`]).
    /// Never served as an end of file, nor as the bytes of whatever file the
    /// name holds now.
    Stale,
}

/// A run of consecutive 512-byte sectors of the medium
/// ([`FileSystem::swap_runs`]).
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct SectorRun {
    /// First sector, an absolute address on the medium.
    pub lba: u64,
    pub sectors: u32,
}

/// Would a `*_beneath` default of [`FileSystem`] drop the floor of a caller
/// rooted `floor` components below the mount? Yes when the backend follows
/// links and has not implemented the op with the floor: the default then
/// refuses. Gate canary `beneath-default-open-canary` (never in a real
/// build): the defaults drop it as if the names were lexical.
fn floor_dropped(follows_links: bool, floor: usize) -> bool {
    floor > 0 && follows_links && !cfg!(feature = "beneath-default-open-canary")
}

/// One mountable filesystem.
///
/// `Sync` because implementations are `&'static` values shared by every hart;
/// they are stateless handles, and whatever state they stand for is behind
/// their own lock.
pub trait FileSystem: Sync {
    /// The `FS_TYPE_*` tag this backend answers to.
    fn fs_type(&self) -> u32;

    /// Bring the volume online. **Not called by [`vfs_mount`]** — the kernel
    /// still calls `fat32_mount()` itself before registering the mount point,
    /// and calling it here as well would mount twice. It is part of the trait
    /// because a mount is one of the eight things a filesystem does; folding
    /// the kernel's two calls into one is a separate change.
    fn mount(&self) -> Result<(), FsErr>;

    /// Flush anything this backend is holding back.
    fn sync(&self) -> Result<(), FsErr>;

    /// Turn a path relative to the mount point into this backend's own name
    /// for it, or `None` if the backend cannot name that file at all.
    ///
    /// This is where a backend's naming rules live — 8.3 conversion, length
    /// limits, how deep a path may go. They used to live in this file.
    fn key_for(&self, name: &[u8]) -> Option<InodeKey>;

    /// Does the backend resolve names itself, so a link can lead a name out
    /// of the directory a caller is rooted at? `true` (the default) is what
    /// is assumed of a backend that has not said: the `*_beneath` ops below
    /// then refuse a caller rooted below the mount unless the backend
    /// implements them with the floor. A backend whose names are lexical
    /// (no links, no bind mounts) answers `false`, and the floor is nothing
    /// to it.
    fn follows_links(&self) -> bool { true }

    /// [`FileSystem::key_for`] for a caller whose authority is rooted at the
    /// directory the first `floor` components of `name` make: a backend that
    /// follows links itself keeps the floor in the key and refuses a link that
    /// leads out of it. The default names nothing beneath a floor for a
    /// backend that follows links ([`floor_dropped`]); one with lexical names
    /// ignores the floor.
    fn key_for_beneath(&self, name: &[u8], floor: usize) -> Option<InodeKey> {
        if floor_dropped(self.follows_links(), floor) {
            return None;
        }
        self.key_for(name)
    }

    /// Size and locator for an existing file: `NotFound` if it does not
    /// exist, and a backend that follows links itself says `Denied` for one
    /// that leaves the directory the key is rooted at.
    fn stat(&self, key: &InodeKey) -> Result<FileStat, FsErr>;

    /// Read the whole file named by `key` and described by `st` into `dst`;
    /// returns bytes copied.
    ///
    /// Both are passed because backends locate a file differently: FAT32 uses
    /// the cookie `stat` produced (so the open costs one directory scan, as it
    /// did before this trait existed), while a backend that only knows names
    /// uses the key.
    fn read_all(&self, key: &InodeKey, st: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr>;

    /// Replace the whole file named by `key` with `src`.
    fn write_all(&self, key: &InodeKey, src: &[u8]) -> Result<(), FsErr>;

    /// Remove the file named by `key`.
    fn unlink(&self, key: &InodeKey) -> Result<(), FsErr>;

    /// Read up to `dst.len()` bytes starting `offset` bytes into the file
    /// named by `key`. Returns bytes actually copied (0 at or past EOF); `Err`
    /// for a read that failed part way through a file (one served from ring
    /// 3), never the end of the file.
    ///
    /// The streaming half [`read_all`] could not be. `read_all`'s whole-file
    /// contract is what forced `vfs.rs`'s FAT32 proxy (`try_backend_open`) to
    /// load an entire file into the heap on every open and, through
    /// [`write_all`], rewrite it whole on every close: a 64 KiB CRASH.LOG
    /// append reads 64 KiB, allocates up to 128 clusters, writes 64 KiB,
    /// frees 128 — for one append. A caller ported to `read_at` /
    /// `write_at` pays for the bytes it touches, not the whole file.
    fn read_at(&self, key: &InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr>;

    /// Write `src` at `offset` bytes into the file named by `key`, growing
    /// it if `offset + src.len()` exceeds the current size. Returns bytes
    /// written. `Err` for a backend that cannot write at all, or on an
    /// underlying I/O failure.
    fn write_at(&self, key: &InodeKey, offset: u64, src: &[u8]) -> Result<usize, FsErr>;

    // ── The operations a general filesystem needs ────────────
    //
    // Every one has a default, so a backend states only what it can do. The
    // price is the one the `list` note below names: `dyn` keeps the whole
    // vtable alive, so each method costs one entry and one function (the
    // default, a two-instruction `Err`, when not overridden) per backend
    // whose vtable is live. Only FAT32's is live in a default kernel; tmpfs's
    // becomes live because `SYS_MOUNT` can mount it.

    /// `true` for a backend the VFS reads and writes in place through
    /// `read_at`/`write_at`, with no whole-file load on open and no
    /// whole-file rewrite on close. `false` (the default, and FAT32's answer)
    /// keeps the proxy path: `read_all` on open, `write_all` on a dirty close.
    fn streaming(&self) -> bool { false }

    /// `true` when this backend's reads and writes wait on a device (the
    /// default); `false` for a RAM-resident one (tmpfs). A streaming
    /// file of a device-backed backend transfers with the descriptor table
    /// released and under its description's position lock (
    /// `fd_stream_transfer`); a RAM-resident one keeps the table's lock.
    fn device_backed(&self) -> bool { true }

    /// `true` for a backend whose READ-ONLY opens may stream through
    /// [`read_at_handle`](Self::read_at_handle) even though it is not
    /// [`streaming`](Self::streaming): no whole-file load to serve a few
    /// bytes. Writes keep the backend's own path (a writable open still takes
    /// the proxy). Defaults to `streaming()`.
    fn stream_reads(&self) -> bool { self.streaming() }

    /// `true` for a [`streaming`](Self::streaming) backend whose READ-ONLY
    /// opens still take the read-handle path (`stream_reads`,
    /// `read_at_handle`) instead of the generic streaming open (FAT32 since
    /// Its writable opens stream, its read-only ones keep the
    /// start-cluster handle). Default `false`.
    fn ro_handles(&self) -> bool { false }

    /// `true` for a [`streaming`](Self::streaming) backend whose file data
    /// goes through the unified page cache (storage L11) once the kernel
    /// installs one ([`vfs_page_cache_hooks`]): `vfs_read`/`vfs_write` fill
    /// and dirty cache pages, and `read_at`/`write_at` become the cache's
    /// BACKING (they stay raw, never cache-aware: the cache's fill and
    /// write-back call them). `false` (the default) for a file whose bytes are
    /// not addressed by a key (azvol).
    fn page_cached(&self) -> bool { false }

    /// What a read-only stream keeps from its open's `stat`, handed back to
    /// every [`read_at_handle`](Self::read_at_handle) (FAT32: the start
    /// cluster and the volume's write generation).
    fn read_handle(&self, _cookie: u32) -> u64 { 0 }

    /// Does the file `stat` now reports (its `cookie`) still hold the bytes a
    /// read-only stream opened with `handle` stands for? `false` once the name
    /// was replaced by another file (FAT32: another start cluster): the stream
    /// then reads through [`read_at_handle`](Self::read_at_handle), which looks
    /// the name up again, and not through the page cache, whose pages are the
    /// file the name names now. Default `true`.
    fn handle_names(&self, _handle: u64, _cookie: u32) -> bool { true }

    /// The identity of the bytes `key` names now, for a cache of what was
    /// verified about them (SPAWNCACHE: the exec image digest and
    /// frames). Two equal stamps mean the same bytes. `None` (the default)
    /// for a backend that cannot promise that: nothing is cached for it.
    fn content_stamp(&self, _key: &InodeKey) -> Option<ContentStamp> { None }

    /// What an open needs from [`stat`](Self::stat) — size, directory or not,
    /// cookie — and nothing else. Defaults to `stat`.
    fn stat_brief(&self, key: &InodeKey) -> Result<(u64, bool, u32), FsErr> {
        self.stat(key).map(|st| (st.size, st.is_dir, st.cookie))
    }

    /// Read up to `dst.len()` bytes at `offset` of the file `key` names,
    /// opened with handle `handle` and size `size`. Bytes copied, 0 at EOF.
    /// The default ignores the handle: [`read_at`](Self::read_at).
    fn read_at_handle(&self, key: &InodeKey, _handle: u64, _size: u64, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        self.read_at(key, offset, dst)
    }

    /// Create an empty file named by `key` if none exists; an existing file
    /// is left as it is. The key may be one `key_for` made for a file that
    /// was not there: ask `key_for` again for the key of the new file.
    fn create(&self, _key: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// The key an open descriptor keeps for the file `key` names now. A
    /// backend whose files have an identity of their own answers a key that
    /// names that file, not the path: the descriptor follows it across a
    /// rename, and once it is gone every call with the key answers
    /// [`FsErr::Stale`]. The default keeps the path (FAT32: a handle names a
    /// path, and may name another file once that path is replaced).
    fn handle_key(&self, key: &InodeKey) -> Result<InodeKey, FsErr> { Ok(*key) }

    /// `true` when a key names the file itself, not its path (tmpfs): the
    /// cached pages under it belong to the file, so an unlink or a rename
    /// leaves them be (a file kept open after its name goes still has them).
    /// `false` (the default) for a key that is a path: the pages are
    /// forgotten when the name changes hands.
    fn keys_follow_file(&self) -> bool { false }

    /// A streamed open of the file `key` names has begun. A backend that keeps
    /// an unlinked file alive while it is open counts them here.
    fn opened(&self, _key: &InodeKey) {}

    /// The open that [`opened`](Self::opened) counted ended; the file, if it
    /// was unlinked meanwhile and this was its last open, is destroyed: `true`,
    /// and nothing it had cached is worth keeping.
    fn released(&self, _key: &InodeKey) -> bool { false }

    /// Set the file's size to `len`, dropping or zero-filling the tail.
    fn truncate(&self, _key: &InodeKey, _len: u64) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Make this file's completed writes durable. Defaults to the whole
    /// volume's `sync`.
    fn fsync(&self, _key: &InodeKey) -> Result<(), FsErr> {
        self.sync()
    }

    /// io_ring `OP_FSYNC` without waiting: ask for a flush that makes every
    /// write made so far through this backend durable and answer its ticket
    /// (`fat32_flush_done` tells when it completed). `None`, the default: the
    /// backend has no ticketed flush, and the caller makes the file durable
    /// synchronously with [`fsync`](Self::fsync).
    fn flush_request(&self) -> Option<u64> { None }

    /// Has the flush of ticket `t` ([`flush_request`](Self::flush_request))
    /// completed? `None` while it runs, `Some(Ok)` once durable. The default,
    /// for a backend that hands out no ticket: `Unsupported`, never `Ok` (a
    /// ticket nobody can answer for is not durable).
    fn flush_done(&self, _t: u64) -> Option<Result<(), FsErr>> { Some(Err(FsErr::Unsupported)) }

    /// Create a directory at `name` (relative to the mount point).
    fn mkdir(&self, _name: &[u8]) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Remove the empty directory at `name`.
    fn rmdir(&self, _name: &[u8]) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Rename `from` to `to`, both relative to the mount point.
    fn rename(&self, _from: &[u8], _to: &[u8]) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Capacity and free space of the volume.
    fn statfs(&self) -> Result<StatFs, FsErr> { Err(FsErr::Unsupported) }

    /// [`FileSystem::statfs`] of the volume `name` (relative to the mount
    /// point) is on, for a caller rooted at the directory the first `floor`
    /// components of it make. A backend that follows links itself refuses one
    /// that leads out of it; the others answer for the whole volume. The
    /// default is `Denied` beneath a floor for a backend that follows links
    /// ([`floor_dropped`]).
    fn statfs_beneath(&self, name: &[u8], floor: usize) -> Result<StatFs, FsErr> {
        let _ = name;
        if floor_dropped(self.follows_links(), floor) {
            return Err(FsErr::Denied);
        }
        self.statfs()
    }

    /// Is the volume refusing every write for this mount (FAT32 whose
    /// mount-time check failed)? The VFS then refuses a write-intent open,
    /// before a page-cached write could be told it landed and be dropped at
    /// write-back. A backend that refuses each change as it is made (azvol's
    /// read-only rows) keeps the default.
    fn read_only(&self) -> bool { false }

    /// Check the volume while it is mounted, counting only: nothing is
    /// repaired or written. `scrub` also reads every data block against its
    /// checksum, where the format has them. `Busy` while the volume holds
    /// work the check would have to commit first.
    fn check(&self, _scrub: bool) -> Result<FsCheck, FsErr> { Err(FsErr::Unsupported) }

    /// The first entry of directory `dir` (relative to the mount point, `""`
    /// for its root) at or after position `cookie`, written to `out`.
    /// `Ok(Some(next))` hands back the cookie to continue from, `Ok(None)`
    /// means the directory has no more entries.
    ///
    /// A cookie, not an index, because a hashed directory (ext4 htree) is
    /// not walked in index order; its meaning is the backend's business and
    /// the caller only passes it back. 0 always means "from the start".
    fn readdir(&self, _dir: &[u8], _cookie: u64, _out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
        Err(FsErr::Unsupported)
    }

    /// [`FileSystem::readdir`] for a caller rooted at the directory the first
    /// `floor` components of `dir` make (see [`FileSystem::key_for_beneath`]):
    /// `Denied` by default beneath a floor for a backend that follows links.
    fn readdir_beneath(&self, dir: &[u8], floor: usize, cookie: u64, out: &mut DirEnt) -> Result<Option<u64>, FsErr> {
        if floor_dropped(self.follows_links(), floor) {
            return Err(FsErr::Denied);
        }
        self.readdir(dir, cookie, out)
    }

    /// Swap file (Kconfig `MM_SWAP_BACKEND_FILE`): make the file `len` bytes
    /// long with every block allocated (no hole), the new tail zeros, and
    /// durable: a grow appends allocated blocks, a shrink gives the tail
    /// back. The bytes below `len` are not touched. Only the VFS's swap file
    /// ([`vfs_swapfile_resize`]) calls it; the file is pinned, so no other
    /// path moves its blocks.
    fn swap_resize(&self, _key: &InodeKey, _len: u64) -> Result<(), FsErr> { Err(FsErr::Unsupported) }

    /// Swap file: the device sectors that hold the file's first `len` bytes,
    /// in file order, adjacent blocks joined. `NoSpace` when they take more
    /// than `out.len()` runs (a fragmented file), `Invalid` for a file that is
    /// not fully allocated. The swap layer writes them directly, so the
    /// answer holds only while the file is pinned and `swap_resize` is not
    /// called.
    fn swap_runs(&self, _key: &InodeKey, _len: u64, _out: &mut [SectorRun]) -> Result<usize, FsErr> {
        Err(FsErr::Unsupported)
    }

    // NO `list` (`readdir` above is the cookie-based replacement the
    // filesystem layer asked for, with callers). `list` was written, had no caller, and was
    // NOT free:
    // `dyn` keeps the whole vtable alive, so an uncalled method drags its
    // implementations in with it — `fat32`'s cost 2,356 of the 2,516 `.text`
    // bytes this abstraction added, for a second monomorphisation of
    // `fat32_ls_root` that nothing ever entered.
}

/// What the generic inode knows about the filesystem underneath it: that there
/// is one, whether it is behind, and an opaque name for the file.
///
/// The whole of the FAT32-shaped hole this refactor filled. It replaced
/// `fat32_backed: bool`, `fat32_dirty: bool`, `fat32_name: [u8; 11]`.
#[derive(Copy, Clone)]
pub struct InodeBacking {
    /// The filesystem this inode belongs to; `None` only for a free slot's
    /// zeroed value.
    pub fs:    Option<&'static dyn FileSystem>,
    /// Set by `vfs_write` / `O_TRUNC`, cleared by a SUCCESSFUL flush in
    /// `vfs_close`. A flush that failed leaves it set, so another descriptor
    /// on the same inode retries rather than assuming the write landed.
    pub dirty: bool,
    /// Opaque, backend-defined; meaningless when `fs` is `None`.
    pub key:   InodeKey,
    /// The backend is [`FileSystem::streaming`]: this inode holds no data,
    /// reads and writes go to the backend at the descriptor's offset, and
    /// `dirty` is never set.
    pub streaming: bool,
    /// For a streaming inode, the file's size as last learned from the
    /// backend or grown by a write through this inode (`u64`: the inode's
    /// own `size` is the proxy buffer's and stays `u32`).
    pub size:  u64,
    /// A read-only stream over a backend that is NOT [`FileSystem::streaming`]
    /// ([`FileSystem::stream_reads`]): the descriptor reads in
    /// place, and every write path refuses it, so what the backend's writes
    /// do (FAT32's whole-file proxy rewrite) is unchanged.
    pub ro_stream: bool,
    /// For a read-only stream, what [`FileSystem::read_handle`] returned at
    /// open; handed back to [`FileSystem::read_at_handle`] on every read.
    pub handle: u64,
}

/// A free slot's backing.
pub const NO_BACKING: InodeBacking = InodeBacking {
    fs: None, dirty: false, key: ZEROED_KEY, streaming: false, size: 0,
    ro_stream: false, handle: 0,
};

// ─── Inode ────────────────────────────────────────────────────────────────────

/// An open file in the pool: a streamed backend file (no data held) or the
/// whole-file proxy of one that does not stream (`data` holds its bytes).
///
/// Uses raw pointers so it can live in a `static` array and be `Copy`.
/// All access is protected by `FS` spinlock.
#[derive(Copy, Clone)]
pub struct Inode {
    pub ino:         u32,
    pub size:        u32,
    // Proxy data (heap-allocated)
    pub data:        *mut u8,
    pub capacity:    u32,
    pub ref_count:   u32,
    /// The filesystem this inode belongs to, and its own name for the file.
    /// Flushed on close when dirty.
    pub backing:     InodeBacking,
}

const ZEROED_INODE: Inode = Inode {
    ino: 0, size: 0, data: ptr::null_mut(), capacity: 0, ref_count: 0,
    backing: NO_BACKING,
};

// Safety: all Inode access is serialised by the FS spinlock.
unsafe impl Send for Inode {}

// ─── FileDesc ─────────────────────────────────────────────────────────────────

/// Open file descriptor — port of `file_desc_t`.
#[derive(Copy, Clone)]
pub struct FileDesc {
    pub inode_idx: u32,   // NO_IDX = no inode (or pipe — future)
    /// The open file description this descriptor names, an index into
    /// [`FdTableN::descs`] (round 48: descriptors made by `dup`, and a
    /// forked Linux child's inherited ones, share one description and so
    /// one offset, as in Linux).
    pub desc:      u16,
    pub flags:     u32,
    pub in_use:    bool,
    /// TID of the task this descriptor was opened for, or `FD_NO_OWNER`.
    ///
    /// Every other kernel object table — handles, ports, io_rings, sockets —
    /// stamps its owner and is reclaimed when that task dies. This one did
    /// not, and so was not: a ring-3 task that opened a file and was then
    /// killed by the watchdog left its slot marked in use forever, with no
    /// field for anything to even attribute the leak to. Against a table of
    /// `MAX_FDS` for the entire machine, that is a handful of kills from an
    /// unrecoverable denial — and the thing denied is whatever opens a file
    /// next, including the flight recorder.
    pub owner_task: u32,
}

/// `owner_task` for a descriptor that no task owns: the stdio entries opened
/// by `fd_table_init`, and anything the kernel opens for itself. Never
/// reclaimed by [`fd_release_owned`] — a kernel task's descriptors are not
/// this mechanism's business, and 0 is not a usable TID.
pub const FD_NO_OWNER: u32 = 0;

const ZEROED_FD: FileDesc = FileDesc {
    inode_idx: NO_IDX, desc: 0, flags: 0, in_use: false, owner_task: FD_NO_OWNER,
};

// ─── OpenDesc ─────────────────────────────────────────────────────────────────

/// An open file description: what descriptors
/// made from one `open` share — the offset — and how many descriptors name
/// it. A descriptor keeps its own owner (one task per slot, so every access
/// check stays per slot); several slots, owned by one task or by a parent
/// and its forked child, name one description. Pipes already work this way:
/// a typed pipe counts its read and write handles (`crates/core/ipc/src/pipe.rs`).
///
/// **Lock order.** Descriptions live inside their [`FdTableN`], so they are
/// guarded by the same lock as the slots (`KERNEL_FD_TABLE` for the
/// machine-wide table): nothing new is locked. The order stays
/// `KERNEL_FD_TABLE` → `FS` (the inode pool, taken inside `fd_free`,
/// `vfs_read`, `vfs_write`, `vfs_lseek`) → the backend's own lock (taken by
/// `vfs_close`/streaming I/O with `FS` released). No capability table is held
/// while the descriptor table is taken: callers resolve a `Cap<File>` to its
/// descriptor and release the cap table first.
#[derive(Copy, Clone)]
pub struct OpenDesc {
    /// `u64`: a streaming backend's file may pass 4 GiB.
    pub offset: u64,
    /// Descriptors naming this description; 0 = free.
    pub refs:   u16,
}

const ZEROED_DESC: OpenDesc = OpenDesc { offset: 0, refs: 0 };

// ─── FdTable ──────────────────────────────────────────────────────────────────

/// File descriptor table of `N` slots — port of `fd_table_t`.
///
/// Every descriptor function is generic over `N`, so one table type serves
/// both uses: the kernel's machine-wide table ([`FdTable`]) and the throwaway
/// table a kernel-internal operation opens a file through ([`ScratchFds`]).
#[derive(Copy, Clone)]
pub struct FdTableN<const N: usize> {
    pub fds: [FileDesc; N],
    /// Open file descriptions ([`OpenDesc`]): at most one per descriptor.
    pub descs: [OpenDesc; N],
}

impl<const N: usize> FdTableN<N> {
    pub const fn new() -> Self {
        FdTableN { fds: [ZEROED_FD; N], descs: [ZEROED_DESC; N] }
    }

    /// The offset of the description open descriptor `fd` names.
    #[inline]
    pub fn off(&self, fd: i32) -> u64 {
        let d = self.fds[fd as usize].desc as usize;
        if d < N { self.descs[d].offset } else { 0 }
    }

    #[inline]
    fn set_off(&mut self, fd: i32, v: u64) {
        let d = self.fds[fd as usize].desc as usize;
        if d < N {
            self.descs[d].offset = v;
        }
    }

    /// A free description, claimed with one reference at `offset`.
    fn desc_alloc(&mut self, offset: u64) -> Option<u16> {
        let i = self.descs.iter().position(|d| d.refs == 0)?;
        self.descs[i] = OpenDesc { offset, refs: 1 };
        Some(i as u16)
    }

    /// Descriptors naming the description `fd` names (0 if `fd` is not open).
    pub fn desc_refs(&self, fd: i32) -> u16 {
        if fd < 0 || fd as usize >= N || !self.fds[fd as usize].in_use {
            return 0;
        }
        let d = self.fds[fd as usize].desc as usize;
        if d < N { self.descs[d].refs } else { 0 }
    }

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

/// The machine-wide descriptor table: `MAX_FDS` slots.
pub type FdTable = FdTableN<MAX_FDS>;

/// Slots in a [`ScratchFds`]: eight descriptors for one operation.
pub const SCRATCH_FDS: usize = 8;

/// The table a kernel-internal operation (the shell, OTA, the panic record,
/// boot-time readers) opens its files through and drops on return.
///
/// It lives on that task's kernel stack, so its size must not follow the
/// machine-wide `MAX_FDS`: at 256 slots a table is ~5 KiB, two of them fill a
/// 16 KiB kernel stack, and on the fleet profile the shell overflowed into its
/// guard page.
pub type ScratchFds = FdTableN<SCRATCH_FDS>;

// ─── The delete gate ──────────────────────────────────────────────────────────

pub use azos_common::envelope::DeleteOp;

/// The seam to the effect gate (`azos_actuation::effect_gate`,
/// `KIND_STORAGE_DELETE`), which this crate cannot depend on: asked before a
/// delete on a device-backed volume takes effect, with the op and the volume
/// (the VFS mount index; an azvol volume asked about directly passes the first
/// eight bytes of its uuid). `true`: go ahead; `false`: the caller's Domain is
/// held by its `delete` envelope row, the gate has written the refusal and its
/// receipt, and the change is not made. The installed function finds the
/// caller itself (the delete runs in the caller's context).
pub type DeleteGate = fn(op: DeleteOp, volume: u64) -> bool;

azos_common::ro_hook! {
    static DELETE_GATE: DeleteGate;
}

/// Install the delete gate (boot, once). Unset, every delete is admitted.
pub fn set_delete_gate(f: DeleteGate) {
    DELETE_GATE.set(f);
}

/// Host tests: forget the installed delete gate (hooks are process-wide there).
#[cfg(not(target_os = "none"))]
pub fn clear_delete_gate_for_test() {
    DELETE_GATE.clear_for_tests();
}

/// May the caller make this delete? `true` with no gate installed. The azvol
/// engine (`azvol::Volume::set_delete_gate`) is handed this function.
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

/// The mount index of backend `b`, for the gate's record.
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

/// The gate for a delete on backend `b`. A RAM-resident backend (tmpfs)
/// holds no stored data and is not gated. Called after the checks
/// that decide whether there is anything to delete and before any side effect,
/// so a refusal changes nothing and a missing file leaves no receipt.
fn delete_ok(b: &'static dyn FileSystem, op: DeleteOp) -> Result<(), FsErr> {
    if !b.device_backed() || !DELETE_GATE.is_set() {
        return Ok(());
    }
    if delete_admitted(op, mount_index(b)) { Ok(()) } else { Err(FsErr::Denied) }
}

// ─── MountPoint ───────────────────────────────────────────────────────────────

#[derive(Copy, Clone)]
pub struct MountPoint {
    pub path:    [u8; 64],
    pub fs_type: u32,
    pub active:  bool,
    pub fs_idx:  u32,   // Backend-defined sub-volume index; always 0 today.
    /// The backend serving this mount, or `None` for a tag no backend is
    /// registered for ([`vfs_mount`]): nothing is served through it.
    ///
    /// This is the field that makes "which filesystem" a value rather than a
    /// branch.
    pub fs:      Option<&'static dyn FileSystem>,
}

const ZEROED_MOUNT: MountPoint = MountPoint {
    path: [0u8; 64], fs_type: 0, active: false, fs_idx: 0, fs: None,
};

/// The FAT32 backend, as a value: a handle to the module's own global volume
/// state, not a second copy of it (`fat32.rs` owns the static).
pub use crate::fat32::FAT32_FS;

/// The backend registered for a `FS_TYPE_*` tag, or `None`.
///
/// Exists so [`vfs_mount`] keeps the signature its two callers in
/// `kernel/src/main.rs` already use. A caller that has the backend itself
/// should use [`vfs_mount_fs`] instead.
fn backend_for_type(fs_type: u32) -> Option<&'static dyn FileSystem> {
    match fs_type {
        FS_TYPE_FAT32 => Some(&FAT32_FS),
        _             => None,
    }
}

// ─── Global FS state ──────────────────────────────────────────────────────────

struct FsGlobal {
    inodes:      [Inode; MAX_FILES],
    next_ino:    u32,
    mounts:      [MountPoint; MAX_MOUNTS],
    mount_count: usize,
}

const ZEROED_FS: FsGlobal = FsGlobal {
    inodes:      [ZEROED_INODE; MAX_FILES],
    next_ino:    1,
    mounts:      [ZEROED_MOUNT; MAX_MOUNTS],
    mount_count: 0,
};

// Safety: all access is serialised by the SpinLock.
unsafe impl Send for FsGlobal {}

static FS: SpinLock<FsGlobal> = SpinLock::new(ZEROED_FS);

/// Non-blocking check for whether the global `FS` lock is currently free.
///
/// Intended for callers that must never block (e.g. the panic handler),
/// which cannot afford to spin on `FS` if some hart is holding it — for
/// instance because that hart is itself stuck inside a panic, or panicked
/// while the lock was held and `panic = abort` means it will never be
/// released.
///
/// This is inherently racy: another hart may acquire `FS` immediately
/// after this returns `true`, and `vfs_open`/`vfs_write`/`vfs_close` each
/// take and release `FS` multiple times internally, so a caller can still
/// end up spinning on a later acquisition even after observing `true`
/// here. This function only rules out the common, most dangerous case
/// where the lock is already held at the time of the check — it is not a
/// full non-blocking guarantee for the VFS call that follows.
pub fn vfs_fs_lock_available() -> bool {
    FS.try_lock().is_some()
}

/// Run `f` with the global `FS` lock held. One caller: the `pstore-smoke`
/// gate trigger in `lib.rs`, which panics inside `f` so the panic handler
/// meets a held `FS` lock.
pub fn with_fs_lock_held<R>(f: impl FnOnce() -> R) -> R {
    let _held = FS.lock();
    f()
}

// ─── String / path helpers ────────────────────────────────────────────────────

/// Trim a byte slice at the first NUL byte.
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

// ─── Allocator helpers ────────────────────────────────────────────────────────

/// Allocate `size` bytes with alignment 1.  Returns null on failure or size==0.
unsafe fn alloc_raw(size: usize) -> *mut u8 {
    if size == 0 { return ptr::null_mut(); }
    alloc(Layout::from_size_align(size, 1).unwrap())
}

/// Deallocate a byte buffer allocated with `alloc_raw`.
unsafe fn dealloc_raw(ptr: *mut u8, size: usize) {
    if !ptr.is_null() && size > 0 {
        dealloc(ptr, Layout::from_size_align(size, 1).unwrap());
    }
}

#[path = "vfs_mount.rs"]
mod mount;
#[path = "vfs_fdio.rs"]
mod fdio;
#[path = "vfs_ops.rs"]
mod ops;
#[path = "vfs_cache.rs"]
mod cache;
pub use mount::*;
pub use fdio::*;
pub use ops::*;
pub use cache::*;
