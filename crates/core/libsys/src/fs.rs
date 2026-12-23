// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Directory and file handles. Both are `ty::FILE` on the wire; markers keep a tree grant apart from a file descriptor.
//! Mixing them is `ECAPKIND`, and the directory's own name cannot be opened as a file.
//! A name is NUL-terminated and relative, and `.` names the directory.
//! A missing NUL is `Invalid` before the call. An absolute name or a `..` that climbs out is `Invalid`.

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_abi::call_error::{FsError, IoError, TableError};
use azos_abi::cap::{
    rights::{Has, Read, Rights, Write},
    targets::{Dir, File},
    Cap, CapPerms, CapRef,
};
use azos_abi::invoke::{
    NODE_FSYNC, NODE_MKDIRAT, NODE_OPENAT, NODE_READ, NODE_READDIR, NODE_RENAMEAT, NODE_SETTIMESAT, NODE_STAT, NODE_STATAT, NODE_STATFS,
    NODE_SUBDIR, NODE_TRUNCATE, NODE_TRUNCATEAT, NODE_UNLINKAT, NODE_WRITE, ROOT_DIR_RESOURCE, TIME_KEEP, UNLINK_DIR,
};
use azos_abi::syscall_nr::STAT_BYTES;

use super::{below_root, caps, has_nul, invoke};

use azos_abi::fs::{OpenFlags, Place, Stat};
pub use azos_abi::fs::{DirItem, DirItems, RenameMode, DIR_BUF_MIN};

static ROOT: AtomicUsize = AtomicUsize::new(0);

/// This task's root: the spawner's `Role::Dir` if one was lent, otherwise the row's `Cap<Dir>` on `/`.
/// Looked up once and held for the task's life. `NotFound` if the row grants none; this is the widest directory.
#[inline(always)]
pub fn root() -> Result<CapRef<'static, Dir>, FsError> {
    let h = ROOT.load(Ordering::Relaxed);
    if h != 0 {
        // SAFETY: a word the lookup below minted for a `Dir`, never closed.
        return Ok(unsafe { Cap::<Dir>::from_raw_unchecked(h) }.leak());
    }
    let root = pick_root(startup_dir(), || {
        let found: Result<Cap<Dir>, TableError> = caps::lookup(ROOT_DIR_RESOURCE);
        found.map(Cap::leak).map_err(|e| fs_error(-(e.code() as isize)))
    })?;
    ROOT.store(root.raw(), Ordering::Relaxed);
    Ok(root)
}

static OWN: AtomicUsize = AtomicUsize::new(0);

/// Trees a topology can seed, `/` first. This bounds [`own_dir`]'s search (`azos_caps::file_cap::MAX_TREES`).
pub const SEEDED_TREES: u32 = 16;

/// This program's own directory: the lent `Role::Dir`, or else the row's directory other than `/`, found once and kept.
/// Names stay relative to it, with at most the write trees beneath it also held.
/// `NotFound` if the row grants none, `Invalid` if no single directory names the others ([`sole_dir`]).
#[inline]
pub fn own_dir() -> Result<CapRef<'static, Dir>, FsError> {
    if let Some(d) = CapRef::from_raw(OWN.load(Ordering::Relaxed)) {
        return Ok(d);
    }
    let d = pick_root(startup_dir(), || {
        sole_dir((1..SEEDED_TREES).map(|i| {
            let d = caps::lookup::<Dir>(ROOT_DIR_RESOURCE + i).ok()?.leak();
            let writes = caps::info(d).map_or(true, |c| CapPerms::from_bits_truncate(c.rights).contains(CapPerms::WRITE));
            Some((d, writes))
        }))
    })?;
    OWN.store(d.raw(), Ordering::Relaxed);
    Ok(d)
}

/// The directory that names the trees in `found`: the only one, or the only read-only one.
/// The others are write trees beneath it that authorise its changes.
/// Canary `own-dir-first-canary`: the first of several.
pub(crate) fn sole_dir(
    found: impl Iterator<Item = Option<(CapRef<'static, Dir>, bool)>>,
) -> Result<CapRef<'static, Dir>, FsError> {
    let (mut first, mut reader, mut n, mut readers) = (None, None, 0u32, 0u32);
    for (d, writes) in found.flatten() {
        first.get_or_insert(d);
        n += 1;
        if !writes {
            reader = Some(d);
            readers += 1;
        }
    }
    match (n, first) {
        (0, _) => Err(FsError::NotFound),
        (1, Some(d)) => Ok(d),
        (_, Some(d)) if cfg!(feature = "own-dir-first-canary") => Ok(d),
        _ if readers == 1 => reader.ok_or(FsError::Invalid),
        _ => Err(FsError::Invalid),
    }
}

/// The lent directory if there is one, otherwise what `row` looks up.
/// Canary `startup-dir-ignored-canary`: the lent one is not looked at.
#[inline(always)]
pub(crate) fn pick_root(
    lent: Option<CapRef<'static, Dir>>,
    row: impl FnOnce() -> Result<CapRef<'static, Dir>, FsError>,
) -> Result<CapRef<'static, Dir>, FsError> {
    match lent {
        Some(d) if !cfg!(feature = "startup-dir-ignored-canary") => Ok(d),
        _ => row(),
    }
}

/// A held directory and the path beneath it (`/` is the directory). The path is only a name; `dir` is the authority.
/// The kernel refuses a climb out of `dir`. There is no working directory: a program that moves keeps its own `Here`.
#[derive(Clone, Copy)]
pub struct Here {
    pub dir: CapRef<'static, Dir>,
    pub at: &'static [u8],
}

/// The program starts at its designated [`root`].
/// `NotFound` when the row grants no root.
#[inline]
pub fn here() -> Result<Here, FsError> {
    Ok(Here { dir: root()?, at: b"/" })
}

impl Here {
    /// The name beneath [`dir`](Here::dir) for a NUL-terminated `path` from it (`.` when `path` is `/`).
    #[inline(always)]
    pub fn name<'p>(&self, path: &'p [u8]) -> &'p [u8] {
        beneath(path)
    }
}

#[inline(always)]
fn beneath(path: &[u8]) -> &[u8] {
    let name = below_root(path);
    if name.first() == Some(&0) && !cfg!(feature = "place-root-unnamed-canary") { b".\0" } else { name }
}

/// [`root`] and the name of absolute, NUL-terminated `path` beneath it (`.` for `/`).
/// Nothing is resolved here: the kernel refuses a `..` that would climb above the root.
#[inline(always)]
pub fn beneath_root(path: &[u8]) -> Result<(CapRef<'static, Dir>, &[u8]), FsError> {
    Ok((root()?, beneath(path)))
}

/// Open `name` under `dir` (`NODE_OPENAT`). `READ` and `WRITE` set rights; neither is `Invalid`.
/// Write, create, or truncate needs `WRITE` on `dir`, or, where the row granted `dir`, on another of the row's trees (`Cap(MissingPerms)`).
/// `NotFound` for a missing name, `IsDir` for a directory, `Invalid` for an escape, `Cap`'s table full when no file can be open any more.
#[inline(always)]
pub fn open_at(dir: CapRef<'_, Dir>, name: &[u8], flags: OpenFlags) -> Result<Cap<File>, FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    let r = invoke(dir.raw(), NODE_OPENAT, [name.as_ptr() as u64, flags.bits(), 0, 0]).0;
    if r > 0 {
        // SAFETY: `NODE_OPENAT` answers the word of the `Cap<File>` it minted.
        Ok(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) })
    } else {
        Err(fs_error(r))
    }
}

/// Mint a `Cap<Dir>` for the strict subdirectory `name` of `dir` (`NODE_SUBDIR`), with `rights` a subset of `dir`'s, or of those of
/// another tree of the row that covers it, where the row granted `dir`. Caveats, deadline and revocation stay the source's. Hand it to a child as `Role::Dir` and keep it until spawn answers.
/// Then `into_raw` on success, because the child owns the handle, or drop it if spawn refuses.
#[inline(always)]
pub fn subdir(dir: CapRef<'_, Dir>, name: &[u8], rights: CapPerms) -> Result<Cap<Dir>, FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    let r = invoke(dir.raw(), NODE_SUBDIR, [name.as_ptr() as u64, u64::from(rights.bits()), 0, 0]).0;
    if r > 0 {
        Cap::from_raw(r as azos_abi::cap::HandleWord).ok_or(FsError::Invalid)
    } else {
        Err(fs_error(r))
    }
}

/// The directory the spawner lent as `Role::Dir`, or `None` if it lent none.
#[inline]
pub fn startup_dir() -> Option<CapRef<'static, Dir>> {
    azos_rt_core::startup::cap(azos_abi::ushell::Role::Dir).ok()
}

/// [`open_at`] to read, and the type says so: a write through the handle does not build.
#[inline(always)]
pub fn open_to_read(dir: CapRef<'_, Dir>, name: &[u8]) -> Result<Cap<File, Read>, FsError> {
    open_at(dir, name, OpenFlags::READ).map(Cap::limit)
}

/// [`open_at`] beneath the root directory, for the absolute path `path`.
#[inline(always)]
pub fn open_root(path: &[u8], flags: OpenFlags) -> Result<Cap<File>, FsError> {
    open_at(root()?, below_root(path), flags)
}

/// [`open_at`] beneath [`own_dir`], for a NUL-terminated `name` relative to it.
#[inline(always)]
pub fn open_own(name: &[u8], flags: OpenFlags) -> Result<Cap<File>, FsError> {
    open_at(own_dir()?, name, flags)
}

#[inline(always)]
fn read_from(file: CapRef<'_, File, impl Has<Read>>, place: Place, buf: &mut [u8]) -> Result<usize, IoError> {
    count(invoke(file.raw(), NODE_READ, [buf.as_mut_ptr() as u64, buf.len() as u64, place.word(), 0]).0)
}

#[inline(always)]
fn write_to(file: CapRef<'_, File, impl Has<Write>>, place: Place, buf: &[u8]) -> Result<usize, IoError> {
    count(invoke(file.raw(), NODE_WRITE, [buf.as_ptr() as u64, buf.len() as u64, place.word(), 0]).0)
}

/// Read into `buf` from byte `offset` of the file (`NODE_READ`, needs `READ`): bytes read, which can be fewer than asked, or 0 at the end.
/// Threads sharing a file read side by side.
#[inline(always)]
pub fn read_at(file: CapRef<'_, File, impl Has<Read>>, offset: u64, buf: &mut [u8]) -> Result<usize, IoError> {
    read_from(file, Place::At(offset), buf)
}

/// Write `buf` at byte `offset` of the file (`NODE_WRITE`, needs `WRITE`): bytes taken, which can be fewer than given.
/// `Invalid` through a handle opened `APPEND`. `Contained` while degraded mode contains writes.
#[inline(always)]
pub fn write_at(file: CapRef<'_, File, impl Has<Write>>, offset: u64, buf: &[u8]) -> Result<usize, IoError> {
    write_to(file, Place::At(offset), buf)
}

/// Write `buf` at the end of the file, wherever that is when the bytes land.
#[inline(always)]
pub fn append(file: CapRef<'_, File, impl Has<Write>>, buf: &[u8]) -> Result<usize, IoError> {
    write_to(file, Place::End, buf)
}

/// [`read_at`] at `*at`, which moves past the bytes read. A sequential reader starts with 0.
#[inline(always)]
pub fn read_next(file: CapRef<'_, File, impl Has<Read>>, at: &mut u64, buf: &mut [u8]) -> Result<usize, IoError> {
    let n = read_at(file, *at, buf)?;
    *at += n as u64;
    Ok(n)
}

/// [`write_at`] at `*at`, which moves past the bytes taken.
#[inline(always)]
pub fn write_next(file: CapRef<'_, File, impl Has<Write>>, at: &mut u64, buf: &[u8]) -> Result<usize, IoError> {
    let n = write_at(file, *at, buf)?;
    *at += n as u64;
    Ok(n)
}

/// The record of the open file, whatever name it has now (`NODE_STAT`, any permission).
#[inline(always)]
pub fn stat(file: CapRef<'_, File, impl Rights>) -> Result<Stat, IoError> {
    let mut out = [0u8; STAT_BYTES];
    count(invoke(file.raw(), NODE_STAT, [out.as_mut_ptr() as u64, 0, 0, 0]).0)?;
    Ok(Stat::from_bytes(&out))
}

/// Was the handle opened `APPEND`, so that it only adds? For a file somebody else opened: whoever opened it knows.
#[inline(always)]
pub fn only_adds(file: CapRef<'_, File, impl Rights>) -> Result<bool, IoError> {
    let mut out = [0u8; STAT_BYTES];
    count(invoke(file.raw(), NODE_STAT, [out.as_mut_ptr() as u64, 0, 0, 0]).0).map(|n| n as u64 == azos_abi::fs::FILE_ADDS)
}

/// Set the size of the open file (`NODE_TRUNCATE`, needs `WRITE`). `Invalid` through a handle opened `APPEND`.
#[inline(always)]
pub fn set_size(file: CapRef<'_, File, impl Has<Write>>, len: u64) -> Result<(), IoError> {
    count(invoke(file.raw(), NODE_TRUNCATE, [len, 0, 0, 0]).0).map(|_| ())
}

/// Make what was written through `file` durable (`NODE_FSYNC`).
#[inline(always)]
pub fn fsync(file: CapRef<'_, File, impl Rights>) -> Result<(), IoError> {
    let r = invoke(file.raw(), NODE_FSYNC, [0; 4]).0;
    if r >= 0 {
        Ok(())
    } else {
        Err(io_error(r))
    }
}

/// The record of `name` beneath `dir` (`NODE_STATAT`): kind, size, times, and the rights the caller's trees allow.
/// A kind this ABI does not name is `NodeKind::Other`.
#[inline(always)]
pub fn stat_at(dir: CapRef<'_, Dir>, name: &[u8]) -> Result<Stat, FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    let mut out = [0u8; STAT_BYTES];
    done(invoke(dir.raw(), NODE_STATAT, [name.as_ptr() as u64, out.as_mut_ptr() as u64, 0, 0]).0)?;
    Ok(Stat::from_bytes(&out))
}

/// What one [`read_dir`] left in the buffer: whole records in the first `used` bytes ([`DirItems`]), and whether the directory ended with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirRead {
    pub used: usize,
    pub end: bool,
}

/// Entries of directory `name` beneath `dir` from `cookie` on (0: the first) into `buf` (`NODE_READDIR`), as many as fit.
/// Go on from the last record's `next`. `Invalid` for a buffer under [`DIR_BUF_MIN`].
#[inline(always)]
pub fn read_dir(dir: CapRef<'_, Dir>, name: &[u8], cookie: u64, buf: &mut [u8]) -> Result<DirRead, FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    let (r, rep) = invoke(dir.raw(), NODE_READDIR, [name.as_ptr() as u64, cookie, buf.as_mut_ptr() as u64, buf.len() as u64]);
    done(r)?;
    Ok(DirRead { used: (rep[0] as usize).min(buf.len()), end: rep[1] != 0 })
}

/// List directory `name` beneath `dir` from its first entry, `N` bytes of records at a time.
#[inline(always)]
pub fn list<'d, const N: usize>(dir: CapRef<'d, Dir>, name: &'d [u8]) -> Result<Listing<'d, N>, FsError> {
    const { assert!(N >= DIR_BUF_MIN, "a listing buffer holds any one entry") };
    let mut buf = [0; N];
    let got = read_dir(dir, name, 0, &mut buf)?;
    Ok(Listing { dir, name, cookie: 0, at: 0, got, buf })
}

/// The entries of one directory ([`list`]).
pub struct Listing<'d, const N: usize> {
    dir: CapRef<'d, Dir>,
    name: &'d [u8],
    cookie: u64,
    at: usize,
    got: DirRead,
    buf: [u8; N],
}

impl<const N: usize> Listing<'_, N> {
    /// The next entry, `None` past the last. An entry made or removed meanwhile may or may not be listed; the others are, once.
    pub fn next(&mut self) -> Result<Option<DirItem<'_>>, FsError> {
        if self.at == self.got.used {
            if self.got.end {
                return Ok(None);
            }
            self.at = 0;
            self.got = DirRead { used: 0, end: false };
            self.got = read_dir(self.dir, self.name, self.cookie, &mut self.buf)?;
            if self.got.used == 0 {
                self.got.end = true;
                return Ok(None);
            }
        }
        let item = DirItems::new(&self.buf[self.at..self.got.used]).next().ok_or(FsError::Io)?;
        self.at += item.record_len();
        self.cookie = item.next;
        Ok(Some(item))
    }
}

/// Create directory `name` beneath `dir` (`NODE_MKDIRAT`). Needs a held tree with `WRITE` covering it.
#[inline(always)]
pub fn mkdir_at(dir: CapRef<'_, Dir>, name: &[u8]) -> Result<(), FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_MKDIRAT, [name.as_ptr() as u64, 0, 0, 0]).0)
}

/// Remove file `name` beneath `dir` (`NODE_UNLINKAT`). `IsDir` for a directory; use [`rmdir_at`].
#[inline(always)]
pub fn unlink_at(dir: CapRef<'_, Dir>, name: &[u8]) -> Result<(), FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_UNLINKAT, [name.as_ptr() as u64, 0, 0, 0]).0)
}

/// Remove empty directory `name` beneath `dir` (`NODE_UNLINKAT` with `UNLINK_DIR`).
/// `NotEmpty`, `NotDir`, or `Unsupported` where the filesystem has no rmdir.
#[inline(always)]
pub fn rmdir_at(dir: CapRef<'_, Dir>, name: &[u8]) -> Result<(), FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_UNLINKAT, [name.as_ptr() as u64, UNLINK_DIR, 0, 0]).0)
}

/// Rename `from` to `to`, both beneath `dir`, replacing a file ([`rename_as`]).
#[inline(always)]
pub fn rename_at(dir: CapRef<'_, Dir>, from: &[u8], to: &[u8]) -> Result<(), FsError> {
    rename_as(dir, from, to, RenameMode::Replace)
}

/// Rename `from` to `to`, both beneath `dir` (`NODE_RENAMEAT`), as `mode` says, in one step.
/// `CrossDevice` across two filesystems, `Exists` for a name taken under `NoReplace`, `Unsupported` where it takes two steps.
#[inline(always)]
pub fn rename_as(dir: CapRef<'_, Dir>, from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), FsError> {
    if !has_nul(from) || !has_nul(to) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_RENAMEAT, [from.as_ptr() as u64, to.as_ptr() as u64, mode as u64, 0]).0)
}

/// Set the last use and the last change of file `name` beneath `dir` (`NODE_SETTIMESAT`), in nanoseconds since the Unix epoch.
/// `None` leaves one as it is. A filesystem keeps them as finely as it can.
#[inline(always)]
pub fn set_times_at(dir: CapRef<'_, Dir>, name: &[u8], atime: Option<u64>, mtime: Option<u64>) -> Result<(), FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_SETTIMESAT, [name.as_ptr() as u64, atime.unwrap_or(TIME_KEEP), mtime.unwrap_or(TIME_KEEP), 0]).0)
}

/// Set the size of file `name` beneath `dir` to `len` bytes (`NODE_TRUNCATEAT`).
#[inline(always)]
pub fn truncate_at(dir: CapRef<'_, Dir>, name: &[u8], len: u64) -> Result<(), FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_TRUNCATEAT, [name.as_ptr() as u64, len, 0, 0]).0)
}

/// Capacity and free space of the filesystem holding `name`, via `NODE_STATFS`, in the `STATFS_BYTES` layout.
/// The kernel sees `out.len()` and returns `Invalid` for a short buffer.
#[inline(always)]
pub fn statfs_at(dir: CapRef<'_, Dir>, name: &[u8], out: &mut [u8]) -> Result<(), FsError> {
    if !has_nul(name) {
        return Err(FsError::Invalid);
    }
    done(invoke(dir.raw(), NODE_STATFS, [name.as_ptr() as u64, out.as_mut_ptr() as u64, out.len() as u64, 0]).0)
}

#[inline(always)]
fn done(r: isize) -> Result<(), FsError> {
    if r >= 0 {
        Ok(())
    } else {
        Err(fs_error(r))
    }
}

#[inline(always)]
fn count(r: isize) -> Result<usize, IoError> {
    if r >= 0 {
        Ok(r as usize)
    } else {
        Err(io_error(r))
    }
}

#[cold]
#[inline(never)]
fn fs_error(w: isize) -> FsError {
    FsError::from_word(w)
}

#[cold]
#[inline(never)]
fn io_error(w: isize) -> IoError {
    IoError::from_word(w)
}
