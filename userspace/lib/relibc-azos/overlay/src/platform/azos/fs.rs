// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Files, directories, and paths. Other code calls only these helpers.
//!
//! A file handle can read, write, and fsync. Stat, truncate, statfs, readdir,
//! and rename take a path under a directory. A descriptor is not turned back
//! into the path it was opened by: that name may already be a different file.
//! There is no directory handle, so a directory fd keeps the entries from open
//! time. `fchdir`, and a `dirfd` used to anchor a relative path, return `ENOSYS`.
//!
//! `O_CREAT | O_EXCL` is `EINVAL`, same as the Linux personality. Native open
//! can create and truncate, but it cannot fail because the file exists. A
//! check beforehand would race.
//!
//! The kernel stores no cwd and accepts no absolute path. Paths are made
//! absolute and lexically normal here, then named under the task root
//! ([`beneath_root`]).

use alloc::{boxed::Box, vec::Vec};
use core::{
    mem::offset_of,
    sync::atomic::{AtomicU32, Ordering},
};

use azos_abi::error::Status;
use azos_abi::fs::{Place, RenameMode};
use azos_libsys::{call_error::IoError, targets::File, CapRef};

use super::{
    errno_of, nosys, read_count,
    fdtab::{self, Kind, OpenFile, STDIN_STREAM},
    pure::{self, DirEntry},
};
use crate::{
    c_str::CStr,
    error::{Errno, Result},
    header::{
        dirent::{dirent, DT_DIR, DT_REG},
        errno::*,
        fcntl::{
            AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT,
            O_DIRECTORY, O_EXCL, O_NONBLOCK, O_RDONLY, O_TRUNC,
        },
        sys_stat::{stat, S_IFCHR, S_IFIFO},
        sys_statvfs::statvfs,
        sys_uio::iovec,
        sys_utsname::utsname,
        time::timespec,
    },
    out::Out,
    platform::types::{c_char, c_int, c_uint, mode_t, off_t},
    sync::Mutex,
};

/// Longest path the kernel copies (`azos_abi::syscall_nr::PATH_MAX_BYTES`), NUL included.
const PATH_MAX: usize = azos_libsys::PATH_MAX_BYTES;

/// Max bytes in one node op. Longer buffers are split.
const CHUNK: usize = azos_libsys::IO_MAX_BYTES;

static CWD: Mutex<Option<Vec<u8>>> = Mutex::new(None);
static UMASK: AtomicU32 = AtomicU32::new(0o022);

/// Cwd from the spawner (`azos_libsys::fs::here`), or `/`. Paths sit under that root.
fn cwd() -> Vec<u8> {
    CWD.lock().get_or_insert_with(|| azos_libsys::fs::here().map_or(b"/".to_vec(), |h| h.at.to_vec())).clone()
}

fn normalize(base: &[u8], path: &[u8]) -> Result<Vec<u8>> {
    pure::normalize(base, path, PATH_MAX).map_err(|e| {
        Errno(match e {
            pure::PathError::Empty => ENOENT,
            pure::PathError::TooLong => ENAMETOOLONG,
        })
    })
}

/// `path` from the working directory, absolute and NUL-terminated.
pub(crate) fn resolve_cwd(path: &[u8]) -> Result<Vec<u8>> {
    resolve(AT_FDCWD, path)
}

/// Working directory, absolute, with a trailing NUL.
pub(crate) fn cwd_abs() -> Vec<u8> {
    let mut c = cwd();
    c.push(0);
    c
}

/// A relative path on a real `dirfd` is refused. A directory has no handle
/// to anchor it, and the name saved at open must not be joined on.
fn resolve(dirfd: c_int, path: &[u8]) -> Result<Vec<u8>> {
    if path.first() == Some(&b'/') {
        return normalize(b"/", path);
    }
    if dirfd == AT_FDCWD {
        return normalize(&cwd(), path);
    }
    let dir = fdtab::get(dirfd)?;
    if dir.kind != Kind::Dir {
        return Err(Errno(ENOTDIR));
    }
    nosys()
}

/// Root `Cap<Dir>`, and `abs` named beneath it.
fn beneath_root(abs: &[u8]) -> Result<(u32, &[u8])> {
    azos_posix_compat::beneath_root(abs).map_err(errno_of)
}

fn native(r: core::result::Result<(), azos_libsys::Status>) -> Result<()> {
    r.map_err(errno_of)
}

type Native = azos_abi::fs::Stat;

fn native_stat(path: &[u8]) -> Result<Native> {
    let (root, name) = beneath_root(path)?;
    azos_posix_compat::stat_at(root, name).map_err(errno_of)
}

fn is_dir(n: &Native) -> bool {
    n.is_dir()
}

/// `AT_EMPTY_PATH` describes what the descriptor holds. A directory is a list of
/// entries here, and the path it was opened by may be another one now.
pub(crate) fn fstatat(dirfd: c_int, path: Option<CStr>, mut buf: Out<stat>, flags: c_int) -> Result<()> {
    let empty = path.is_none_or(|p| p.to_bytes().is_empty());
    let mut st = stat::default();
    if empty && flags & AT_EMPTY_PATH != 0 {
        let f = fdtab::get(dirfd)?;
        match f.kind {
            Kind::Console => st.st_mode = S_IFCHR | 0o620,
            Kind::Pipe => st.st_mode = S_IFIFO | 0o600,
            Kind::File => fill(&mut st, &azos_libsys::fs::stat(f.file()?).map_err(errno_of)?),
            Kind::Dir => return nosys(),
        }
    } else {
        let p = path.ok_or(Errno(EFAULT))?;
        fill(&mut st, &native_stat(&resolve(dirfd, p.to_bytes())?)?);
    }
    buf.write(st);
    Ok(())
}

/// Mode comes from the kind and the rights. One link, no owner.
fn fill(st: &mut stat, n: &Native) {
    st.st_mode = azos_linux_abi::mode_of(n.kind, n.rights) as mode_t;
    st.st_nlink = 1;
    st.st_size = n.size as off_t;
    st.st_blksize = 4096;
    st.st_blocks = n.size.div_ceil(512) as _;
    st.st_atim.tv_sec = n.atime as _;
    st.st_mtim.tv_sec = n.mtime as _;
    st.st_ctim.tv_sec = n.ctime as _;
}

/// The answer is what the caller's trees allow on the name now. It grants nothing: the kernel decides again at the open.
pub(crate) fn access(dirfd: c_int, path: CStr, mode: c_int) -> Result<()> {
    let need = pure::access_rights(mode).map_err(Errno)?;
    let node = native_stat(&resolve(dirfd, path.to_bytes())?)?;
    pure::access_granted(need, node.rights).map_err(Errno)
}

pub(crate) fn chdir(path: CStr) -> Result<()> {
    let abs = resolve(AT_FDCWD, path.to_bytes())?;
    if !is_dir(&native_stat(&abs)?) {
        return Err(Errno(ENOTDIR));
    }
    *CWD.lock() = Some(abs[..abs.len() - 1].to_vec());
    Ok(())
}

/// A directory fd is a snapshot of entries, so it cannot become the cwd.
pub(crate) fn fchdir(fd: c_int) -> Result<()> {
    let f = fdtab::get(fd)?;
    if f.kind != Kind::Dir {
        return Err(Errno(ENOTDIR));
    }
    nosys()
}

pub(crate) fn getcwd(mut buf: Out<[u8]>) -> Result<()> {
    let c = cwd();
    if c.len() + 1 > buf.len() {
        return Err(Errno(ERANGE));
    }
    let mut out = c;
    out.push(0);
    buf.subslice(0, out.len()).copy_from_slice(&out);
    Ok(())
}

pub(crate) fn openat(dirfd: c_int, path: CStr, oflag: c_int, _mode: mode_t) -> Result<c_int> {
    // Native open creates and truncates, but cannot fail when the file already
    // exists. Checking first would race with the open.
    if oflag & O_CREAT != 0 && oflag & O_EXCL != 0 {
        return Err(Errno(EINVAL));
    }
    let abs = resolve(dirfd, path.to_bytes())?;
    let want_dir = oflag & O_DIRECTORY != 0;
    let create = oflag & O_CREAT != 0;
    let cloexec = oflag & O_CLOEXEC != 0;
    // Stat only tells a directory (no native open) from a file.
    // The open below is what grants access.
    match native_stat(&abs) {
        Ok(n) => {
            if is_dir(&n) {
                if oflag & O_ACCMODE != O_RDONLY {
                    return Err(Errno(EISDIR));
                }
                let f = OpenFile::dir(abs.as_slice().into(), snapshot(&abs)?);
                return fdtab::install(f, cloexec, 0);
            }
            if want_dir {
                return Err(Errno(ENOTDIR));
            }
        }
        Err(Errno(ENOENT)) if create && !want_dir => {}
        Err(e) => return Err(e),
    }
    // Access mode, `O_CREAT`, `O_TRUNC`, and `O_APPEND` use Linux's numbers and
    // go through `azos_linux_abi`. The other flags stay here.
    let core = (oflag & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)) as u64;
    let arch = azos_linux_abi::Arch::native().unwrap_or(azos_linux_abi::Arch::Riscv64);
    let Some(req) = azos_linux_abi::open_flags(core, arch) else { return Err(Errno(EINVAL)) };
    let native = req.native;
    // Open runs under the task root, so the name cannot walk out of it.
    let Ok(root) = azos_libsys::fs::root() else { return Err(Errno(EACCES)) };
    let h = match azos_libsys::fs::open_at(root, &abs[1..], native) {
        Ok(f) => f.into_raw(),
        // A refused open carries no reason.
        Err(azos_libsys::call_error::FsError::Refused) => return Err(Errno(if create { EACCES } else { ENOENT })),
        Err(e) => return Err(errno_of(e)),
    };
    let status = oflag & (O_ACCMODE | O_APPEND | O_NONBLOCK);
    let f = OpenFile::new(Kind::File, h, Some(abs.into()), status);
    fdtab::install(f, cloexec, 0).inspect_err(|_| {
        let _ = azos_libsys::caps::close(h);
    })
}

pub(crate) fn read(fd: c_int, buf: &mut [u8]) -> Result<usize> {
    let f = fdtab::get(fd)?;
    if !f.readable() {
        return Err(Errno(EBADF));
    }
    if buf.is_empty() {
        return Ok(0);
    }
    let len = buf.len().min(CHUNK);
    let n = &mut buf[..len];
    match f.kind {
        Kind::Console if f.handle == STDIN_STREAM => {
            azos_libsys::console_wait(n, azos_libsys::CONSOLE_WAIT_FOREVER).map_err(errno_of)
        }
        Kind::File => {
            let file = f.file()?;
            let r = f.cursor.lock().read(|| size_of(file), |at| azos_libsys::fs::read_at(file, at, n).map_err(Status::from));
            read_count(r)
        }
        Kind::Pipe if f.nonblocking() => read_count(azos_libsys::pipe::try_read(f.pipe()?, n)),
        Kind::Pipe => read_count(azos_libsys::pipe::read(f.pipe()?, n)),
        Kind::Dir => Err(Errno(EISDIR)),
        Kind::Console => Err(Errno(EBADF)),
    }
}

pub(crate) fn write(fd: c_int, buf: &[u8]) -> Result<usize> {
    let f = fdtab::get(fd)?;
    if !f.writable() {
        return Err(Errno(EBADF));
    }
    // One hold for the whole buffer: two writers' bytes do not mix.
    let mut cursor = (f.kind == Kind::File).then(|| f.cursor.lock());
    let append = f.status.load(Ordering::Relaxed) & O_APPEND != 0;
    let mut done = 0;
    while done < buf.len() {
        let chunk = &buf[done..buf.len().min(done + CHUNK)];
        let r = match f.kind {
            Kind::Console if f.handle != STDIN_STREAM => azos_libsys::console_write(f.handle as u64, chunk).map_err(errno_of),
            Kind::File => {
                let file = f.file()?;
                let Some(c) = cursor.as_mut() else { return Err(Errno(EBADF)) };
                c.write(append, || size_of(file), |place| write_place(file, place, chunk).map_err(Status::from)).map_err(errno_of)
            }
            Kind::Pipe if f.nonblocking() => azos_libsys::pipe::try_write(f.pipe()?, chunk).map_err(errno_of),
            Kind::Pipe => azos_libsys::pipe::write(f.pipe()?, chunk).map_err(errno_of),
            Kind::Dir => return Err(Errno(EISDIR)),
            Kind::Console => return Err(Errno(EBADF)),
        };
        match r {
            Ok(0) => break,
            Ok(n) => done += n,
            // A partial transfer is a success; the error is for the next call.
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

pub(crate) unsafe fn readv(fd: c_int, iov: *const iovec, iovcnt: c_int) -> Result<usize> {
    let iov = unsafe { core::slice::from_raw_parts(iov, usize::try_from(iovcnt).map_err(|_| Errno(EINVAL))?) };
    let mut total = 0;
    for v in iov {
        let b = unsafe { core::slice::from_raw_parts_mut(v.iov_base.cast::<u8>(), v.iov_len) };
        match read(fd, b) {
            Ok(n) => {
                total += n;
                if n < b.len() {
                    break;
                }
            }
            Err(_) if total > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

pub(crate) unsafe fn writev(fd: c_int, iov: *const iovec, iovcnt: c_int) -> Result<usize> {
    let iov = unsafe { core::slice::from_raw_parts(iov, usize::try_from(iovcnt).map_err(|_| Errno(EINVAL))?) };
    let mut total = 0;
    for v in iov {
        let b = unsafe { core::slice::from_raw_parts(v.iov_base.cast::<u8>(), v.iov_len) };
        match write(fd, b) {
            Ok(n) => {
                total += n;
                if n < b.len() {
                    break;
                }
            }
            Err(_) if total > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn size_of(file: CapRef<'_, File>) -> core::result::Result<u64, Status> {
    azos_libsys::fs::stat(file).map(|st| st.size).map_err(Status::from)
}

fn write_place(file: CapRef<'_, File>, place: Place, buf: &[u8]) -> core::result::Result<usize, IoError> {
    match place {
        Place::At(at) => azos_libsys::fs::write_at(file, at, buf),
        _ => azos_libsys::fs::append(file, buf),
    }
}

pub(crate) fn lseek(fd: c_int, offset: off_t, whence: c_int) -> Result<off_t> {
    let f = fdtab::get(fd)?;
    let file = f.file().map_err(|_| Errno(ESPIPE))?;
    let whence = u32::try_from(whence).map_err(|_| Errno(EINVAL))?;
    let at = f.cursor.lock().seek(offset as i64, whence, || size_of(file)).map_err(errno_of)?;
    Ok(at as off_t)
}

fn offset_of_call(offset: off_t) -> Result<u64> {
    u64::try_from(offset).map_err(|_| Errno(EINVAL))
}

/// Leaves the place of the description alone.
pub(crate) fn pread(fd: c_int, buf: &mut [u8], offset: off_t) -> Result<usize> {
    let f = fdtab::get(fd)?;
    let file = f.file().map_err(|_| Errno(ESPIPE))?;
    if !f.readable() {
        return Err(Errno(EBADF));
    }
    read_count(azos_libsys::fs::read_at(file, offset_of_call(offset)?, buf))
}

/// `EINVAL` on a file opened `O_APPEND`: its handle only adds.
pub(crate) fn pwrite(fd: c_int, buf: &[u8], offset: off_t) -> Result<usize> {
    let f = fdtab::get(fd)?;
    let file = f.file().map_err(|_| Errno(ESPIPE))?;
    if !f.writable() {
        return Err(Errno(EBADF));
    }
    azos_libsys::fs::write_at(file, offset_of_call(offset)?, buf).map_err(errno_of)
}

/// Where a program the handle is handed to goes on.
pub(crate) fn place_of(f: &OpenFile) -> u64 {
    let Ok(file) = f.file() else { return 0 };
    f.cursor.lock().seek(0, 1, || size_of(file)).unwrap_or(0)
}

pub(crate) fn fsync(fd: c_int) -> Result<()> {
    let f = fdtab::get(fd)?;
    match f.kind {
        Kind::File => azos_libsys::fs::fsync(f.file()?).map_err(errno_of),
        _ => Err(Errno(EINVAL)),
    }
}

pub(crate) fn ftruncate(fd: c_int, length: off_t) -> Result<()> {
    let f = fdtab::get(fd)?;
    if !f.writable() || f.kind != Kind::File || length < 0 {
        return Err(Errno(EINVAL));
    }
    azos_libsys::fs::set_size(f.file()?, length as u64).map_err(errno_of)
}

/// Path recorded at open (`F_GETPATH`). A rename makes the report stale.
pub(crate) fn fpath(fd: c_int, out: &mut [u8]) -> Result<usize> {
    let f = fdtab::get(fd)?;
    let p = f.opened_as.as_deref().ok_or(Errno(EBADF))?;
    let n = (p.len() - 1).min(out.len());
    out[..n].copy_from_slice(&p[..n]);
    Ok(n)
}

pub(crate) fn mkdirat(dirfd: c_int, path: CStr) -> Result<()> {
    let abs = resolve(dirfd, path.to_bytes())?;
    let (root, name) = beneath_root(&abs)?;
    native(azos_posix_compat::mkdir_at(root, name))
}

pub(crate) fn unlinkat(dirfd: c_int, path: CStr, flags: c_int) -> Result<()> {
    let abs = resolve(dirfd, path.to_bytes())?;
    let dir = is_dir(&native_stat(&abs)?);
    if flags & AT_REMOVEDIR != 0 {
        if !dir {
            return Err(Errno(ENOTDIR));
        }
        let (root, name) = beneath_root(&abs)?;
        native(azos_posix_compat::rmdir_at(root, name))
    } else if dir {
        // Native unlink removes a directory. POSIX `unlink` does not.
        Err(Errno(EISDIR))
    } else {
        let (root, name) = beneath_root(&abs)?;
        native(azos_posix_compat::unlink_at(root, name))
    }
}

/// `flags` are Linux's: `RENAME_NOREPLACE` 1, `RENAME_EXCHANGE` 2, which are the native modes' numbers, and not both.
pub(crate) fn renameat(old_dir: c_int, old: CStr, new_dir: c_int, new: CStr, flags: c_uint) -> Result<()> {
    let Some(mode) = RenameMode::from_word(flags.into()) else { return Err(Errno(EINVAL)) };
    let from = resolve(old_dir, old.to_bytes())?;
    let to = resolve(new_dir, new.to_bytes())?;
    let (root, from) = azos_libsys::fs::beneath_root(&from).map_err(errno_of)?;
    let (_, to) = beneath_root(&to)?;
    azos_libsys::fs::rename_as(root, from, to, mode).map_err(errno_of)
}

/// `times` null: both are now. `UTIME_NOW` and `UTIME_OMIT` stand for one of them.
pub(crate) unsafe fn utimensat(dirfd: c_int, path: CStr, times: *const timespec) -> Result<()> {
    const UTIME_NOW: i64 = 0x3fff_ffff;
    const UTIME_OMIT: i64 = 0x3fff_fffe;
    let now = || azos_libsys::clock_now(azos_abi::time::ClockId::REAL).map_err(|_| Errno(EINVAL));
    let one = |t: &timespec| match i64::from(t.tv_nsec) {
        UTIME_NOW => now().map(Some),
        UTIME_OMIT => Ok(None),
        ns @ 0..=999_999_999 => {
            let s = u64::try_from(t.tv_sec).map_err(|_| Errno(EINVAL))?;
            Ok(Some(s.checked_mul(1_000_000_000).and_then(|s| s.checked_add(ns as u64)).ok_or(Errno(EINVAL))?))
        }
        _ => Err(Errno(EINVAL)),
    };
    let (atime, mtime) = if times.is_null() {
        let t = now()?;
        (Some(t), Some(t))
    } else {
        // SAFETY: the caller's `times` points at two records, as `utimensat` says.
        unsafe { (one(&*times)?, one(&*times.add(1))?) }
    };
    let abs = resolve(dirfd, path.to_bytes())?;
    let (root, name) = azos_libsys::fs::beneath_root(&abs).map_err(errno_of)?;
    azos_libsys::fs::set_times_at(root, name, atime, mtime).map_err(errno_of)
}

/// `statfs` is a path op. The handle has none, and the path from open must not be reused.
pub(crate) fn fstatvfs(fd: c_int, _buf: Out<statvfs>) -> Result<()> {
    fdtab::get(fd)?;
    nosys()
}

// Field offsets have to match relibc's `dirent`.
const _: () = {
    assert!(offset_of!(dirent, d_ino) == pure::D_INO);
    assert!(offset_of!(dirent, d_off) == pure::D_OFF);
    assert!(offset_of!(dirent, d_reclen) == pure::D_RECLEN);
    assert!(offset_of!(dirent, d_type) == pure::D_TYPE);
    assert!(offset_of!(dirent, d_name) == pure::D_NAME);
    assert!(DT_REG as u8 == pure::DT_REG && DT_DIR as u8 == pure::DT_DIR);
};

/// Entries at open time. A listing that fails part way fails the open: a
/// program that copies or deletes by it would miss files.
fn snapshot(abs: &[u8]) -> Result<Box<[DirEntry]>> {
    let mut entries = Vec::new();
    let failed = |e: azos_libsys::call_error::FsError| errno_of(e);
    let (root, dir) = azos_libsys::fs::beneath_root(abs).map_err(failed)?;
    let mut list = azos_libsys::fs::list::<2048>(root, dir).map_err(failed)?;
    while let Some(e) = list.next().map_err(failed)? {
        entries.push(DirEntry { name: e.name.into(), is_dir: e.kind == azos_libsys::NodeKind::Dir });
    }
    Ok(entries.into())
}

fn read_entries(f: &OpenFile, buf: &mut [u8], first: u64) -> Result<usize> {
    if f.kind != Kind::Dir {
        return Err(Errno(ENOTDIR));
    }
    pure::pack_dirents(&f.entries, first, buf).map_err(|_| Errno(EINVAL))
}

pub(crate) fn getdents(fd: c_int, buf: &mut [u8], opaque_offset: u64) -> Result<usize> {
    read_entries(&*fdtab::get(fd)?, buf, opaque_offset)
}

pub(crate) fn dir_seek(fd: c_int, opaque_offset: u64) -> Result<()> {
    // The offset is an index into the snapshot. Store it. There is no kernel cursor.
    let f = fdtab::get(fd)?;
    f.dpos.store(opaque_offset, Ordering::Relaxed);
    Ok(())
}

pub(crate) fn posix_getdents(fd: c_int, buf: &mut [u8]) -> Result<usize> {
    let f = fdtab::get(fd)?;
    let n = read_entries(&f, buf, f.dpos.load(Ordering::Relaxed))?;
    // `d_off` of the last record is the next index.
    let mut at = 0;
    let mut next = f.dpos.load(Ordering::Relaxed);
    while at < n {
        let (rl, off) = dent_reclen_offset(&buf[at..n]).ok_or(Errno(EIO))?;
        next = off;
        at += rl as usize;
    }
    f.dpos.store(next, Ordering::Relaxed);
    Ok(n)
}

pub(crate) fn dent_reclen_offset(this_dent: &[u8]) -> Option<(u16, u64)> {
    pure::read_dirent(this_dent)
}

pub(crate) fn umask(mask: mode_t) -> mode_t {
    // Volumes have no mode bits. The mask is stored so a later read returns it.
    UMASK.swap(mask & 0o777, Ordering::Relaxed) as mode_t
}

/// `abi-MAJOR.MINOR` for the ABI this binary was built against.
fn abi_release(out: &mut [u8; 16]) -> usize {
    fn num(out: &mut [u8; 16], mut at: usize, v: u16) -> usize {
        let mut d = [0u8; 5];
        let (mut n, mut v) = (0, v);
        loop {
            d[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            out[at] = d[n];
            at += 1;
        }
        at
    }
    out[..4].copy_from_slice(b"abi-");
    let at = num(out, 4, azos_abi::ABI.major);
    out[at] = b'.';
    num(out, at + 1, azos_abi::ABI.minor)
}

pub(crate) fn uname(mut out: Out<utsname>) -> Result<()> {
    fn put(dst: &mut [c_char], s: &[u8]) {
        for (d, &b) in dst.iter_mut().zip(s.iter().chain(core::iter::once(&0))) {
            *d = b as c_char;
        }
    }
    // SAFETY: `utsname` is arrays of `c_char`; all-zero is a valid, empty value.
    let mut u: utsname = unsafe { core::mem::zeroed() };
    put(&mut u.sysname, b"AzOS");
    put(&mut u.nodename, b"azos");
    let mut rel = [0u8; 16];
    let n = abi_release(&mut rel);
    put(&mut u.release, &rel[..n]);
    put(&mut u.version, b"native");
    put(
        &mut u.machine,
        if cfg!(target_arch = "riscv64") {
            b"riscv64"
        } else if cfg!(target_arch = "aarch64") {
            b"aarch64"
        } else {
            b"x86_64"
        },
    );
    out.write(u);
    Ok(())
}
