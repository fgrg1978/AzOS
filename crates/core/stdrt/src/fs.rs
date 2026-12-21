// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Node ops on the task's root `Cap<Dir>` and on an open file.
//!
//! The kernel keeps no working directory and accepts no absolute path. This module
//! holds the spawner's directory until the program changes it, and makes every path
//! absolute and lexically normal ([`crate::fspure`]) before naming it under the root
//! `Cap<Dir>`. A path only reaches what that capability and the row's write trees
//! allow. A row with no root directory opens nothing.
//!
//! A handle can read, write, seek, and fsync. Size, type, and times are the stat of
//! a name. A call that needs the name is not answered for the name the file was
//! opened by (that name may now belong to another file). `std` gets `Unsupported`.
//!
//! Results are native codes (negative). The std overlay maps them to `io::ErrorKind`.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::fspure::{normalize, parent_of, AbsPath, PathError, Stat, PATH_MAX};
use crate::start::{cap_lookup, cwd as startup_cwd};
use crate::sys::{invoke, syscall6};
use azos_abi::cap::ty;
use azos_abi::invoke as inv;
use azos_abi::error::Status;
use azos_abi::syscall_nr::{READDIR_NAME_BYTES, STAT_BYTES, SYS_CAP_CLOSE};

pub use crate::console::IO_MAX;

/// Name buffer [`readdir`] fills.
pub const NAME_BYTES: usize = READDIR_NAME_BYTES;

const NOT_FOUND: isize = Status::NotFound.to_syscall_ret() as isize;
const DENIED: isize = Status::Denied.to_syscall_ret() as isize;
const INVALID: isize = Status::Invalid.to_syscall_ret() as isize;
pub const NAME_TOO_LONG: isize = Status::NameTooLong.to_syscall_ret() as isize;
const NOT_DIR: isize = Status::NotDir.to_syscall_ret() as isize;
const IO: isize = Status::Io.to_syscall_ret() as isize;

static ROOT: AtomicU32 = AtomicU32::new(0);

fn root() -> Result<u32, isize> {
    let h = ROOT.load(Ordering::Relaxed);
    if h != 0 {
        return Ok(h);
    }
    let r = cap_lookup(ty::FILE.raw(), inv::ROOT_DIR_RESOURCE);
    if r > 0 {
        ROOT.store(r as u32, Ordering::Relaxed);
        Ok(r as u32)
    } else {
        // No root directory is a refusal, not a missing file.
        Err(if r < 0 { r } else { DENIED })
    }
}

static CWD_LOCK: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
enum Cwd {
    Unset,
    Set(AbsPath),
    /// Spawner's directory does not fit. Relative names fail rather than meaning `/`.
    TooLong,
}

static mut CWD: Cwd = Cwd::Unset;

fn with_cwd<T>(f: impl FnOnce(&mut Cwd) -> T) -> T {
    while CWD_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: the flag above is the lock.
    let r = f(unsafe { &mut *core::ptr::addr_of_mut!(CWD) });
    CWD_LOCK.store(false, Ordering::Release);
    r
}

/// Working directory: the spawner's, or the one the program set later.
/// `NameTooLong` when the spawner's path does not fit.
pub fn getcwd() -> Result<AbsPath, isize> {
    with_cwd(|c| {
        if let Cwd::Unset = *c {
            *c = normalize(b"/", startup_cwd()).map_or(Cwd::TooLong, Cwd::Set);
        }
        match *c {
            Cwd::Set(p) => Ok(p),
            _ => Err(NAME_TOO_LONG),
        }
    })
}

fn path_err(e: PathError) -> isize {
    match e {
        PathError::Empty => NOT_FOUND,
        PathError::Nul => INVALID,
        PathError::TooLong => NAME_TOO_LONG,
    }
}

/// `path` made absolute against the working directory.
pub fn resolve(path: &[u8]) -> Result<AbsPath, isize> {
    // An absolute name skips the working directory, so a poisoned one still opens it.
    if path.first() == Some(&b'/') {
        return normalize(b"/", path).map_err(path_err);
    }
    let base = getcwd()?;
    normalize(base.bytes(), path).map_err(path_err)
}

/// Make `path` the working directory. It has to be a directory.
pub fn chdir(path: &[u8]) -> Result<(), isize> {
    let abs = resolve(path)?;
    if !stat_abs(&abs)?.is_dir() {
        return Err(NOT_DIR);
    }
    with_cwd(|c| *c = Cwd::Set(abs));
    Ok(())
}

/// Root handle, and `abs` as a name under it (`.` for `/`), NUL-terminated.
fn beneath(abs: &AbsPath) -> Result<(u32, &[u8]), isize> {
    let name = crate::pure::below_root(abs.with_nul());
    Ok((root()?, if name.first() == Some(&0) { b".\0" } else { name }))
}

fn done(rc: isize) -> Result<(), isize> {
    if rc >= 0 { Ok(()) } else { Err(rc) }
}

fn stat_abs(abs: &AbsPath) -> Result<Stat, isize> {
    let (dir, name) = beneath(abs)?;
    let mut b = [0u8; STAT_BYTES];
    done(invoke(dir, inv::NODE_STATAT, [name.as_ptr() as u64, b.as_mut_ptr() as u64, 0, 0]).0)?;
    Ok(Stat::from_bytes(&b))
}

/// Stat record of `path`.
pub fn stat(path: &[u8]) -> Result<Stat, isize> {
    stat_abs(&resolve(path)?)
}

/// Open `path` with the flags from [`crate::fspure::open_flags`]. Returns the file handle.
pub fn open(path: &[u8], flags: crate::fspure::OpenFlags) -> Result<u32, isize> {
    let abs = resolve(path)?;
    let (dir, name) = beneath(&abs)?;
    let h = invoke(dir, inv::NODE_OPENAT, [name.as_ptr() as u64, flags.bits(), 0, 0]).0;
    // Open returns a bare -1, so a stat names the reason. A missing name is
    // `NotFound` (on create, the missing parent: make it, then retry).
    // Anything else was refused.
    if h == -1 {
        let creating = flags.contains(crate::fspure::OpenFlags::CREATE);
        let probe = if creating { parent_of(&abs) } else { abs };
        return Err(match stat_abs(&probe) {
            Err(NOT_FOUND) => NOT_FOUND,
            Err(e) => e,
            Ok(_) => DENIED,
        });
    }
    if h < 0 { Err(h) } else { Ok(h as u32) }
}

/// Entry `index` of `path`: the name in `name` (NUL-padded) and whether it is a
/// directory. `None` past the last entry. A name that did not fit is
/// `Err(NameTooLong)`, because the prefix could name a different file.
pub fn readdir(path: &[u8], index: u32, name: &mut [u8; READDIR_NAME_BYTES]) -> Result<Option<bool>, isize> {
    let abs = resolve(path)?;
    let (dir, rel) = beneath(&abs)?;
    let (rc, rep) = invoke(
        dir,
        inv::NODE_READDIR,
        [rel.as_ptr() as u64, index as u64, name.as_mut_ptr() as u64, READDIR_NAME_BYTES as u64],
    );
    match rc {
        0 => Ok(None),
        1 if rep[2] != 0 => Err(NAME_TOO_LONG),
        1 => Ok(Some(rep[1] != 0)),
        e => Err(e),
    }
}

pub fn mkdir(path: &[u8]) -> Result<(), isize> {
    let abs = resolve(path)?;
    let (dir, name) = beneath(&abs)?;
    done(invoke(dir, inv::NODE_MKDIRAT, [name.as_ptr() as u64, 0, 0, 0]).0)
}

/// Remove the file `path`. A directory is `IsDir`, as `unlink` does.
pub fn unlink(path: &[u8]) -> Result<(), isize> {
    let abs = resolve(path)?;
    if stat_abs(&abs)?.is_dir() {
        return Err(Status::IsDir.to_syscall_ret() as isize);
    }
    let (dir, name) = beneath(&abs)?;
    done(invoke(dir, inv::NODE_UNLINKAT, [name.as_ptr() as u64, 0, 0, 0]).0)
}

pub fn rmdir(path: &[u8]) -> Result<(), isize> {
    let abs = resolve(path)?;
    if !stat_abs(&abs)?.is_dir() {
        return Err(NOT_DIR);
    }
    let (dir, name) = beneath(&abs)?;
    done(invoke(dir, inv::NODE_UNLINKAT, [name.as_ptr() as u64, inv::UNLINK_DIR, 0, 0]).0)
}

pub fn rename(from: &[u8], to: &[u8]) -> Result<(), isize> {
    let (from, to) = (resolve(from)?, resolve(to)?);
    let (dir, from) = beneath(&from)?;
    let (_, to) = beneath(&to)?;
    done(invoke(dir, inv::NODE_RENAMEAT, [from.as_ptr() as u64, to.as_ptr() as u64, 0, 0]).0)
}

pub fn read(h: u32, buf: &mut [u8]) -> isize {
    let len = buf.len().min(IO_MAX) as u64;
    invoke(h, inv::NODE_READ, [buf.as_mut_ptr() as u64, len, 0, 0]).0
}

pub fn write(h: u32, buf: &[u8]) -> isize {
    let len = buf.len().min(IO_MAX) as u64;
    invoke(h, inv::NODE_WRITE, [buf.as_ptr() as u64, len, 0, 0]).0
}

pub fn fsync(h: u32) -> isize {
    invoke(h, inv::NODE_FSYNC, [0; 4]).0
}

/// New offset. `whence` is 0 from the start, 1 from here, 2 from the end.
pub fn seek(h: u32, offset: i64, whence: u64) -> isize {
    invoke(h, inv::NODE_SEEK, [offset as u64, whence, 0, 0]).0
}

pub fn close(h: u32) -> isize {
    // SAFETY: a plain call.
    unsafe { syscall6(SYS_CAP_CLOSE, h as u64, 0, 0, 0, 0, 0) }
}

/// Longest path [`resolve`] accepts, NUL included.
pub const MAX_PATH: usize = PATH_MAX;
