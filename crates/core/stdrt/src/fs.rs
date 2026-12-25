// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Node ops on the task's root `Cap<Dir>` and on an open file.
//!
//! The kernel keeps no working directory and accepts no absolute path. This module
//! uses the designated root and starts its local path resolution at `/`, and makes every path
//! absolute and lexically normal ([`crate::fspure`]) before naming it under the root
//! `Cap<Dir>`. A path only reaches what that capability and the row's write trees
//! allow. A row with no root directory opens nothing.
//!
//! A handle can read and write at an offset, say its record, set its size and fsync.
//! The place a `File` reads and writes next is `std`'s own ([`Cursor`]). A call that
//! needs the name is not answered for the name the file was opened by (that name may
//! now belong to another file). `std` gets `Unsupported`.
//!
//! A failure is a [`Status`]. The std overlay maps it to an `io::ErrorKind`.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use crate::alloc;
use crate::fspure::{normalize, PathError, Stat, PATH_MAX};
use crate::native::caps;
use crate::start::{cap, role, Role};
use crate::sys::{answer, invoke_args, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};
use azos_abi::call_error::TableError;
use azos_abi::cap::{targets::Dir, ty};
use azos_abi::invoke as inv;
use azos_abi::error::Status;
use azos_abi::syscall_nr::STAT_BYTES;

pub use azos_abi::fs::{Cursor, DirItems, NodeKind, Place};

pub use crate::console::IO_MAX;

static ROOT: AtomicUsize = AtomicUsize::new(0);

fn root() -> Result<azos_abi::cap::HandleWord, Status> {
    let h = ROOT.load(Ordering::Relaxed);
    if h != 0 {
        return Ok(h);
    }
    let h = match cap::<Dir>(Role::Dir) {
        Ok(dir) => dir.raw(),
        // Lent, and no directory: never this row's own root in its place.
        Err(_) if role(Role::Dir).is_some() => return Err(Status::Denied),
        Err(_) => caps::lookup_kind(ty::FILE.raw(), inv::ROOT_DIR_RESOURCE).map_err(|e| match e {
            // No root directory is a refusal, not a missing file.
            TableError::NotFound => Status::Denied,
            e => e.into(),
        })?,
    };
    ROOT.store(h, Ordering::Relaxed);
    Ok(h)
}

/// The working directory: the first `CWD_LEN` bytes, `/` when that is 0. Read and written under `CWD_LOCK`.
static CWD: [AtomicU8; PATH_MAX] = [const { AtomicU8::new(0) }; PATH_MAX];
static CWD_LEN: AtomicUsize = AtomicUsize::new(0);
static CWD_LOCK: AtomicBool = AtomicBool::new(false);

fn with_cwd<T>(f: impl FnOnce() -> T) -> T {
    while CWD_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    let r = f();
    CWD_LOCK.store(false, Ordering::Release);
    r
}

/// The process's local directory, which starts at its designated root, into `out`: its length, `None` when `out` is shorter.
pub fn getcwd(out: &mut [u8]) -> Option<usize> {
    with_cwd(|| match CWD_LEN.load(Ordering::Relaxed) {
        0 => {
            *out.first_mut()? = b'/';
            Some(1)
        }
        n => {
            for (o, b) in out.get_mut(..n)?.iter_mut().zip(&CWD) {
                *o = b.load(Ordering::Relaxed);
            }
            Some(n)
        }
    })
}

fn path_err(e: PathError) -> Status {
    match e {
        PathError::Empty => Status::NotFound,
        PathError::Nul => Status::Invalid,
        PathError::TooLong => Status::NameTooLong,
    }
}

/// Path bytes a call keeps on its caller's stack; more come from the allocator.
const PATH_LOCAL: usize = 512;

fn with_bytes<T>(len: usize, f: impl FnOnce(&mut [u8]) -> Result<T, Status>) -> Result<T, Status> {
    let mut local = [0u8; PATH_LOCAL];
    if let Some(buf) = local.get_mut(..len) {
        return f(buf);
    }
    let p = alloc::malloc(len, 1);
    if p.is_null() {
        return Err(Status::NoMemory);
    }
    // SAFETY: a fresh block of `len` bytes, zeroed here and named by nothing else until it is freed below.
    let r = f(unsafe {
        p.write_bytes(0, len);
        core::slice::from_raw_parts_mut(p, len)
    });
    // SAFETY: the block made above with this size; `f` has given its borrow back.
    unsafe { alloc::free(p, len) };
    r
}

/// `f` of `path` made absolute against the working directory, normal and NUL-terminated.
pub(crate) fn with_abs<T>(path: &[u8], f: impl FnOnce(&mut [u8]) -> Result<T, Status>) -> Result<T, Status> {
    let mut f = Some(f);
    loop {
        let room = if path.first() == Some(&b'/') { 0 } else { with_cwd(|| CWD_LEN.load(Ordering::Relaxed)).max(1) };
        let done = with_bytes(room + (room + path.len() + 2).min(PATH_MAX), |buf| {
            let (base, out) = buf.split_at_mut(room);
            let base_len = match room {
                0 => 0,
                // Another thread's `chdir` may have made it longer since `room` was read: ask again.
                _ => match getcwd(base) {
                    Some(n) => n,
                    None => return Ok(None),
                },
            };
            let n = normalize(&base[..base_len], path, out).map_err(path_err)?;
            match f.take() {
                Some(f) => f(&mut out[..n + 1]).map(Some),
                None => Ok(None),
            }
        })?;
        if let Some(r) = done {
            return Ok(r);
        }
    }
}

/// `f` of the absolute, normal name of `path`, which exists.
pub fn canonical<T>(path: &[u8], f: impl FnOnce(&[u8]) -> T) -> Result<T, Status> {
    with_abs(path, |abs| {
        stat_abs(abs)?;
        Ok(f(&abs[..abs.len() - 1]))
    })
}

/// `f` of the absolute, normal name of `path`, NUL-terminated, whether or not it exists.
pub fn absolute<T>(path: &[u8], f: impl FnOnce(&[u8]) -> T) -> Result<T, Status> {
    with_abs(path, |abs| Ok(f(abs)))
}

/// Make `path` the working directory. It has to be a directory.
pub fn chdir(path: &[u8]) -> Result<(), Status> {
    with_abs(path, |abs| {
        if !stat_abs(abs)?.is_dir() {
            return Err(Status::NotDir);
        }
        let dir = &abs[..abs.len() - 1];
        with_cwd(|| {
            for (b, &v) in CWD.iter().zip(dir) {
                b.store(v, Ordering::Relaxed);
            }
            CWD_LEN.store(dir.len(), Ordering::Relaxed);
        });
        Ok(())
    })
}

/// Root handle, and `abs` as a name under it (`.` for `/`), NUL-terminated.
pub(crate) fn beneath(abs: &[u8]) -> Result<(azos_abi::cap::HandleWord, &[u8]), Status> {
    let name = crate::pure::below_root(abs);
    Ok((root()?, if name.first() == Some(&0) { b".\0" } else { name }))
}

/// `name` for the call. [`with_abs`] ends every one with its NUL.
fn ended(name: &[u8]) -> Result<Name<'_>, Status> {
    Name::new(name).ok_or(Status::Invalid)
}

fn done(rc: isize) -> Result<(), Status> {
    answer(rc).map(|_| ())
}

fn stat_abs(abs: &[u8]) -> Result<Stat, Status> {
    let (dir, name) = beneath(abs)?;
    let mut b = [0u8; STAT_BYTES];
    done(invoke_args::<{ inv::NODE_STATAT }, _>(dir, (ended(name)?, &mut b)).0)?;
    Ok(Stat::from_bytes(&b))
}

/// Stat record of `path`.
pub fn stat(path: &[u8]) -> Result<Stat, Status> {
    with_abs(path, |abs| stat_abs(abs))
}

/// Open `path` with the flags from [`crate::fspure::open_flags`]. Returns the file handle.
pub fn open(path: &[u8], flags: crate::fspure::OpenFlags) -> Result<azos_abi::cap::HandleWord, Status> {
    with_abs(path, |abs| {
        let (dir, name) = beneath(abs)?;
        answer(invoke_name::<{ inv::NODE_OPENAT }>(dir, name, flags.bits(), 0).0)
    })
}

/// Entries of `path` from `cookie` on (0: the first) into `buf`: the bytes [`DirItems`] reads, and whether the directory ended with them.
pub fn read_dir(path: &[u8], cookie: u64, buf: &mut [u8]) -> Result<(usize, bool), Status> {
    with_abs(path, |abs| {
        let (dir, rel) = beneath(abs)?;
        let (rc, rep) = invoke_args::<{ inv::NODE_READDIR }, _>(dir, (ended(rel)?, cookie, &mut *buf));
        done(rc)?;
        Ok(((rep[0] as usize).min(buf.len()), rep[1] != 0))
    })
}

pub fn mkdir(path: &[u8]) -> Result<(), Status> {
    with_abs(path, |abs| {
        let (dir, name) = beneath(abs)?;
        done(invoke_name::<{ inv::NODE_MKDIRAT }>(dir, name, 0, 0).0)
    })
}

/// Remove the file `path`. A directory is `IsDir`, as `unlink` does.
pub fn unlink(path: &[u8]) -> Result<(), Status> {
    with_abs(path, |abs| {
        if stat_abs(abs)?.is_dir() {
            return Err(Status::IsDir);
        }
        let (dir, name) = beneath(abs)?;
        done(invoke_name::<{ inv::NODE_UNLINKAT }>(dir, name, 0, 0).0)
    })
}

pub fn rmdir(path: &[u8]) -> Result<(), Status> {
    with_abs(path, |abs| {
        if !stat_abs(abs)?.is_dir() {
            return Err(Status::NotDir);
        }
        let (dir, name) = beneath(abs)?;
        done(invoke_name::<{ inv::NODE_UNLINKAT }>(dir, name, inv::UNLINK_DIR, 0).0)
    })
}

pub fn rename(from: &[u8], to: &[u8]) -> Result<(), Status> {
    with_abs(from, |from| {
        with_abs(to, |to| {
            let (dir, from) = beneath(from)?;
            let (_, to) = beneath(to)?;
            done(invoke_args::<{ inv::NODE_RENAMEAT }, _>(dir, (ended(from)?, ended(to)?)).0)
        })
    })
}

/// Read from byte `at`.
pub fn read_at(h: azos_abi::cap::HandleWord, at: u64, buf: &mut [u8]) -> Result<usize, Status> {
    let len = buf.len().min(IO_MAX);
    answer(invoke_writes::<{ inv::NODE_READ }>(h, &mut buf[..len], Place::At(at).word(), 0).0)
}

/// Write at `place`: an offset, or the end.
pub fn write_to(h: azos_abi::cap::HandleWord, place: Place, buf: &[u8]) -> Result<usize, Status> {
    answer(invoke_reads::<{ inv::NODE_WRITE }>(h, &buf[..buf.len().min(IO_MAX)], place.word(), 0).0)
}

/// Stat record of the open file, whatever name it has now.
pub fn stat_file(h: azos_abi::cap::HandleWord) -> Result<Stat, Status> {
    let mut b = [0u8; STAT_BYTES];
    done(invoke_args::<{ inv::NODE_STAT }, _>(h, (&mut b,)).0)?;
    Ok(Stat::from_bytes(&b))
}

pub fn set_size(h: azos_abi::cap::HandleWord, len: u64) -> Result<(), Status> {
    done(invoke_values::<{ inv::NODE_TRUNCATE }>(h, [len, 0, 0, 0]).0)
}

pub fn fsync(h: azos_abi::cap::HandleWord) -> Result<(), Status> {
    done(invoke_values::<{ inv::NODE_FSYNC }>(h, [0; 4]).0)
}

/// Longest path a call takes or answers, NUL included.
pub const MAX_PATH: usize = PATH_MAX;
