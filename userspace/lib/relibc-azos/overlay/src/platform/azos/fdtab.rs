// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Small integer fds over native handles.
//!
//! The ABI has no integer descriptors. A file or a pipe end is a capability.
//! The console is a stream on the domain log. C wants `int`, `dup`, `dup2`,
//! and `FD_CLOEXEC`, so the table lives here. `libsys` keeps its own 8-entry
//! table for native programs; a relibc process uses this one and seeds it
//! from that.
//!
//! An `OpenFile` is one POSIX open-file description. `dup` adds another fd on
//! the same description. The kernel cannot dup a file handle, so only the last
//! `close` calls `SYS_CAP_CLOSE`.
//!
//! A handle lent to a child (`SYS_SPAWN_EX`) is marked `gone`. This process
//! does not close it.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use azos_libsys::{pipe::PipeEnd, targets::File, CapRef};

use azos_abi::fs::Cursor;

use super::{errno_of, pure::DirEntry};
use crate::{
    error::{Errno, Result},
    header::{
        errno::{EBADF, EINVAL, EMFILE, ENOMEM},
        fcntl::{
            F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL, FD_CLOEXEC, O_ACCMODE,
            O_APPEND, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
        },
    },
    out::Out,
    platform::types::{c_int, c_ulonglong},
    sync::Mutex,
};

/// Width of the integer fd space. The kernel handle table (`-EMFILE`) is the real cap.
pub(crate) const FD_MAX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `handle` is `STDOUT`, `STDERR`, or `STDIN_STREAM`.
    Console,
    /// A file capability.
    File,
    /// Entries captured at open. The ABI has no directory handle.
    Dir,
    /// A pipe end.
    Pipe,
}

/// `OpenFile::handle` of the console's input stream.
pub(crate) const STDIN_STREAM: azos_abi::cap::HandleWord = 0;

/// An open file description.
pub(crate) struct OpenFile {
    pub kind: Kind,
    pub handle: azos_abi::cap::HandleWord,
    /// Absolute path at open, NUL-terminated. `F_GETPATH` only.
    /// A later rename changes this report, not the object the fd acts on.
    pub opened_as: Option<Box<[u8]>>,
    /// Directory entries captured at open. Empty for every other kind.
    pub entries: Box<[DirEntry]>,
    /// `O_ACCMODE`, `O_APPEND` and `O_NONBLOCK` (`F_GETFL`).
    pub status: AtomicI32,
    /// Index of the next directory entry.
    pub dpos: AtomicU64,
    /// A file's place. Held across a read or a write, so two threads never take the same bytes.
    pub cursor: Mutex<Cursor>,
    gone: AtomicBool,
}

impl OpenFile {
    pub(crate) fn new(kind: Kind, handle: azos_abi::cap::HandleWord, opened_as: Option<Box<[u8]>>, status: c_int) -> Arc<Self> {
        Arc::new(Self {
            kind,
            handle,
            opened_as,
            entries: Box::default(),
            status: AtomicI32::new(status),
            dpos: AtomicU64::new(0),
            cursor: Mutex::new(Cursor::new(0, status & O_APPEND != 0)),
            gone: AtomicBool::new(false),
        })
    }

    /// A directory descriptor over its snapshot.
    pub(crate) fn dir(opened_as: Box<[u8]>, entries: Box<[DirEntry]>) -> Arc<Self> {
        Arc::new(Self {
            kind: Kind::Dir,
            handle: 0,
            opened_as: Some(opened_as),
            entries,
            status: AtomicI32::new(O_RDONLY),
            dpos: AtomicU64::new(0),
            cursor: Mutex::new(Cursor::new(0, false)),
            gone: AtomicBool::new(false),
        })
    }

    /// The file capability, `EBADF` for anything else.
    pub(crate) fn file(&self) -> Result<CapRef<'_, File>> {
        CapRef::from_raw(self.handle).filter(|_| self.kind == Kind::File).ok_or(Errno(EBADF))
    }

    /// The pipe end, `EBADF` for anything else.
    pub(crate) fn pipe(&self) -> Result<PipeEnd> {
        PipeEnd::from_word(self.handle).filter(|_| self.kind == Kind::Pipe).ok_or(Errno(EBADF))
    }

    /// Lent to a child. Drop must not close it.
    pub(crate) fn mark_gone(&self) {
        self.gone.store(true, Ordering::Release);
    }

    /// `O_NONBLOCK`: a read or write returns instead of waiting.
    pub(crate) fn nonblocking(&self) -> bool {
        self.status.load(Ordering::Relaxed) & O_NONBLOCK != 0
    }

    /// Access mode allows a read.
    pub(crate) fn readable(&self) -> bool {
        self.status.load(Ordering::Relaxed) & O_ACCMODE != O_WRONLY
    }

    pub(crate) fn writable(&self) -> bool {
        self.status.load(Ordering::Relaxed) & O_ACCMODE != O_RDONLY
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if matches!(self.kind, Kind::File | Kind::Pipe) && !self.gone.load(Ordering::Acquire) {
            let _ = azos_posix_compat::close_typed(self.handle);
        }
    }
}

#[derive(Clone)]
struct Slot {
    file: Arc<OpenFile>,
    cloexec: bool,
}

static TABLE: Mutex<[Option<Slot>; FD_MAX]> = Mutex::new([const { None }; FD_MAX]);

fn index(fd: c_int) -> Result<usize> {
    usize::try_from(fd).ok().filter(|&i| i < FD_MAX).ok_or(Errno(EBADF))
}

/// The open file description behind `fd`.
pub(crate) fn get(fd: c_int) -> Result<Arc<OpenFile>> {
    let i = index(fd)?;
    TABLE.lock()[i].as_ref().map(|s| s.file.clone()).ok_or(Errno(EBADF))
}

/// Put `file` at the lowest free descriptor at or above `min`.
pub(crate) fn install(file: Arc<OpenFile>, cloexec: bool, min: usize) -> Result<c_int> {
    let mut t = TABLE.lock();
    let free = (min..FD_MAX).find(|&i| t[i].is_none()).ok_or(Errno(EMFILE))?;
    t[free] = Some(Slot { file, cloexec });
    Ok(free as c_int)
}

pub(crate) fn close(fd: c_int) -> Result<()> {
    let i = index(fd)?;
    // Drop outside the lock: the last close traps into the kernel.
    let old = TABLE.lock()[i].take();
    old.map(|_| ()).ok_or(Errno(EBADF))
}

pub(crate) fn dup(fd: c_int, min: usize, cloexec: bool) -> Result<c_int> {
    let file = get(fd)?;
    install(file, cloexec, min)
}

pub(crate) fn dup2(fd: c_int, new: c_int) -> Result<c_int> {
    let file = get(fd)?;
    let n = index(new)?;
    if fd == new {
        return Ok(new);
    }
    let old = core::mem::replace(&mut TABLE.lock()[n], Some(Slot { file, cloexec: false }));
    drop(old);
    Ok(new)
}

pub(crate) fn fcntl(fd: c_int, cmd: c_int, arg: c_ulonglong) -> Result<c_int> {
    match cmd {
        F_DUPFD => dup(fd, arg as usize, false),
        F_DUPFD_CLOEXEC => dup(fd, arg as usize, true),
        F_GETFD => {
            let i = index(fd)?;
            let t = TABLE.lock();
            let s = t[i].as_ref().ok_or(Errno(EBADF))?;
            Ok(if s.cloexec { FD_CLOEXEC } else { 0 })
        }
        F_SETFD => {
            let i = index(fd)?;
            let mut t = TABLE.lock();
            let s = t[i].as_mut().ok_or(Errno(EBADF))?;
            s.cloexec = arg as c_int & FD_CLOEXEC != 0;
            Ok(0)
        }
        F_GETFL => Ok(get(fd)?.status.load(Ordering::Relaxed)),
        F_SETFL => {
            // After open, only `O_APPEND` and `O_NONBLOCK` change.
            // `O_NONBLOCK` sits on the description, so `dup` shares it.
            let f = get(fd)?;
            let keep = f.status.load(Ordering::Relaxed) & !(O_APPEND | O_NONBLOCK);
            f.status.store(keep | (arg as c_int & (O_APPEND | O_NONBLOCK)), Ordering::Relaxed);
            Ok(0)
        }
        _ => Err(Errno(EINVAL)),
    }
}

pub(crate) fn pipe2(mut fildes: Out<[c_int; 2]>, flags: c_int) -> Result<()> {
    // A pipe is a byte ring in a shared mapping. Each end is a `PipeEnd`.
    // `dup` shares it. The last close releases it.
    // `pipe` has no EDQUOT: a spent budget is no memory for it.
    let ends = azos_libsys::pipe::create().map_err(|e| match e {
        azos_libsys::call_error::MemError::Quota => Errno(ENOMEM),
        e => errno_of(e),
    })?;
    let cloexec = flags & O_CLOEXEC != 0;
    let status = flags & O_NONBLOCK;
    let r = match install(OpenFile::new(Kind::Pipe, ends[0].to_word(), None, O_RDONLY | status), cloexec, 0) {
        Ok(r) => r,
        Err(e) => {
            let _ = azos_libsys::pipe::close(ends[0]);
            let _ = azos_libsys::pipe::close(ends[1]);
            return Err(e);
        }
    };
    let w = match install(OpenFile::new(Kind::Pipe, ends[1].to_word(), None, O_WRONLY | status), cloexec, 0) {
        Ok(w) => w,
        Err(e) => {
            let _ = close(r);
            let _ = azos_libsys::pipe::close(ends[1]);
            return Err(e);
        }
    };
    fildes.write([r, w]);
    Ok(())
}

/// Install the roles the spawner lent. `libsys` already read the startup block.
/// `In` is 0, `Out` is 1, `Log` is 2, `Grant(n)` is 3+n: a file handle or a
/// pipe end whose region `libsys` mapped. If the console was lent and no
/// handle took `Out` or `Log`, those two are the console. `In` is never the
/// console; input is the `In` lend, or absent. Two roles on one handle
/// (`2>&1`) share a description, so closing one leaves the other open.
pub(crate) fn init_stdio() {
    use azos_libsys::roles::{role, Lent, Role};
    use azos_libsys::{caps, STDERR, STDOUT};
    let console = role(Role::Console).is_some();
    let mut seen: Vec<(azos_abi::cap::HandleWord, Arc<OpenFile>)> = Vec::new();
    for fd in 0..super::pure::CHILD_FDS {
        let Some(r) = azos_linux_abi::startup::role_of(fd) else { continue };
        let lent = role(r);
        let file = match lent.map(|l| l.what) {
            None if console && matches!(r, Role::Out | Role::Log) => {
                // `libsys` console streams are write-only.
                let stream = if r == Role::Log { STDERR } else { STDOUT };
                OpenFile::new(Kind::Console, stream as azos_abi::cap::HandleWord, None, O_WRONLY)
            }
            None | Some(Lent::Console) => continue,
            Some(Lent::Pipe(end)) => OpenFile::new(Kind::Pipe, end.to_word(), None, if end.writes() { O_WRONLY } else { O_RDONLY }),
            Some(Lent::Handle(h)) => {
                if let Some((_, f)) = seen.iter().find(|(k, _)| *k == h) {
                    f.clone()
                } else {
                    let Ok(info) = caps::describe(h) else { continue };
                    let read = info.rights & 1 != 0;
                    let write = info.rights & 2 != 0;
                    let status = match (read, write) {
                        (true, true) => O_RDWR,
                        (false, true) => O_WRONLY,
                        _ => O_RDONLY,
                    };
                    let f = OpenFile::new(Kind::File, h, None, status);
                    // An unanswered question is a handle that only adds: it loses nothing of the file.
                    let adds = write && f.file().ok().is_none_or(|c| azos_libsys::fs::only_adds(c).unwrap_or(true));
                    *f.cursor.lock() = Cursor::new(lent.map_or(0, |l| l.at), adds);
                    seen.push((h, f.clone()));
                    f
                }
            }
        };
        TABLE.lock()[fd] = Some(Slot { file, cloexec: false });
    }
}

/// File actions run before close-on-exec and may close a high descriptor.
pub(crate) fn spawn_slots() -> Vec<Option<(Arc<OpenFile>, bool)>> {
    TABLE.lock().iter()
        .map(|entry| entry.as_ref().map(|slot| (slot.file.clone(), slot.cloexec)))
        .collect()
}
