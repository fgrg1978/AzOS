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

use super::{errno_code, pure::DirEntry};
use crate::{
    error::{Errno, Result},
    header::{
        errno::{EBADF, EINVAL, EMFILE},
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
pub(crate) const STDIN_STREAM: u32 = 0;

/// An open file description.
pub(crate) struct OpenFile {
    pub kind: Kind,
    pub handle: u32,
    /// Absolute path at open, NUL-terminated. `F_GETPATH` only.
    /// A later rename changes this report, not the object the fd acts on.
    pub opened_as: Option<Box<[u8]>>,
    /// Directory entries captured at open. Empty for every other kind.
    pub entries: Box<[DirEntry]>,
    /// `O_ACCMODE`, `O_APPEND` and `O_NONBLOCK` (`F_GETFL`).
    pub status: AtomicI32,
    /// Index of the next directory entry.
    pub dpos: AtomicU64,
    gone: AtomicBool,
}

impl OpenFile {
    pub(crate) fn new(kind: Kind, handle: u32, opened_as: Option<Box<[u8]>>, status: c_int) -> Arc<Self> {
        Arc::new(Self {
            kind,
            handle,
            opened_as,
            entries: Box::default(),
            status: AtomicI32::new(status),
            dpos: AtomicU64::new(0),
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
            gone: AtomicBool::new(false),
        })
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
            let _ = azos_libsys::close_typed(self.handle);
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
    // A pipe is a byte ring in a shared mapping. Each end is a token.
    // `dup` shares it. The last close releases it.
    let ends = azos_libsys::pipe::create().map_err(|e| errno_code(e.code()))?;
    let cloexec = flags & O_CLOEXEC != 0;
    let status = flags & O_NONBLOCK;
    let r = match install(OpenFile::new(Kind::Pipe, ends[0], None, O_RDONLY | status), cloexec, 0) {
        Ok(r) => r,
        Err(e) => {
            let _ = azos_libsys::pipe::close(ends[0]);
            let _ = azos_libsys::pipe::close(ends[1]);
            return Err(e);
        }
    };
    let w = match install(OpenFile::new(Kind::Pipe, ends[1], None, O_WRONLY | status), cloexec, 0) {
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
/// pipe token whose region `libsys` adopted. If the console was lent and no
/// handle took `Out` or `Log`, those two are the console. `In` is never the
/// console; input is the `In` lend, or absent. Two roles on one handle
/// (`2>&1`) share a description, so closing one leaves the other open.
pub(crate) fn init_stdio() {
    use azos_libsys::roles::{role, Lent, Role};
    use azos_libsys::{cap_info, pipe, STDERR, STDOUT};
    let console = role(Role::Console).is_some();
    let mut seen: Vec<(u32, Arc<OpenFile>)> = Vec::new();
    for fd in 0..super::pure::CHILD_FDS {
        let Some(r) = Role::from_linux_fd(fd) else { continue };
        let file = match role(r).map(|l| l.what) {
            None if console && matches!(r, Role::Out | Role::Log) => {
                // `libsys` console streams are write-only.
                let stream = if r == Role::Log { STDERR } else { STDOUT };
                OpenFile::new(Kind::Console, stream as u32, None, O_WRONLY)
            }
            None | Some(Lent::Console) => continue,
            Some(Lent::Pipe(tok)) => {
                let status = match pipe::end_of(tok) {
                    Some(azos_libsys::pipe::End::Read) => O_RDONLY,
                    _ => O_WRONLY,
                };
                OpenFile::new(Kind::Pipe, tok, None, status)
            }
            Some(Lent::Handle(h)) => {
                if let Some((_, f)) = seen.iter().find(|(k, _)| *k == h) {
                    f.clone()
                } else {
                    let Ok(info) = cap_info(h) else { continue };
                    let read = info.rights & 1 != 0;
                    let write = info.rights & 2 != 0;
                    let status = match (read, write) {
                        (true, true) => O_RDWR,
                        (false, true) => O_WRONLY,
                        _ => O_RDONLY,
                    };
                    let f = OpenFile::new(Kind::File, h, None, status);
                    seen.push((h, f.clone()));
                    f
                }
            }
        };
        TABLE.lock()[fd] = Some(Slot { file, cloexec: false });
    }
}

/// What spawn would hand over: role-numbered fds that are not `FD_CLOEXEC`.
pub(crate) fn inheritable() -> Vec<Option<Arc<OpenFile>>> {
    let t = TABLE.lock();
    (0..super::pure::CHILD_FDS)
        .map(|i| t[i].as_ref().filter(|s| !s.cloexec).map(|s| s.file.clone()))
        .collect()
}
