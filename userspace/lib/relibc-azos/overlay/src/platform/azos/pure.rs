// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Byte arithmetic for this layer: paths, wait status, `dirent` records, spawn
//! blobs, futex timeouts, errno. No relibc type and no call, so
//! tests/host/relibc-azos-tests compiles this file on the host.

use alloc::{boxed::Box, vec::Vec};
use azos_abi::ushell::Role;

/// How a child fd shows up in a spawn lend list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildFd {
    /// Lent as this role (`Role::from_linux_fd`).
    Role(Role),
    /// Console on fd 0: input, via `SPAWN_F_CONSOLE_IN`.
    ConsoleIn,
    /// Console on fd 1, 2, or above. Lent once as `Role::Console`.
    Console,
}

/// Lend entry for child fd `fd`. `console` marks the console.
/// `None` once a spawn can no longer hand the fd over.
pub fn child_fd(fd: usize, console: bool) -> Option<ChildFd> {
    let role = Role::from_linux_fd(fd)?;
    Some(match (console, role) {
        (false, r) => ChildFd::Role(r),
        (true, Role::In) => ChildFd::ConsoleIn,
        (true, _) => ChildFd::Console,
    })
}

/// How many descriptors a spawn can hand a child: 0..=2 and the grants.
pub const CHILD_FDS: usize = 3 + azos_abi::ushell::ROLE_GRANTS as usize;

/// Why a path could not be made absolute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// The empty path names nothing (`ENOENT`).
    Empty,
    /// Result plus its NUL is longer than `max` (`ENAMETOOLONG`).
    TooLong,
}

/// Absolute, lexically normal form of `path` against `base` (absolute, no NUL).
/// `.` and empty components drop out. `..` pops one component and stops at `/`.
/// The result is NUL-terminated and fits in `max` bytes.
///
/// Volumes have no symlinks, so a lexical `..` cannot leave the root it was given.
pub fn normalize(base: &[u8], path: &[u8], max: usize) -> Result<Vec<u8>, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    // An absolute path ignores the base.
    let chunks: &[&[u8]] = if path[0] == b'/' { &[path] } else { &[base, path] };
    for chunk in chunks {
        for comp in chunk.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    parts.pop();
                }
                c => parts.push(c),
            }
        }
    }
    let mut out = Vec::with_capacity(path.len() + 2);
    if parts.is_empty() {
        out.push(b'/');
    }
    for p in parts {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    if out.len() >= max {
        return Err(PathError::TooLong);
    }
    out.push(0);
    Ok(out)
}

/// POSIX wait status for native exit note `code`. `Exited`, and any note with
/// no name here, is `WIFEXITED` with the low 8 bits. A stop or a fault is
/// `WIFSIGNALED`. The numbers match `azos_linux_abi::exit_status`, which this
/// crate does not link: a forced stop is `SIGKILL`, a request is `SIGTERM`
/// unless the tag names another signal, and each fault kind has its own.
pub fn wait_status(code: i32) -> i32 {
    use azos_abi::exit_note::{ExitNote, FaultKind};
    let sig = match ExitNote::from_code(code) {
        ExitNote::Exited(c) => return ((c & 0xff) as i32) << 8,
        ExitNote::Stopped { forced, reason } => match reason.tag() {
            0 if forced => 9,
            0 => 15,
            t => t as i32,
        },
        ExitNote::Faulted(FaultKind::Segv) => 11,
        ExitNote::Faulted(FaultKind::Ill) => 4,
        ExitNote::Faulted(FaultKind::Trap) => 5,
        ExitNote::Faulted(FaultKind::Align) => 7,
        ExitNote::Faulted(FaultKind::Kernel) => 6,
        ExitNote::Breach { .. } => 31,
        ExitNote::Limit(_) => 9,
        // An unnamed note is reported as a normal exit.
        _ => return (code & 0xff) << 8,
    };
    sig & 0x7f
}

/// Linux `linux_dirent64` field offsets. The platform module checks them against relibc's `dirent`.
pub const D_INO: usize = 0;
pub const D_OFF: usize = 8;
pub const D_RECLEN: usize = 16;
pub const D_TYPE: usize = 18;
pub const D_NAME: usize = 19;
/// `d_type` values.
pub const DT_REG: u8 = 8;
pub const DT_DIR: u8 = 4;

/// Record size for a name of `len` bytes: header, name, NUL, rounded up to 8.
pub const fn dirent_reclen(len: usize) -> usize {
    (D_NAME + len + 1).next_multiple_of(8)
}

/// Record for entry `index`. `name` has no NUL. `rec` is `dirent_reclen(name.len())` bytes.
/// Volumes assign no inode numbers, so the inode is `index + 1`. `d_off` is the
/// next index, which `getdents` passes back to continue.
pub fn write_dirent(rec: &mut [u8], index: u64, is_dir: bool, name: &[u8]) {
    debug_assert_eq!(rec.len(), dirent_reclen(name.len()));
    let len = rec.len() as u16;
    rec.fill(0);
    rec[D_INO..D_INO + 8].copy_from_slice(&(index + 1).to_ne_bytes());
    rec[D_OFF..D_OFF + 8].copy_from_slice(&(index + 1).to_ne_bytes());
    rec[D_RECLEN..D_RECLEN + 2].copy_from_slice(&len.to_ne_bytes());
    rec[D_TYPE] = if is_dir { DT_DIR } else { DT_REG };
    rec[D_NAME..D_NAME + name.len()].copy_from_slice(name);
}

/// One directory entry from the snapshot taken at open.
pub struct DirEntry {
    pub name: Box<[u8]>,
    pub is_dir: bool,
}

/// The first record is larger than the buffer (`EINVAL` for `getdents`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooSmall;

/// Pack `entries[first..]` into `buf`, whole records only. Returns the bytes
/// written, or 0 at the end. The slice is the open-time snapshot, so this
/// does not ask the filesystem.
pub fn pack_dirents(entries: &[DirEntry], first: u64, buf: &mut [u8]) -> Result<usize, BufferTooSmall> {
    let mut at = 0;
    let from = usize::try_from(first).unwrap_or(usize::MAX);
    for (index, e) in entries.iter().enumerate().skip(from) {
        let rl = dirent_reclen(e.name.len());
        if at + rl > buf.len() {
            return if at == 0 { Err(BufferTooSmall) } else { Ok(at) };
        }
        write_dirent(&mut buf[at..at + rl], index as u64, e.is_dir, &e.name);
        at += rl;
    }
    Ok(at)
}

/// `(d_reclen, d_off)` of the record at the start of `rec`.
pub fn read_dirent(rec: &[u8]) -> Option<(u16, u64)> {
    let rl = rec.get(D_RECLEN..D_RECLEN + 2)?;
    let off = rec.get(D_OFF..D_OFF + 8)?;
    Some((u16::from_ne_bytes(rl.try_into().ok()?), u64::from_ne_bytes(off.try_into().ok()?)))
}

/// Too many strings, or too many bytes, for the request (`E2BIG`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooBig;

/// NUL-separated strings for a `SpawnReq` argument or environment block.
/// At most `max_n` strings and `max_bytes` bytes. Returns the block and the count.
pub fn cstr_blob<'a>(
    items: impl Iterator<Item = &'a [u8]>,
    max_n: usize,
    max_bytes: usize,
) -> Result<(Vec<u8>, u32), TooBig> {
    let mut out = Vec::new();
    let mut n = 0u32;
    for s in items {
        out.extend_from_slice(s);
        out.push(0);
        n += 1;
        if n as usize > max_n || out.len() > max_bytes {
            return Err(TooBig);
        }
    }
    Ok((out, n))
}

/// Relative timeout for an absolute futex deadline. `None` if that deadline
/// has already passed. Zero would mean "no limit" to the kernel, so it is never returned.
pub fn futex_timeout(deadline_ns: u64, now_ns: u64) -> Option<u64> {
    match deadline_ns.checked_sub(now_ns) {
        None | Some(0) => None,
        Some(left) => Some(left),
    }
}

/// POSIX errno for each native status, in `Status::ALL` order. Same rows as
/// `azos_linux_abi::STATUS_ERRNO`. This crate cannot depend on that one; the host tests compare them.
#[rustfmt::skip]
pub const STATUS_ERRNO: [(azos_abi::error::Status, i32); azos_abi::error::Status::ALL.len()] = {
    use azos_abi::error::Status as N;
    const EPERM: i32 = 1; const ENOENT: i32 = 2; const ESRCH: i32 = 3; const EINTR: i32 = 4;
    const EIO: i32 = 5; const ENOEXEC: i32 = 8; const EBADF: i32 = 9; const ECHILD: i32 = 10;
    const EAGAIN: i32 = 11; const ENOMEM: i32 = 12; const EACCES: i32 = 13; const EFAULT: i32 = 14;
    const EBUSY: i32 = 16; const EEXIST: i32 = 17; const ENODEV: i32 = 19; const ENOTDIR: i32 = 20;
    const EISDIR: i32 = 21; const EINVAL: i32 = 22; const EMFILE: i32 = 24; const ENOSPC: i32 = 28;
    const EROFS: i32 = 30; const EPIPE: i32 = 32; const EDEADLK: i32 = 35; const ENAMETOOLONG: i32 = 36;
    const ENOSYS: i32 = 38; const ENOTEMPTY: i32 = 39; const ETIMEDOUT: i32 = 110; const EDQUOT: i32 = 122;
    const ECANCELED: i32 = 125;
    [
        (N::Refused, EPERM), (N::Invalid, EINVAL), (N::Fault, EFAULT), (N::Unsupported, ENOSYS),
        (N::NoMemory, ENOMEM), (N::Again, EAGAIN), (N::Busy, EBUSY), (N::Interrupted, EINTR),
        (N::TimedOut, ETIMEDOUT), (N::Canceled, ECANCELED), (N::Deadline, ETIMEDOUT), (N::Deadlock, EDEADLK),
        (N::Quota, EDQUOT), (N::AbiVersion, ENOEXEC), (N::BadHandle, EBADF), (N::CapKind, EBADF),
        (N::CapPerms, EACCES), (N::CapStale, EBADF), (N::Revoked, EBADF), (N::TableFull, EMFILE),
        (N::Denied, EACCES), (N::NotOwner, EPERM), (N::NotFound, ENOENT), (N::Exists, EEXIST),
        (N::NotDir, ENOTDIR), (N::IsDir, EISDIR), (N::NotEmpty, ENOTEMPTY), (N::NameTooLong, ENAMETOOLONG),
        (N::NoSpace, ENOSPC), (N::ReadOnly, EROFS), (N::Io, EIO), (N::NoDevice, ENODEV),
        (N::BrokenPipe, EPIPE), (N::Eof, EIO), (N::Purged, EIO), (N::NoTask, ESRCH),
        (N::NotChild, ECHILD), (N::PeerDied, EPIPE), (N::NoSenders, EPIPE), (N::Over, EIO),
        (N::MsgForm, EIO), (N::RtProxy, EIO), (N::Admission, EAGAIN), (N::Topology, EACCES),
        (N::Safety, EPERM), (N::Auth, EPERM), (N::Replay, EPERM), (N::Signature, EPERM),
        (N::Rollback, EPERM),
    ]
};

const _: () = {
    let all = azos_abi::error::Status::ALL;
    let mut i = 0;
    while i < all.len() {
        assert!(STATUS_ERRNO[i].0 as i64 == all[i] as i64, "STATUS_ERRNO is not in Status::ALL order");
        i += 1;
    }
};

/// Errno for a failing native word (`ret < 0`). An unknown status becomes `EIO`, not the raw number.
pub fn errno_of_native(ret: isize) -> i32 {
    match azos_abi::error::Status::from_syscall_ret(ret as i64) {
        Some(s) => STATUS_ERRNO[s.index()].1,
        None => 5,
    }
}

/// One step of `waitpid`, from a single domain-wait answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitStep {
    /// The child with this pid ended and is reaped.
    Reaped(u32),
    /// Still running, and `WNOHANG` is set. `waitpid` returns 0.
    NotYet,
    /// None ended yet: ask again.
    Again,
    /// No child, or the call failed. Native word for `errno_of`.
    Fail(isize),
}

/// Map a domain-wait word onto a `waitpid` step. `TimedOut` means the child is still running.
pub fn wait_step(word: isize, nohang: bool) -> WaitStep {
    const RUNNING: isize = azos_abi::error::Status::TimedOut.to_syscall_ret() as isize;
    match word {
        RUNNING if nohang => WaitStep::NotYet,
        RUNNING => WaitStep::Again,
        w if w < 0 => WaitStep::Fail(w),
        w => WaitStep::Reaped(w as u32),
    }
}

/// Native read word as a POSIX read: a byte count, 0 on a clean `Eof`, or the errno.
pub fn read_of_native(ret: isize) -> Result<usize, i32> {
    if ret >= 0 {
        return Ok(ret as usize);
    }
    if ret as i64 == azos_abi::error::Status::Eof.to_syscall_ret() {
        return Ok(0);
    }
    Err(errno_of_native(ret))
}
