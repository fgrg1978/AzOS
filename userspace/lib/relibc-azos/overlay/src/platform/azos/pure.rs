// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The parts of the platform layer that are arithmetic on bytes: path
//! normalisation, the wait status of an exit code, `dirent` records, the string
//! blobs and the lend roles of a spawn request, the futex timeout and the errno
//! of a native status. No relibc type and no call, so the host tests
//! (tests/host/relibc-azos-tests) include this file as it is.

use alloc::{boxed::Box, vec::Vec};
use azos_abi::ushell::Role;

// ── a child's descriptors ────────────────────────────────────────────────────

/// What a child's descriptor `fd` becomes in a spawn's lend list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildFd {
    /// A handle on it is lent as this role (`Role::from_linux_fd`).
    Role(Role),
    /// The console on 0: console input lent (`SPAWN_F_CONSOLE_IN`).
    ConsoleIn,
    /// The console on 1 or 2, or beyond: the console lent (`Role::Console`),
    /// once however many descriptors it is on.
    Console,
}

/// The lend entry the child's descriptor `fd` asks for, `console` saying
/// whether it is the console; `None` past the descriptors a spawn can hand
/// over (a `Grant` for every one above 2).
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

// ── paths ────────────────────────────────────────────────────────────────────

/// Why a path could not be made absolute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// The empty path names nothing (`ENOENT`).
    Empty,
    /// The result, with its NUL, does not fit `max` bytes (`ENAMETOOLONG`).
    TooLong,
}

/// `path` made absolute against `base` (an absolute path without NUL) and
/// lexically normal: no `.` or doubled `/`, and `..` removes a component and
/// stops at the root. NUL-terminated, at most `max` bytes with the NUL.
///
/// `..` is resolved lexically because the volumes have no symbolic links; it
/// can never climb above `/`, so a path cannot name something outside the
/// root it was given.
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

// ── wait ─────────────────────────────────────────────────────────────────────

/// The POSIX wait status of a child that ended with the native exit note
/// `code` (`azos_abi::exit_note`): `WIFEXITED` with the exit code's low 8 bits,
/// or `WIFSIGNALED` with the signal a POSIX parent is told. The signals are the
/// ones the Linux personality reads a note as (`azos_linux_abi::exit_status`),
/// which this layer does not link: a stop is `SIGKILL` forced and `SIGTERM`
/// asked unless its tag names another, and each kind of end has its signal.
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
        // A note this layer does not name reads as an exit, as before it had one.
        _ => return (code & 0xff) << 8,
    };
    sig & 0x7f
}

// ── directory records ────────────────────────────────────────────────────────

/// The `dirent` records `getdents` returns are Linux's `linux_dirent64`: this is
/// where each field sits (the platform module asserts it against relibc's `dirent`).
pub const D_INO: usize = 0;
pub const D_OFF: usize = 8;
pub const D_RECLEN: usize = 16;
pub const D_TYPE: usize = 18;
pub const D_NAME: usize = 19;
/// `d_type` values.
pub const DT_REG: u8 = 8;
pub const DT_DIR: u8 = 4;

/// Bytes of a record for a name of `len` bytes: the header, the name and its
/// NUL, rounded up to 8.
pub const fn dirent_reclen(len: usize) -> usize {
    (D_NAME + len + 1).next_multiple_of(8)
}

/// Write the record for entry `index` (`name` without NUL) into `rec`, which is
/// exactly `dirent_reclen(name.len())` bytes. The inode is made from the index
/// (the volumes number nothing), and `d_off` is the index of the next entry,
/// which is what `getdents` is handed to continue from.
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

/// One entry of a directory as `opendir` found it.
pub struct DirEntry {
    pub name: Box<[u8]>,
    pub is_dir: bool,
}

/// The first record is larger than the buffer (`EINVAL` for `getdents`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooSmall;

/// Records of `entries[first..]` into `buf`, as many whole ones as fit; the bytes
/// written, 0 at the end. The directory is the snapshot taken when it was opened,
/// so reading it later asks the filesystem nothing and cannot land in another
/// directory.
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

// ── spawn request strings ────────────────────────────────────────────────────

/// Too many strings, or too many bytes, for the request (`E2BIG`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooBig;

/// NUL-separated strings of `items` (each ends with a NUL), at most `max_n` of
/// them and `max_bytes` bytes: the form of the argument and environment blocks of
/// `SpawnReq`. Returns the block and how many strings it holds.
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

// ── futex ────────────────────────────────────────────────────────────────────

/// The relative timeout the kernel's futex wait takes, for an absolute deadline
/// `deadline_ns` on the clock read as `now_ns`: `None` when the deadline has
/// passed (the wait must report a timeout, because a timeout of 0 means "no
/// limit" to the kernel), `Some(0)` is never returned.
pub fn futex_timeout(deadline_ns: u64, now_ns: u64) -> Option<u64> {
    match deadline_ns.checked_sub(now_ns) {
        None | Some(0) => None,
        Some(left) => Some(left),
    }
}

// ── result codes ─────────────────────────────────────────────────────────────

/// The POSIX errno of every native status, in `Status::ALL` order. The same
/// rows as the Linux personality's `azos_linux_abi::STATUS_ERRNO`
/// (relibc-azos-tests holds the two equal); relibc cannot depend on that crate.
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

/// The POSIX errno of a failing native word (`ret < 0`). A word that names no
/// native status is `EIO`, never passed through.
pub fn errno_of_native(ret: isize) -> i32 {
    match azos_abi::error::Status::from_syscall_ret(ret as i64) {
        Some(s) => STATUS_ERRNO[s.index()].1,
        None => 5,
    }
}

/// What `waitpid` does with one answer of the domain's wait op.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitStep {
    /// The child with this pid ended and is reaped.
    Reaped(u32),
    /// None ended yet, and `WNOHANG` says not to wait: `waitpid` answers 0.
    NotYet,
    /// None ended yet: ask again.
    Again,
    /// No child can answer (or the call failed): the native word, which
    /// `errno_of` translates.
    Fail(isize),
}

/// The domain wait's `word` (the child's id, `TimedOut` while it runs, else
/// a status) as a step of `waitpid`, with `WNOHANG` or not.
pub fn wait_step(word: isize, nohang: bool) -> WaitStep {
    const RUNNING: isize = azos_abi::error::Status::TimedOut.to_syscall_ret() as isize;
    match word {
        RUNNING if nohang => WaitStep::NotYet,
        RUNNING => WaitStep::Again,
        w if w < 0 => WaitStep::Fail(w),
        w => WaitStep::Reaped(w as u32),
    }
}

/// A native read's answer as a POSIX read's: the bytes read, 0 at the end of
/// a stream (`Eof` is a clean end), or the errno of the failure.
pub fn read_of_native(ret: isize) -> Result<usize, i32> {
    if ret >= 0 {
        return Ok(ret as usize);
    }
    if ret as i64 == azos_abi::error::Status::Eof.to_syscall_ret() {
        return Ok(0);
    }
    Err(errno_of_native(ret))
}
