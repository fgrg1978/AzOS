// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Byte arithmetic for this layer: paths, wait status, `dirent` records, spawn
//! blobs, futex timeouts, errno. No relibc type and no call, so
//! tests/host/relibc-azos-tests compiles this file on the host.

use alloc::{boxed::Box, vec::Vec};
use azos_abi::{cap::CapPerms, error::Status, ushell::Role};

/// How a child fd shows up in a spawn lend list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildFd {
    /// Lent as this role (`azos_linux_abi::startup::role_of`).
    Role(Role),
    /// Console on fd 0: input, via `SPAWN_F_CONSOLE_IN`.
    ConsoleIn,
    /// Console on fd 1, 2, or above. Lent once as `Role::Console`.
    Console,
}

/// Lend entry for child fd `fd`. `console` marks the console.
/// `None` once a spawn can no longer hand the fd over.
pub fn child_fd(fd: usize, console: bool) -> Option<ChildFd> {
    let role = azos_linux_abi::startup::role_of(fd)?;
    Some(match (console, role) {
        (false, r) => ChildFd::Role(r),
        (true, Role::In) => ChildFd::ConsoleIn,
        (true, _) => ChildFd::Console,
    })
}

/// How many descriptors a spawn can hand a child: 0..=2 and the grants.
pub const CHILD_FDS: usize = azos_linux_abi::startup::STARTUP_FDS;

pub type ChildMoves = azos_linux_abi::startup::MoveList<{ azos_limits::SPAWN_MOVES_MAX }>;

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

/// POSIX wait status for native exit note `code`. `Exited` is `WIFEXITED`
/// with the low 8 bits, and everything else `WIFSIGNALED`, a note with no
/// name here too. The numbers match `azos_linux_abi::exit_status`, which this
/// crate does not link: a forced stop is `SIGKILL`, a request is `SIGTERM`
/// unless the tag names another signal, and each fault kind has its own.
pub fn wait_status(code: i32) -> i32 {
    use azos_abi::exit_note::{fault_class, ExitNote, FaultClass, FaultKind};
    let unnamed_fault = |detail: u8| if fault_class(detail) == FaultClass::Hardware { 7 } else { 11 };
    let sig = match ExitNote::from_code(code) {
        ExitNote::Exited(c) => return ((c & 0xff) as i32) << 8,
        ExitNote::Stopped { forced, reason } => match reason.tag() {
            0 if forced => 9,
            0 => 15,
            t => t as i32,
        },
        ExitNote::Faulted(FaultKind::Access | FaultKind::TagCheck | FaultKind::ShadowStack) => 11,
        // As in Linux, the ISA's own signal.
        ExitNote::Faulted(FaultKind::LandingPad) => if cfg!(target_arch = "aarch64") { 4 } else { 11 },
        ExitNote::Faulted(FaultKind::Arithmetic) => 8,
        ExitNote::Faulted(FaultKind::Instruction | FaultKind::PointerAuth) => 4,
        ExitNote::Faulted(FaultKind::Debug) => 5,
        ExitNote::Faulted(FaultKind::Alignment | FaultKind::HardwareError) => 7,
        ExitNote::Faulted(FaultKind::Kernel) => 6,
        ExitNote::Breach { .. } => 31,
        ExitNote::Limit(_) => 9,
        ExitNote::Faulted(k) => unnamed_fault(k as u8),
        ExitNote::Other(w) if w >> 28 == 2 => unnamed_fault((w >> 16) as u8),
        _ => 9,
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
        n = n.checked_add(1).ok_or(TooBig)?;
        let len = out.len().checked_add(s.len()).and_then(|n| n.checked_add(1)).ok_or(TooBig)?;
        if n as usize > max_n || len > max_bytes || s.contains(&0) {
            return Err(TooBig);
        }
        out.try_reserve(s.len() + 1).map_err(|_| TooBig)?;
        out.extend_from_slice(s);
        out.push(0);
    }
    Ok((out, n))
}

/// Relative timeout for an absolute futex deadline. `None` if that deadline
/// has already passed.
pub fn futex_timeout(deadline_ns: u64, now_ns: u64) -> Option<u64> {
    match deadline_ns.checked_sub(now_ns) {
        None | Some(0) => None,
        Some(left) => Some(left),
    }
}

/// The errno of a native status, from the personality's table.
pub fn errno_of(s: Status) -> i32 {
    azos_linux_abi::errno_of_status(s) as i32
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
    /// No child, or the call failed.
    Fail(Status),
}

/// Map a domain wait's answer, the task it reaped, onto a `waitpid` step. `TimedOut` means the child is still running.
pub fn wait_step(reaped: Result<u32, Status>, nohang: bool) -> WaitStep {
    match reaped {
        Ok(task) => WaitStep::Reaped(task),
        Err(Status::TimedOut) if nohang => WaitStep::NotYet,
        Err(Status::TimedOut) => WaitStep::Again,
        Err(s) => WaitStep::Fail(s),
    }
}

/// Rights a node must report for `access` mode `mode`: `R_OK` 4, `W_OK` 2, `X_OK` 1, none for `F_OK`. `EINVAL` for any other bit.
///
/// `X_OK` asks for `READ`: a directory that can be read can be searched, and a file has no right of its own that says
/// "program". Who may launch one is a `Cap<Launch>`, asked at the spawn.
pub fn access_rights(mode: i32) -> Result<CapPerms, i32> {
    if mode & !7 != 0 {
        return Err(azos_linux_abi::errno::EINVAL as i32);
    }
    let read = if mode & (4 | 1) != 0 { CapPerms::READ } else { CapPerms::NONE };
    let write = if mode & 2 != 0 { CapPerms::WRITE } else { CapPerms::NONE };
    Ok(read.union(write))
}

/// `EACCES` when `rights` lacks part of `need`. The native record does not tell a read-only volume from a missing right, so there is no `EROFS`.
pub fn access_granted(need: CapPerms, rights: CapPerms) -> Result<(), i32> {
    if rights.contains(need) { Ok(()) } else { Err(azos_linux_abi::errno::EACCES as i32) }
}

/// The pid of the process whose Domain has `label`: what it calls itself and what its parent calls it. Positive, and two live
/// processes differ (by their slot).
pub const fn pid_of(label: u64) -> i32 {
    match label as i32 & i32::MAX {
        0 => i32::MAX,
        pid => pid,
    }
}

/// An unreaped child: the pid C code knows it by, the task id the kernel's any-child wait answers, and the handle to its Domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    pub pid: i32,
    pub task: u32,
    pub handle: azos_abi::cap::HandleWord,
}

/// The pid of the child whose task the kernel says it reaped. A child this process did not spawn keeps the task id.
pub fn reaped_pid(kids: &[Child], task: u32) -> i32 {
    kids.iter().find(|c| c.task == task).map_or(task as i32, |c| c.pid)
}

/// A native read as a POSIX one: a byte count, 0 on a clean `Eof`, or the errno.
pub fn read_count(r: Result<usize, Status>) -> Result<usize, i32> {
    match r {
        Err(Status::Eof) => Ok(0),
        r => r.map_err(errno_of),
    }
}
