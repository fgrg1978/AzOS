// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Handle-as-integer calls for the POSIX layers (relibc, lxrt), written on libsys's typed API. Native programs use `azos_libsys::fs`; `tools/lint/native_lx_free_lint.py` keeps this crate out of their dependencies.
#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]
#![forbid(unsafe_code)]

use azos_libsys::pipe::{self, PipeEnd};
use azos_libsys::{call_error, fs, invoke, invoke_abi, targets, Cap, CapRef, Stat, Status};

/// The word of a typed pipe answer, as the handle calls below answer.
fn pipe_word<T>(r: Result<T, call_error::IoError>, ok: impl FnOnce(T) -> isize) -> isize {
    r.map_or_else(|e| -(e.code() as isize), ok)
}

/// This task's root directory ([`fs::root`]) and the name of the absolute, NUL-terminated `path` beneath it (`.` for `/` itself).
/// The kernel takes no absolute path. This resolves nothing either, so a `..` that would climb above the root is still the kernel's to refuse. `NotFound` when the row grants no root.
pub fn beneath_root(path: &[u8]) -> Result<(azos_abi::cap::HandleWord, &[u8]), Status> {
    fs::beneath_root(path).map(|(d, name)| (d.raw(), name)).map_err(errno_of_fs)
}

/// For the Linux runtime: read through a `Cap<File>` at the place its programs share. Needs `READ`. At most [`azos_libsys::IO_MAX_BYTES`]. A pipe end's word ([`PipeEnd::to_word`]) is read through the pipe, waiting for a byte, with no clamp.
pub fn file_read_typed(cap: azos_abi::cap::HandleWord, buf: &mut [u8]) -> isize {
    if let Some(end) = PipeEnd::from_word(cap) {
        return pipe_word(pipe::read(end, buf), |n| n as isize);
    }
    invoke(cap, invoke_abi::NODE_READ, [buf.as_mut_ptr() as u64, buf.len() as u64, azos_abi::fs::FILE_CURSOR, 0]).0
}

/// For the Linux runtime: write through a `Cap<File>` at the place its programs share. Needs `WRITE`. Refused with `Contained` while degraded mode is armed. At most [`azos_libsys::IO_MAX_BYTES`]. A pipe end's word is written through the pipe, waiting for room.
pub fn file_write_typed(cap: azos_abi::cap::HandleWord, buf: &[u8]) -> isize {
    if let Some(end) = PipeEnd::from_word(cap) {
        return pipe_word(pipe::write(end, buf), |n| n as isize);
    }
    invoke(cap, invoke_abi::NODE_WRITE, [buf.as_ptr() as u64, buf.len() as u64, azos_abi::fs::FILE_CURSOR, 0]).0
}

/// Close a handle, or give up the pipe end a word names. 0, or the negative status.
pub fn close_typed(cap: azos_abi::cap::HandleWord) -> isize {
    match PipeEnd::from_word(cap) {
        Some(end) => pipe_word(pipe::close(end), |()| 0),
        None => call_error::word_of(azos_libsys::caps::close(cap)),
    }
}

/// The roles of a startup block as this layer keeps them: a region that is a pipe becomes the word of the end the role is, and one that is not empties the role.
pub fn adopt_startup(roles: &mut [azos_abi::ushell::RoleEntry]) {
    use azos_abi::{cap::{ty, CapHandle}, ushell::RoleEntry};
    for r in roles.iter_mut() {
        let Some(role) = r.role() else { continue };
        if CapHandle::from_wire(r.handle).is_some_and(|h| h.kind() == ty::SHM.raw()) {
            match pipe::adopt_role(r.handle as azos_abi::cap::HandleWord, role) {
                Some(end) => r.handle = end.to_word() as u64,
                None => *r = RoleEntry::default(),
            }
        }
    }
}

/// Read from byte `at` of a `Cap<File>`.
pub fn file_read_at(cap: azos_abi::cap::HandleWord, at: u64, buf: &mut [u8]) -> isize {
    invoke(cap, invoke_abi::NODE_READ, [buf.as_mut_ptr() as u64, buf.len() as u64, azos_abi::fs::Place::At(at).word(), 0]).0
}

/// Write at byte `at` of a `Cap<File>`.
pub fn file_write_at(cap: azos_abi::cap::HandleWord, at: u64, buf: &[u8]) -> isize {
    invoke(cap, invoke_abi::NODE_WRITE, [buf.as_ptr() as u64, buf.len() as u64, azos_abi::fs::Place::At(at).word(), 0]).0
}

fn errno_of_fs(e: call_error::FsError) -> Status {
    errno_of(-(e.code() as isize))
}

/// The [`Status`] a negative answer names. `Io` for a code the ABI does not define: the filesystem failed in a way it did not say.
fn errno_of(rc: isize) -> Status {
    Status::from_syscall_ret(rc as i64).unwrap_or(Status::Io)
}

/// `dir` as the directory a typed call takes: a word with the file type tag, borrowed (it is not closed here). Any other word is `CapKind`, the kernel's answer, without the call.
fn dir_of(dir: azos_abi::cap::HandleWord) -> Result<CapRef<'static, targets::Dir>, Status> {
    Cap::<targets::Dir>::from_raw(dir).map(Cap::leak).ok_or(Status::CapKind)
}

pub fn stat_at(dir: azos_abi::cap::HandleWord, name: &[u8]) -> Result<Stat, Status> {
    fs::stat_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

pub fn mkdir_at(dir: azos_abi::cap::HandleWord, name: &[u8]) -> Result<(), Status> {
    fs::mkdir_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

pub fn unlink_at(dir: azos_abi::cap::HandleWord, name: &[u8]) -> Result<(), Status> {
    fs::unlink_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

pub fn rmdir_at(dir: azos_abi::cap::HandleWord, name: &[u8]) -> Result<(), Status> {
    fs::rmdir_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

pub fn rename_at(dir: azos_abi::cap::HandleWord, from: &[u8], to: &[u8]) -> Result<(), Status> {
    fs::rename_at(dir_of(dir)?, from, to).map_err(errno_of_fs)
}

pub fn truncate_at(dir: azos_abi::cap::HandleWord, name: &[u8], len: u64) -> Result<(), Status> {
    fs::truncate_at(dir_of(dir)?, name, len).map_err(errno_of_fs)
}

/// For the Linux runtime: move the place its programs share in a `Cap<File>` (`NODE_SEEK`, any permission). The new offset, or a negative errno.
pub fn file_seek_typed(cap: azos_abi::cap::HandleWord, offset: i64, whence: u64) -> isize {
    invoke(cap, invoke_abi::NODE_SEEK, [offset as u64, whence, 0, 0]).0
}


pub fn statfs_at(dir: azos_abi::cap::HandleWord, name: &[u8], out: &mut [u8]) -> Result<(), Status> {
    fs::statfs_at(dir_of(dir)?, name, out).map_err(errno_of_fs)
}
