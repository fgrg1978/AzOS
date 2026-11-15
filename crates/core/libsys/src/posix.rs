// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Handle-as-integer calls for the POSIX layers (relibc, lxrt); native
//! programs use `crate::fs` and `native_not_unix` rejects their import.

use crate::{call_error, fs, invoke, invoke_abi, pipe, pipe_word, targets, Cap, CapRef, Stat, Status, READDIR_NAME_BYTES};

pub use fs::DirEntry;

/// This task's root directory ([`fs::root`]) and the name of the absolute,
/// NUL-terminated `path` beneath it (`.` for `/` itself): what a program given
/// an absolute path passes to the `*at` ops. The kernel takes no absolute
/// path; this resolves nothing either, so a `..` that would climb above the
/// root is still the kernel's to refuse. The refusal of the root's lookup
/// when there is none (`NotFound`: the task's row grants no root).
pub fn beneath_root(path: &[u8]) -> Result<(u32, &[u8]), Status> {
    fs::beneath_root(path).map(|(d, name)| (d.raw(), name)).map_err(errno_of_fs)
}

/// Read through a `Cap<File>`. Needs `READ`. At most [`crate::IO_MAX_BYTES`]. A
/// pipe token ([`pipe::is_token`]) is read through the pipe, waiting for a
/// byte, with no clamp.
pub fn file_read_typed(cap: u32, buf: &mut [u8]) -> isize {
    if pipe::is_token(cap) {
        return pipe_word(pipe::read(cap, buf), |n| n as isize);
    }
    invoke(cap, invoke_abi::NODE_READ, [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0]).0
}

/// Write through a `Cap<File>`. Needs `WRITE`; refused with `Again` while
/// degraded mode is armed. At most [`crate::IO_MAX_BYTES`]. A pipe token is
/// written through the pipe, waiting for room.
pub fn file_write_typed(cap: u32, buf: &[u8]) -> isize {
    if pipe::is_token(cap) {
        return pipe_word(pipe::write(cap, buf), |n| n as isize);
    }
    invoke(cap, invoke_abi::NODE_WRITE, [buf.as_ptr() as u64, buf.len() as u64, 0, 0]).0
}

/// The [`Status`] of a typed refusal, for the POSIX layers that answer one.
fn errno_of_fs(e: call_error::FsError) -> Status {
    errno_of(-(e.code() as isize))
}

/// The [`Status`] a negative answer names (`Io` for a code the ABI does not
/// define: the filesystem failed in a way it did not say).
fn errno_of(rc: isize) -> Status {
    Status::from_syscall_ret(rc as i64).unwrap_or(Status::Io)
}

/// `dir` as the directory a typed call takes: a word with the file type tag,
/// borrowed (it is not closed here). Any other word is `CapKind`, the
/// kernel's answer, without the call.
fn dir_of(dir: u32) -> Result<CapRef<'static, targets::Dir>, Status> {
    Cap::<targets::Dir>::from_raw(dir).map(Cap::leak).ok_or(Status::CapKind)
}

/// [`fs::stat_at`] for a directory word: the record of `name` beneath `dir`.
pub fn stat_at(dir: u32, name: &[u8]) -> Result<Stat, Status> {
    fs::stat_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

/// [`fs::readdir_at`] for a directory word.
pub fn readdir_at(
    dir: u32,
    name: &[u8],
    index: u32,
    name_out: &mut [u8; READDIR_NAME_BYTES],
) -> Result<Option<DirEntry>, Status> {
    fs::readdir_at(dir_of(dir)?, name, index, name_out).map_err(errno_of_fs)
}

/// [`fs::mkdir_at`] for a directory word.
pub fn mkdir_at(dir: u32, name: &[u8]) -> Result<(), Status> {
    fs::mkdir_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

/// [`fs::unlink_at`] for a directory word.
pub fn unlink_at(dir: u32, name: &[u8]) -> Result<(), Status> {
    fs::unlink_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

/// [`fs::rmdir_at`] for a directory word.
pub fn rmdir_at(dir: u32, name: &[u8]) -> Result<(), Status> {
    fs::rmdir_at(dir_of(dir)?, name).map_err(errno_of_fs)
}

/// [`fs::rename_at`] for a directory word.
pub fn rename_at(dir: u32, from: &[u8], to: &[u8]) -> Result<(), Status> {
    fs::rename_at(dir_of(dir)?, from, to).map_err(errno_of_fs)
}

/// [`fs::truncate_at`] for a directory word.
pub fn truncate_at(dir: u32, name: &[u8], len: u64) -> Result<(), Status> {
    fs::truncate_at(dir_of(dir)?, name, len).map_err(errno_of_fs)
}

/// Make the writes through a `Cap<File>` durable (any permission).
/// `CapStale`/`CapKind` for a bad handle.
pub fn fsync_typed(cap: u32) -> isize {
    invoke(cap, invoke_abi::NODE_FSYNC, [0; 4]).0
}

/// Reposition a `Cap<File>` (`NODE_SEEK`, any permission): the new offset, or
/// a negative errno.
pub fn file_seek_typed(cap: u32, offset: i64, whence: u64) -> isize {
    invoke(cap, invoke_abi::NODE_SEEK, [offset as u64, whence, 0, 0]).0
}


/// [`fs::statfs_at`] for a directory word.
pub fn statfs_at(dir: u32, name: &[u8], out: &mut [u8]) -> Result<(), Status> {
    fs::statfs_at(dir_of(dir)?, name, out).map_err(errno_of_fs)
}
