// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rotation for `/fat/CRASH.LOG`, capped at [`CRASH_LOG_CAP`].
//! Past the cap the contents move to `/fat/CRASH.OLD` (best-effort) and the new entry replaces the log, even if that copy fails.

use crate::vfs::{
    self, FdTableN, O_APPEND, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY,
};

pub const CRASH_LOG_PATH: &[u8] = b"/fat/CRASH.LOG";
/// Previous contents of [`CRASH_LOG_PATH`], copied here on rotation.
pub const CRASH_LOG_OLD_PATH: &[u8] = b"/fat/CRASH.OLD";

/// 128 entries of `CRASH_ENTRY_MAX` (512 B). Every `O_APPEND` open here stays at or under this, under `vfs::MAX_FAT32_PROXY_BYTES`.
pub const CRASH_LOG_CAP: usize = 64 * 1024;

/// Copy chunk. Matches `CRASH_ENTRY_MAX` so the panic path adds no second buffer.
const COPY_CHUNK: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationPlan {
    /// `current_size + entry_len` fits in `cap`: append in place.
    Append,
    /// It does not: copy to `CRASH_LOG_OLD_PATH` (best-effort), then replace `CRASH_LOG_PATH` with the new entry.
    Rotate,
}

/// `current_size + entry_len > cap` rotates. Landing on the cap appends. The sum saturates, so a size near `u32::MAX` still rotates.
pub fn plan_rotation(current_size: usize, entry_len: usize, cap: usize) -> RotationPlan {
    if current_size.saturating_add(entry_len) > cap {
        RotationPlan::Rotate
    } else {
        RotationPlan::Append
    }
}

/// Whether the new entry landed in `CRASH_LOG_PATH`, apart from rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteResult {
    /// Opened, written, and closed (flushed) without error.
    Written,
    FlushFailed,
    /// The open failed. Nothing was written.
    NotWritten,
}

/// Write outcome of the entry, whether rotation ran, and whether the `CRASH.OLD` copy succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordOutcome {
    pub write: WriteResult,
    pub rotated: bool,
    /// Meaningful when `rotated` is true. `true` when `rotated` is false.
    pub old_copy_ok: bool,
}

/// Record one entry under `cap`, rotating if it would not fit. A failed copy to `CRASH.OLD` still writes the new entry.
pub fn record_entry_with_cap<const N: usize>(
    table: &mut FdTableN<N>,
    entry: &[u8],
    cap: usize,
) -> RecordOutcome {
    let current_size = vfs::vfs_file_size(CRASH_LOG_PATH).unwrap_or(0) as usize;

    match plan_rotation(current_size, entry.len(), cap) {
        RotationPlan::Append => {
            let write = write_whole(table, CRASH_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, entry);
            RecordOutcome { write, rotated: false, old_copy_ok: true }
        }
        RotationPlan::Rotate => {
            let old_copy_ok = copy_log_to_old(table);
            let write = replace_log(table, entry);
            RecordOutcome { write, rotated: true, old_copy_ok }
        }
    }
}

pub fn record_entry<const N: usize>(table: &mut FdTableN<N>, entry: &[u8]) -> RecordOutcome {
    record_entry_with_cap(table, entry, CRASH_LOG_CAP)
}

fn write_whole<const N: usize>(
    table: &mut FdTableN<N>,
    path: &[u8],
    flags: u32,
    entry: &[u8],
) -> WriteResult {
    let fd = vfs::vfs_open(table, path, flags);
    write_open(table, fd, entry)
}

fn write_open<const N: usize>(table: &mut FdTableN<N>, fd: i32, entry: &[u8]) -> WriteResult {
    if fd < 0 {
        return WriteResult::NotWritten;
    }
    let wrote = vfs::vfs_write(table, fd, entry.as_ptr(), entry.len());
    // Durable before return. Under FAT32 write-back a close is not durable. An fsync is.
    let synced = vfs::vfs_fsync(table, fd).is_ok();
    if vfs::vfs_close(table, fd) == 0 && synced && wrote == entry.len() as i32 {
        WriteResult::Written
    } else {
        WriteResult::FlushFailed
    }
}

/// Write `bytes` as the whole of `rel` beneath `root` (a `Cap<Dir>` tree path). `vfs::join_beneath` refuses a name that climbs out.
/// Truncating, not replacing. A cut leaves a file whose CRC fails, which the reader reports as torn.
pub fn write_beneath<const N: usize>(
    table: &mut FdTableN<N>,
    root: &[u8],
    rel: &[u8],
    bytes: &[u8],
) -> WriteResult {
    let fd = vfs::vfs_open_at(table, root, rel, O_WRONLY | O_CREAT | O_TRUNC);
    write_open(table, fd, bytes)
}

pub fn read_head_beneath<const N: usize>(
    table: &mut FdTableN<N>,
    root: &[u8],
    rel: &[u8],
    buf: &mut [u8],
) -> Option<usize> {
    let fd = vfs::vfs_open_at(table, root, rel, O_RDONLY);
    if fd < 0 {
        return None;
    }
    let n = vfs::vfs_read(table, fd, buf.as_mut_ptr(), buf.len());
    vfs::vfs_close(table, fd);
    (n >= 0).then_some(n as usize)
}

/// `entry` becomes the whole of `CRASH_LOG_PATH` via [`vfs::vfs_replace_file`], so a cut leaves the old log or the new one.
/// If that fails, truncate and write in place, so the new entry is still recorded.
fn replace_log<const N: usize>(table: &mut FdTableN<N>, entry: &[u8]) -> WriteResult {
    if vfs::vfs_replace_file(CRASH_LOG_PATH, entry).is_ok() {
        return WriteResult::Written;
    }
    write_whole(table, CRASH_LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC, entry)
}

/// Copy `CRASH_LOG_PATH` to `CRASH_LOG_OLD_PATH` in `COPY_CHUNK` pieces. `false` on any failure. Does not modify `CRASH_LOG_PATH`.
fn copy_log_to_old<const N: usize>(table: &mut FdTableN<N>) -> bool {
    let src = vfs::vfs_open(table, CRASH_LOG_PATH, O_RDONLY);
    if src < 0 {
        return false;
    }
    let dst = vfs::vfs_open(table, CRASH_LOG_OLD_PATH, O_WRONLY | O_CREAT | O_TRUNC);
    if dst < 0 {
        vfs::vfs_close(table, src);
        return false;
    }

    static mut COPY_BUF: [u8; COPY_CHUNK] = [0u8; COPY_CHUNK];
    // Safety: the panic handler is single-threaded per hart and this function has no re-entrant caller.
    // Other harts are halted before any panic-path write. Host tests serialise with `serial()`.
    let buf = unsafe { &mut *(&raw mut COPY_BUF) };
    let mut ok = true;
    loop {
        let n = vfs::vfs_read(table, src, buf.as_mut_ptr(), buf.len());
        if n < 0 {
            ok = false;
            break;
        }
        if n == 0 {
            break;
        }
        let w = vfs::vfs_write(table, dst, buf.as_ptr(), n as usize);
        if w != n {
            ok = false;
            break;
        }
    }

    let src_closed = vfs::vfs_close(table, src) == 0;
    let dst_closed = vfs::vfs_close(table, dst) == 0;
    ok && src_closed && dst_closed
}
