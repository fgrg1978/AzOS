// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whole small files of the boot volume's root, read past any overlay.

use crate::pure::{read_whole, FileRead};

/// Read `path` (root-relative) into `out`.
pub(crate) fn read_root_file(path: &[u8], out: &mut [u8]) -> FileRead {
    use azos_fs::{fat32_close, fat32_mount_volume, fat32_open, fat32_read, open_flags, FsError};
    let Ok(vol) = fat32_mount_volume() else { return FileRead::Unreadable };
    let file = match fat32_open(vol, path, open_flags::READ) {
        Ok(f) => f,
        Err(FsError::NotFound) => return FileRead::Absent,
        Err(_) => return FileRead::Unreadable,
    };
    let read = read_whole(out, |b| fat32_read(file, b));
    let _ = fat32_close(file);
    read
}
