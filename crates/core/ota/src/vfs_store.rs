// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The update's files on a mounted volume: the stager's and the switch's
//! [`Store`], and the BOOTMETA writer. The files go through the VFS, which
//! keeps its checks on every name (the Domain's delete gate, a read-only
//! mount, the root overlay); a written file is made durable by the sync of
//! the volume that holds it, the [`FileSystem`] the caller hands in (the
//! durability table's `SlotSwitch` row is that sync's).
//!
//! Names only `azos_fs::vfs` and this crate's `update` and `pure`, so the host
//! suite runs it over a tmpfs mount.

use azos_fs::vfs::{self, DirEnt, FileSystem, FsErr, ScratchFds};

use crate::update::{self, Apply, IoErr, NAME_BUF};

/// The update's [`update::Store`] over the VFS, its writes synced on `fs`.
pub struct VfsStore<'a> {
    fs: &'a dyn FileSystem,
    fds: ScratchFds,
    /// Descriptors opened for writing: their close is followed by a sync.
    writing: u32,
}

impl<'a> VfsStore<'a> {
    pub fn new(fs: &'a dyn FileSystem) -> Self {
        VfsStore { fs, fds: ScratchFds::new(), writing: 0 }
    }

    fn missing(path: &[u8]) -> IoErr {
        if vfs::vfs_stat(path).is_none() { IoErr::Missing } else { IoErr::Io }
    }
}

impl update::Store for VfsStore<'_> {
    /// The effect gate's `ota` row for the calling Domain (a kernel task with
    /// no row, like the recovery console's, is not held).
    fn may_apply(&mut self, step: Apply, slot: u8) -> bool {
        use azos_common::envelope::{asked, Ask, OtaOp};
        let op = match step {
            Apply::Stage => OtaOp::Stage,
            Apply::Switch => OtaOp::Switch,
        };
        asked(Ask::Ota { op, slot })
    }

    fn open_read(&mut self, path: &[u8]) -> Result<u32, IoErr> {
        let fd = vfs::vfs_open(&mut self.fds, path, vfs::O_RDONLY);
        if fd < 0 { Err(Self::missing(path)) } else { Ok(fd as u32) }
    }

    fn read(&mut self, h: u32, buf: &mut [u8]) -> Result<usize, IoErr> {
        let n = vfs::vfs_read(&mut self.fds, h as i32, buf.as_mut_ptr(), buf.len());
        if n < 0 { Err(IoErr::Io) } else { Ok(n as usize) }
    }

    fn open_write(&mut self, path: &[u8]) -> Result<u32, IoErr> {
        let fd = vfs::vfs_open(&mut self.fds, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        if fd < 0 {
            return Err(IoErr::Io);
        }
        self.writing |= 1 << fd;
        Ok(fd as u32)
    }

    fn write(&mut self, h: u32, data: &[u8]) -> Result<(), IoErr> {
        let n = vfs::vfs_write(&mut self.fds, h as i32, data.as_ptr(), data.len());
        if n < 0 || n as usize != data.len() { Err(IoErr::Io) } else { Ok(()) }
    }

    fn close(&mut self, h: u32) -> Result<(), IoErr> {
        let was_writing = self.writing & (1 << h) != 0;
        self.writing &= !(1 << h);
        let closed = vfs::vfs_close(&mut self.fds, h as i32);
        // A write-back volume holds the file at the close: the sync puts it on
        // the medium before the record that depends on it.
        let synced = !was_writing || self.fs.sync().is_ok();
        if closed == 0 && synced { Ok(()) } else { Err(IoErr::Io) }
    }

    fn remove(&mut self, path: &[u8]) -> Result<(), IoErr> {
        vfs::vfs_unlink(path).map_err(|e| match e {
            FsErr::NotFound => IoErr::Missing,
            _ => IoErr::Io,
        })
    }

    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), IoErr> {
        match vfs::vfs_stat(path) {
            Some(st) if st.is_dir => Ok(()),
            Some(_) => Err(IoErr::Io),
            None => vfs::vfs_mkdir(path).map_err(|_| IoErr::Io),
        }
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Option<usize> {
        let mut cookie = 0u64;
        let mut seen = 0usize;
        let mut ent = DirEnt::new();
        // The cookie is the backend's; walk it, skipping the dot entries a
        // backend may list, until the `index`-th real one.
        loop {
            cookie = vfs::vfs_readdir(dir, cookie, &mut ent).ok()??;
            let n = ent.name();
            if n == b"." || n == b".." {
                continue;
            }
            if seen == index {
                let len = n.len().min(NAME_BUF);
                name[..len].copy_from_slice(&n[..len]);
                return Some(len);
            }
            seen += 1;
        }
    }
}

/// Replace the file at `path` with `bytes` (open with `O_CREAT|O_TRUNC`,
/// write, close) and sync `fs`, the volume that holds it.
///
/// Returns the step that failed, for the console. For a proxy backend the
/// directory entry and the data are written by the CLOSE, so that is the step
/// a refused create reports. The result is diagnostic only: every caller's
/// decision rests on reading the record back, because a successful close is
/// not proof that the record parses.
pub fn replace_file(fs: &dyn FileSystem, path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    let mut fds = ScratchFds::new();
    let fd = vfs::vfs_open(&mut fds, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    if fd < 0 {
        return Err("open");
    }
    let written = vfs::vfs_write(&mut fds, fd, bytes.as_ptr(), bytes.len());
    let closed = vfs::vfs_close(&mut fds, fd);
    // A torn write here is what the dual BOOTMETA records survive, but each
    // record is made as durable as the volume can, and one the volume did
    // not sync is reported like one it did not take.
    let synced = fs.sync().is_ok();
    crate::pure::ota_replace_verdict_pure(written as isize, bytes.len(), closed, synced)
}
