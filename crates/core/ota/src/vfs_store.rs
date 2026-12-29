// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VFS paths, so the Domain delete gate, a read-only mount, and the root overlay still apply.
//! A write is durable only after `sync` on the caller's [`FileSystem`].

use azos_fs::vfs::{self, DirEnt, FileSystem, FsErr, ScratchFds};

use crate::update::{self, Apply, FileHandle, IoErr, Verified, NAME_BUF};

/// [`update::Store`] over the VFS. Writes are synced on `fs`.
pub struct VfsStore<'a> {
    fs: &'a dyn FileSystem,
    fds: ScratchFds,
    /// Descriptors opened for writing: their close is followed by a sync.
    writing: u32,
    slot_is_free: fn(u8) -> bool,
}

impl<'a> VfsStore<'a> {
    pub fn new(fs: &'a dyn FileSystem) -> Self {
        Self::for_stage(fs, |_| false)
    }

    /// One that stages: `slot_is_free` answers for the slot at that moment ([`update::Store::slot_is_free`]).
    pub fn for_stage(fs: &'a dyn FileSystem, slot_is_free: fn(u8) -> bool) -> Self {
        VfsStore { fs, fds: ScratchFds::new(), writing: 0, slot_is_free }
    }

    #[cfg(feature = "repair-target")]
    pub(crate) fn sync(&self) -> Result<(), IoErr> {
        self.fs.sync().map_err(|_| IoErr::Io)
    }

    fn missing(path: &[u8]) -> IoErr {
        if matches!(vfs::vfs_stat_beneath(vfs::ROOT_DIR, path), Err(FsErr::NotFound)) { IoErr::Missing } else { IoErr::Io }
    }
}

impl update::Store for VfsStore<'_> {
    /// Effect-gate `ota` row. A task with no row is not held.
    fn may_apply(&mut self, step: Apply, slot: u8) -> bool {
        use azos_common::envelope::{asked, Ask, OtaOp};
        let op = match step {
            Apply::Stage => OtaOp::Stage,
            Apply::Switch => OtaOp::Switch,
        };
        asked(Ask::Ota { op, slot })
    }

    fn floor_admits(&mut self, set: &Verified) -> bool {
        !crate::floor::refuses_update(&crate::floor::Update::system(set.fw_version, set.id))
    }

    fn slot_is_free(&mut self, slot: u8) -> bool {
        (self.slot_is_free)(slot)
    }

    fn open_read(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        let fd = vfs::vfs_open(&mut self.fds, path, vfs::O_RDONLY);
        if fd < 0 { Err(Self::missing(path)) } else { Ok(fd as FileHandle) }
    }

    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, IoErr> {
        let n = vfs::vfs_read(&mut self.fds, h as i32, buf.as_mut_ptr(), buf.len());
        if n < 0 { Err(IoErr::Io) } else { Ok(n as usize) }
    }

    fn open_write(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        let fd = vfs::vfs_open(&mut self.fds, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        if fd < 0 {
            return Err(IoErr::Io);
        }
        self.writing |= 1 << fd;
        Ok(fd as FileHandle)
    }

    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<(), IoErr> {
        let n = vfs::vfs_write(&mut self.fds, h as i32, data.as_ptr(), data.len());
        if n < 0 || n as usize != data.len() { Err(IoErr::Io) } else { Ok(()) }
    }

    fn close(&mut self, h: FileHandle) -> Result<(), IoErr> {
        let was_writing = self.writing & (1 << h) != 0;
        self.writing &= !(1 << h);
        let closed = vfs::vfs_close(&mut self.fds, h as i32);
        // Sync after close, so a write-back volume hits the medium before the record that depends on it.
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
            None => {
                // A volume that never had a set lacks the directory above it too.
                let above = path.iter().rposition(|&b| b == b'/').map_or(&path[..0], |end| &path[..end]);
                if vfs::vfs_stat(above).is_none() {
                    let _ = vfs::vfs_mkdir(above);
                }
                vfs::vfs_mkdir(path).map_err(|_| IoErr::Io)
            }
        }
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr> {
        let mut cookie = 0u64;
        let mut seen = 0usize;
        let mut ent = DirEnt::new();
        // The cookie belongs to the backend. Skip dot entries it may list.
        loop {
            match vfs::vfs_readdir(dir, cookie, &mut ent) {
                Ok(Some(next)) => cookie = next,
                Ok(None) => return Ok(None),
                Err(_) => return Err(IoErr::Io),
            }
            let n = ent.name();
            if n == b"." || n == b".." {
                continue;
            }
            if seen == index {
                let len = n.len().min(NAME_BUF);
                name[..len].copy_from_slice(&n[..len]);
                return Ok(Some(len));
            }
            seen += 1;
        }
    }
}

/// A signed set in a file.
pub struct Bundle {
    fds: ScratchFds,
    fd: i32,
    len: u64,
}

impl Bundle {
    #[must_use]
    pub fn open(path: &[u8]) -> Option<Bundle> {
        let mut fds = ScratchFds::new();
        let fd = vfs::vfs_open(&mut fds, path, vfs::O_RDONLY);
        if fd < 0 {
            return None;
        }
        let end = vfs::vfs_lseek(&mut fds, fd, 0, vfs::SEEK_END);
        Some(Bundle { fds, fd, len: u64::try_from(end).unwrap_or(0) })
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        vfs::vfs_close(&mut self.fds, self.fd);
    }
}

impl update::Source for Bundle {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, IoErr> {
        let at = i64::try_from(off).map_err(|_| IoErr::Io)?;
        if vfs::vfs_lseek(&mut self.fds, self.fd, at, vfs::SEEK_SET) != at {
            return Err(IoErr::Io);
        }
        let n = vfs::vfs_read(&mut self.fds, self.fd, buf.as_mut_ptr(), buf.len());
        usize::try_from(n).map_err(|_| IoErr::Io)
    }
}

/// Write `bytes` at byte `at` of the file `path`, and sync. What is before `at` is not rewritten: a backend that would
/// write the whole file back is refused. The `&str` is the step that failed.
pub fn write_file_at(fs: &dyn FileSystem, path: &[u8], at: usize, bytes: &[u8]) -> Result<(), &'static str> {
    if !fs.streaming() {
        return Err("write in place");
    }
    let mut fds = ScratchFds::new();
    let fd = vfs::vfs_open(&mut fds, path, vfs::O_WRONLY);
    if fd < 0 {
        return Err("open");
    }
    let at = at as i64;
    if vfs::vfs_lseek(&mut fds, fd, 0, vfs::SEEK_END) < at || vfs::vfs_lseek(&mut fds, fd, at, vfs::SEEK_SET) != at {
        vfs::vfs_close(&mut fds, fd);
        return Err("seek");
    }
    let written = vfs::vfs_write(&mut fds, fd, bytes.as_ptr(), bytes.len());
    let closed = vfs::vfs_close(&mut fds, fd);
    let synced = fs.sync().is_ok();
    crate::pure::ota_replace_verdict_pure(written as isize, bytes.len(), closed, synced)
}

/// Replace `path` and sync. The `&str` is the step that failed.
/// A proxy backend commits at close, and success is not proof the record parses.
pub fn replace_file(fs: &dyn FileSystem, path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    let mut fds = ScratchFds::new();
    let fd = vfs::vfs_open(&mut fds, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    if fd < 0 {
        return Err("open");
    }
    let written = vfs::vfs_write(&mut fds, fd, bytes.as_ptr(), bytes.len());
    let closed = vfs::vfs_close(&mut fds, fd);
    // Report a sync failure even if the new record is already readable.
    let synced = fs.sync().is_ok();
    crate::pure::ota_replace_verdict_pure(written as isize, bytes.len(), closed, synced)
}
