// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_coreutils::host::Host` on libsys: files beneath the directory the spawner placed this
//! task in (`fs::here`),
//! and standard input and output through the roles the shell lent it (`In`, `Out`, `Log`).

use azos_abi::syscall_nr::STATFS_BYTES;
use azos_coreutils::host::{Entry, Error, FsInfo, FsKind, Host, Kind, Open, Stat, NAME_MAX};
use azos_coreutils::path::PATH_MAX;
use azos_libsys as sys;
use sys::call_error::{FsError, IoError};
use sys::fs::{DirItem, DirItems, DirRead};
use sys::targets::{Dir, File};
use azos_abi::cap::CapError;
use sys::roles::Role;
use sys::{Cap, CapRef};

// The tools' name buffer holds any name the kernel lists.
const _: () = assert!(NAME_MAX == sys::READDIR_NAME_BYTES);


/// `STATFS` filesystem types (`azos_abi::syscall_nr::STATFS_BYTES`).
const FS_FAT32: u32 = 1;
const FS_TMPFS: u32 = 2;
const FS_AZVOL: u32 = 4;

pub struct Native {
    here: Option<sys::fs::Here>,
    out: [u8; 512],
    n: usize,
    batch: Batch,
}

/// The records read last, so a walk that goes on where it was reads nothing.
struct Batch {
    dir: [u8; PATH_MAX + 2],
    dir_len: usize,
    /// The cookie of the record at `at`.
    cookie: u64,
    at: usize,
    got: DirRead,
    recs: [u8; 1024],
}

impl Batch {
    const EMPTY: Batch = Batch {
        dir: [0; PATH_MAX + 2], dir_len: 0, cookie: 0, at: 0, got: DirRead { used: 0, end: false }, recs: [0; 1024],
    };

    fn entry(&mut self, root: CapRef<'_, Dir>, dir: &[u8], cookie: u64) -> Result<Option<DirItem<'_>>, FsError> {
        let here = self.dir[..self.dir_len] == *dir && self.cookie == cookie;
        if !here || (self.at == self.got.used && !self.got.end) {
            self.dir_len = 0;
            self.got = sys::fs::read_dir(root, dir, cookie, &mut self.recs)?;
            self.dir[..dir.len()].copy_from_slice(dir);
            (self.dir_len, self.cookie, self.at) = (dir.len(), cookie, 0);
        }
        let Some(e) = DirItems::new(&self.recs[self.at..self.got.used]).next() else { return Ok(None) };
        self.at += e.record_len();
        self.cookie = e.next;
        Ok(Some(e))
    }
}

fn fs_err(e: FsError) -> Error {
    match e {
        FsError::NotFound => Error::NotFound,
        FsError::CrossDevice => Error::OtherVolume,
        FsError::Exists => Error::Exists,
        FsError::NotDir => Error::NotDir,
        FsError::IsDir => Error::IsDir,
        FsError::NotEmpty => Error::NotEmpty,
        FsError::Denied | FsError::Refused | FsError::Cap(CapError::MissingPerms) | FsError::ReadOnly => Error::Denied,
        FsError::NameTooLong => Error::TooLong,
        FsError::NoSpace => Error::NoSpace,
        FsError::Unsupported => Error::Unsupported,
        _ if e.code() == sys::Status::Quota as u16 => Error::NoSpace,
        _ if e.code() == sys::Status::Interrupted as u16 => Error::Interrupted,
        _ if e.code() == sys::Status::BrokenPipe as u16 => Error::Closed,
        _ => Error::Io,
    }
}

fn file_err(e: IoError) -> Error {
    match e {
        IoError::Interrupted => Error::Interrupted,
        IoError::BrokenPipe => Error::Closed,
        _ => Error::Io,
    }
}

/// `path` (absolute, no NUL) as the NUL-terminated name beneath the root.
fn below<'a>(path: &[u8], buf: &'a mut [u8; PATH_MAX + 2]) -> &'a [u8] {
    let rel = sys::below_root(path);
    if rel.is_empty() {
        buf[..2].copy_from_slice(b".\0");
        return &buf[..2];
    }
    buf[..rel.len()].copy_from_slice(rel);
    buf[rel.len()] = 0;
    &buf[..rel.len() + 1]
}

impl Native {
    pub fn new() -> Native {
        Native { here: sys::fs::here().ok(), out: [0; 512], n: 0, batch: Batch::EMPTY }
    }

    fn root(&self) -> Result<CapRef<'static, Dir>, Error> {
        self.here.map(|h| h.dir).ok_or(Error::NotFound)
    }

    /// Write out what standard output holds.
    pub fn flush(&mut self) -> Result<(), Error> {
        let n = core::mem::take(&mut self.n);
        sys::roles::write_all(Role::Out, &self.out[..n]).map_err(file_err)
    }
}

/// An open file and the place the next call on it takes.
pub struct Opened {
    file: Cap<File>,
    at: core::cell::Cell<u64>,
    adds: bool,
}

impl Host for Native {
    type File = Opened;

    fn cwd(&self) -> &[u8] {
        self.here.map_or(b"/", |h| h.at)
    }

    fn wall_ns(&self) -> Option<u64> {
        // The wall clock is the monotonic one plus the offset and rate a time
        // source published; unset until one has.
        let o = sys::vdso_clock_offsets();
        if o.real == 0 {
            return None;
        }
        let now = sys::vdso_now_ns().max(o.mono_base);
        Some(now.saturating_add(o.real_offset(now)))
    }

    fn stdin(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        match sys::roles::read(Role::In, buf) {
            // The console has no read: a tool started on it sees an empty input.
            Err(IoError::BadHandle) => Ok(0),
            r => r.map_err(file_err),
        }
    }

    fn out(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.n + bytes.len() > self.out.len() {
            self.flush()?;
        }
        if bytes.len() > self.out.len() {
            return sys::roles::write_all(Role::Out, bytes).map_err(file_err);
        }
        self.out[self.n..self.n + bytes.len()].copy_from_slice(bytes);
        self.n += bytes.len();
        Ok(())
    }

    fn err(&mut self, bytes: &[u8]) {
        // What was printed before the message comes before it.
        let _ = self.flush();
        let _ = sys::roles::write_all(Role::Log, bytes);
    }

    fn stat(&mut self, path: &[u8]) -> Result<Stat, Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        let st = sys::fs::stat_at(self.root()?, below(path, &mut nb)).map_err(fs_err)?;
        Ok(Stat {
            kind: if st.is_dir() { Kind::Dir } else { Kind::File },
            size: st.size,
            mtime: st.mtime,
            writable: st.writable(),
        })
    }

    fn readdir(&mut self, path: &[u8], cookie: u64, name: &mut [u8; NAME_MAX]) -> Result<Option<Entry>, Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        let dir = below(path, &mut nb);
        let root = self.root()?;
        let Some(e) = self.batch.entry(root, dir, cookie).map_err(fs_err)? else { return Ok(None) };
        name.fill(0);
        name[..e.name.len()].copy_from_slice(e.name);
        Ok(Some(Entry { kind: if e.kind == sys::NodeKind::Dir { Kind::Dir } else { Kind::File }, next: e.next }))
    }

    fn open(&mut self, path: &[u8], mode: Open) -> Result<Opened, Error> {
        let flags = match mode {
            Open::Read => sys::OpenFlags::READ,
            Open::Truncate => sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | sys::OpenFlags::TRUNCATE,
            Open::Append => sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | sys::OpenFlags::APPEND,
            Open::Create => sys::OpenFlags::WRITE | sys::OpenFlags::CREATE,
        };
        let mut nb = [0u8; PATH_MAX + 2];
        match sys::fs::open_at(self.root()?, below(path, &mut nb), flags) {
            Ok(file) => Ok(Opened { file, at: core::cell::Cell::new(0), adds: matches!(mode, Open::Append) }),
            // The kernel's plain "the open failed".
            Err(FsError::Refused) => Err(Error::NotFound),
            Err(e) => Err(fs_err(e)),
        }
    }

    fn read(&mut self, open: &Opened, buf: &mut [u8]) -> Result<usize, Error> {
        let n = sys::fs::read_at(open.file.as_ref(), open.at.get(), buf).map_err(file_err)?;
        open.at.set(open.at.get() + n as u64);
        Ok(n)
    }

    fn write(&mut self, open: &Opened, buf: &[u8]) -> Result<usize, Error> {
        if open.adds {
            return sys::fs::append(open.file.as_ref(), buf).map_err(file_err);
        }
        let n = sys::fs::write_at(open.file.as_ref(), open.at.get(), buf).map_err(file_err)?;
        open.at.set(open.at.get() + n as u64);
        Ok(n)
    }

    fn close(&mut self, open: Opened) {
        drop(open);
    }

    fn mkdir(&mut self, path: &[u8]) -> Result<(), Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        sys::fs::mkdir_at(self.root()?, below(path, &mut nb)).map_err(fs_err)
    }

    fn unlink(&mut self, path: &[u8]) -> Result<(), Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        sys::fs::unlink_at(self.root()?, below(path, &mut nb)).map_err(fs_err)
    }

    fn rmdir(&mut self, path: &[u8]) -> Result<(), Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        sys::fs::rmdir_at(self.root()?, below(path, &mut nb)).map_err(fs_err)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error> {
        let (mut a, mut b) = ([0u8; PATH_MAX + 2], [0u8; PATH_MAX + 2]);
        let (fa, fb) = (below(from, &mut a), below(to, &mut b));
        sys::fs::rename_at(self.root()?, fa, fb).map_err(fs_err)
    }

    fn set_mtime(&mut self, path: &[u8], ns: u64) -> Result<(), Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        sys::fs::set_times_at(self.root()?, below(path, &mut nb), None, Some(ns)).map_err(fs_err)
    }

    fn fs_info(&mut self, path: &[u8]) -> Result<FsInfo, Error> {
        let (mut nb, mut st) = ([0u8; PATH_MAX + 2], [0u8; STATFS_BYTES]);
        sys::fs::statfs_at(self.root()?, below(path, &mut nb), &mut st).map_err(fs_err)?;
        let u32_at = |o: usize| u32::from_le_bytes(st[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(st[o..o + 8].try_into().unwrap());
        Ok(FsInfo {
            kind: match u32_at(0) {
                FS_FAT32 => FsKind::Fat32,
                FS_TMPFS => FsKind::Tmpfs,
                FS_AZVOL => FsKind::Volume,
                _ => FsKind::Other,
            },
            block: u32_at(4),
            blocks: u64_at(8),
            free: u64_at(16),
        })
    }
}
