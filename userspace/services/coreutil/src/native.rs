// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_coreutils::host::Host` on libsys: files and directories beneath the
//! directory the spawner placed this task in (`fs::here`: a path is made
//! absolute against the place by the tool, then named below the directory
//! here), standard input and
//! output through the roles the shell lent this task (`In`, `Out`, `Log`).

use azos_abi::syscall_nr::STATFS_BYTES;
use azos_coreutils::host::{Entry, Error, FsInfo, FsKind, Host, Kind, Open, Stat, NAME_MAX};
use azos_coreutils::path::PATH_MAX;
use azos_libsys as sys;
use sys::call_error::{FsError, IoError};
use sys::targets::{Dir, File};
use azos_abi::cap::CapError;
use sys::roles::Role;
use sys::{Cap, CapRef};

// The tools' name buffer is the record the kernel writes.
const _: () = assert!(NAME_MAX == sys::READDIR_NAME_BYTES);


/// `STATFS` filesystem types (`azos_abi::syscall_nr::STATFS_BYTES`).
const FS_FAT32: u32 = 1;
const FS_TMPFS: u32 = 2;
const FS_AZVOL: u32 = 4;

pub struct Native {
    here: Option<sys::fs::Here>,
    out: [u8; 512],
    n: usize,
}

fn fs_err(e: FsError) -> Error {
    match e {
        FsError::NotFound => Error::NotFound,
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
        Native { here: sys::fs::here().ok(), out: [0; 512], n: 0 }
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

impl Host for Native {
    type File = Cap<File>;

    fn cwd(&self) -> &[u8] {
        self.here.map_or(b"/", |h| h.at)
    }

    fn env(&self, i: usize) -> Option<&[u8]> {
        sys::env_at(i)
    }

    fn wall_ns(&self) -> Option<u64> {
        // The wall clock is the monotonic one plus the offset a time source
        // published; zero until one has.
        let real = sys::vdso_clock_offsets().real;
        if real == 0 {
            return None;
        }
        Some(sys::vdso_now_ns().saturating_add(real))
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

    fn readdir(&mut self, path: &[u8], index: u32, name: &mut [u8; NAME_MAX]) -> Result<Option<Entry>, Error> {
        let mut nb = [0u8; PATH_MAX + 2];
        match sys::fs::readdir_at(self.root()?, below(path, &mut nb), index, name).map_err(fs_err)? {
            None => Ok(None),
            Some(e) if e.cut => Err(Error::TooLong),
            Some(e) => Ok(Some(Entry { kind: if e.is_dir { Kind::Dir } else { Kind::File }, size: e.size })),
        }
    }

    fn open(&mut self, path: &[u8], mode: Open) -> Result<Cap<File>, Error> {
        let flags = match mode {
            Open::Read => sys::OpenFlags::READ,
            Open::Truncate => sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | sys::OpenFlags::TRUNCATE,
            Open::Append => sys::OpenFlags::WRITE | sys::OpenFlags::CREATE | sys::OpenFlags::APPEND,
            Open::Create => sys::OpenFlags::WRITE | sys::OpenFlags::CREATE,
        };
        let mut nb = [0u8; PATH_MAX + 2];
        match sys::fs::open_at(self.root()?, below(path, &mut nb), flags) {
            Ok(f) => Ok(f),
            // The kernel's plain "the open failed".
            Err(FsError::Refused) => Err(Error::NotFound),
            Err(e) => Err(fs_err(e)),
        }
    }

    fn read(&mut self, file: &Cap<File>, buf: &mut [u8]) -> Result<usize, Error> {
        sys::fs::read(file.as_ref(), buf).map_err(file_err)
    }

    fn write(&mut self, file: &Cap<File>, buf: &[u8]) -> Result<usize, Error> {
        sys::fs::write(file.as_ref(), buf).map_err(file_err)
    }

    fn close(&mut self, file: Cap<File>) {
        drop(file);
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
        // Across two volumes the kernel answers `Invalid`.
        sys::fs::rename_at(self.root()?, fa, fb).map_err(|e| if e == FsError::Invalid { Error::OtherVolume } else { fs_err(e) })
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
