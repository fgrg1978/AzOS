// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Application packages require the native staging volume. Without it, the journal stays on the boot volume.
//! The kernel reads `SYS_A` and `SYS_B` from the boot volume in either case.
//! On the native volume, the journal append's `fsync` commits the staged package and its record together.
//! Another task's `fsync` returns `Busy` while the installer owns the open transaction.

use azos_idl::Cap;
use azos_common::envelope::OtaOp;
use azos_packages::update::{free_slot, Apply, FileHandle, IoErr, Source, Store, NAME_BUF};
use azos_packages::{PkgMem, Read, VolErr, Volume};

/// A path longer than this is not one the installer builds.
pub const PATH_MAX: usize = 64;

pub use azos_abi::fs::OpenFlags;

/// A whole-file write: made when missing, cut to zero.
const REWRITE: OpenFlags = OpenFlags::WRITE.union(OpenFlags::CREATE).union(OpenFlags::TRUNCATE);
/// An append: made when missing.
const APPEND: OpenFlags = OpenFlags::WRITE.union(OpenFlags::CREATE).union(OpenFlags::APPEND);

/// The installer library's staging directory (`azos_packages::service::STAGE_DIR`).
const LIBRARY_ROOT: &[u8] = b"/fat/PKG";
/// Where the native volume that holds the staged packages is mounted.
pub use azos_pkg::apply::STAGE_MOUNT;
/// The slot directories of a whole-system update, which stay on the boot volume.
const BOOT_SETS: [&[u8]; 2] = [b"/fat/PKG/SYS_A", b"/fat/PKG/SYS_B"];

/// The volume a path of the installer's is on: the program holds a directory of each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tree {
    /// The boot volume, the row's own directory.
    Boot,
    /// The package volume, mounted at [`STAGE_MOUNT`].
    Package,
}

/// The volume absolute `path` is on, and its name beneath that volume's directory, which `out` holds ended by the NUL the
/// kernel scans for (`.` for the directory itself): how many bytes, the NUL among them. `own` is the boot volume's mount.
/// `None` for a path on neither volume, or a name too long.
pub fn locate(own: &[u8], path: &[u8], out: &mut [u8; PATH_MAX]) -> Option<(Tree, usize)> {
    let (tree, mount) = [(Tree::Boot, own), (Tree::Package, STAGE_MOUNT)].into_iter().find(|(_, mount)| under(path, mount))?;
    let rest = &path[mount.len()..];
    let name = &rest[rest.iter().take_while(|&&b| b == b'/').count()..];
    let name = if name.is_empty() { &b"."[..] } else { name };
    if name.len() >= PATH_MAX {
        return None;
    }
    out[..name.len()].copy_from_slice(name);
    out[name.len()] = 0;
    Some((tree, name.len() + 1))
}

/// The file system type of an azvol volume (`azos_abi::syscall_nr::STATFS_BYTES`).
const FS_AZVOL: u32 = 4;

/// The package volume's directory among those the row grants, each with the type of the file system it is on: the one
/// that is on an azvol volume. `None` when none is, or when two are and nothing says which.
pub fn package_dir<D>(granted: impl IntoIterator<Item = (D, u32)>) -> Option<D> {
    let mut on = granted.into_iter().filter(|(_, fs)| *fs == FS_AZVOL);
    let (dir, _) = on.next()?;
    on.next().is_none().then_some(dir)
}

/// What `unlink` came to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unlinked {
    Done,
    /// There was no such file.
    Missing,
    Failed,
}

const _: fn(azos_abi::cap::HandleWord) -> FileHandle = |word| word;

/// Paths are absolute bytes with no NUL. A handle is the whole capability word.
pub trait Files {
    fn open(&mut self, path: &[u8], flags: OpenFlags) -> Option<FileHandle>;
    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, ()>;
    /// Bytes written (a short write is the caller's to repeat).
    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<usize, ()>;
    /// Make the writes of the volume durable (`fsync`).
    fn sync(&mut self, h: FileHandle) -> Result<(), ()>;
    fn close(&mut self, h: FileHandle) -> Result<(), ()>;
    fn unlink(&mut self, path: &[u8]) -> Unlinked;
    /// Is there a file or directory at `path`?
    /// `Err` when the volume does not say.
    fn exists(&mut self, path: &[u8]) -> Result<bool, ()>;
    fn mkdir(&mut self, path: &[u8]) -> bool;
    /// Entry `index`: name and length, `None` past the last. FAT32 lists `.` and `..` first; [`Paths`] skips them.
    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, ()>;
}

/// Memory, OTA and clock calls beside the files.
pub trait Platform {
    type Memory: AsMut<[u8]>;
    fn memory(&mut self, bytes: usize) -> Option<Self::Memory>;
    type Bundle: Source;
    fn read_package(&mut self, cap: Cap<PkgMem>, len: usize, buf: &mut [u8]) -> Result<usize, VolErr>;
    fn open_bundle(&mut self, cap: Cap<PkgMem>, len: usize) -> Result<Self::Bundle, VolErr>;
    fn boot_slots(&mut self) -> Option<(u8, u8, Option<u8>)>;
    fn now_ns(&mut self) -> u64;
    fn wall_secs(&mut self) -> u32;
}

/// Library paths mapped onto the volume, plus the [`Store`] reader.
#[derive(Clone)]
pub struct Paths<F> {
    files: F,
    /// The staging volume is mounted: the library's paths are mapped to it.
    volume: bool,
}

/// `path` under `root`: equal, or `root` and a `/`.
fn under(path: &[u8], root: &[u8]) -> bool {
    path.starts_with(root) && (path.len() == root.len() || path[root.len()] == b'/')
}

impl<F: Files> Paths<F> {
    /// Detect [`STAGE_MOUNT`] to select the path mapping.
    pub fn new(mut files: F) -> Self {
        // Without an answer it is not in use: `dir_exists` then refuses every install.
        let volume = files.exists(STAGE_MOUNT) == Ok(true);
        Paths { files, volume }
    }

    /// Is the staging volume in use?
    pub fn on_volume(&self) -> bool {
        self.volume
    }

    /// Return the stored path, borrowing `out` for remapped paths. `None` if the result exceeds [`PATH_MAX`].
    fn route<'a>(&self, path: &'a [u8], out: &'a mut [u8; PATH_MAX]) -> Option<&'a [u8]> {
        if self.volume && under(path, LIBRARY_ROOT) && !BOOT_SETS.iter().any(|s| under(path, s)) {
            let rest = &path[LIBRARY_ROOT.len()..];
            let n = STAGE_MOUNT.len() + rest.len();
            if n > PATH_MAX {
                return None;
            }
            out[..STAGE_MOUNT.len()].copy_from_slice(STAGE_MOUNT);
            out[STAGE_MOUNT.len()..n].copy_from_slice(rest);
            return Some(&out[..n]);
        }
        if path.len() > PATH_MAX {
            return None;
        }
        Some(path)
    }

    fn open(&mut self, path: &[u8], flags: OpenFlags) -> Result<FileHandle, VolErr> {
        let mut buf = [0u8; PATH_MAX];
        let p = self.route(path, &mut buf).ok_or(VolErr::Io)?;
        match self.files.open(p, flags) {
            // **Canary** `pkg-handle-narrow-canary`: the handle is cut to 32 bits.
            Some(h) if cfg!(feature = "pkg-handle-narrow-canary") => Ok(h as u32 as FileHandle),
            Some(h) => Ok(h),
            None if self.files.exists(p) == Ok(false) => Err(VolErr::Missing),
            None => Err(VolErr::Io),
        }
    }

    fn write_all(&mut self, h: FileHandle, data: &[u8]) -> Result<(), VolErr> {
        let mut at = 0;
        while at < data.len() {
            match self.files.write(h, &data[at..]) {
                Ok(n) if n > 0 => at += n,
                _ => return Err(VolErr::Io),
            }
        }
        Ok(())
    }

    /// Fill `buf` from handle `h`; `more` says the file goes on past it.
    fn read_up_to(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<Read, VolErr> {
        let mut n = 0;
        while n < buf.len() {
            match self.files.read(h, &mut buf[n..]) {
                Err(()) => return Err(VolErr::Io),
                Ok(0) => return Ok(Read { n, more: false }),
                Ok(r) => n += r,
            }
        }
        // The buffer is full: is there a byte after it?
        let mut probe = [0u8; 1];
        match self.files.read(h, &mut probe) {
            Err(()) => Err(VolErr::Io),
            Ok(0) => Ok(Read { n, more: false }),
            Ok(_) => Ok(Read { n, more: true }),
        }
    }

    /// Create or replace `path` with `data`. On the native volume this joins the open transaction.
    pub fn write_file(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr> {
        let h = self.open(path, REWRITE).map_err(|_| VolErr::Io)?;
        let r = self.write_all(h, data);
        let c = self.files.close(h);
        r.and(c.map_err(|()| VolErr::Io))
    }

    /// Append `data` and sync the file. On the native volume this commits the installer's transaction.
    pub fn append(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr> {
        let h = self.open(path, APPEND).map_err(|_| VolErr::Io)?;
        let r = self.write_all(h, data).and_then(|()| self.files.sync(h).map_err(|()| VolErr::Io));
        let c = self.files.close(h);
        r.and(c.map_err(|()| VolErr::Io))
    }

    pub fn read_file(&mut self, path: &[u8], buf: &mut [u8]) -> Result<Read, VolErr> {
        let h = self.open(path, OpenFlags::READ)?;
        let r = self.read_up_to(h, buf);
        let _ = self.files.close(h);
        r
    }

    pub fn dir_exists(&mut self, dir: &[u8]) -> bool {
        // The kernel applies only from the native volume, so this must not look staged.
        if !self.volume && dir == LIBRARY_ROOT {
            return false;
        }
        let mut buf = [0u8; PATH_MAX];
        match self.route(dir, &mut buf) {
            Some(p) => self.files.exists(p) == Ok(true),
            None => false,
        }
    }
}

impl<F: Files + Clone> Store for Paths<F> {
    fn open_read(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        self.open(path, OpenFlags::READ).map_err(|e| if e == VolErr::Missing { IoErr::Missing } else { IoErr::Io })
    }

    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, IoErr> {
        self.files.read(h, buf).map_err(|()| IoErr::Io)
    }

    fn open_write(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        self.open(path, REWRITE).map_err(|_| IoErr::Io)
    }

    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<(), IoErr> {
        self.write_all(h, data).map_err(|_| IoErr::Io)
    }

    fn close(&mut self, h: FileHandle) -> Result<(), IoErr> {
        self.files.close(h).map_err(|()| IoErr::Io)
    }

    fn remove(&mut self, path: &[u8]) -> Result<(), IoErr> {
        let mut buf = [0u8; PATH_MAX];
        let p = self.route(path, &mut buf).ok_or(IoErr::Io)?;
        match self.files.unlink(p) {
            Unlinked::Done => Ok(()),
            Unlinked::Missing => Err(IoErr::Missing),
            Unlinked::Failed => Err(IoErr::Io),
        }
    }

    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), IoErr> {
        let mut buf = [0u8; PATH_MAX];
        let p = self.route(path, &mut buf).ok_or(IoErr::Io)?;
        if self.files.exists(p) == Ok(true) || self.files.mkdir(p) { Ok(()) } else { Err(IoErr::Io) }
    }

    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr> {
        let mut buf = [0u8; PATH_MAX];
        let p = self.route(dir, &mut buf).ok_or(IoErr::Io)?;
        // Skip `.` and `..` or `clear_dir` unlinks the directory itself.
        let mut real = 0;
        for listed in 0.. {
            let Some(len) = self.files.entry(p, listed, name).map_err(|()| IoErr::Io)? else { break };
            if matches!(&name[..len], b"." | b"..") {
                continue;
            }
            if real == index {
                return Ok(Some(len));
            }
            real += 1;
        }
        Ok(None)
    }
}

/// The installer's volume: [`Paths`] and the platform.
pub struct Stage<F, P> {
    pub paths: Paths<F>,
    pub plat: P,
    /// Badge of the call being served, or 0 when the call carried none.
    pub caller: u64,
}

/// Allowed only when the caller's `ota` ceiling holds the step, not pkgd's own.
impl<F: Files + Clone, P: Platform> Store for Stage<F, P> {
    fn may_apply(&mut self, step: Apply, _slot: u8) -> bool {
        let op = match step {
            Apply::Stage => OtaOp::Stage,
            Apply::Switch => OtaOp::Switch,
        };
        cfg!(feature = "pkg-stage-gate-canary") || op.held_by_badge(self.caller)
    }
    fn slot_is_free(&mut self, slot: u8) -> bool {
        self.plat.boot_slots().is_some_and(|(active, _, running)| free_slot(active, running) == Ok(slot))
    }
    fn open_read(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        self.paths.open_read(path)
    }
    fn read(&mut self, h: FileHandle, buf: &mut [u8]) -> Result<usize, IoErr> {
        Store::read(&mut self.paths, h, buf)
    }
    fn open_write(&mut self, path: &[u8]) -> Result<FileHandle, IoErr> {
        self.paths.open_write(path)
    }
    fn write(&mut self, h: FileHandle, data: &[u8]) -> Result<(), IoErr> {
        Store::write(&mut self.paths, h, data)
    }
    fn close(&mut self, h: FileHandle) -> Result<(), IoErr> {
        Store::close(&mut self.paths, h)
    }
    fn remove(&mut self, path: &[u8]) -> Result<(), IoErr> {
        self.paths.remove(path)
    }
    fn ensure_dir(&mut self, path: &[u8]) -> Result<(), IoErr> {
        self.paths.ensure_dir(path)
    }
    fn entry(&mut self, dir: &[u8], index: usize, name: &mut [u8; NAME_BUF]) -> Result<Option<usize>, IoErr> {
        self.paths.entry(dir, index, name)
    }
}

impl<F: Files + Clone, P: Platform> Volume for Stage<F, P> {
    type Memory = P::Memory;
    type Bundle = P::Bundle;
    type Reader = Paths<F>;

    fn memory(&mut self, bytes: usize) -> Option<P::Memory> {
        self.plat.memory(bytes)
    }

    fn reader(&mut self) -> Paths<F> {
        self.paths.clone()
    }

    fn read_file(&mut self, path: &[u8], buf: &mut [u8]) -> Result<Read, VolErr> {
        self.paths.read_file(path, buf)
    }

    fn read_package(&mut self, cap: Cap<PkgMem>, len: usize, buf: &mut [u8]) -> Result<usize, VolErr> {
        self.plat.read_package(cap, len, buf)
    }

    fn open_bundle(&mut self, cap: Cap<PkgMem>, len: usize) -> Result<P::Bundle, VolErr> {
        self.plat.open_bundle(cap, len)
    }

    fn boot_slots(&mut self) -> Option<(u8, u8, Option<u8>)> {
        self.plat.boot_slots()
    }

    fn write_file(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr> {
        self.paths.write_file(path, data)
    }

    fn append(&mut self, path: &[u8], data: &[u8]) -> Result<(), VolErr> {
        self.paths.append(path, data)
    }

    fn dir_exists(&mut self, dir: &[u8]) -> bool {
        self.paths.dir_exists(dir)
    }

    fn now_ns(&mut self) -> u64 {
        self.plat.now_ns()
    }

    fn wall_secs(&mut self) -> u32 {
        self.plat.wall_secs()
    }
}
