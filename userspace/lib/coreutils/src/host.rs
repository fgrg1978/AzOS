// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a tool asks of the system. `COREUTIL.ELF` uses libsys under its root directory capability.
//! Callers supply absolute, normalised paths without NUL bytes. Host tests use an in-memory tree.

/// Why an operation did not happen. Named variants are failures a tool can explain; anything else is `Io`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    /// The row holds no write tree covering the path, or the tree is read-only.
    Denied,
    TooLong,
    /// A rename between two mounted volumes.
    OtherVolume,
    Unsupported,
    NoSpace,
    /// A stop request ended the wait.
    Interrupted,
    /// The reader of the output went away.
    Closed,
    Io,
}

impl Error {
    pub fn text(self) -> &'static [u8] {
        match self {
            Error::NotFound => b"no such file or directory",
            Error::Exists => b"already exists",
            Error::NotDir => b"not a directory",
            Error::IsDir => b"is a directory",
            Error::NotEmpty => b"directory not empty",
            Error::Denied => b"denied: no write tree of this row covers it",
            Error::TooLong => b"path or name too long",
            Error::OtherVolume => b"on another volume",
            Error::Unsupported => b"not supported by this filesystem",
            Error::NoSpace => b"no space left",
            Error::Interrupted => b"interrupted",
            Error::Closed => b"output closed",
            Error::Io => b"input/output error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
}

#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub kind: Kind,
    pub size: u64,
    /// Seconds since the epoch, 0 when the filesystem keeps none.
    pub mtime: u64,
    /// The caller's trees let it write the name.
    pub writable: bool,
}

/// A buffer for any entry's name and a NUL.
pub const NAME_MAX: usize = 256;

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub kind: Kind,
    /// The cookie of the entry after this one. It stays good when this one is removed.
    pub next: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    Fat32,
    Tmpfs,
    Volume,
    Other,
}

impl FsKind {
    pub fn name(self) -> &'static [u8] {
        match self {
            FsKind::Fat32 => b"fat32",
            FsKind::Tmpfs => b"tmpfs",
            FsKind::Volume => b"azvol",
            FsKind::Other => b"other",
        }
    }

    /// Names are stored upper-cased and looked up without case.
    pub fn folds_case(self) -> bool {
        self == FsKind::Fat32
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FsInfo {
    pub kind: FsKind,
    pub block: u32,
    pub blocks: u64,
    pub free: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    Read,
    /// Create, or empty an existing file.
    Truncate,
    /// Create, or write after the existing bytes.
    Append,
    /// Create, keeping an existing file's bytes.
    Create,
}

pub trait Host {
    /// An open file: owned, given back through `close`.
    type File;

    /// The working directory the spawner gave, absolute.
    fn cwd(&self) -> &[u8];
    /// Nanoseconds since the epoch, or `None` until a time source has set the clock.
    fn wall_ns(&self) -> Option<u64>;

    /// Standard input: bytes read, 0 at the end.
    fn stdin(&mut self, buf: &mut [u8]) -> Result<usize, Error>;
    /// Standard output (buffered by the implementation until `flush`).
    fn out(&mut self, bytes: &[u8]) -> Result<(), Error>;
    /// Standard error, written whole.
    fn err(&mut self, bytes: &[u8]);

    fn stat(&mut self, path: &[u8]) -> Result<Stat, Error>;
    /// The entry of the directory at `cookie` (0: the first), its name NUL-padded into `name`, or `None` past the last.
    fn readdir(&mut self, path: &[u8], cookie: u64, name: &mut [u8; NAME_MAX]) -> Result<Option<Entry>, Error>;
    fn open(&mut self, path: &[u8], mode: Open) -> Result<Self::File, Error>;
    fn read(&mut self, file: &Self::File, buf: &mut [u8]) -> Result<usize, Error>;
    fn write(&mut self, file: &Self::File, buf: &[u8]) -> Result<usize, Error>;
    fn close(&mut self, file: Self::File);
    fn mkdir(&mut self, path: &[u8]) -> Result<(), Error>;
    /// Remove a file (`IsDir` for a directory).
    fn unlink(&mut self, path: &[u8]) -> Result<(), Error>;
    /// Remove an empty directory.
    fn rmdir(&mut self, path: &[u8]) -> Result<(), Error>;
    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), Error>;
    /// Set the time of the last change, in nanoseconds since the Unix epoch.
    fn set_mtime(&mut self, path: &[u8], ns: u64) -> Result<(), Error>;
    fn fs_info(&mut self, path: &[u8]) -> Result<FsInfo, Error>;
}
