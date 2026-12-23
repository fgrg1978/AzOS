// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel keeps no working directory and no PATH: the working directory is the one the spawner put in the startup block (kept by `azos_stdrt::fs`, which a program may change), and there is no search path.

use super::unsupported;
use crate::ffi::{OsStr, OsString};
use crate::marker::PhantomData;
use crate::path::{self, PathBuf};
use crate::{fmt, io};

pub fn getcwd() -> io::Result<PathBuf> {
    let mut cwd = vec![0u8; azos_stdrt::fs::MAX_PATH];
    let n = azos_stdrt::fs::getcwd(&mut cwd).unwrap_or(0);
    cwd.truncate(n);
    // SAFETY: bytes of the spawner's choosing are a valid OsString on this platform (the encoding is bytes).
    Ok(PathBuf::from(unsafe { OsString::from_encoded_bytes_unchecked(cwd) }))
}

pub fn chdir(p: &path::Path) -> io::Result<()> {
    azos_stdrt::fs::chdir(p.as_os_str().as_encoded_bytes()).map_err(super::map_status)
}

pub struct SplitPaths<'a>(!, PhantomData<&'a ()>);

pub fn split_paths(_unparsed: &OsStr) -> SplitPaths<'_> {
    panic!("this platform has no search path")
}

impl<'a> Iterator for SplitPaths<'a> {
    type Item = PathBuf;
    fn next(&mut self) -> Option<PathBuf> {
        self.0
    }
}

#[derive(Debug)]
pub struct JoinPathsError;

pub fn join_paths<I, T>(_paths: I) -> Result<OsString, JoinPathsError>
where
    I: Iterator<Item = T>,
    T: AsRef<OsStr>,
{
    Err(JoinPathsError)
}

impl fmt::Display for JoinPathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        "this platform has no search path".fmt(f)
    }
}

impl crate::error::Error for JoinPathsError {}

pub fn current_exe() -> io::Result<PathBuf> {
    unsupported()
}

pub fn temp_dir() -> PathBuf {
    PathBuf::from("/tmp")
}

pub fn home_dir() -> Option<PathBuf> {
    None
}

pub fn exit(code: i32) -> ! {
    azos_stdrt::start::exit(code)
}

pub fn getpid() -> u32 {
    // `std` has 32 bits for it. The number names no process to the kernel.
    azos_stdrt::identity::process_label() as u32
}
