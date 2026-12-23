// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each row's private scratch (Kconfig `SHARED_TMP` off) is a directory under
//! `/tmp` that the signed row grants to that row alone. The manager holds
//! `/tmp` read-write, its own directory, and nothing else of the tree. At
//! start it creates every directory in `scratch/` of its view, whoever starts
//! the row, and empties a row's directory before starting that row. A
//! component started again must not see what the previous run left. A scratch
//! that cannot be emptied, or was not kept, refuses the start. A row another
//! task starts finds its directory as the boot left it.

use crate::sys;
use azos_abi::call_error::FsError;
use azos_abi::fs::{NodeKind, DIR_BUF_MIN, DIR_NAME_MAX};
use sys::targets::Dir;
use sys::CapRef;

use crate::tree::{MAX_COMPONENTS, NAME_MAX as IMAGE_MAX};

/// Manager's own directory. Every scratch sits under it.
const OWN: &[u8] = b"/tmp";
/// Directory reads one emptying may do. A scratch that needs more is refused.
/// An entry costs at most six: its own listing, `.`, `..`, and the end of a
/// directory, then its parent's `.` and `..` read again.
const WORK_MAX: u32 = 6 * (azos_limits::TMPFS_MAX_FILES as u32 + 1);
/// Longest name under [`OWN`]: a path the tree takes, minus `/tmp/`.
const NAME_MAX: usize = azos_abi::syscall_nr::PATH_MAX_BYTES - OWN.len() - 1;
/// Longest scratch path kept. Matches a tree root (`file_cap::TREE_PATH_MAX`).
const PATH_MAX: usize = 64;

/// One row's scratch: its image, and the directory's absolute path. An empty
/// path is a row whose scratch the view did not give whole: its start is refused.
#[derive(Clone, Copy)]
pub struct Scratch {
    image: [u8; IMAGE_MAX],
    image_len: u8,
    path: [u8; PATH_MAX],
    path_len: u8,
}

impl Scratch {
    /// `None` when the name or the path is longer than the manager keeps.
    pub fn new(image: &[u8], path: &[u8]) -> Option<Scratch> {
        let mut s = Scratch { image: [0; IMAGE_MAX], image_len: image.len() as u8, path: [0; PATH_MAX], path_len: path.len() as u8 };
        s.image.get_mut(..image.len())?.copy_from_slice(image);
        s.path.get_mut(..path.len())?.copy_from_slice(path);
        Some(s)
    }

    /// A row whose scratch cannot be kept: `fresh` refuses it.
    pub fn unusable(image: &[u8]) -> Option<Scratch> {
        Scratch::new(image, b"")
    }

    fn image(&self) -> &[u8] {
        &self.image[..self.image_len as usize]
    }

    fn path(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }
}

/// Scratch of the rows this manager starts. The directories of every other
/// row are made from the view as it is read ([`create`]) and never kept.
pub struct List {
    pub rows: [Option<Scratch>; MAX_COMPONENTS],
    /// A scratch did not fit: a row with none listed is not known to have none.
    lost: bool,
}

impl List {
    pub const EMPTY: List = List { rows: [None; MAX_COMPONENTS], lost: false };

    /// Keep `s`. The first of an image stays; a row with no room is [`Self::lost`].
    pub fn keep(&mut self, s: Scratch) {
        if self.rows.iter().flatten().any(|k| k.image() == s.image()) {
            return;
        }
        match self.rows.iter_mut().find(|r| r.is_none()) {
            Some(slot) => *slot = Some(s),
            None => self.lost = true,
        }
    }

    /// Create the scratch of `image`, if it has one, and empty it.
    pub fn fresh(&self, image: &[u8]) -> Result<(), FsError> {
        let Some(s) = self.rows.iter().flatten().find(|s| s.image() == image) else {
            return if self.lost { Err(FsError::NoSpace) } else { Ok(()) };
        };
        let (dir, own, n) = make(s)?;
        // The one name of full length on this stack: what lies under the directory may be that long, its own name is not.
        let mut p = [0u8; NAME_MAX + 1];
        p[..n].copy_from_slice(&own[..n]);
        empty(dir, &mut p, n)
    }
}

/// Create the directory of `s` unless it is already there.
pub fn create(s: &Scratch) -> Result<(), FsError> {
    make(s).map(|_| ())
}

/// Create `s` unless it is already there. Returns the manager's directory
/// and the scratch's name under it.
fn make(s: &Scratch) -> Result<(CapRef<'static, Dir>, [u8; PATH_MAX + 1], usize), FsError> {
    let (p, n) = name(s.path()).ok_or(FsError::Denied)?;
    let dir = sys::fs::own_dir()?;
    match sys::fs::mkdir_at(dir, &p[..n + 1]) {
        Ok(()) | Err(FsError::Exists) => Ok((dir, p, n)),
        Err(e) => Err(e),
    }
}

/// Name of `path` under [`OWN`], NUL-terminated, and its length.
fn name(path: &[u8]) -> Option<([u8; PATH_MAX + 1], usize)> {
    let mut abs = [0u8; PATH_MAX];
    abs.get_mut(..path.len())?.copy_from_slice(path);
    let rel = sys::name_beneath(OWN, &abs[..path.len()])?;
    let n = rel.iter().position(|&b| b == 0).unwrap_or(rel.len());
    if rel[..n] == *b"." || n == 0 {
        return None;
    }
    let mut out = [0u8; PATH_MAX + 1];
    out[..n].copy_from_slice(&rel[..n]);
    Some((out, n))
}

/// Remove everything `p[..n]` holds under `dir`, deepest first, with no
/// recursion. An entry that cannot be named or removed is an error.
fn empty(dir: CapRef<'static, Dir>, p: &mut [u8; NAME_MAX + 1], n: usize) -> Result<(), FsError> {
    let mut m = n;
    for _ in 0..WORK_MAX {
        p[m] = 0;
        let mut leaf = [0u8; DIR_NAME_MAX];
        let mut list = sys::fs::list::<DIR_BUF_MIN>(dir, &p[..m + 1])?;
        let found = loop {
            match list.next()? {
                Some(e) if e.name == b"." || e.name == b".." => {}
                Some(e) if cfg!(feature = "compmgr-scratch-skip-canary") && m + 1 + e.name.len() > NAME_MAX => {}
                Some(e) => {
                    leaf[..e.name.len()].copy_from_slice(e.name);
                    break Some((e.name.len(), e.kind == NodeKind::Dir));
                }
                None => break None,
            }
        };
        let Some((k, is_dir)) = found else {
            if m == n {
                return Ok(());
            }
            sys::fs::rmdir_at(dir, &p[..m + 1])?;
            m = n + p[n..m].iter().rposition(|&b| b == b'/').unwrap_or(0);
            continue;
        };
        if m + 1 + k > NAME_MAX {
            return Err(FsError::NameTooLong);
        }
        p[m] = b'/';
        p[m + 1..m + 1 + k].copy_from_slice(&leaf[..k]);
        if is_dir {
            m += 1 + k;
        } else {
            p[m + 1 + k] = 0;
            sys::fs::unlink_at(dir, &p[..m + 1 + k + 1])?;
        }
    }
    Err(FsError::NotEmpty)
}
