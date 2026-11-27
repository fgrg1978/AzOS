// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each row's private scratch (Kconfig `SHARED_TMP` off): a directory beneath
//! `/tmp` that the row's signed row grants to it alone. The manager holds
//! `/tmp` read-write, its own directory, and nothing else of the tree. It
//! makes every listed directory at start (`scratch/` of its view: every row's,
//! whoever starts it) and empties a row's before it starts that row, so a
//! component it starts again finds none of what the run before left; a
//! scratch it cannot empty refuses the start. A row another task starts finds
//! its directory as the boot left it.

use crate::sys;
use azos_abi::call_error::FsError;
use sys::targets::Dir;
use sys::CapRef;

use crate::tree::NAME_MAX as IMAGE_MAX;

/// The manager's own directory, which every scratch is beneath.
const OWN: &[u8] = b"/tmp";
/// Directory reads one emptying may make; a scratch that needs more is refused.
/// An entry costs at most six: its own listing, the `.`, `..` and end of a
/// directory, and its parent's `.` and `..` read again.
const WORK_MAX: u32 = 6 * (azos_limits::TMPFS_MAX_FILES as u32 + 1);
/// The longest name beneath [`OWN`]: a path the tree takes, less `/tmp/`.
const NAME_MAX: usize = azos_abi::syscall_nr::PATH_MAX_BYTES - OWN.len() - 1;
/// The longest scratch path kept: a tree's root (`file_cap::TREE_PATH_MAX`).
const PATH_MAX: usize = 64;

/// One row's scratch: its image and the directory's absolute path.
#[derive(Clone, Copy)]
pub struct Scratch {
    image: [u8; IMAGE_MAX],
    image_len: u8,
    path: [u8; PATH_MAX],
    path_len: u8,
}

impl Scratch {
    /// `None` for a name or a path longer than the manager keeps.
    pub fn new(image: &[u8], path: &[u8]) -> Option<Scratch> {
        let mut s = Scratch { image: [0; IMAGE_MAX], image_len: image.len() as u8, path: [0; PATH_MAX], path_len: path.len() as u8 };
        s.image.get_mut(..image.len())?.copy_from_slice(image);
        s.path.get_mut(..path.len())?.copy_from_slice(path);
        Some(s)
    }

    fn image(&self) -> &[u8] {
        &self.image[..self.image_len as usize]
    }

    fn path(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }
}

/// The scratch of every row the view lists (any row of the topology).
pub struct List {
    pub rows: [Option<Scratch>; azos_limits::MAX_TASKS],
}

impl List {
    pub const EMPTY: List = List { rows: [None; azos_limits::MAX_TASKS] };

    /// Make every listed directory (one that is there stays as it is);
    /// `refused` hears of each that could not be made.
    pub fn make_all(&self, mut refused: impl FnMut(&[u8], FsError)) {
        for s in self.rows.iter().flatten() {
            if let Err(e) = make(s) {
                refused(s.image(), e);
            }
        }
    }

    /// Make the scratch of `image`, if it has one, and empty it.
    pub fn fresh(&self, image: &[u8]) -> Result<(), FsError> {
        let Some(s) = self.rows.iter().flatten().find(|s| s.image() == image) else { return Ok(()) };
        let (dir, mut p, n) = make(s)?;
        empty(dir, &mut p, n)
    }
}

/// Make `s` unless it is there: the manager's directory, and the scratch's
/// name beneath it.
fn make(s: &Scratch) -> Result<(CapRef<'static, Dir>, [u8; NAME_MAX + 1], usize), FsError> {
    let (p, n) = name(s.path()).ok_or(FsError::Denied)?;
    let dir = sys::fs::own_dir()?;
    match sys::fs::mkdir_at(dir, &p[..n + 1]) {
        Ok(()) | Err(FsError::Exists) => Ok((dir, p, n)),
        Err(e) => Err(e),
    }
}

/// The name beneath [`OWN`] of `path`, NUL-terminated in the buffer, and its length.
fn name(path: &[u8]) -> Option<([u8; NAME_MAX + 1], usize)> {
    let mut abs = [0u8; PATH_MAX];
    abs.get_mut(..path.len())?.copy_from_slice(path);
    let rel = sys::name_beneath(OWN, &abs[..path.len()])?;
    let n = rel.iter().position(|&b| b == 0).unwrap_or(rel.len());
    if rel[..n] == *b"." || n == 0 {
        return None;
    }
    let mut out = [0u8; NAME_MAX + 1];
    out[..n].copy_from_slice(&rel[..n]);
    Some((out, n))
}

/// Remove everything the directory `p[..n]` (beneath `dir`) holds, deepest
/// first, without recursion. An entry it cannot name or remove is an error.
fn empty(dir: CapRef<'static, Dir>, p: &mut [u8; NAME_MAX + 1], n: usize) -> Result<(), FsError> {
    let (mut m, mut skip) = (n, 0u32);
    for _ in 0..WORK_MAX {
        p[m] = 0;
        let mut entry = [0u8; sys::READDIR_NAME_BYTES];
        let Some(e) = sys::fs::readdir_at(dir, &p[..m + 1], skip, &mut entry)? else {
            if m == n {
                return Ok(());
            }
            sys::fs::rmdir_at(dir, &p[..m + 1])?;
            m = n + p[n..m].iter().rposition(|&b| b == b'/').unwrap_or(0);
            skip = 0;
            continue;
        };
        let k = entry.iter().position(|&b| b == 0).unwrap_or(entry.len());
        if entry[..k] == *b"." || entry[..k] == *b".." {
            skip += 1;
            continue;
        }
        if e.cut || m + 1 + k > NAME_MAX {
            if cfg!(feature = "compmgr-scratch-skip-canary") {
                skip += 1;
                continue;
            }
            return Err(FsError::NameTooLong);
        }
        p[m] = b'/';
        p[m + 1..m + 1 + k].copy_from_slice(&entry[..k]);
        if e.is_dir {
            (m, skip) = (m + 1 + k, 0);
        } else {
            p[m + 1 + k] = 0;
            sys::fs::unlink_at(dir, &p[..m + 1 + k + 1])?;
        }
    }
    Err(FsError::NotEmpty)
}
