// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each row's private scratch (Kconfig `SHARED_TMP` off): a directory beneath
//! `/tmp` that the row's signed row grants to it alone. The manager holds
//! `/tmp` read-write, its own directory, and nothing else of the tree. It
//! makes every listed directory at start (`scratch/` of its view: every row's,
//! whoever starts it) and empties a row's before it starts that row, so a
//! component it starts again finds none of what the run before left. A row
//! another task starts finds its directory as the boot left it.

use azos_inspect_lib::Str;
use azos_libsys as sys;
use sys::targets::Dir;
use sys::CapRef;

use crate::tree::MAX_COMPONENTS;

/// The manager's own directory, which every scratch is beneath.
const OWN: &[u8] = b"/tmp";
/// Levels below a scratch directory that are emptied; a deeper entry stays.
const DEPTH: u32 = 6;
/// The longest name beneath [`OWN`] an entry is removed by.
const NAME_MAX: usize = 192;

/// One row's scratch: its image and the directory's absolute path.
#[derive(Clone, Copy)]
pub struct Scratch {
    pub image: Str,
    pub path: Str,
}

/// The scratch of every row the view lists.
pub struct List {
    pub rows: [Option<Scratch>; MAX_COMPONENTS],
}

impl List {
    pub const EMPTY: List = List { rows: [None; MAX_COMPONENTS] };

    /// Make every listed directory; one that is there stays as it is.
    pub fn make_all(&self) {
        let Ok(dir) = sys::fs::own_dir() else { return };
        for s in self.rows.iter().flatten() {
            if let Some((p, n)) = name(s.path.as_bytes()) {
                let _ = sys::fs::mkdir_at(dir, &p[..n + 1]);
            }
        }
    }

    /// Empty the scratch of `image`, if it has one, and make it again.
    pub fn fresh(&self, image: &[u8]) {
        let Some(s) = self.rows.iter().flatten().find(|s| s.image.as_bytes() == image) else { return };
        let (Ok(dir), Some((mut p, n))) = (sys::fs::own_dir(), name(s.path.as_bytes())) else { return };
        empty(dir, &mut p, n, DEPTH);
        let _ = sys::fs::mkdir_at(dir, &p[..n + 1]);
    }
}

/// The name beneath [`OWN`] of `path`, NUL-terminated in the buffer, and its length.
fn name(path: &[u8]) -> Option<([u8; NAME_MAX + 1], usize)> {
    let mut abs = [0u8; NAME_MAX + 1];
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

/// Remove what the directory `p[..n]` (beneath `dir`) holds, `depth` levels
/// down. An entry that cannot be removed is passed over, not retried.
fn empty(dir: CapRef<'static, Dir>, p: &mut [u8; NAME_MAX + 1], n: usize, depth: u32) {
    let mut skip = 0u32;
    loop {
        p[n] = 0;
        let mut entry = [0u8; sys::READDIR_NAME_BYTES];
        let Ok(Some(e)) = sys::fs::readdir_at(dir, &p[..n + 1], skip, &mut entry) else { return };
        let k = entry.iter().position(|&b| b == 0).unwrap_or(entry.len());
        if e.cut || entry[..k] == *b"." || entry[..k] == *b".." || n + 1 + k > NAME_MAX {
            skip += 1;
            continue;
        }
        p[n] = b'/';
        p[n + 1..n + 1 + k].copy_from_slice(&entry[..k]);
        let m = n + 1 + k;
        p[m] = 0;
        let gone = if e.is_dir {
            if depth > 0 {
                empty(dir, p, m, depth - 1);
            }
            p[m] = 0;
            sys::fs::rmdir_at(dir, &p[..m + 1]).is_ok()
        } else {
            sys::fs::unlink_at(dir, &p[..m + 1]).is_ok()
        };
        if !gone {
            skip += 1;
        }
    }
}
