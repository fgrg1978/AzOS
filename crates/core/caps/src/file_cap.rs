// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<File>` over a directory tree. Create, remove and rename stay strictly under the root. Truncate may name the root. `NODE_OPENAT` cannot leave it.
//!
//! A tree the topology grants is a place: its path, for good. One a task minted is a folder, and its handle goes where the folder goes ([`folder`]).

use crate::cap::{targets, Cap, DirRights};
use azos_sync::SpinLock;

#[path = "folder.rs"]
mod folder;
#[doc(hidden)]
pub use folder::count_for_tests;
pub use folder::{hold_names, volume_gone, wait, Found, Moving, Pin, Refused};

/// First resource value that names a tree rather than a descriptor.
pub const TREE_RESOURCE_BASE: u32 = 0x4000_0000;

/// Resource of the `/` tree, interned first. Held only when the signed row grants `/`.
pub const ROOT_TREE_RESOURCE: u32 = azos_abi::invoke::ROOT_DIR_RESOURCE;
const _: () = assert!(ROOT_TREE_RESOURCE == TREE_RESOURCE_BASE);

/// Distinct trees the topology can name, across all tasks. A build with every row (the hypervisor's, the installer's, the
/// records', the USB volume's, the Linux and file test rows') names 17; a tree past the table is refused at seed time.
pub const MAX_TREES: usize = 32;

/// Minted trees under the ones a task holds. None without `FS_SUBDIR_CAPS`.
pub const MINT_SLOTS: usize = if azos_limits::FS_SUBDIR_CAPS { azos_limits::FS_SUBDIR_CAP_SLOTS as usize } else { 0 };

/// Handles on minted trees one Domain's table may hold.
pub const MINT_SHARE: u32 = if azos_limits::FS_SUBDIR_CAPS { azos_limits::FS_SUBDIR_CAPS_PER_DOMAIN as u32 } else { 0 };

/// The first index of the minted trees: the topology's come before it.
pub const MINTED_BASE: usize = MAX_TREES;

const TABLE: usize = MAX_TREES + MINT_SLOTS;

/// Longest root of a tree the topology grants, in bytes (after normalisation).
pub const TREE_PATH_MAX: usize = 64;
const _: () = assert!(TREE_PATH_MAX <= u8::MAX as usize, "a tree path length is stored in a byte");

// A descriptor number can never be read as a tree.
const _: () = assert!((azos_limits::MAX_FDS as u64) < TREE_RESOURCE_BASE as u64);

struct Trees {
    paths: [[u8; TREE_PATH_MAX]; MAX_TREES],
    lens:  [u8; MAX_TREES],
    count: usize,
}

static TREES: SpinLock<Trees> = SpinLock::new(Trees::with_root());

impl Trees {
    const fn with_root() -> Self {
        let mut paths = [[0u8; TREE_PATH_MAX]; MAX_TREES];
        paths[0][0] = b'/';
        let mut lens = [0u8; MAX_TREES];
        lens[0] = 1;
        Trees { paths, lens, count: 1 }
    }

    fn root(&self, i: usize) -> Option<&[u8]> {
        (i < self.count).then(|| &self.paths[i][..self.lens[i] as usize])
    }
}

#[inline]
pub const fn is_tree_resource(resource: u32) -> bool {
    resource >= TREE_RESOURCE_BASE
}

/// `None` when relative or a component is `.` or `..`. FAT32 directories carry `..`, so those are not resolved here.
fn components(path: &[u8]) -> Option<impl Iterator<Item = &[u8]> + Clone> {
    if path.first() != Some(&b'/') { return None; }
    let it = path.split(|&b| b == b'/').filter(|c| !c.is_empty());
    if it.clone().any(|c| c == b"." || c == b"..") { return None; }
    Some(it)
}

/// Absolute, and no `.` or `..` component.
pub fn path_is_plain(path: &[u8]) -> bool {
    components(path).is_some()
}

/// `strict` requires `path` strictly under `root`. Component-wise, so `/fatx` is not under `/fat`. A path that is not plain is covered by nothing.
pub fn tree_covers_path(root: &[u8], path: &[u8], strict: bool) -> bool {
    let (Some(mut r), Some(mut p)) = (components(root), components(path)) else {
        return false;
    };
    loop {
        match (r.next(), p.next()) {
            (None, None) => return !strict,
            (None, Some(_)) => return true,
            (Some(_), None) => return false,
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// Collapse `//` and drop a trailing `/`. `None` when the target is refused.
fn normalise(target: &[u8], out: &mut [u8; TREE_PATH_MAX]) -> Option<usize> {
    let comps = components(target)?;
    let mut n = 0usize;
    for c in comps {
        let end = n.checked_add(1)?.checked_add(c.len())?;
        if end > TREE_PATH_MAX { return None; }
        out[n] = b'/';
        out[n + 1..end].copy_from_slice(c);
        n = end;
    }
    if n == 0 {
        out[0] = b'/';
        n = 1;
    }
    Some(n)
}

/// `f` on the root of `resource` as it is now. `None` if it is no tree, or a folder that is no more.
pub fn with_root<R>(resource: u32, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if let Some(i) = minted_index(resource) {
        return folder::with_path(i, f);
    }
    let i = resource.checked_sub(TREE_RESOURCE_BASE)? as usize;
    TREES.lock().root(i).map(f)
}

/// Root of `resource` into `out`. `None` if it is not an interned tree, or longer than `out`.
pub fn tree_path(resource: u32, out: &mut [u8]) -> Option<usize> {
    with_root(resource, |root| {
        out.get_mut(..root.len())?.copy_from_slice(root);
        Some(root.len())
    })?
}

/// Hold the tree `resource` names where it is, for a call beneath it. The caller has the lock of the table its handle is in.
pub fn pin(resource: u32) -> Found {
    match minted_index(resource) {
        Some(i) => folder::pin(i),
        None => Found::Here(Pin::place(resource)),
    }
}

impl Pin {
    /// `f` on the root's path, which stays what it is while the hold lasts.
    pub fn with_path<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        with_root(self.resource, f)
    }
}

/// Intern `target`. The same path is one entry. `None` if refused or the table is full.
pub fn tree_resource(target: &[u8]) -> Option<u32> {
    let mut norm = [0u8; TREE_PATH_MAX];
    let n = normalise(target, &mut norm)?;
    let len = u8::try_from(n).ok()?;
    let mut t = TREES.lock();
    for i in 0..t.count {
        if t.lens[i] as usize == n && t.paths[i][..n] == norm[..n] {
            return Some(TREE_RESOURCE_BASE + i as u32);
        }
    }
    if t.count >= MAX_TREES { return None; }
    let i = t.count;
    t.paths[i] = norm;
    t.lens[i] = len;
    t.count += 1;
    Some(TREE_RESOURCE_BASE + i as u32)
}

/// A tree for the folder at `path`, and the hold to look at it with: the caller asks the file system whether a directory is there, and
/// grants the handle, before it lets go. Charged to Domain `payer`.
pub fn mint_tree(path: &[u8], payer: u32) -> Result<(u32, Pin), Refused> {
    folder::mint(path, payer).map(|(i, pin)| (resource_of(i), pin))
}

/// `d = 1` a handle arrived, `d = -1` one left. The entry ends with the last.
pub fn tree_delta(resource: u32, d: i32) {
    if let Some(i) = minted_index(resource) {
        folder::delta(i, d);
    }
}

const fn resource_of(i: usize) -> u32 {
    TREE_RESOURCE_BASE + (MINTED_BASE + i) as u32
}

const fn minted_index(resource: u32) -> Option<usize> {
    if is_minted_resource(resource) { Some((resource - TREE_RESOURCE_BASE) as usize - MINTED_BASE) } else { None }
}

/// Does `resource` name a tree a task minted, not one the topology granted?
#[inline]
pub const fn is_minted_resource(resource: u32) -> bool {
    resource >= TREE_RESOURCE_BASE + MINTED_BASE as u32 && resource < TREE_RESOURCE_BASE + TABLE as u32
}

/// The root directory, however many slashes spell it.
pub fn is_root(path: &[u8]) -> bool {
    !path.is_empty() && path.iter().all(|&b| b == b'/')
}

/// Is `resource` a tree a task minted on the root itself? A folder that is no more counts as one: the answer only ever narrows.
pub fn is_minted_root(resource: u32) -> bool {
    is_minted_resource(resource) && with_root(resource, is_root).unwrap_or(true)
}

/// Where the path of the tree `resource` ends in `path`, when the tree covers `path` now, for a change when `write`. With
/// `FS_PKG_DIR_RESERVED`, a change under [`PKG_STAGE_ROOT`] is covered only by a tree the topology granted there or deeper.
/// Canary `minted-pkg-write-canary`: a minted tree at that path covers it too.
pub fn covers(resource: u32, path: &[u8], strict: bool, write: bool) -> Option<usize> {
    let installers = |root: &[u8]| {
        fat_tree_covers_path(PKG_STAGE_ROOT, root) && (!is_minted_resource(resource) || cfg!(feature = "minted-pkg-write-canary"))
    };
    with_root(resource, |root| {
        let covered = tree_covers_path(root, path, strict) && !(write && reserved_change(path) && !installers(root));
        covered.then(|| head_len(root, path))
    })?
}

/// Would the tree `resource` reach what a rename puts at `name`? `Some(0)`: all of it, the tree is at or above the name. `Some(n)`: the
/// tree is a place beneath the name, and the first `n` bytes of `rest` are how it goes on from there. Names are compared as FAT does,
/// whatever the volume: more is asked where they are not, never less. A folder that was minted beneath the name is not a place: it
/// is replaced or goes along.
pub fn reaches(resource: u32, name: &[u8], rest: &mut [u8; TREE_PATH_MAX]) -> Option<usize> {
    with_root(resource, |root| {
        if fat_tree_covers_path(root, name) {
            return Some(0);
        }
        if is_minted_resource(resource) || !fat_tree_covers_path(name, root) {
            return None;
        }
        let mut n = 0;
        for c in components(root)?.skip(components(name)?.count()) {
            rest[n] = b'/';
            rest[n + 1..n + 1 + c.len()].copy_from_slice(c);
            n += 1 + c.len();
        }
        Some(n)
    })?
}

/// Does the tree `resource` cover the path `head` followed by `rest` (empty, or from its slash on)?
pub fn covers_beneath(resource: u32, head: &[u8], rest: &[u8]) -> bool {
    with_root(resource, |root| {
        let (Some(root), Some(head)) = (components(root), components(head)) else { return false };
        let n = root.clone().count();
        root.eq(head.chain(rest.split(|&b| b == b'/').filter(|c| !c.is_empty())).take(n))
    })
    .unwrap_or(false)
}

/// The bytes of `path` that spell its root `root`: `/` for the root directory.
fn head_len(root: &[u8], path: &[u8]) -> usize {
    let mut at = 0;
    for name in root.split(|&b| b == b'/').filter(|n| !n.is_empty()) {
        at += path[at..].iter().position(|&b| b != b'/').unwrap_or(0) + name.len();
    }
    at.max(1)
}

/// Private scratch root. Unused while `SHARED_TMP` is on.
pub const SCRATCH_ROOT: &[u8] = b"/tmp";

/// `path` is under [`SCRATCH_ROOT`] and `root` is not, so only a scratch tree may reach it.
/// `scratch-reach-canary`: never.
pub fn scratch_guarded(root: &[u8], path: &[u8]) -> bool {
    !azos_limits::SHARED_TMP
        && !cfg!(feature = "scratch-reach-canary")
        && tree_covers_path(SCRATCH_ROOT, path, true)
        && !tree_covers_path(SCRATCH_ROOT, root, false)
}

/// Is `resource` a tree at or beneath [`SCRATCH_ROOT`] that covers `path`?
pub fn scratch_covers(resource: u32, path: &[u8]) -> bool {
    with_root(resource, |root| tree_covers_path(SCRATCH_ROOT, root, false) && tree_covers_path(root, path, false)).unwrap_or(false)
}

/// Installer subtree. Its row grants a tree rooted exactly here.
pub const PKG_STAGE_ROOT: &[u8] = b"/fat/PKG";

/// FAT 8.3 fold: ASCII case and a trailing dot with an empty extension (`pkg`, `Pkg` and `PKG.` match).
fn same_fat_name(a: &[u8], b: &[u8]) -> bool {
    let trim = |c: &[u8]| -> usize { if c.last() == Some(&b'.') { c.len() - 1 } else { c.len() } };
    a[..trim(a)].eq_ignore_ascii_case(&b[..trim(b)])
}

fn fat_tree_covers_path(root: &[u8], path: &[u8]) -> bool {
    let (Some(mut r), Some(mut p)) = (components(root), components(path)) else { return false };
    loop {
        match (r.next(), p.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(a), Some(b)) if same_fat_name(a, b) => {}
            _ => return false,
        }
    }
}

/// Not at or beneath [`PKG_STAGE_ROOT`] when `FS_PKG_DIR_RESERVED`. A minted tree there would be the installer tree under another name.
/// Canary `minted-pkg-write-canary`: it may.
pub fn mint_may_write(path: &[u8]) -> bool {
    !azos_limits::FS_PKG_DIR_RESERVED
        || cfg!(feature = "minted-pkg-write-canary")
        || !fat_tree_covers_path(PKG_STAGE_ROOT, path)
}

fn reserved_change(path: &[u8]) -> bool {
    azos_limits::FS_PKG_DIR_RESERVED
        && !cfg!(feature = "reserved-subtree-canary")
        && fat_tree_covers_path(PKG_STAGE_ROOT, path)
}

/// Mint a tree `Cap<File>` for `target` into `tid`. `None` when the target is refused, the table is full, or `rights` names no class.
pub fn file_tree_grant_cap(tid: u32, target: &str, rights: DirRights) -> Option<Cap<targets::File>> {
    if rights == DirRights::NONE {
        return None;
    }
    let resource = tree_resource(target.as_bytes())?;
    crate::cap_store::grant_dir(tid, rights, resource)
}

/// Empty the table (host tests only).
#[doc(hidden)]
pub fn reset_for_tests() {
    *TREES.lock() = Trees::with_root();
    folder::reset_for_tests();
}
