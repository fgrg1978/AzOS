// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<File>` over a directory tree. Create, remove and rename stay strictly under the root. Truncate may name the root. `NODE_OPENAT` cannot leave it.

use crate::cap::{targets, Cap, CapPerms};
use azos_sync::SpinLock;

/// First resource value that names a tree rather than a descriptor.
pub const TREE_RESOURCE_BASE: u32 = 0x4000_0000;

/// Resource of the `/` tree, interned first. Held only when the signed row grants `/`.
pub const ROOT_TREE_RESOURCE: u32 = azos_abi::invoke::ROOT_DIR_RESOURCE;
const _: () = assert!(ROOT_TREE_RESOURCE == TREE_RESOURCE_BASE);

/// Distinct trees the topology can name, across all tasks.
pub const MAX_TREES: usize = 16;

/// Minted trees under the ones a task holds. None without `FS_SUBDIR_CAPS`.
pub const MINT_SLOTS: usize = if azos_limits::FS_SUBDIR_CAPS { azos_limits::FS_SUBDIR_CAP_SLOTS as usize } else { 0 };

/// Distinct minted trees one Domain's table may name.
pub const MINT_SHARE: u32 = if azos_limits::FS_SUBDIR_CAPS { azos_limits::FS_SUBDIR_CAPS_PER_DOMAIN as u32 } else { 0 };

/// The first index of the minted trees: the topology's come before it.
pub const MINTED_BASE: usize = MAX_TREES;

const TABLE: usize = MAX_TREES + MINT_SLOTS;

/// Longest tree root, in bytes (after normalisation).
pub const TREE_PATH_MAX: usize = 64;
const _: () = assert!(TREE_PATH_MAX <= u8::MAX as usize, "a tree path length is stored in a byte");

// A descriptor number can never be read as a tree.
const _: () = assert!((azos_limits::MAX_FDS as u64) < TREE_RESOURCE_BASE as u64);

struct Trees {
    paths: [[u8; TREE_PATH_MAX]; TABLE],
    lens:  [u8; TABLE],
    /// Topology trees interned, at the start of the table.
    count: usize,
    /// The minted entries in use, a bit per slot from [`MINTED_BASE`].
    minted: u64,
    /// Handles naming the entry, plus the mint's own until that handle holds one.
    refs: [u32; MINT_SLOTS],
}

static TREES: SpinLock<Trees> = SpinLock::new(Trees::with_root());

impl Trees {
    const fn with_root() -> Self {
        let mut paths = [[0u8; TREE_PATH_MAX]; TABLE];
        paths[0][0] = b'/';
        let mut lens = [0u8; TABLE];
        lens[0] = 1;
        Trees { paths, lens, count: 1, minted: 0, refs: [0; MINT_SLOTS] }
    }

    fn live(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.count).chain((0..MINT_SLOTS).filter(|k| self.minted >> k & 1 != 0).map(|k| MINTED_BASE + k))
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

/// Root of `resource` into `out`, or `None` if it is not an interned tree.
pub fn tree_path(resource: u32, out: &mut [u8; TREE_PATH_MAX]) -> Option<usize> {
    if !is_tree_resource(resource) { return None; }
    let i = (resource - TREE_RESOURCE_BASE) as usize;
    let t = TREES.lock();
    let live = i < t.count || (i >= MINTED_BASE && i < TABLE && t.minted >> (i - MINTED_BASE) & 1 != 0);
    if !live { return None; }
    let n = t.lens[i] as usize;
    out[..n].copy_from_slice(&t.paths[i][..n]);
    Some(n)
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

/// Intern a minted tree and hold one reference for the caller. Give it back with [`tree_put`] once the handle holds its own, or the mint failed.
/// `None` if the region is full, `FS_SUBDIR_CAPS` is off, or the path is refused.
pub fn mint_tree(path: &[u8]) -> Option<u32> {
    let mut norm = [0u8; TREE_PATH_MAX];
    let n = normalise(path, &mut norm)?;
    let len = u8::try_from(n).ok()?;
    let mut t = TREES.lock();
    let found = t.live().filter(|&i| i >= MINTED_BASE).find(|&i| t.lens[i] as usize == n && t.paths[i][..n] == norm[..n]);
    let i = match found {
        Some(i) => i,
        None => {
            let k = (0..MINT_SLOTS).find(|k| t.minted >> k & 1 == 0)?;
            let i = MINTED_BASE + k;
            t.paths[i] = norm;
            t.lens[i] = len;
            t.minted |= 1 << k;
            i
        }
    };
    let k = i - MINTED_BASE;
    t.refs[k] = if found.is_some() { t.refs[k].saturating_add(1) } else { 1 };
    Some(TREE_RESOURCE_BASE + i as u32)
}

/// `d = 1` a reference arrived, `d = -1` one left. Freed at zero. This lock is innermost.
/// `minted-tree-never-freed-canary`: an entry is never freed.
pub fn tree_delta(resource: u32, d: i32) {
    if !is_minted_resource(resource) {
        return;
    }
    let k = (resource - TREE_RESOURCE_BASE) as usize - MINTED_BASE;
    let mut t = TREES.lock();
    if t.minted >> k & 1 == 0 {
        return;
    }
    let r = t.refs[k].saturating_add_signed(d);
    t.refs[k] = r;
    if r == 0 && !cfg!(feature = "minted-tree-never-freed-canary") {
        t.minted &= !(1 << k);
    }
}

/// Give back the reference [`mint_tree`] took.
pub fn tree_put(resource: u32) {
    tree_delta(resource, -1);
}

/// The bit of a minted tree in a set of them; 0 for any other resource.
pub(crate) const fn minted_bit(resource: u32) -> u64 {
    if is_minted_resource(resource) { 1 << (resource - TREE_RESOURCE_BASE - MINTED_BASE as u32) } else { 0 }
}

/// Does `resource` name a tree a task minted, not one the topology granted?
#[inline]
pub const fn is_minted_resource(resource: u32) -> bool {
    resource >= TREE_RESOURCE_BASE + MINTED_BASE as u32 && resource < TREE_RESOURCE_BASE + TABLE as u32
}

/// Bit `i` is the tree at `TREE_RESOURCE_BASE + i`. Returned by value so the caller can take the cap table next.
pub fn trees_covering(path: &[u8], strict: bool) -> u64 {
    let t = TREES.lock();
    let mut mask = 0u64;
    for i in t.live() {
        let n = t.lens[i] as usize;
        if tree_covers_path(&t.paths[i][..n], path, strict) {
            mask |= 1 << i;
        }
    }
    mask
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

/// [`trees_covering`] for the trees rooted at or beneath [`SCRATCH_ROOT`].
pub fn scratch_trees_covering(path: &[u8]) -> u64 {
    let t = TREES.lock();
    let mut mask = 0u64;
    for i in t.live() {
        let r = &t.paths[i][..t.lens[i] as usize];
        if tree_covers_path(SCRATCH_ROOT, r, false) && tree_covers_path(r, path, false) {
            mask |= 1 << i;
        }
    }
    mask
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

/// With `FS_PKG_DIR_RESERVED`, a path under [`PKG_STAGE_ROOT`] is covered only by a tree rooted there or deeper.
pub fn trees_covering_for_write(path: &[u8], strict: bool) -> u64 {
    let mut mask = trees_covering(path, strict);
    if !reserved_change(path) {
        return mask;
    }
    let t = TREES.lock();
    for i in t.live() {
        let n = t.lens[i] as usize;
        if !installers(i, &t.paths[i][..n]) {
            mask &= !(1 << i);
        }
    }
    mask
}

fn reserved_change(path: &[u8]) -> bool {
    azos_limits::FS_PKG_DIR_RESERVED
        && !cfg!(feature = "reserved-subtree-canary")
        && fat_tree_covers_path(PKG_STAGE_ROOT, path)
}

/// A minted tree never covers a change under the package root.
/// Canary `minted-pkg-write-canary`: it covers as a topology tree at that path does.
fn installers(i: usize, root: &[u8]) -> bool {
    fat_tree_covers_path(PKG_STAGE_ROOT, root) && (i < MINTED_BASE || cfg!(feature = "minted-pkg-write-canary"))
}

/// A topology bit stands. A minted entry may have been reused, so recheck it under the caller's cap-table lock.
/// Canary `stale-mask-canary`: the bit stands for a minted tree too.
pub fn still_covers(resource: u32, path: &[u8], strict: bool, write: bool) -> bool {
    if !is_minted_resource(resource) || cfg!(feature = "stale-mask-canary") {
        return true;
    }
    let i = (resource - TREE_RESOURCE_BASE) as usize;
    let t = TREES.lock();
    if t.minted >> (i - MINTED_BASE) & 1 == 0 {
        return false;
    }
    let root = &t.paths[i][..t.lens[i] as usize];
    tree_covers_path(root, path, strict) && !(write && reserved_change(path) && !installers(i, root))
}

#[inline]
pub const fn tree_in(resource: u32, mask: u64) -> bool {
    if !is_tree_resource(resource) { return false; }
    let i = resource - TREE_RESOURCE_BASE;
    i < TABLE as u32 && mask & (1 << i) != 0
}

/// Mint a tree `Cap<File>` for `target` into `tid`. `None` when the target is refused, the table is full, or `perms` is not read and/or write.
pub fn file_tree_grant_cap(tid: u32, target: &str, perms: CapPerms) -> Option<Cap<targets::File>> {
    let bits = perms.bits();
    if bits == 0 || bits & !CapPerms::RW.bits() != 0 {
        return None;
    }
    let resource = tree_resource(target.as_bytes())?;
    crate::cap_store::grant::<targets::File>(tid, perms, resource)
}

/// Empty the table (host tests only).
#[doc(hidden)]
pub fn reset_for_tests() {
    *TREES.lock() = Trees::with_root();
}

// The table's indices fit the mask.
const _: () = assert!(TABLE <= 64);
