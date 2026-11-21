// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<File>` naming a directory tree: the authority for the calls that
//! change the tree.
//!
//! The ops that change the tree (`NODE_MKDIRAT`, `NODE_UNLINKAT`,
//! `NODE_RENAMEAT`, `NODE_TRUNCATEAT`, and an open that creates or truncates)
//! name an entry beneath a directory handle; a ring-3 caller also needs a
//! `Cap<File>` with `WRITE` whose tree covers the path the name joins to:
//!
//! * create, remove, rename — the DIRECTORY the entry is in: the path must lie
//!   strictly under the tree's root (the root itself is not an entry of the
//!   tree, so a grant on `/fat` cannot remove `/fat`);
//! * truncate — the FILE: the path may be the root itself or lie under it.
//!
//! **The same capability is the `Cap<Dir>` of every open (Storage L12).**
//! `NODE_OPENAT` on a tree handle opens a name relative to the tree's root
//! and cannot leave it ([`tree_path`] gives the root; `azos_fs::vfs::
//! join_beneath` is the join). There is no open by absolute path: a task that
//! holds no tree opens nothing, and the tree it holds bounds everything it can
//! open. The tree on `/` ([`ROOT_TREE_RESOURCE`]) is the task's root `Cap<Dir>`.
//! Naming and writing are separate: a directory handle with `READ` is where
//! names are looked up, and an open that changes the tree needs a held tree
//! with `WRITE` covering the file (the directory itself when it has `WRITE`).
//! A row that grants `/` read-only therefore reads anywhere and writes only
//! under the write trees it also holds.
//!
//! **Why `Cap<File>` and not a new kind.** A `Cap<File>` minted by an open
//! names a descriptor (resource = the descriptor
//! number, always below `MAX_FDS`). A tree grant is the same kind
//! with a resource at or above [`TREE_RESOURCE_BASE`], an index into the
//! table below. The two ranges cannot meet (checked at compile time), and
//! every place that turns a `Cap<File>` into a descriptor refuses a tree
//! resource as the wrong kind of object (`handlers.rs::file_fd_for`,
//! `sys_close_typed`, `ioring_ops.rs::file_io`).
//!
//! **Why a path, and why this table.** A filesystem mounted from a block
//! device has no inode the VFS keeps (FAT32 directories are not in the
//! inode table), so a descriptor-based directory handle cannot name one.
//! The tree is named by its absolute path, interned once here at seed time:
//! the capability carries the index, not the bytes.
//!
//! **The topology mints the trees a row holds** (`cap_seed`, kind `"file"`,
//! target the absolute path of the tree's root). Targets are refused, not
//! normalised into something else: relative, containing a `.` or `..`
//! component, longer than [`TREE_PATH_MAX`] bytes, or asking for anything but
//! read and/or write (a tree grant carries no `DUP`, so it cannot be handed
//! on).
//!
//! **A task narrows what it holds** (`NODE_SUBDIR`, Kconfig `FS_SUBDIR_CAPS`):
//! a strict subdirectory of a tree it holds becomes a tree of its own, in a
//! region of the table reserved for them ([`MINTED_BASE`]..), so minting can
//! never starve the topology's. The derive is `azos_caps::cap_store::
//! mint_subtree`'s: rights a subset of the parent's, its warrant a child of
//! the parent's. A minted tree is interned once per path and counts the
//! handles that name it ([`tree_delta`], from the capability table's slot
//! writes): its entry is freed when the last one goes. It carries neither
//! `DUP` nor `TRANSFER`: it is lent only at spawn (`Role::Dir`).

use crate::cap::{targets, Cap, CapPerms};
use azos_sync::SpinLock;

/// First resource value that names a tree rather than a descriptor.
pub const TREE_RESOURCE_BASE: u32 = 0x4000_0000;

/// The tree rooted at `/`: always interned first, so its resource is a
/// constant a ring-3 program can look up (`SYS_CAP_INFO` by type and
/// resource) without knowing the order the topology interned the others in.
/// A task holds it only if its signed row grants the target `/`; it is the
/// task's root `Cap<Dir>` (Storage L12).
pub const ROOT_TREE_RESOURCE: u32 = azos_abi::invoke::ROOT_DIR_RESOURCE;
const _: () = assert!(ROOT_TREE_RESOURCE == TREE_RESOURCE_BASE);

/// Distinct trees the topology can name, across all tasks.
pub const MAX_TREES: usize = 16;

/// Trees tasks can mint beneath the ones they hold (Kconfig
/// `FS_SUBDIR_CAP_SLOTS`; none without `FS_SUBDIR_CAPS`).
pub const MINT_SLOTS: usize = if azos_limits::FS_SUBDIR_CAPS { azos_limits::FS_SUBDIR_CAP_SLOTS as usize } else { 0 };

/// The first index of the minted trees: the topology's come before it.
pub const MINTED_BASE: usize = MAX_TREES;

/// Entries of the table: the topology's, then the minted ones.
const TABLE: usize = MAX_TREES + MINT_SLOTS;

/// Longest tree root, in bytes (after normalisation).
pub const TREE_PATH_MAX: usize = 64;

// A descriptor number can never be read as a tree.
const _: () = assert!((azos_limits::MAX_FDS as u64) < TREE_RESOURCE_BASE as u64);

struct Trees {
    paths: [[u8; TREE_PATH_MAX]; TABLE],
    lens:  [u8; TABLE],
    /// Topology trees interned, at the start of the table.
    count: usize,
    /// The minted entries in use, a bit per slot from [`MINTED_BASE`].
    minted: u64,
    /// The references to each minted entry: the handles that name it, and a
    /// mint's own while it grants one.
    refs: [u32; MINT_SLOTS],
}

static TREES: SpinLock<Trees> = SpinLock::new(Trees::with_root());

impl Trees {
    /// The table with its first entry, the tree at `/`
    /// ([`ROOT_TREE_RESOURCE`]).
    const fn with_root() -> Self {
        let mut paths = [[0u8; TREE_PATH_MAX]; TABLE];
        paths[0][0] = b'/';
        let mut lens = [0u8; TABLE];
        lens[0] = 1;
        Trees { paths, lens, count: 1, minted: 0, refs: [0; MINT_SLOTS] }
    }

    /// The indices of the interned trees: the topology's, then the minted.
    fn live(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.count).chain((0..MINT_SLOTS).filter(|k| self.minted >> k & 1 != 0).map(|k| MINTED_BASE + k))
    }
}

/// Does `resource` name a tree rather than a descriptor?
#[inline]
pub const fn is_tree_resource(resource: u32) -> bool {
    resource >= TREE_RESOURCE_BASE
}

/// Split an absolute path into its components, `//` collapsed, `None` when
/// it is relative or has a `.`/`..` component (neither is resolved here:
/// the filesystem, not this check, would give them meaning — FAT32
/// directories carry `..` entries). A trailing `/` is allowed.
fn components(path: &[u8]) -> Option<impl Iterator<Item = &[u8]> + Clone> {
    if path.first() != Some(&b'/') { return None; }
    let it = path.split(|&b| b == b'/').filter(|c| !c.is_empty());
    if it.clone().any(|c| c == b"." || c == b"..") { return None; }
    Some(it)
}

/// Is `path` a path the tree calls accept from ring 3: absolute, with no
/// `.`/`..` component?
pub fn path_is_plain(path: &[u8]) -> bool {
    components(path).is_some()
}

/// Does the tree rooted at `root` cover `path`? `strict`: `path` must lie
/// under the root (an entry of the tree); otherwise the root itself counts
/// too. Component-wise, so `/fatx` is not under `/fat`. A path that is not
/// plain is covered by nothing.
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

/// Normalise a topology target into `out`: `//` collapsed, no trailing `/`
/// (`/` alone for the root). `None` for a target this module refuses.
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

/// The root path of the tree `resource` names, written to `out`; its length,
/// or `None` for a resource that is no interned tree. This is how a
/// `Cap<Dir>` becomes the directory an open is made beneath.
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

/// Intern `target` and return its resource, or `None` when the target is
/// refused or the table is full. The same tree named twice (by two tasks,
/// or spelt `/fat/` and `/fat`) is one entry.
pub fn tree_resource(target: &[u8]) -> Option<u32> {
    let mut norm = [0u8; TREE_PATH_MAX];
    let n = normalise(target, &mut norm)?;
    let mut t = TREES.lock();
    for i in 0..t.count {
        if t.lens[i] as usize == n && t.paths[i][..n] == norm[..n] {
            return Some(TREE_RESOURCE_BASE + i as u32);
        }
    }
    if t.count >= MAX_TREES { return None; }
    let i = t.count;
    t.paths[i] = norm;
    t.lens[i] = n as u8;
    t.count += 1;
    Some(TREE_RESOURCE_BASE + i as u32)
}

/// Intern `path`, a path [`mint_path`] gave, as a minted tree and return its
/// resource with one reference taken for the caller: the tree the same path
/// already has, else a new entry of the region reserved for minted trees. The
/// caller gives its reference back with [`tree_put`] once the handle it mints
/// holds its own, or the mint failed, so no entry is freed in between. `None`
/// when the region is full (or has no entry: `FS_SUBDIR_CAPS` is off) or the
/// path is refused.
pub fn mint_tree(path: &[u8]) -> Option<u32> {
    let mut norm = [0u8; TREE_PATH_MAX];
    let n = normalise(path, &mut norm)?;
    let mut t = TREES.lock();
    let found = t.live().filter(|&i| i >= MINTED_BASE).find(|&i| t.lens[i] as usize == n && t.paths[i][..n] == norm[..n]);
    let i = match found {
        Some(i) => i,
        None => {
            let k = (0..MINT_SLOTS).find(|k| t.minted >> k & 1 == 0)?;
            let i = MINTED_BASE + k;
            t.paths[i] = norm;
            t.lens[i] = n as u8;
            t.minted |= 1 << k;
            i
        }
    };
    let k = i - MINTED_BASE;
    t.refs[k] = if found.is_some() { t.refs[k].saturating_add(1) } else { 1 };
    Some(TREE_RESOURCE_BASE + i as u32)
}

/// A reference to the minted tree `resource` came (`d = 1`) or went
/// (`d = -1`); the entry is freed when none is left, and [`mint_tree`] may
/// then give it to another path. The capability table calls it from the
/// points that write or clear a slot, so every handle is counted whatever
/// made or removed it: a mint, a move (the receiver's slot before the
/// sender's goes), a close, a revoke's sweep, an exec, a table wipe at exit.
/// O(1) under the lock of the table of trees, the innermost: nothing is taken
/// while it is held. Any other resource, or a free entry, is ignored. Canary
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

/// Does `resource` name a tree a task minted, not one the topology granted?
#[inline]
pub const fn is_minted_resource(resource: u32) -> bool {
    resource >= TREE_RESOURCE_BASE + MINTED_BASE as u32 && resource < TREE_RESOURCE_BASE + TABLE as u32
}

/// The set of interned trees that cover `path`, as a bit per tree index
/// (bit `i` = resource `TREE_RESOURCE_BASE + i`). Taken under the table's
/// lock and returned by value, so a caller then asks its capability table
/// without holding this one.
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

/// The tmpfs the rows' private scratch directories are in
/// (`azos_topology::builder::SCRATCH_ROOT`, Kconfig `SHARED_TMP` off).
pub const SCRATCH_ROOT: &[u8] = b"/tmp";

/// Is `path`, reached through a directory rooted at `root`, inside a row's
/// private scratch (beneath [`SCRATCH_ROOT`]) from above it, such as through
/// the read-only root? Then only a task holding a tree at or beneath
/// [`SCRATCH_ROOT`] that covers `path` reaches it ([`scratch_trees_covering`]):
/// its own scratch, or the component manager's `/tmp`. Canary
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

/// The subtree of the boot volume the package installer owns: its staged
/// packages, its journal, the index slot and the floors beside it, the
/// snapshot-delete request the kernel reads at boot, the source rows with the
/// pins. The installer's row grants a tree rooted exactly here.
pub const PKG_STAGE_ROOT: &[u8] = b"/fat/PKG";

/// Are two path components the same name on the FAT volume? The volume names an
/// entry by its 8.3 key: ASCII-uppercased, and a trailing dot with an empty
/// extension dropped (`crates/fs/src/fat32.rs` `component_to_83`), so `pkg`,
/// `Pkg` and `PKG.` are `PKG`.
fn same_fat_name(a: &[u8], b: &[u8]) -> bool {
    let trim = |c: &[u8]| -> usize { if c.last() == Some(&b'.') { c.len() - 1 } else { c.len() } };
    a[..trim(a)].eq_ignore_ascii_case(&b[..trim(b)])
}

/// [`tree_covers_path`] for a root and a path on the FAT volume, whose names
/// the volume folds ([`same_fat_name`]).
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

/// May a tree rooted at `path` be minted with `WRITE`? Not at or beneath
/// [`PKG_STAGE_ROOT`] with Kconfig `FS_PKG_DIR_RESERVED`: that subtree is
/// changed by the installer's row alone, and a tree minted there would be the
/// same by another name. Canary `minted-pkg-write-canary`: it may.
pub fn mint_may_write(path: &[u8]) -> bool {
    !azos_limits::FS_PKG_DIR_RESERVED
        || cfg!(feature = "minted-pkg-write-canary")
        || !fat_tree_covers_path(PKG_STAGE_ROOT, path)
}

/// [`trees_covering`] for an op that changes the tree. With Kconfig
/// `FS_PKG_DIR_RESERVED` a change at or beneath [`PKG_STAGE_ROOT`] is covered
/// only by a tree rooted there or deeper: a wider tree of another row (`/fat`,
/// the shell's and the file tools') does not cover the installer's state, so
/// no image but the one whose signed row names that subtree can rewrite it,
/// whatever it is started by. Reads are not restricted.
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

/// Is a change at `path` one only the installer's trees cover
/// ([`trees_covering_for_write`])?
fn reserved_change(path: &[u8]) -> bool {
    azos_limits::FS_PKG_DIR_RESERVED
        && !cfg!(feature = "reserved-subtree-canary")
        && fat_tree_covers_path(PKG_STAGE_ROOT, path)
}

/// Is entry `i`, rooted at `root`, one of the installer's trees? A minted
/// tree is the installer's by no row: it never covers a change there,
/// whatever its path. Canary `minted-pkg-write-canary`: it covers as a
/// topology tree at that path does.
fn installers(i: usize, root: &[u8]) -> bool {
    fat_tree_covers_path(PKG_STAGE_ROOT, root) && (i < MINTED_BASE || cfg!(feature = "minted-pkg-write-canary"))
}

/// Does the tree `resource` still cover `path`, as the mask of
/// [`trees_covering`] (`write`: [`trees_covering_for_write`]) said by index?
/// A topology tree's entry is never freed, so its bit stands. A minted tree's
/// entry may have been freed and given to another path since the mask was
/// taken, so it is asked again, by a caller whose capability table's lock
/// pins the entry (a handle there names it). Canary `stale-mask-canary`: the
/// bit stands for a minted tree too.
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

/// Is `resource` a tree whose bit is set in `mask` (from [`trees_covering`])?
#[inline]
pub const fn tree_in(resource: u32, mask: u64) -> bool {
    if !is_tree_resource(resource) { return false; }
    let i = resource - TREE_RESOURCE_BASE;
    i < TABLE as u32 && mask & (1 << i) != 0
}

/// Mint a tree `Cap<File>` for `target` into `tid`.
///
/// Refused for a target [`tree_resource`] refuses, a full table, or `perms`
/// other than read and/or write.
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
