// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The calls that make a handle on a folder, and the two that change the names of folders: a rename and a removal. They keep the
//! handles right ([`azos_caps::file_cap`]): the changed names are closed while the file system works, and what it did is told after.

use azos_abi::cap::DirRights;
use azos_abi::fs::RenameMode;
use azos_caps::file_cap::Refused;

use crate::dir_gate::{admit_rename, allow, allow_change, name_in_root, two_names_in_root, Need};
use crate::handlers::{caller_root, errno_for_file_err, fs_for, JOINED, JOINED_TO};
use crate::name_lease::{NameAndPath, NameAndTwoPaths};

/// `once` until no rename has the names it asks for. Its `Err` is what to wait for: it holds nothing by then, so whoever waits for
/// this call goes on.
fn until_free(mut once: impl FnMut() -> Result<i64, u32>) -> i64 {
    loop {
        match once() {
            Ok(r) => return r,
            Err(seen) => azos_caps::file_cap::wait(seen),
        }
    }
}

/// `NODE_SUBDIR`: a0 = the directory (a `Cap<Dir>`), a1 = a NUL-terminated
/// name beneath it, a2 = the classes ([`DirRights`]), none the directory lacks.
/// Mints, into the caller's own table, a `Cap<Dir>` for that
/// subdirectory: a child of the directory's capability in the warrant tree
/// (its caveats, deadline and revocation), a tree of its own in the region
/// reserved for minted ones. Returns the raw handle; `Unsupported` without
/// Kconfig `FS_SUBDIR_CAPS`, `Invalid` for a bit that names no class, none,
/// or a name that is not strictly beneath the directory (`.`, `a/..`, an
/// escape; the root itself is minted only from a row's own grant of it, to look in and lend: [`mints_root`]), `NameTooLong`, the filesystem's answer for a missing name
/// (`NotFound`) and `NotDir` for one that is not a directory, `CapPerms` for
/// rights the directory lacks (one a row granted may take them from another tree
/// of the caller that covers the name, and the handle is then that tree's child) or one that changes the installer's subtree
/// ([`azos_caps::file_cap::mint_may_write`]), `TableFull` when no handle or no
/// minted tree is left.
///
/// The name is asked of the filesystem beneath the DIRECTORY's root, as a
/// stat is: a backend that follows links keeps the lookup beneath it.
pub fn sys_subdir_typed(dir_raw: u64, name_ptr: u64, rights: u64) -> i64 {
    use azos_abi::error::Status;
    let want = match DirRights::from_bits(rights) {
        Some(r) if r != DirRights::NONE => r,
        _ => return Status::Invalid.to_syscall_ret(),
    };
    until_free(|| mint_subdir(dir_raw, name_ptr, want))
}

/// One try of [`sys_subdir_typed`]. `Err`: a rename has the name, and the caller, which holds nothing now, waits for it and tries again.
fn mint_subdir(dir_raw: u64, name_ptr: u64, want: DirRights) -> Result<i64, u32> {
    use azos_abi::error::Status;
    let mut paths = NameAndPath::empty();
    let floor = match name_in_root(dir_raw, azos_abi::invoke::NODE_SUBDIR, name_ptr, false, &mut paths, JOINED) {
        Ok(f) => f,
        Err(e) => return Ok(e),
    };
    // After the handle is resolved, so a stale one answers as it does for every
    // op of the table whether or not the option is built.
    if !azos_limits::FS_SUBDIR_CAPS && !cfg!(feature = "subdir-option-ignored-canary") {
        return Ok(Status::Unsupported.to_syscall_ret());
    }
    // Canary `subdir-naive-join-canary`: the name is appended to the root as
    // written, `..` and an absolute name included.
    #[cfg(feature = "subdir-naive-join-canary")]
    {
        let root_len = floor.with_path(<[u8]>::len).unwrap_or(0);
        let sep = usize::from(root_len > 1);
        let room = root_len + sep + paths.name().len();
        let _ = paths.write_with(JOINED, room, |name, out| {
            let _ = floor.with_path(|root| out[..root_len].copy_from_slice(root));
            out[root_len..root_len + sep].fill(b'/');
            let len = name.len().min(out.len() - root_len - sep);
            out[root_len + sep..root_len + sep + len].copy_from_slice(&name[..len]);
            Ok(root_len + sep + len)
        });
    }
    let path = paths.get(JOINED);
    let itself = path == floor.of(path) && !cfg!(feature = "subdir-self-canary");
    if itself && !azos_caps::file_cap::is_root(path) {
        return Ok(Status::Invalid.to_syscall_ret());
    }
    if want.changes() && !azos_caps::file_cap::mint_may_write(path) {
        return Ok(errno_for_file_err(azos_caps::cap::CapError::MissingPerms));
    }
    let tid = azos_sched::current_task_tid();
    // Looked at before an entry is made; `mint_subtree` decides under the lock.
    let dir = match crate::caps::open_handle(tid, dir_raw) { Ok(h) => h, Err(e) => return Ok(e) };
    let held = azos_caps::cap_store::with_table(tid, |t| t.dir_rights(dir)).flatten();
    // Canary `subdir-rights-kept-canary`: the handle gets the directory's
    // rights whatever was asked.
    let want = match held {
        Some(p) if cfg!(feature = "subdir-rights-kept-canary") => p,
        _ => want,
    };
    // The handle hangs under the capability that has the rights: the directory's, or the row's own tree that covers the name.
    let dir = match held {
        Some(p) if !p.allows(want) => match allow(dir_raw, path, false, Need::All(want), azos_abi::invoke::NODE_SUBDIR) { Ok(j) => j.handle, Err(e) => return Ok(e) },
        _ => dir,
    };
    if itself {
        let parent = azos_caps::cap_store::with_table(tid, |t| t.peek_raw(dir)).flatten().map(|(_, _, r)| r);
        if !parent.is_some_and(|r| mints_root(r, want)) {
            return Ok(Status::Invalid.to_syscall_ret());
        }
    }
    let ops = match fs_for(&mut paths) { Ok(o) => o, Err(e) => return Ok(e) };
    let path = paths.get(JOINED);
    // The entry comes first: a rename that starts while the file system is asked waits for it, and takes the entry along.
    let (resource, _held) = match azos_caps::file_cap::mint_tree(path, azos_caps::cap_store::domain_key_of(tid)) {
        Ok(made) => made,
        Err(Refused::Moving(seen)) => return Err(seen),
        Err(Refused::Full) => return Ok(Status::TableFull.to_syscall_ret()),
        Err(Refused::NoMemory) => return Ok(Status::NoMemory.to_syscall_ret()),
    };
    // Asked only now, so a refusal does not say whether the name is there. The root is a directory whatever is mounted.
    match if itself { Ok(azos_abi::fs::NodeKind::Dir) } else { ops.stat_beneath(caller_root(floor.of(path)), path).map(|st| st.kind) } {
        Ok(azos_abi::fs::NodeKind::Dir) => {}
        Ok(_) => return Ok(Status::NotDir.to_syscall_ret()),
        Err(e) => return Ok(e),
    }
    Ok(match azos_caps::cap_store::mint_subtree(tid, dir, resource, want) {
        Ok(h) => crate::caps::seal_ret(tid, h),
        Err(e) => errno_for_file_err(e),
    })
}

/// What a tree on the root itself may be minted with: to look in, and to lend once ([`crate::spawn_handoff`] hands it on to
/// look in only). Every file is beneath it, so no change goes with it.
const ROOT_LENT: DirRights = DirRights::VIEW.union(DirRights::LEND);

/// May the tree `parent`, through which the root itself is named, give a tree on it with `want`? Only the topology's own
/// grant of the root: a tree minted on it, lent or not, gives no other.
///
/// Canary `root-mint-minted-canary`: a minted root gives one too. Canary `root-mint-write-canary`: with any classes.
fn mints_root(parent: u32, want: DirRights) -> bool {
    use azos_caps::file_cap::{is_minted_resource, is_root, with_root};
    let granted = !is_minted_resource(parent) || cfg!(feature = "root-mint-minted-canary");
    let looks = ROOT_LENT.allows(want) || cfg!(feature = "root-mint-write-canary");
    granted && looks && with_root(parent, is_root) == Some(true)
}

/// `NODE_UNLINKAT` with `UNLINK_DIR`: remove the empty directory `name` beneath `dir`.
pub(crate) fn sys_rmdirat(dir_raw: u64, name_ptr: u64) -> i64 {
    until_free(|| remove_dir(dir_raw, name_ptr))
}

/// One try to remove a directory: the handles on it and on what was under it end. `Err` as [`mint_subdir`]'s.
fn remove_dir(dir_raw: u64, name_ptr: u64) -> Result<i64, u32> {
    use azos_abi::invoke::NODE_UNLINKAT;
    let mut paths = NameAndPath::empty();
    let floor = match name_in_root(dir_raw, NODE_UNLINKAT, name_ptr, true, &mut paths, JOINED) { Ok(f) => f, Err(e) => return Ok(e) };
    if let Err(e) = allow_change(dir_raw, paths.get(JOINED), true, DirRights::DELETE, NODE_UNLINKAT) { return Ok(e); }
    let ops = match fs_for(&mut paths) { Ok(o) => o, Err(e) => return Ok(e) };
    let path = paths.get(JOINED);
    let folders = match names_held(ops, path, &[])? { Ok(f) => f, Err(e) => return Ok(e) };
    let r = ops.rmdir(caller_root(floor.of(path)), path);
    if r == 0 || changed_or_not(r) {
        folders.removed();
    }
    Ok(r)
}

/// An error of the medium can come after the name changed on it. Nobody knows then where the folders are, so their handles end.
fn changed_or_not(r: i64) -> bool {
    r == azos_abi::error::Status::Io.to_syscall_ret()
}

/// The folders at and under `from`, and `to`, for a change of directory names about to be made: every other call beneath them has
/// ended and none starts until the answer is dropped. The outer `Err` is [`mint_subdir`]'s.
fn names_held(ops: &dyn crate::file_ops::FileOps, from: &[u8], to: &[u8]) -> Result<Result<azos_caps::file_cap::Moving, i64>, u32> {
    match azos_caps::file_cap::hold_names(from, to, ops.names_fold(from)) {
        Ok(held) => Ok(Ok(held)),
        Err(Refused::Moving(seen)) => Err(seen),
        Err(_) => Ok(Err(azos_abi::error::Status::NoMemory.to_syscall_ret())),
    }
}

/// [`sys_renameat_as`], replacing a file.
pub fn sys_renameat(dir_raw: u64, from_ptr: u64, to_ptr: u64) -> i64 {
    sys_renameat_as(dir_raw, from_ptr, to_ptr, RenameMode::Replace as u64)
}

/// `NODE_RENAMEAT`: rename `from` to `to`, both beneath `dir`, within one
/// mounted filesystem, as `mode` says ([`admit_rename`]: what each end needs).
pub fn sys_renameat_as(dir_raw: u64, from_ptr: u64, to_ptr: u64, mode: u64) -> i64 {
    let Some(mode) = RenameMode::from_word(mode) else { return azos_abi::error::Status::Invalid.to_syscall_ret() };
    until_free(|| rename_names(dir_raw, from_ptr, to_ptr, mode))
}

/// One try of [`sys_renameat_as`]: the handles on a folder that moved, and on those under it, go along. `Err` as [`mint_subdir`]'s.
fn rename_names(dir_raw: u64, from_ptr: u64, to_ptr: u64, mode: RenameMode) -> Result<i64, u32> {
    let mut paths = NameAndTwoPaths::empty();
    let floor = match two_names_in_root(dir_raw, azos_abi::invoke::NODE_RENAMEAT, [from_ptr, to_ptr], &mut paths, [JOINED, JOINED_TO]) {
        Ok(f) => f,
        Err(e) => return Ok(e),
    };
    let mode = match admit_rename(dir_raw, paths.get(JOINED), paths.get(JOINED_TO), mode) { Ok(m) => m, Err(e) => return Ok(e) };
    let ops = match fs_for(&mut paths) { Ok(o) => o, Err(e) => return Ok(e) };
    let (from, to) = (paths.get(JOINED), paths.get(JOINED_TO));
    let folders = match names_held(ops, from, to)? { Ok(f) => f, Err(e) => return Ok(e) };
    let r = ops.rename_as(caller_root(floor.of(from)), from, to, mode);
    if r == 0 {
        folders.renamed(mode == RenameMode::Exchange);
    } else if changed_or_not(r) {
        folders.removed();
    }
    Ok(r)
}
