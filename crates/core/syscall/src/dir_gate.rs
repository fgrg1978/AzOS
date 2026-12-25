// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who may do what to a name beneath a directory: the class each op asks ([`DirRights`]) and the capability that answers for it.
//!
//! A directory that was minted or lent answers alone, with the classes its maker chose. The directories one topology row grants
//! complete each other: the read-only root names a file and a write tree of the row changes it. Every refusal comes before the
//! file system is asked, so it does not say whether the name is there.
//!
//! A call holds the folder it names beneath ([`Floor`]) until the file system has answered, so a rename or a removal elsewhere never
//! puts another folder under its name in between ([`azos_caps::file_cap::hold_names`]).

use azos_abi::cap::{ty, CapHandle, CapPerms, DirRights};
use azos_abi::error::Status;
use azos_abi::fs::{NodeKind, OpenFlags, RenameMode};
use azos_abi::invoke::{NODE_OPENAT, NODE_RENAMEAT};
use azos_caps::cap::{targets::File, Cap, CapError};
use azos_caps::cap_store::{is_granted_tree, net_scope::Under, uses, with_table, Call};
use azos_caps::file_cap::{self, covers, is_minted_resource, is_tree_resource, Found, Pin};
use azos_sched::current_task_tid;

use crate::caps::open_handle;
use crate::handlers::{errno_for_file_err, record_cap_denial, untyped_write_contained, E_CONTAINED};
use crate::name_lease::Paths;

/// The directory a call names beneath, held where it is, and where its path ends in the joined ones.
pub(crate) struct Floor {
    pin: Pin,
    len: usize,
    /// A revoke of a directory this call uses waits until it is over.
    _call: Call,
}

impl Floor {
    /// The directory's path, which `path`, joined to it, starts with.
    pub(crate) fn of<'a>(&self, path: &'a [u8]) -> &'a [u8] {
        &path[..self.len.min(path.len())]
    }

    #[cfg(feature = "subdir-naive-join-canary")]
    pub(crate) fn with_path<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.pin.with_path(f)
    }
}

/// Whose directories may answer.
#[derive(Clone, Copy)]
pub(crate) enum Who {
    /// This one, minted or lent.
    One(CapHandle),
    /// Every one the caller's row granted.
    Row,
    /// Every one the caller has: a program that names files by absolute path.
    #[cfg_attr(not(feature = "personality-linux"), expect(dead_code, reason = "Only the Linux personality names files with no directory"))]
    Any,
}

impl Who {
    fn counts(self, handle: CapHandle, resource: u32) -> bool {
        match self {
            Who::One(h) => h == handle,
            Who::Row => !is_minted_resource(resource),
            Who::Any => true,
        }
    }
}

/// What an op asks of a directory: every class of one set, or any class of it.
#[derive(Clone, Copy)]
pub(crate) enum Need {
    All(DirRights),
    Any(DirRights),
}

impl Need {
    /// To say what a name is, one has to be allowed to see it or to read it.
    pub(crate) const STAT: Self = Self::Any(DirRights::VIEW);
    pub(crate) const LIST: Self = Self::All(DirRights::LIST);

    fn met_by(self, held: DirRights) -> bool {
        match self {
            Self::All(r) => held.allows(r),
            Self::Any(r) => held.meets(r),
        }
    }

    fn changes(self) -> bool {
        matches!(self, Self::All(r) if r.changes())
    }

    /// The part the capability's own check knows: it is what containment and a weak table refuse.
    fn perms(self) -> CapPerms {
        match self {
            Self::All(r) => r.perms(),
            Self::Any(_) => CapPerms::NONE,
        }
    }
}

/// The capability that answers for an op, what it gives, and where its root ends in the path asked about.
pub(crate) struct Judge {
    pub handle: CapHandle,
    pub rights: DirRights,
    /// Read by the Linux personality; a native open keeps to its [`Floor`].
    #[cfg(feature = "personality-linux")]
    pub root_len: usize,
    /// The folder of a minted one, held for a caller that has no [`Floor`].
    _pin: Option<Pin>,
}

/// Who judges what is done through the directory `dir_raw`: itself alone when it was minted or lent, so another tree of the caller
/// never widens it, and the row's when the row granted it. A handle that is gone meanwhile judges alone too, and admits nothing.
pub(crate) fn judges(dir_raw: u64) -> Result<Who, i64> {
    let tid = current_task_tid();
    let dir = open_handle(tid, dir_raw)?;
    Ok(if is_granted_tree(tid, dir) { Who::Row } else { Who::One(dir) })
}

/// The tree the caller holds that covers `path` (`strict`: `path` is an entry of the tree, not its root), gives `need` and
/// resolves for `op`: every caveat of its warrant, an op mask against `op`'s class, a quota, a receipt. Every covering tree is
/// tried in turn, so a masked one does not hide an unmasked one; `Some(Err)` is the refusal of the last that was tried, `None`
/// that none covers the path with the classes asked. Only the directories `who` counts are asked.
///
/// The one of [`Who::One`] is held by the call already, and a row's directory is a place. With [`Who::Any`] a minted one is held before
/// its path is read, and waited for when a rename has it: the caller holds nothing then.
pub(crate) fn judge(path: &[u8], strict: bool, need: Need, op: u16, who: Who) -> Option<Result<Judge, CapError>> {
    loop {
        let mut moving = None;
        // A hold ends outside the table's lock: it may have a rename to wake.
        let mut moved: Option<Pin> = None;
        let found = with_table(current_task_tid(), |t| {
            let mut last = None;
            for handle in t.handles_where(ty::FILE, |r, _, _| is_tree_resource(r)) {
                let Some((_, _, resource)) = t.peek_raw(handle).filter(|&(_, _, r)| who.counts(handle, r)) else { continue };
                let look = || covers(resource, path, strict, need.changes());
                let Some(root_len) = look() else { continue };
                let Some(rights) = t.dir_rights(handle).filter(|&held| need.met_by(held)) else { continue };
                if let Err(e) = t.get_op(Cap::<File>::from_raw(handle), need.perms(), op) {
                    last = Some(Err(e));
                    continue;
                }
                let mut judge = Judge { handle, rights, #[cfg(feature = "personality-linux")] root_len, _pin: None };
                if let Who::Any = who {
                    match file_cap::pin(resource) {
                        Found::Here(pin) if look() == Some(root_len) => judge._pin = Some(pin),
                        Found::Here(pin) => {
                            moved = Some(pin);
                            return None;
                        }
                        Found::Moving(seen) => {
                            moving = Some(seen);
                            continue;
                        }
                        Found::Gone => continue,
                    }
                }
                uses(current_task_tid(), handle);
                return Some(Ok(judge));
            }
            last
        })
        .flatten();
        let again = moved.take().is_some();
        match (found, moving) {
            (None, _) if again => {}
            // The one that moves may allow what another refused.
            (None | Some(Err(_)), Some(seen)) => file_cap::wait(seen),
            (found, _) => return found,
        }
    }
}

/// The capability that allows `need` on the joined `path` for `op`, asked through the directory `dir_raw`. The directory itself was
/// resolved for `op` when the name was joined ([`name_in_root`]), so what it gives to look or read is not counted again. `CapPerms`
/// when nothing gives it, `Contained` for a change while containment is armed.
pub(crate) fn allow(dir_raw: u64, path: &[u8], strict: bool, need: Need, op: u16) -> Result<Judge, i64> {
    answer(ask(dir_raw, path, strict, need, op)?, need)
}

fn ask(dir_raw: u64, path: &[u8], strict: bool, need: Need, op: u16) -> Result<Option<Result<Judge, CapError>>, i64> {
    let tid = current_task_tid();
    let handle = open_handle(tid, dir_raw)?;
    if !need.changes() {
        if let Some(rights) = with_table(tid, |t| t.dir_rights(handle)).flatten().filter(|&held| need.met_by(held)) {
            return Ok(Some(Ok(Judge { handle, rights, #[cfg(feature = "personality-linux")] root_len: 0, _pin: None })));
        }
    }
    Ok(judge(path, strict, need, op, judges(dir_raw)?))
}

fn answer(judged: Option<Result<Judge, CapError>>, need: Need) -> Result<Judge, i64> {
    match judged {
        Some(Ok(_)) if need.changes() && untyped_write_contained() => Err(E_CONTAINED),
        Some(Ok(j)) => Ok(j),
        Some(Err(e)) => Err(errno_for_file_err(e)),
        None => Err(errno_for_file_err(CapError::MissingPerms)),
    }
}

/// [`allow`] for the ops that change the names of a tree or a file by its name. `strict`: `path` is an ENTRY of the tree (make,
/// remove, rename: the directory it is in is what changes); otherwise the tree's root counts too (truncate: the file itself).
/// `Invalid` for a path with a `.` or `..` component (the check does not resolve them, so it does not accept them); `Denied`,
/// recorded, when nothing gives the classes; the capability's own refusal when its caveats refuse `op`. Kernel tasks pass.
pub(crate) fn allow_change(dir_raw: u64, path: &[u8], strict: bool, need: DirRights, op: u16) -> Result<(), i64> {
    if azos_sched::current_user_pt() == 0 {
        return Ok(());
    }
    if !file_cap::path_is_plain(path) {
        return Err(Status::Invalid.to_syscall_ret());
    }
    match judge(path, strict, Need::All(need), op, judges(dir_raw)?) {
        Some(Ok(_)) if untyped_write_contained() => Err(E_CONTAINED),
        Some(Ok(_)) => Ok(()),
        Some(Err(e)) => Err(errno_for_file_err(e)),
        None => {
            record_cap_denial(ty::FILE, 0, true);
            Err(Status::Denied.to_syscall_ret())
        }
    }
}

/// An open that may go on: the flags the file system gets, whether the file may be handed on, and what it keeps of the directory it is
/// opened through, whose child it is.
pub(crate) struct Admitted {
    pub flags: OpenFlags,
    pub lend: bool,
    pub under: Under,
}

/// What a file opened through the directory `dir` keeps of it. With [`OpenFlags::DETACHED`] it does not fall with `dir`, which asks
/// that every directory that judged the open may be lent (`lend`).
pub(crate) fn hangs(dir: CapHandle, flags: OpenFlags, lend: bool) -> Result<Under, i64> {
    let beside = flags.contains(OpenFlags::DETACHED);
    if beside && !lend {
        return Err(errno_for_file_err(CapError::MissingPerms));
    }
    let under = azos_caps::cap_store::made_under(current_task_tid(), dir, beside).map_err(errno_for_file_err);
    // Canary `opened-file-is-a-root-canary`: a revoke of `dir` leaves the file open.
    if cfg!(feature = "opened-file-is-a-root-canary") { under.map(|_| Under::NONE) } else { under }
}

/// May `path` be opened as `flags` say through `dir_raw`? What it reads and what it changes may be given by two directories of one
/// row. Who may make names and not touch what is there opens a name only if it is free ([`OpenFlags::NEW`]).
pub(crate) fn admit_open(dir_raw: u64, path: &[u8], flags: OpenFlags) -> Result<Admitted, i64> {
    let need = flags.needs().ok_or(Status::Invalid.to_syscall_ret())?;
    let changes = need.intersection(DirRights::CHANGES);
    let dir = open_handle(current_task_tid(), dir_raw)?;
    let mut admitted = Admitted { flags: flags.without(OpenFlags::DETACHED), lend: true, under: Under::NONE };
    if need.meets(DirRights::READ) {
        admitted.lend &= allow(dir_raw, path, true, Need::All(DirRights::READ), NODE_OPENAT)?.rights.meets(DirRights::LEND);
    }
    if changes == DirRights::NONE {
        admitted.under = hangs(dir, flags, admitted.lend)?;
        return Ok(admitted);
    }
    let mut need = Need::All(changes);
    let mut judged = ask(dir_raw, path, true, need, NODE_OPENAT)?;
    if judged.is_none() && changes.meets(DirRights::CREATE) && changes != DirRights::CREATE {
        admitted.flags = admitted.flags.without(OpenFlags::TRUNCATE) | OpenFlags::NEW;
        need = Need::All(DirRights::CREATE);
        judged = ask(dir_raw, path, true, need, NODE_OPENAT)?;
    }
    admitted.lend &= answer(judged, need)?.rights.meets(DirRights::LEND);
    admitted.under = hangs(dir, flags, admitted.lend)?;
    Ok(admitted)
}

/// The directory a path is in.
fn parent(path: &[u8]) -> &[u8] {
    &path[..path.iter().rposition(|&b| b == b'/').unwrap_or(0)]
}

/// May `from` become `to` as `mode` says? The name that goes needs [`DirRights::DELETE`], the one that comes
/// [`DirRights::CREATE`], and a file replaced has a name that goes too: without the class for it the rename is made only onto a
/// free name. A file that changes directory needs [`DirRights::READ`] as well, or it could be taken to where it can be read. What the
/// caller's directories let be listed or read at the new name, and at a place beneath it, has to be so at the old one: a rename shows
/// nothing that was hidden.
/// The mode the file system is asked for.
pub(crate) fn admit_rename(dir_raw: u64, from: &[u8], to: &[u8], mode: RenameMode) -> Result<RenameMode, i64> {
    let gate = |path: &[u8], need: DirRights| allow_change(dir_raw, path, true, need, NODE_RENAMEAT);
    let read = if parent(from) == parent(to) { DirRights::NONE } else { DirRights::READ };
    if mode == RenameMode::Exchange {
        let both = DirRights::DELETE | DirRights::CREATE | read;
        gate(from, both)?;
        gate(to, both)?;
        shows_no_more(to, from)?;
        return shows_no_more(from, to).map(|()| mode);
    }
    gate(from, DirRights::DELETE | read)?;
    shows_no_more(from, to)?;
    if mode == RenameMode::Replace && azos_sched::current_user_pt() != 0 {
        let both = DirRights::CREATE | DirRights::DELETE;
        let replaces = judge(to, true, Need::All(both), NODE_RENAMEAT, judges(dir_raw)?);
        if !matches!(replaces, Some(Ok(_))) {
            return gate(to, DirRights::CREATE).map(|()| RenameMode::NoReplace);
        }
    }
    gate(to, DirRights::CREATE).map(|()| mode)
}

/// Would `from` be listed or read at `to`, or at a place beneath it, where it is not today? Every directory of the caller counts on both
/// sides, also when the rename goes through one that judges alone: what is put at `to` is seen through all of them. Whether a folder
/// or a file moves is not asked: the answer would be about a name nothing lets the caller see. `Denied`, recorded.
fn shows_no_more(from: &[u8], to: &[u8]) -> Result<(), i64> {
    if azos_sched::current_user_pt() == 0 {
        return Ok(());
    }
    let kept = with_table(current_task_tid(), |t| {
        let trees = || {
            t.handles_where(ty::FILE, |r, _, _| is_tree_resource(r))
                .filter(|&h| !t.is_void(h))
                .filter_map(|h| Some((t.peek_raw(h)?.2, t.dir_rights(h)?.intersection(DirRights::VIEW))))
        };
        trees().all(|(tree, shows)| {
            let mut rest = [0; file_cap::TREE_PATH_MAX];
            let Some(n) = file_cap::reaches(tree, to, &mut rest) else { return true };
            let shown = trees().filter(|&(r, _)| file_cap::covers_beneath(r, from, &rest[..n])).fold(DirRights::NONE, |all, (_, v)| all | v);
            shown.allows(shows)
        })
    })
    .unwrap_or(false);
    if kept {
        return Ok(());
    }
    record_cap_denial(ty::FILE, 0, true);
    Err(Status::Denied.to_syscall_ret())
}

/// What the directories `who` counts give on `path` together. A presence test: it charges no quota and leaves no receipt.
fn rights_over(path: &[u8], strict: bool, who: Who) -> DirRights {
    with_table(current_task_tid(), |t| {
        t.handles_where(ty::FILE, |r, _, _| is_tree_resource(r))
            .filter(|&h| !t.is_void(h) && t.peek_raw(h).is_some_and(|(_, _, r)| who.counts(h, r) && covers(r, path, strict, false).is_some()))
            .filter_map(|h| t.dir_rights(h))
            .fold(DirRights::NONE, DirRights::union)
    })
    .unwrap_or(DirRights::NONE)
}

/// What a stat says the caller may do with `path`, a `kind` ([`azos_abi::fs::Stat::rights`]). For a file the tree must cover it as an
/// entry, as an open asks; for a directory the tree may be the directory itself.
///
/// Canary `rights-always-rw-canary`: every name reports `READ | WRITE`.
pub(crate) fn entry_rights(path: &[u8], kind: NodeKind, who: Who) -> CapPerms {
    if cfg!(feature = "rights-always-rw-canary") {
        return CapPerms::RW;
    }
    let dir = kind == NodeKind::Dir;
    let held = rights_over(path, !dir, who);
    let (read, write) = if dir {
        (DirRights::VIEW, DirRights::CREATE | DirRights::DELETE)
    } else {
        (DirRights::READ, DirRights::MODIFY | DirRights::APPEND)
    };
    let bit = |any: DirRights, p: CapPerms| if held.meets(any) { p } else { CapPerms::NONE };
    bit(read, CapPerms::READ).union(bit(write, CapPerms::WRITE))
}

/// The directory the capability `cap_raw` names, held: a tree `Cap<File>` that resolves for `op` (its op mask
/// names the op's class), whatever classes it gives. A `Cap<File>` that names a descriptor is not a directory (`CapKind`), as a
/// tree is not a descriptor. `CapStale` for a folder that is no more. Waits, holding nothing, while a rename has the folder.
pub(crate) fn dir_held(cap_raw: u64, op: u16) -> Result<Pin, i64> {
    let tid = current_task_tid();
    let handle = open_handle(tid, cap_raw)?;
    uses(tid, handle);
    loop {
        // Held under the table's lock: the handle pins its entry, so a close racing this call cannot free it first.
        let found = with_table(tid, |t| {
            let held = match t.peek_raw(handle) {
                Some((kind, _, r)) if kind == ty::FILE && is_tree_resource(r) => match file_cap::pin(r) {
                    Found::Moving(seen) => return Err(seen),
                    held => Some(held),
                },
                _ => None,
            };
            Ok((t.get_op(Cap::<File>::from_raw(handle), CapPerms::NONE, op), held))
        });
        return match found {
            Some(Err(seen)) => {
                file_cap::wait(seen);
                continue;
            }
            Some(Ok((Ok(_), Some(Found::Here(pin))))) => Ok(pin),
            Some(Ok((Ok(_), Some(_)))) => Err(Status::CapStale.to_syscall_ret()),
            Some(Ok((Ok(_), None))) => Err(errno_for_file_err(CapError::WrongKind)),
            Some(Ok((Err(e), _))) => Err(errno_for_file_err(e)),
            None => Err(Status::Invalid.to_syscall_ret()),
        };
    }
}

/// The name `name_ptr` beneath the directory the `Cap<Dir>` `dir_raw` names,
/// joined into buffer `at` of `paths`: what every `*at` op and an open act on.
/// The answer is the directory, held while it lives.
/// Any class names beneath a directory; what may be done with the name is asked after ([`allow`], [`allow_change`]).
/// The name stays beneath (`join_beneath`,
/// `RESOLVE_BENEATH`): an absolute name, or a `..` that climbs above the
/// directory, is `Invalid` before the filesystem sees anything. An `entry`
/// (the name an op creates, removes, renames or truncates) whose last
/// component is `.` or `..` is `Invalid` too: it names a directory by the way
/// to it, not an entry of one. `Fault` for a name the caller cannot read,
/// `NameTooLong` for a name or a join longer than a path may be.
pub(crate) fn name_in_root<const N: usize>(
    dir_raw: u64, op: u16, name_ptr: u64, entry: bool, paths: &mut Paths<N>, at: usize,
) -> Result<Floor, i64> {
    // Before the hold: a page of the caller's that is not there would keep a rename waiting. Its refusal comes after the directory's.
    let named = take_name(name_ptr, entry, paths);
    let mut floor = floor_of(dir_raw, op)?;
    named?;
    beneath(&mut floor, paths, at)?;
    Ok(floor)
}

/// [`name_in_root`] for two entries beneath one directory, joined into the buffers `at`.
pub(crate) fn two_names_in_root<const N: usize>(
    dir_raw: u64, op: u16, names: [u64; 2], paths: &mut Paths<N>, at: [usize; 2],
) -> Result<Floor, i64> {
    let second = take_name(names[1], true, paths).and_then(|()| paths.put_by(at[1]));
    let first = take_name(names[0], true, paths);
    let mut floor = floor_of(dir_raw, op)?;
    first?;
    beneath(&mut floor, paths, at[0])?;
    second?;
    paths.recall(at[1]);
    beneath(&mut floor, paths, at[1])?;
    Ok(floor)
}

/// The directory a call names beneath, held, and the call begun.
fn floor_of(dir_raw: u64, op: u16) -> Result<Floor, i64> {
    let call = Call::begin();
    Ok(Floor { pin: dir_held(dir_raw, op)?, len: 0, _call: call })
}

/// The caller's name into the name buffer of `paths`.
fn take_name<const N: usize>(name_ptr: u64, entry: bool, paths: &mut Paths<N>) -> Result<(), i64> {
    if name_ptr == 0 {
        return Err(Status::Fault.to_syscall_ret());
    }
    paths.copy(name_ptr)?;
    if entry && matches!(paths.name().split(|&b| b == b'/').filter(|c| !c.is_empty()).last(), Some(b".") | Some(b"..")) {
        return Err(Status::Invalid.to_syscall_ret());
    }
    Ok(())
}

fn beneath<const N: usize>(floor: &mut Floor, paths: &mut Paths<N>, at: usize) -> Result<(), i64> {
    floor.len = paths.join_held(at, &floor.pin)?;
    let path = paths.get(at);
    scratch_reach(floor.of(path), path)
}

/// A row's private scratch is reached only through a tree of the caller's
/// that is at or beneath the scratch root and covers `path`, never through
/// a wider directory such as the read-only root
/// ([`azos_caps::file_cap::scratch_guarded`]); `CapPerms` otherwise, recorded.
pub(crate) fn scratch_reach(root: &[u8], path: &[u8]) -> Result<(), i64> {
    if !file_cap::scratch_guarded(root, path) {
        return Ok(());
    }
    let held = with_table(current_task_tid(), |t| {
        t.holds_kind_where(ty::FILE, CapPerms::NONE, |r| is_tree_resource(r) && file_cap::scratch_covers(r, path))
    })
    .unwrap_or(false);
    if held { Ok(()) } else { Err(errno_for_file_err(CapError::MissingPerms)) }
}

/// Scratches a listing names at most, and the longest name of one: a row's directory is no longer.
const OWN_SCRATCHES: usize = 4;
const SCRATCH_NAME: usize = file_cap::TREE_PATH_MAX;

/// What a listing of the scratch root shows: the caller's own scratches. The names of the other rows' say which programs run.
pub(crate) struct ScratchNames {
    hide: bool,
    own: [([u8; SCRATCH_NAME], usize); OWN_SCRATCHES],
}

impl ScratchNames {
    /// For the listing of `path` through a directory at `root`.
    pub(crate) fn of(root: &[u8], path: &[u8]) -> Self {
        let mut names = Self { hide: false, own: [([0; SCRATCH_NAME], 0); OWN_SCRATCHES] };
        if path != file_cap::SCRATCH_ROOT || !file_cap::scratch_guarded(root, b"/tmp/x") {
            return names;
        }
        names.hide = true;
        let mut n = 0;
        with_table(current_task_tid(), |t| {
            for (_, _, r) in t.handles_where(ty::FILE, |r, _, _| is_tree_resource(r)).filter_map(|h| t.peek_raw(h)) {
                let _ = file_cap::with_root(r, |tree| {
                    let Some(name) = scratch_name(tree).filter(|name| name.len() <= SCRATCH_NAME) else { return };
                    if n < OWN_SCRATCHES && !names.own[..n].iter().any(|(o, l)| o[..*l] == *name) {
                        names.own[n].0[..name.len()].copy_from_slice(name);
                        names.own[n].1 = name.len();
                        n += 1;
                    }
                });
            }
        });
        names
    }

    pub(crate) fn shows(&self, name: &[u8]) -> bool {
        !self.hide || self.own.iter().any(|(o, l)| *l != 0 && o[..*l] == *name)
    }
}

/// The name under the scratch root a tree at `tree` is in.
fn scratch_name(tree: &[u8]) -> Option<&[u8]> {
    tree.strip_prefix(file_cap::SCRATCH_ROOT)?.strip_prefix(b"/")?.split(|&b| b == b'/').next()
}
const _: () = assert!(matches!(file_cap::SCRATCH_ROOT, b"/tmp"));
