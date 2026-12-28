// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Area `dirs`: what a handle on a directory lets its holder do, class by class (`DirRights`), on the boot volume and in memory.
//! Every handle is minted from the root this row holds and names the same directory; each is asked for what it may do and for
//! something it may not.

use crate::{end, spawn, st, Tap};
use azos_abi::call_error::FsError;
use azos_abi::fs::RenameMode;
use azos_abi::invoke::NODE_MMAP;
use azos_abi::mem::{MapFlags, Prot};
use azos_libsys as sys;
use sys::fs::{self, DIR_BUF_MIN};
use sys::targets::{Dir, File};
use sys::{CapRef, DirRights, OpenFlags, Status};

struct Place {
    dir: &'static [u8],
    names: [&'static [u8]; 14],
}

const MEMORY: &[u8] = if azos_limits::SHARED_TMP { sys::cstr!(b"tmp/NDIR") } else { sys::cstr!(b"tmp/captest.d/NDIR") };

const PLACES: [Place; 2] = [
    Place {
        dir: sys::cstr!(b"fat/NDIR"),
        names: [
            b"volume: the row's directory gives a handle for each class",
            b"volume: who makes a file fills it",
            b"volume: who only makes does not open a file that is there",
            b"volume: who adds writes and maps nothing else",
            b"volume: who lists opens nothing",
            b"volume: who reads lists nothing",
            b"volume: who changes makes no name",
            b"volume: a rename asks for both names",
            b"volume: only who removes removes",
            b"volume: a directory minted to be kept is lent to nobody",
            b"volume: a handle goes where its folder goes",
            b"volume: a folder that is no more has no handle",
            b"volume: a file falls with the folder it was opened through",
            b"volume: read-only file copy",
        ],
    },
    Place {
        dir: MEMORY,
        names: [
            b"memory: the row's directory gives a handle for each class",
            b"memory: who makes a file fills it",
            b"memory: who only makes does not open a file that is there",
            b"memory: who adds writes and maps nothing else",
            b"memory: who lists opens nothing",
            b"memory: who reads lists nothing",
            b"memory: who changes makes no name",
            b"memory: a rename asks for both names",
            b"memory: only who removes removes",
            b"memory: a directory minted to be kept is lent to nobody",
            b"memory: a handle goes where its folder goes",
            b"memory: a folder that is no more has no handle",
            b"memory: a file falls with the folder it was opened through",
            b"memory: read-only file copy",
        ],
    },
];

const A: &[u8] = sys::cstr!(b"A.TXT");
const B: &[u8] = sys::cstr!(b"B.TXT");
const HERE: &[u8] = sys::cstr!(b".");
const D: &[u8] = sys::cstr!(b"D");
const E: &[u8] = sys::cstr!(b"E");
const N: &[u8] = sys::cstr!(b"N");

pub fn run(t: &mut Tap) {
    for place in &PLACES {
        let done = in_place(place);
        for (i, name) in place.names.iter().enumerate() {
            t.check(name, done.map_or(false, |d| d & 1 << i != 0), done.map_or_else(|e| e.word(), |d| d as isize));
        }
    }
}

/// The checks that went well, bit `i` the one of `names[i]`. The refusal that kept them from being asked otherwise.
fn in_place(place: &Place) -> Result<u32, FsError> {
    let root = fs::root()?;
    match fs::mkdir_at(root, place.dir) {
        Ok(()) | Err(FsError::Exists) => {}
        Err(e) => return Err(e),
    }
    let mint = |rights| fs::subdir(root, place.dir, rights);
    let looker = mint(DirRights::LIST)?;
    let reader = mint(DirRights::READ)?;
    let adder = mint(DirRights::APPEND)?;
    let maker = mint(DirRights::CREATE)?;
    let changer = mint(DirRights::MODIFY)?;
    let remover = mint(DirRights::DELETE)?;
    let mover = mint(DirRights::DELETE | DirRights::CREATE)?;
    for left in [A, B] {
        let _ = fs::unlink_at(remover.as_ref(), left);
    }

    let fill = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
    let log = OpenFlags::WRITE | OpenFlags::APPEND;
    let made = fs::open_at(maker.as_ref(), A, fill).is_ok_and(|f| fs::write_at(f.as_ref(), 0, b"one").is_ok());
    let there = matches!(fs::open_at(maker.as_ref(), A, fill), Err(FsError::Exists)) && size(root, place, 3);
    let added = fs::open_at(adder.as_ref(), A, log).is_ok_and(|f| fs::append(f.as_ref(), b"two").is_ok() && !maps_shared(f.as_ref()))
        && refused(fs::open_at(adder.as_ref(), A, OpenFlags::WRITE))
        && size(root, place, 6);
    let lists = names(looker.as_ref(), A) && refused(fs::open_at(looker.as_ref(), A, OpenFlags::READ));
    let mut got = [0u8; 8];
    let reads = fs::open_at(reader.as_ref(), A, OpenFlags::READ).is_ok_and(|f| fs::read_at(f.as_ref(), 0, &mut got) == Ok(6))
        && got[..6] == *b"onetwo"
        && refused(fs::list::<DIR_BUF_MIN>(reader.as_ref(), HERE));
    let changes = fs::truncate_at(changer.as_ref(), A, 3).is_ok()
        && size(root, place, 3)
        && refused(fs::mkdir_at(changer.as_ref(), B))
        && refused(fs::open_at(changer.as_ref(), B, OpenFlags::WRITE | OpenFlags::CREATE));
    let moves = refused(fs::rename_as(maker.as_ref(), A, B, RenameMode::NoReplace))
        && refused(fs::rename_as(remover.as_ref(), A, B, RenameMode::NoReplace))
        && fs::rename_as(mover.as_ref(), A, B, RenameMode::NoReplace).is_ok()
        && names(looker.as_ref(), B);
    let removes = [&looker, &reader, &adder, &maker, &changer].iter().all(|d| refused(fs::unlink_at(d.as_ref(), B)))
        && fs::unlink_at(remover.as_ref(), B).is_ok()
        && !names(looker.as_ref(), B);
    let kept = mint(DirRights::WORK).is_ok_and(|d| {
        let lend = sys::Move::handle(sys::Role::Dir, d.raw() as u64).with_dir_rights(DirRights::VIEW);
        match spawn(b"dirs", b"none", 0, &[lend]) {
            Ok(child) => {
                end(child);
                false
            }
            Err(e) => e == st(Status::CapPerms),
        }
    });
    let (falls, copied) = file_falls(root, place)?;
    let (follows, ends) = folder(root, place)?;
    let _ = fs::rmdir_at(root, place.dir);
    let all = [true, made, there, added, lists, reads, changes, moves, removes, kept, follows, ends, falls, copied];
    Ok(all.iter().enumerate().fold(0, |acc, (i, &ok)| acc | u32::from(ok) << i))
}

/// A handle on a folder after a rename of it, with another folder at the old name, and after its removal, with another at its own.
fn folder(root: CapRef<'_, Dir>, place: &Place) -> Result<(bool, bool), FsError> {
    let work = fs::subdir(root, place.dir, DirRights::WORK)?;
    let dir = work.as_ref();
    fs::mkdir_at(dir, D)?;
    let held = fs::subdir(dir, D, DirRights::WORK)?;
    fs::rename_as(dir, D, E, RenameMode::NoReplace)?;
    fs::mkdir_at(dir, D)?;
    let follows = fs::mkdir_at(held.as_ref(), N).is_ok() && fs::stat_at(dir, sys::cstr!(b"E/N")).is_ok() && fs::stat_at(dir, sys::cstr!(b"D/N")).is_err();
    fs::rmdir_at(held.as_ref(), N)?;
    fs::rmdir_at(dir, E)?;
    fs::mkdir_at(dir, E)?;
    let ends = fs::mkdir_at(held.as_ref(), N).is_err_and(|e| e.word() == st(Status::CapStale));
    fs::rmdir_at(dir, E)?;
    fs::rmdir_at(dir, D)?;
    Ok((follows, ends))
}

/// A file opened through a handle that is taken back reads nothing more. One detached from it, and one whose folder's handle was only
/// closed, still do.
fn file_falls(root: CapRef<'_, Dir>, place: &Place) -> Result<(bool, bool), FsError> {
    let mut lent = fs::subdir(root, place.dir, DirRights::WORK | DirRights::LEND)?;
    let closed = fs::subdir(root, place.dir, DirRights::WORK)?;
    let fill = OpenFlags::READ_WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
    let tied = fs::open_at(lent.as_ref(), A, fill)?;
    let wrote = fs::write_at(tied.as_ref(), 0, b"one") == Ok(3);
    let copied = fs::open_at(lent.as_ref(), A, OpenFlags::READ_WRITE).is_ok_and(|source| {
        let Ok(read) = sys::caps::narrow(source.as_ref(), sys::CapPerms::READ, 0, 0) else { return false };
        let mut bytes = [0; 3];
        sys::caps::close(source).is_ok()
            && fs::write_at(read.as_ref(), 0, b"x").is_err_and(|e| e.word() == st(Status::CapPerms))
            && fs::read_at(read.as_ref(), 0, &mut bytes) == Ok(3) && bytes == *b"one"
    });
    let free = fs::open_at(lent.as_ref(), A, OpenFlags::READ | OpenFlags::DETACHED)?;
    let other = fs::open_at(closed.as_ref(), A, OpenFlags::READ)?;
    drop(closed);
    let ended = crate::caps::revoke_done(&mut lent);
    let mut got = [0u8; 4];
    let mut falls = fs::read_at(tied.as_ref(), 0, &mut got).is_err_and(|e| e.word() == st(Status::CapStale));
    for stays in [&free, &other] {
        falls &= fs::read_at(stays.as_ref(), 0, &mut got) == Ok(3);
    }
    fs::unlink_at(lent.as_ref(), A)?;
    Ok((wrote && ended && falls, copied))
}

fn refused<T>(r: Result<T, FsError>) -> bool {
    matches!(r, Err(FsError::Denied | FsError::Cap(_)))
}

/// Is `A` in `place` of `want` bytes, as the row's own root reads it?
fn size(root: CapRef<'_, Dir>, place: &Place, want: u64) -> bool {
    let mut path = [0u8; 64];
    let n = place.dir.len() - 1;
    path[..n].copy_from_slice(&place.dir[..n]);
    path[n] = b'/';
    path[n + 1..n + 1 + A.len()].copy_from_slice(A);
    fs::stat_at(root, &path[..n + 1 + A.len()]).is_ok_and(|s| s.size == want)
}

/// Does `dir` list `name`?
fn names(dir: CapRef<'_, Dir>, name: &[u8]) -> bool {
    let Ok(mut list) = fs::list::<DIR_BUF_MIN>(dir, HERE) else { return false };
    while let Ok(Some(e)) = list.next() {
        if e.name == &name[..name.len() - 1] {
            return true;
        }
    }
    false
}

/// Does the kernel map the file shared and writable? It stays mapped if so, and the check fails.
fn maps_shared(file: CapRef<'_, File, impl sys::rights::Rights>) -> bool {
    sys::invoke_values::<NODE_MMAP>(file.raw(), [sys::page_size() as u64, 0, Prot::READ_WRITE.bits(), MapFlags::SHARED.bits()]).0 > 0
}
