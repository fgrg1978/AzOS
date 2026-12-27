// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file renamed and then unlinked under an open handle, on the RAM volume and on FAT32.

use azos_abi::call_error::{FsError, IoError};
use azos_libsys as sys;
use ntest::{st, Tap};
use sys::fs;
use sys::Status;

use crate::record::{fat_dir, file_size, holds, ram_dir, rec, room, say, say_trees, write_rec, MAKE, REC, RW};

pub fn run(t: &mut Tap) {
    ram(t);
    fat(t);
}

/// The handle follows the rename, keeps the file after the unlink, never reaches a new file of the same name, and the entry is
/// freed at the last close. Kernel faults: an unlink that frees an open file (the handle reads another file's bytes), an orphan
/// never freed. Mutant: tmpfs `released` frees without the last reference.
fn ram(t: &mut Tap) {
    let (from, to) = (b"keep\0", b"moved\0");
    let opened = ram_dir().and_then(|dir| Some((dir, room(dir)?.entries, fs::open_at(dir, from, MAKE).ok()?)));
    let Some((dir, before, kept)) = opened.filter(|(_, _, f)| write_rec(f.as_ref(), 0, b'K', 1)) else {
        t.check(b"names: a RAM file to keep open", false, -1);
        return;
    };
    let h = kept.as_ref();
    let renamed = fs::rename_at(dir, from, to).is_ok() && write_rec(h, 0, b'K', 2);
    let seen = fs::open_at(dir, to, RW).is_ok_and(|f| holds(f.as_ref(), 0, b'K', 2));
    let gone = fs::stat_at(dir, from).err() == Some(FsError::NotFound);
    t.check(b"names: a write through a handle after a rename is in the renamed file", renamed && seen && gone, seen as isize);
    let unlinked = fs::unlink_at(dir, to);
    let serves = unlinked.is_ok() && holds(h, 0, b'K', 2) && write_rec(h, 1, b'K', 3);
    t.check(b"names: an unlinked open file still reads and writes", serves, unlinked.err().map_or(0, FsError::word));
    let fresh = fs::open_at(dir, to, MAKE);
    let alone = fresh.as_ref().is_ok_and(|f| write_rec(f.as_ref(), 0, b'N', 1) && file_size(f.as_ref()) == Some(REC as u64) && holds(f.as_ref(), 0, b'N', 1));
    let apart = alone && holds(h, 0, b'K', 2) && file_size(h) == Some(2 * REC as u64);
    t.check(b"names: a new file of the same name and the unlinked one stay apart", apart, alone as isize);
    drop(fresh);
    drop(kept);
    let _ = fs::unlink_at(dir, to);
    let after = room(dir).map_or(0, |r| r.entries);
    t.check(b"names: the unlinked file's entry is freed at its last close", after == before, after as isize - before as isize);
}

/// FAT32 knows an open file by its name: the handle follows a rename, and after an unlink it answers `CapStale` and never touches
/// the file made later under that name. Kernel fault: a handle that writes into the new file. Mutant: the VFS skips asking an open
/// file for its name again when its turn comes; canary `dcache-stale-canary` (the old name still found after the rename).
fn fat(t: &mut Tap) {
    let (from, to) = (b"NAME1.TST\0", b"NAME2.TST\0");
    let Some(dir) = fat_dir() else {
        say(b"files: names: no FAT32 directory among the row's trees", &[]);
        say_trees();
        t.check(b"names: a FAT32 file to keep open", false, -1);
        return;
    };
    let kept = match fs::open_at(dir, from, MAKE) {
        Ok(f) => f,
        Err(e) => {
            say(b"files: names: FAT32 open refused ", &[e.word() as i64]);
            t.check(b"names: a FAT32 file to keep open", false, e.word());
            return;
        }
    };
    let first = fs::write_at(kept.as_ref(), 0, &rec(b'F', 1));
    if first != Ok(REC) {
        say(b"files: names: FAT32 first record ", &[first.map_or_else(|e| e.word() as i64, |n| n as i64)]);
        t.check(b"names: a FAT32 file to keep open", false, first.map_or_else(IoError::word, |n| n as isize));
        return;
    }
    let h = kept.as_ref();
    let renamed = fs::rename_at(dir, from, to).is_ok() && write_rec(h, 1, b'F', 2);
    let seen = fs::open_at(dir, to, RW).is_ok_and(|f| holds(f.as_ref(), 0, b'F', 1) && holds(f.as_ref(), 1, b'F', 2));
    let gone = fs::stat_at(dir, from).err() == Some(FsError::NotFound);
    t.check(b"names: on FAT32 a write after a rename is in the renamed file", renamed && seen && gone, seen as isize);
    let unlinked = fs::unlink_at(dir, to).is_ok();
    let fresh = fs::open_at(dir, to, MAKE).ok().filter(|f| write_rec(f.as_ref(), 0, b'G', 1));
    let wrote = fs::write_at(h, 0, &rec(b'F', 3)).err().map_or(0, IoError::word);
    let read = fs::read_at(h, 0, &mut [0u8; REC]).err().map_or(0, IoError::word);
    let stale = st(Status::CapStale);
    say(b"files: names: FAT32 unlinked, write, read ", &[i64::from(unlinked), wrote as i64, read as i64]);
    t.check(b"names: an unlinked open FAT32 file answers CapStale", unlinked && wrote == stale && read == stale, wrote);
    let apart = fresh.as_ref().is_some_and(|f| file_size(f.as_ref()) == Some(REC as u64) && holds(f.as_ref(), 0, b'G', 1));
    t.check(b"names: the new FAT32 file of that name is untouched by the old handle", apart, 0);
    drop(fresh);
    drop(kept);
    let _ = fs::unlink_at(dir, to);
}
