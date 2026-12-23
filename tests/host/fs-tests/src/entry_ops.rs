// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Renames that replace nothing or swap two entries, and times set by name, on every writable backend.

#![cfg(test)]

use super::{serial, vfs};
use azos_abi::fs::RenameMode::{Exchange, NoReplace, Replace};
use vfs::{FsErr, ScratchFds, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, ROOT_DIR};

fn put(path: &str, data: &[u8]) {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path.as_bytes(), O_WRONLY | O_CREAT | O_TRUNC);
    assert!(fd >= 0, "{path}");
    assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

fn get(path: &str) -> Option<Vec<u8>> {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path.as_bytes(), O_RDONLY);
    if fd < 0 { return None; }
    let mut b = vec![0u8; 64];
    let n = vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), b.len());
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    b.truncate(usize::try_from(n).unwrap());
    Some(b)
}

/// In the directory `at`, which is made and removed. `swaps`: the backend exchanges.
pub(super) fn renames_as_asked(at: &str, swaps: bool) {
    let p = |n: &str| format!("{at}/{n}");
    let go = |a: &str, b: &str, mode| vfs::vfs_rename_as(ROOT_DIR, p(a).as_bytes(), p(b).as_bytes(), mode);
    assert_eq!(vfs::vfs_mkdir(at.as_bytes()), Ok(()));
    put(&p("A.TXT"), b"aaa");
    put(&p("B.TXT"), b"b");
    assert_eq!(vfs::vfs_mkdir(p("D").as_bytes()), Ok(()));
    put(&p("D/IN.TXT"), b"inner");

    for taken in ["B.TXT", "A.TXT", "D"] {
        assert_eq!(go("A.TXT", taken, NoReplace), Err(FsErr::Exists), "{at}: onto {taken}");
    }
    assert_eq!((get(&p("A.TXT")).as_deref(), get(&p("B.TXT")).as_deref()), (Some(&b"aaa"[..]), Some(&b"b"[..])), "{at}: a refusal changed a file");
    assert_eq!(go("GONE.TXT", "N.TXT", NoReplace), Err(FsErr::NotFound), "{at}");
    assert_eq!(go("A.TXT", "N.TXT", NoReplace), Ok(()), "{at}: a free name");
    assert_eq!((get(&p("A.TXT")), get(&p("N.TXT")).as_deref()), (None, Some(&b"aaa"[..])), "{at}");

    if swaps {
        assert_eq!(go("N.TXT", "GONE.TXT", Exchange), Err(FsErr::NotFound), "{at}: nothing to swap with");
        assert_eq!(go("N.TXT", "D/IN.TXT", Exchange), Ok(()), "{at}");
        assert_eq!((get(&p("N.TXT")).as_deref(), get(&p("D/IN.TXT")).as_deref()), (Some(&b"inner"[..]), Some(&b"aaa"[..])), "{at}");
        assert_eq!(go("D", "D/IN.TXT", Exchange), Err(FsErr::Invalid), "{at}: a directory into itself");
        assert_eq!(go("D/IN.TXT", "D", Exchange), Err(FsErr::Invalid), "{at}: nor the other way");
        assert_eq!(go("B.TXT", "D", Exchange), Ok(()), "{at}: a file and a directory");
        assert_eq!((get(&p("D")).as_deref(), get(&p("B.TXT/IN.TXT")).as_deref()), (Some(&b"b"[..]), Some(&b"aaa"[..])), "{at}");
        assert_eq!(go("B.TXT", "D", Exchange), Ok(()), "{at}: and back");
    } else {
        assert_eq!(go("N.TXT", "B.TXT", Exchange), Err(FsErr::Unsupported), "{at}: never in two steps");
        assert_eq!((get(&p("N.TXT")).as_deref(), get(&p("B.TXT")).as_deref()), (Some(&b"aaa"[..]), Some(&b"b"[..])), "{at}");
    }
    assert_eq!(go("N.TXT", "B.TXT", Replace), Ok(()), "{at}");
    for n in ["B.TXT", "D/IN.TXT"] {
        assert_eq!(vfs::vfs_unlink(p(n).as_bytes()), Ok(()), "{at}/{n}");
    }
    assert_eq!(vfs::vfs_rmdir(p("D").as_bytes()), Ok(()));
    assert_eq!(vfs::vfs_rmdir(at.as_bytes()), Ok(()));
}

/// Set the times of a file in `at`, and what a stat says then. A later write stamps it as ever.
pub(super) fn times_as_set(at: &str, keeps_atime: bool) {
    let path = format!("{at}/TIME.TXT");
    put(&path, b"t");
    let set = |a, m| vfs::vfs_set_times_beneath(ROOT_DIR, path.as_bytes(), a, m);
    let stat = || vfs::vfs_stat(path.as_bytes()).unwrap();
    const S: u64 = 1_000_000_000;
    let (noon, day) = (1_700_049_600u64, 1_600_041_600u64);
    assert_eq!(set(Some(day / 86_400 * 86_400 * S), Some(noon * S)), Ok(()));
    assert_eq!(stat().mtime, noon, "{at}");
    if keeps_atime { assert_eq!(stat().atime, day / 86_400 * 86_400, "{at}"); }
    assert_eq!(set(None, None), Ok(()));
    assert_eq!(stat().mtime, noon, "{at}: a time kept as it is changed");
    assert_eq!((stat().size, get(&path).as_deref()), (1, Some(&b"t"[..])), "{at}: the file's bytes");
    assert_eq!(vfs::vfs_set_times_beneath(ROOT_DIR, format!("{at}/NONE.TXT").as_bytes(), None, Some(S)), Err(FsErr::NotFound));
    assert_eq!(vfs::vfs_unlink(path.as_bytes()), Ok(()));
}

/// Canary `rename-noreplace-canary`: the FAT32 rename replaces the file it was told to spare.
/// **Canary.** Drop the `beneath` test of the exchange in `TmpFs::rename_as`: a directory ends inside itself.
#[test]
fn rename_modes_hold() {
    let _g = serial();
    super::vfs_open_close::fresh_volume();
    super::vfs_open_close::vfs_once();
    renames_as_asked("/tmp/ren", true);
    renames_as_asked("/fat/REN", false);
}

/// **Canary.** Swap the date and the time words in the FAT32 `set_times`: the stat says another year.
#[test]
fn times_are_set_by_name() {
    let _g = serial();
    super::vfs_open_close::fresh_volume();
    super::vfs_open_close::vfs_once();
    times_as_set("/fat", true);
    put("/tmp/untimed", b"");
    assert_eq!(vfs::vfs_set_times_beneath(ROOT_DIR, b"/tmp/untimed", Some(1), Some(1)), Ok(()), "a time not kept is no error");
    assert_eq!(vfs::vfs_unlink(b"/tmp/untimed"), Ok(()));
}
