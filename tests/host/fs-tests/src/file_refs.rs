// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a `Cap<File>` stores: a reference to one open of a descriptor, good for whoever holds it until that open closes.

#![cfg(test)]

use super::{serial, vfs};
use vfs::{FsErr, ScratchFds, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};

fn open(t: &mut ScratchFds, path: &[u8]) -> i32 {
    super::vfs_open_close::vfs_once();
    let fd = vfs::vfs_open(t, path, O_RDWR | O_CREAT | O_TRUNC);
    assert!(fd >= 0);
    fd
}

/// Canary `file-no-gen-canary`: the old reference names the file opened since.
#[test]
fn closed_file_reference_stays_stale() {
    let _g = serial();
    let mut t = ScratchFds::new();
    let fd = open(&mut t, b"/tmp/ref-a");
    let old = vfs::fd_ref(&t, fd);
    assert_eq!(vfs::fd_live(&t, old), Some(fd));
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    assert_eq!(vfs::fd_live(&t, old), None, "closed");
    assert_eq!(vfs::fd_ref(&t, fd), -1, "nothing open to refer to");

    assert_eq!(open(&mut t, b"/tmp/ref-b"), fd, "the same number, another file");
    let new = vfs::fd_ref(&t, fd);
    assert_eq!(vfs::fd_live(&t, old), None, "the old reference reached the new file");
    assert_eq!(vfs::fd_live(&t, new), Some(fd));
    let twin = vfs::fd_dup(&mut t, fd);
    assert_ne!(vfs::fd_ref(&t, twin), new, "a duplicate is a reference of its own");
    for r in [-1, i32::MIN, i32::MAX, fd] {
        assert_eq!(vfs::fd_live(&t, r), None, "{r:#x} was made by no open");
    }
    for x in [fd, twin] {
        assert_eq!(vfs::vfs_close(&mut t, x), 0);
    }
    for p in [&b"/tmp/ref-a"[..], b"/tmp/ref-b"] {
        let _ = vfs::vfs_unlink(p);
    }
}

/// The owner says whose exit closes the file, not who may use it.
/// Canary `file-tid-authority-canary`: the reference dies with the change of owner, and the task it moved to is refused.
#[test]
fn moved_file_keeps_its_reference() {
    let _g = serial();
    let mut t = ScratchFds::new();
    let fd = open(&mut t, b"/tmp/ref-moved");
    vfs::fd_set_owner(&mut t, fd, 7);
    let file = vfs::fd_ref(&t, fd);
    vfs::fd_set_owner(&mut t, fd, 9);
    assert_eq!(vfs::fd_live(&t, file), Some(fd), "the task the capability moved to was refused");
    assert_eq!((vfs::fd_count_owned(&t, 7), vfs::fd_count_owned(&t, 9)), (0, 1), "the quota follows the owner");
    assert_eq!(vfs::fd_release_owned(&mut t, 7), 0);
    assert_eq!(vfs::fd_live(&t, file), Some(fd), "the first owner's exit closed it");
    assert_eq!(vfs::fd_release_owned(&mut t, 9), 1);
    assert_eq!(vfs::fd_live(&t, file), None);
    let _ = vfs::vfs_unlink(b"/tmp/ref-moved");
}

/// A file goes from its owner to a task with room, in one step, and nothing else moves it.
/// Canary `file-restamp-quota-canary`: a task whose quota is full takes one more.
#[test]
fn restamp_checks_both_ends() {
    let _g = serial();
    super::vfs_open_close::vfs_once();
    let mut t = Box::new(vfs::FdTable::new());
    let fd = vfs::vfs_open(&mut *t, b"/tmp/ref-restamp", O_RDWR | O_CREAT | O_TRUNC);
    assert!(fd >= 0);
    let file = vfs::fd_ref(&*t, fd);
    assert_eq!(vfs::fd_restamp(&mut *t, file, 7, 9), vfs::Restamp::NotOwned, "a kernel file was given away");
    vfs::fd_set_owner(&mut *t, fd, 7);
    assert_eq!(vfs::fd_restamp(&mut *t, file, 8, 9), vfs::Restamp::NotOwned, "another task's file was given away");
    assert_eq!(vfs::fd_restamp(&mut *t, file, 7, vfs::FD_NO_OWNER), vfs::Restamp::NotOwned, "given to no one");

    let mut held = Vec::new();
    for _ in 0..vfs::FDS_PER_TASK {
        let f = vfs::vfs_open(&mut *t, b"/tmp/ref-restamp", O_RDONLY);
        assert!(f >= 0);
        vfs::fd_set_owner(&mut *t, f, 9);
        held.push(f);
    }
    assert_eq!(vfs::fd_restamp(&mut *t, file, 7, 9), vfs::Restamp::OverQuota, "a full task took a file");
    assert_eq!(vfs::fd_owner(&*t, fd), Some(7), "a refused move changed the owner");

    assert_eq!(vfs::vfs_close(&mut *t, held.pop().unwrap()), 0);
    assert_eq!(vfs::fd_restamp(&mut *t, file, 7, 9), vfs::Restamp::Moved);
    assert_eq!((vfs::fd_owner(&*t, fd), vfs::fd_live(&*t, file)), (Some(9), Some(fd)), "the reference outlives the move");
    assert_eq!(vfs::fd_restamp(&mut *t, file, 7, 9), vfs::Restamp::NotOwned, "the old owner gave it twice");

    assert_eq!(vfs::vfs_close(&mut *t, fd), 0);
    assert_eq!(vfs::fd_restamp(&mut *t, file, 9, 7), vfs::Restamp::Closed, "a closed file was given away");
    assert_eq!(vfs::fd_release_owned(&mut *t, 9), held.len());
    let _ = vfs::vfs_unlink(b"/tmp/ref-restamp");
}

/// A move is undone past the quota of who had the file. One who has ended gets nothing: the caller is told to close it, and it is asked
/// only for a file that is the holder's.
///
/// Mutant `file-back-asks-nobody`: the ended owner has it again.
#[test]
fn file_back_to_its_owner() {
    let _g = serial();
    super::vfs_open_close::vfs_once();
    let mut t = Box::new(vfs::FdTable::new());
    let fd = vfs::vfs_open(&mut *t, b"/tmp/ref-back", O_RDWR | O_CREAT | O_TRUNC);
    assert!(fd >= 0);
    let file = vfs::fd_ref(&*t, fd);
    vfs::fd_set_owner(&mut *t, fd, 9);
    for _ in 0..vfs::FDS_PER_TASK {
        let f = vfs::vfs_open(&mut *t, b"/tmp/ref-back", O_RDONLY);
        assert!(f >= 0);
        vfs::fd_set_owner(&mut *t, f, 7);
    }
    let unasked = |_: u32| -> bool { panic!("asked of a file that is not the holder's") };
    assert_eq!(vfs::fd_give_back(&mut *t, file, 8, 7, unasked), vfs::GivenBack::Not);
    assert_eq!(vfs::fd_give_back(&mut *t, file, 9, 7, |o| o == 7), vfs::GivenBack::Orphan(fd));
    assert_eq!(vfs::fd_owner(&*t, fd), Some(9), "an ended task was given a file");
    assert_eq!(vfs::fd_give_back(&mut *t, file, 9, 7, |o| o != 7), vfs::GivenBack::Back);
    assert_eq!(vfs::fd_owner(&*t, fd), Some(7), "over its quota, and its own");
    assert_eq!(vfs::fd_release_owned(&mut *t, 7), vfs::FDS_PER_TASK + 1);
    assert_eq!(vfs::fd_give_back(&mut *t, file, 7, 9, unasked), vfs::GivenBack::Not, "closed");
    let _ = vfs::vfs_unlink(b"/tmp/ref-back");
}

/// An open says why it failed, and the kernel's own callers still read -1.
/// **Canary.** Answer `Err(FsErr::Io)` for a failed stat in `stream_open`: the missing name reads as a device failure.
#[test]
fn open_says_why_it_failed() {
    let _g = serial();
    super::vfs_open_close::vfs_once();
    let mut t = ScratchFds::new();
    let mut why = |root: &[u8], name: &[u8], flags| {
        let mut path = [0; vfs::OWN_PATH_MAX];
        let n = vfs::join_beneath(root, name, &mut path)?;
        vfs::vfs_open_beneath(&mut t, root, &path[..n], flags)
    };
    assert_eq!(why(b"/tmp", b"absent", O_RDONLY), Err(FsErr::NotFound));
    assert_eq!(why(b"/tmp", b"no-dir/new", O_RDWR | O_CREAT), Err(FsErr::NotFound), "its directory is missing");
    assert_eq!(why(b"/tmp", b"../etc", O_RDONLY), Err(FsErr::Invalid), "an escape");
    assert_eq!(vfs::vfs_mkdir(b"/tmp/ref-dir"), Ok(()));
    assert_eq!(why(b"/tmp", b"ref-dir", O_RDONLY), Err(FsErr::IsDir));
    let _ = vfs::vfs_rmdir(b"/tmp/ref-dir");
    for i in 0..vfs::SCRATCH_FDS {
        assert_eq!(why(b"/tmp", b"ref-full", O_RDWR | O_CREAT), Ok(i as i32));
    }
    assert_eq!(why(b"/tmp", b"ref-full", O_RDONLY), Err(FsErr::TableFull));
    assert_eq!(vfs::vfs_open(&mut t, b"/tmp/absent", O_RDONLY), -1);
    for fd in 0..vfs::SCRATCH_FDS {
        assert_eq!(vfs::vfs_close(&mut t, fd as i32), 0);
    }
    let _ = vfs::vfs_unlink(b"/tmp/ref-full");
}

/// The record and the size of what is open, under whatever name.
/// Canary `file-append-rewrites-canary`: the log's handle cuts the log.
#[test]
fn open_file_sets_its_size() {
    let _g = serial();
    super::vfs_open_close::fresh_volume();
    super::vfs_open_close::vfs_once();
    for base in ["/tmp", "/fat"] {
        let (path, log) = (format!("{base}/SIZE.TXT"), format!("{base}/LOG.TXT"));
        let mut t = ScratchFds::new();
        let fd = open(&mut t, path.as_bytes());
        assert_eq!(vfs::vfs_write(&mut t, fd, b"hello".as_ptr(), 5), 5);
        let file = vfs::fd_open_file(&t, fd).unwrap();
        assert_eq!(file.stat().map(|s| (s.size, s.is_dir)), Ok((5, false)), "{base}");
        assert_eq!(file.set_size(2), Ok(()));
        assert_eq!((file.stat().unwrap().size, vfs::vfs_stat(path.as_bytes()).unwrap().size), (2, 2), "{base}");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert!(vfs::fd_open_file(&t, fd).is_none(), "closed");

        let fd = vfs::vfs_open(&mut t, log.as_bytes(), vfs::O_WRONLY | O_CREAT | vfs::O_APPEND);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"line".as_ptr(), 4), 4);
        let file = vfs::fd_open_file(&t, fd).unwrap();
        assert_eq!(file.set_size(0), Err(FsErr::Invalid), "{base}: a handle that only adds cut its file");
        assert_eq!(file.stat().unwrap().size, 4, "{base}");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        for p in [&path, &log] {
            assert_eq!(vfs::vfs_unlink(p.as_bytes()), Ok(()));
        }
    }
}

/// A fork gives the child a duplicate, with a reference of its own; what they share is the open.
/// Canary `open-id-per-fd-canary`: the child starts the file again.
#[test]
fn duplicates_are_one_open() {
    let _g = serial();
    super::vfs_open_close::fresh_volume();
    super::vfs_open_close::vfs_once();
    let mut t = ScratchFds::new();
    let fd = open(&mut t, b"/tmp/ONE.TXT");
    let twin = vfs::fd_dup(&mut t, fd);
    let id = vfs::fd_open_id(&t, fd).unwrap();
    assert_eq!(vfs::fd_open_id(&t, twin), Some(id));
    let again = open(&mut t, b"/tmp/ONE.TXT");
    assert_ne!(vfs::fd_open_id(&t, again), Some(id), "another open of the same file");
    for f in [fd, twin, again] { assert_eq!(vfs::vfs_close(&mut t, f), 0); }
    assert_eq!(vfs::fd_open_id(&t, twin), None);
    let next = open(&mut t, b"/tmp/ONE.TXT");
    assert_ne!(vfs::fd_open_id(&t, next), Some(id), "the slot holds a later open");
    assert_eq!(vfs::vfs_close(&mut t, next), 0);
    assert_eq!(vfs::vfs_unlink(b"/tmp/ONE.TXT"), Ok(()));
}

/// The number of an open passes 2^32: every open is still a file of its own.
///
/// Mutant: `open-number-32-bits`.
#[test]
fn opens_pass_32_bits() {
    let _g = serial();
    super::vfs_open_close::fresh_volume();
    super::vfs_open_close::vfs_once();
    vfs::vfs_opens_reach(u64::from(u32::MAX) - 1);
    let names = ["/tmp/N0", "/tmp/N1", "/tmp/N2", "/tmp/N3"];
    let mut t = ScratchFds::new();
    let fds = names.map(|n| open(&mut t, n.as_bytes()));
    for (fd, n) in fds.into_iter().zip(names) {
        assert_eq!(vfs::vfs_write(&mut t, fd, n.as_ptr(), n.len()), n.len() as i32);
    }
    for (i, (fd, n)) in fds.into_iter().zip(names).enumerate() {
        let file = vfs::fd_open_file(&t, fd).unwrap();
        assert_eq!(file.set_size(i as u64), Ok(()), "{n}");
        assert_eq!(vfs::vfs_stat(n.as_bytes()).unwrap().size, i as u64, "{n}");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(vfs::vfs_unlink(n.as_bytes()), Ok(()));
    }
}
