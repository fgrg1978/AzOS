// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An open that may only make a file (`O_EXCL`): it takes a free name and leaves a taken one as it was, on every writable file
//! system. And a file opened to append is not one a shared writable map may be made of.

use super::super::vfs::{self, FileSystem, FsErr, ScratchFds, O_APPEND, O_CREAT, O_EXCL, O_RDWR, O_TRUNC, O_WRONLY};
use super::super::{l11b, serial, tmpfs::TMPFS_TMP, tmpfs_h, truncate_grow, vfs_open_close, vfs_p2};

const EXISTS: i32 = FsErr::Exists.errno() as i32;

fn setup() {
    truncate_grow::mount_big_volume();
    vfs_open_close::vfs_once();
}

/// `f` with the page cache and without, on a volume and in memory.
fn each_way(f: impl Fn(&[u8])) {
    let _g = serial();
    for cached in [false, true] {
        for path in [&b"/fat/NEW.BIN"[..], b"/tmp/new.bin"] {
            setup();
            let _c = cached.then(|| l11b::install(1024, 64));
            f(path);
            let _ = vfs::vfs_unlink(path);
            vfs_p2::clear_tmpfs();
        }
    }
}

fn write(path: &[u8], flags: u32, data: &[u8]) -> Result<(), i32> {
    let mut t = ScratchFds::new();
    // As ring 3 opens: `vfs_open` answers -1 whatever the reason.
    let fd = vfs::vfs_open_beneath(&mut t, b"/", path, flags).map_err(|e| e.errno() as i32)?;
    assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    Ok(())
}

fn read(path: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    match vfs::vfs_read_whole(path, &mut buf, 4096, &mut |_| {}) {
        vfs::WholeFile::Read(n) => buf[..n].to_vec(),
        _ => panic!("{} does not read", String::from_utf8_lossy(path)),
    }
}

#[test]
fn taken_name_left_alone() {
    each_way(|path| {
        assert_eq!(write(path, O_WRONLY | O_CREAT | O_EXCL, b"first"), Ok(()), "a free name is taken");
        for flags in [O_WRONLY | O_CREAT | O_EXCL, O_WRONLY | O_CREAT | O_EXCL | O_TRUNC, O_RDWR | O_CREAT | O_EXCL] {
            assert_eq!(write(path, flags, b"other"), Err(EXISTS), "{flags:#x}");
        }
        assert_eq!(read(path), b"first");
        assert_eq!(write(path, O_WRONLY | O_CREAT, b"F"), Ok(()), "without it the file there is opened");
        assert_eq!(read(path), b"First");
    });
}

/// The file system itself refuses, whatever looked first: two that make one name do not both make it.
#[test]
fn tmpfs_refuses_taken_name() {
    let _g = serial();
    vfs_p2::clear_tmpfs();
    tmpfs_h::write(b"there", b"kept").unwrap();
    let new = TMPFS_TMP.key_for(b"new").expect("a legal name");
    assert_eq!(TMPFS_TMP.create_new(&new), Ok(()));
    assert_eq!(TMPFS_TMP.create_new(&new), Err(FsErr::Exists), "the key was taken while the name was free");
    assert_eq!(TMPFS_TMP.create_new(&TMPFS_TMP.key_for(b"there").unwrap()), Err(FsErr::Exists));
    let mut b = [0u8; 8];
    assert_eq!(tmpfs_h::read(b"there", &mut b), Ok(4));
    vfs_p2::clear_tmpfs();
}

#[test]
fn append_handle_maps_nothing_writable() {
    each_way(|path| {
        assert_eq!(write(path, O_WRONLY | O_CREAT, b"log"), Ok(()));
        for (flags, writes) in [(O_RDWR, true), (O_RDWR | O_APPEND, false), (O_WRONLY | O_APPEND, false), (0, false)] {
            let mut t = ScratchFds::new();
            let fd = vfs::vfs_open(&mut t, path, flags);
            assert!(fd >= 0, "{flags:#x}");
            assert_eq!(vfs::fd_file_backing(&t, fd).expect("a file").1, writes, "{flags:#x}");
            vfs::vfs_close(&mut t, fd);
        }
    });
}
