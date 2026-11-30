// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two opens of one file share one page-cache source. The open's mode decides `writable`.
#![cfg(test)]

use super::pagecache::PageSource;
use super::{serial, vfs};
use azos_mm::pager::{fill_page, write_back_page};
use vfs::{O_CREAT, O_RDONLY, O_RDWR};

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|p| (p % 251 + 1) as u8).collect()
}

/// A blank FAT32 volume at `/fat`. Another mount would take a slot other suites count on.
fn volume() {
    super::vfs_open_close::fresh_volume();
}

fn make(root: &[u8], name: &[u8], data: &[u8]) {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open_at(&mut t, root, name, O_CREAT | O_RDWR);
    assert!(fd >= 0, "create {:?}", String::from_utf8_lossy(name));
    assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

fn page_source_of<const N: usize>(t: &vfs::FdTableN<N>, fd: i32) -> Option<PageSource> {
    super::pagecache::page_source(t, fd)
}

fn same_backing(a: &PageSource, b: &PageSource) -> bool {
    a.backing as *const dyn azos_mm::pager::PageBacking as *const () as usize
        == b.backing as *const dyn azos_mm::pager::PageBacking as *const () as usize
}

#[test]
fn two_opens_of_a_file_name_one_source() {
    let _g = serial();
    volume();
    make(b"/fat", b"ONE.BIN", &bytes(5000));
    make(b"/fat", b"TWO.BIN", &bytes(10));
    let mut t = vfs::ScratchFds::new();
    let a = vfs::vfs_open_at(&mut t, b"/fat", b"ONE.BIN", O_RDWR);
    let b = vfs::vfs_open_at(&mut t, b"/fat", b"ONE.BIN", O_RDONLY);
    let c = vfs::vfs_open_at(&mut t, b"/fat", b"TWO.BIN", O_RDONLY);
    assert!(a >= 0 && b >= 0 && c >= 0);
    let (sa, sb, sc) = (page_source_of(&t, a).unwrap(), page_source_of(&t, b).unwrap(), page_source_of(&t, c).unwrap());
    assert_eq!(sa.key, sb.key, "one file, one name in the cache");
    assert_ne!(sa.key, sc.key, "two files, two names");
    assert!(same_backing(&sa, &sb) && same_backing(&sa, &sc), "one filesystem, one backing value");
    assert_eq!((sa.size, sc.size), (5000, 10), "the size is the file's now");
    for fd in [a, b, c] {
        vfs::vfs_close(&mut t, fd);
    }
}

#[test]
fn a_read_only_open_is_not_writable() {
    let _g = serial();
    volume();
    make(b"/fat", b"PERM.BIN", &bytes(100));
    let mut t = vfs::ScratchFds::new();
    let rw = vfs::vfs_open_at(&mut t, b"/fat", b"PERM.BIN", O_RDWR);
    let ro = vfs::vfs_open_at(&mut t, b"/fat", b"PERM.BIN", O_RDONLY);
    assert!(page_source_of(&t, rw).unwrap().writable);
    assert!(!page_source_of(&t, ro).unwrap().writable, "a shared writable mapping needs a descriptor opened for writing");
    for fd in [rw, ro] {
        vfs::vfs_close(&mut t, fd);
    }
}

#[test]
fn a_fat32_file_has_a_source_and_a_read_only_stream_is_not_writable() {
    let _g = serial();
    volume();
    make(b"/fat", b"MM.BIN", &bytes(3 * 512 + 7));
    let mut t = vfs::ScratchFds::new();
    let rw = vfs::vfs_open_at(&mut t, b"/fat", b"MM.BIN", O_RDWR);
    let ro = vfs::vfs_open_at(&mut t, b"/fat", b"MM.BIN", O_RDONLY);
    assert!(rw >= 0 && ro >= 0);
    let (a, b) = (page_source_of(&t, rw).unwrap(), page_source_of(&t, ro).unwrap());
    assert_eq!(a.key, b.key, "the write open and the read-only stream name one file");
    assert!(same_backing(&a, &b));
    assert_eq!((a.size, b.size), (3 * 512 + 7, 3 * 512 + 7));
    assert!(a.writable && !b.writable);

    let want = bytes(3 * 512 + 7);
    let mut page = vec![0u8; 512];
    fill_page(a.backing, &a.key, 512, a.size, &mut page).unwrap();
    assert_eq!(page, want[512..1024]);
    let mut last = vec![0xFFu8; 512];
    fill_page(a.backing, &a.key, 3 * 512, a.size, &mut last).unwrap();
    assert_eq!(&last[..7], &want[3 * 512..]);
    assert!(last[7..].iter().all(|&p| p == 0));
    let mut edit = last.clone();
    edit[0] ^= 0x5A;
    write_back_page(a.backing, &a.key, 3 * 512, a.size, &edit).unwrap();
    assert_eq!(page_source_of(&t, rw).unwrap().size, 3 * 512 + 7, "a write-back lengthened the file");
    assert_eq!(super::vfs_open_close::on_disk(b"MM.BIN")[3 * 512], want[3 * 512] ^ 0x5A);
    for fd in [rw, ro] {
        vfs::vfs_close(&mut t, fd);
    }
}

#[test]
fn what_is_not_a_backend_file_has_no_source() {
    let _g = serial();
    volume();
    let mut t = vfs::ScratchFds::new();
    let file = vfs::vfs_open_at(&mut t, b"/", b"mmap_root", O_CREAT | O_RDWR);
    assert!(file >= 0);
    assert!(page_source_of(&t, file).is_some(), "a root file is page-cached");
    assert!(vfs::vfs_open_at(&mut t, b"/", b"tmp", O_RDONLY) < 0);
    assert!(page_source_of(&t, -1).is_none());
    assert!(page_source_of(&t, 1_000_000).is_none());
    let gone = file;
    vfs::vfs_close(&mut t, file);
    vfs::vfs_unlink(b"/mmap_root").unwrap();
    assert!(page_source_of(&t, gone).is_none(), "a closed descriptor");
}
