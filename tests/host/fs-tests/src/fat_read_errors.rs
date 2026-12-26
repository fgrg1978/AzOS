// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A read the medium fails is an error at every layer: never an end of file, an absent name or a page of zeros. The file system never
//! answers a short count for it. A descriptor does, for the bytes before the bad place, and the read that starts there is the error.

#![cfg(test)]

use super::image::*;
use super::pagecache::FsPageBacking;
use super::{fat32, serial, vfs};
use azos_mm::pager::{fill_page, PageBacking, PageIoError, PageKey};
use fs_test_drivers::{disk_bad_sector, disk_fail_after, disk_peek, disk_stats};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use vfs::{FileStat, FileSystem, FsErr, InodeKey, ScratchFds, WholeFile};

use fat32::FAT32_FS as FAT;

const EOC: u32 = 0x0FFF_FFFF;
const ATTR_FILE: u8 = 0x20;
const ATTR_DIR: u8 = 0x10;

/// The clusters of `FRAG.BIN`, one sector each: runs of two and single ones.
const CHAIN: [u32; 6] = [3, 4, 7, 6, 10, 11];
const SIZE: usize = 5 * SECTOR + 100;
const PATH: &[u8] = b"/fat/FRAG.BIN";

fn content() -> Vec<u8> {
    (0..SIZE).map(|p| (p % 251 + 1) as u8).collect()
}

fn dirent(img: &mut [u8], cluster: u32, slot: usize, name83: &[u8; 11], attr: u8, first: u32, size: u32) {
    let off = cluster_sector(&Geom::default(), cluster) * SECTOR + slot * 32;
    img[off..off + 11].copy_from_slice(name83);
    img[off + 11] = attr;
    img[off + 20..off + 22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
    img[off + 26..off + 28].copy_from_slice(&(first as u16).to_le_bytes());
    img[off + 28..off + 32].copy_from_slice(&size.to_le_bytes());
}

fn frag_image() -> Vec<u8> {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    dirent(&mut img, 2, 0, b"FRAG    BIN", ATTR_FILE, CHAIN[0], SIZE as u32);
    let data = content();
    for (i, &c) in CHAIN.iter().enumerate() {
        set_fat(&mut img, &g, c, CHAIN.get(i + 1).copied().unwrap_or(EOC));
        let part = &data[i * SECTOR..SIZE.min((i + 1) * SECTOR)];
        let at = cluster_sector(&g, c) * SECTOR;
        img[at..at + part.len()].copy_from_slice(part);
    }
    img
}

/// `img` mounted with nothing of it in the sector cache.
fn load(img: &[u8]) {
    super::swap_medium(img.to_vec());
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    super::vfs_open_close::vfs_once();
    for s in 0..Geom::default().total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
}

fn bad_cluster(c: u32) {
    disk_bad_sector(cluster_sector(&Geom::default(), c) as u64);
}

fn key(name: &[u8]) -> InodeKey {
    FAT.key_for(name).expect("a legal 8.3 name")
}

/// **Canary** `fat-short-read-ok-canary`: the bytes before the bad sector, as if the file ended there.
#[test]
fn bad_sector_is_an_error() {
    let _g = serial();
    let (img, data) = (frag_image(), content());
    for (i, &c) in CHAIN.iter().enumerate() {
        load(&img);
        bad_cluster(c);
        let k = key(b"frag.bin");
        let st = FAT.stat(&k).expect("the directory reads");
        let mut buf = vec![0u8; SIZE];
        assert_eq!(FAT.read_at(&k, 0, &mut buf), Err(FsErr::Io), "read_at, cluster {i}");
        assert_eq!(FAT.read_at_handle(&k, FAT.read_handle(st.cookie), st.size, 0, &mut buf), Err(FsErr::Io), "read_at_handle, cluster {i}");
        assert_eq!(FAT.read_all(&k, &st, &mut buf), Err(FsErr::Io), "read_all, cluster {i}");
        assert_eq!(FAT.read_at(&k, 0, &mut buf[..i * SECTOR]), Ok(i * SECTOR), "what is before it reads");
        assert!(buf[..i * SECTOR] == data[..i * SECTOR]);
    }
}

/// A sector that does not read and was written since: the bytes wait in the cache, and a run over it is whole.
///
/// **Mutants** `fat-bad-sector-fails-its-run`, `fat-single-read-skips-cache`.
#[test]
fn cached_bytes_replace_bad_sector() {
    let _g = serial();
    let mut data = content();
    load(&frag_image());
    let k = key(b"frag.bin");
    // The second of the two contiguous clusters the chain starts with.
    let bad = SECTOR..2 * SECTOR;
    data[bad.clone()].fill(0xEE);
    assert_eq!(FAT.write_at(&k, bad.start as u64, &data[bad.clone()]), Ok(SECTOR));
    let on_medium = disk_peek(cluster_sector(&Geom::default(), CHAIN[1]) as u64).unwrap();
    assert_ne!(on_medium[..], data[bad], "precondition: only the cache has them");
    bad_cluster(CHAIN[1]);
    fat32::fat32_cache_invalidate(cluster_sector(&Geom::default(), CHAIN[0]) as u32);
    let mut buf = vec![0u8; SIZE];
    assert_eq!(FAT.read_at(&k, 0, &mut buf), Ok(SIZE));
    assert!(buf == data);
}

#[test]
fn broken_chain_is_an_error() {
    let _g = serial();
    let g = Geom::default();
    // End of chain too soon, a free cluster, one past the volume.
    for next in [EOC, 0, 0x0FFF_0000] {
        let mut img = frag_image();
        set_fat(&mut img, &g, CHAIN[2], next);
        load(&img);
        let k = key(b"frag.bin");
        let mut buf = vec![0u8; SIZE];
        assert_eq!(FAT.read_at(&k, 0, &mut buf), Err(FsErr::Io), "next {next:#x}");
        assert_eq!(FAT.read_at(&k, 4 * SECTOR as u64, &mut buf[..10]), Err(FsErr::Io), "next {next:#x}, past the break");
        let st = FAT.stat(&k).unwrap();
        assert_eq!(FAT.read_all(&k, &st, &mut buf), Err(FsErr::Io), "read_all, next {next:#x}");
    }
}

/// Every device read a lookup and a whole read make fails in turn, and every one after it.
#[test]
fn every_failed_read_is_io() {
    let _g = serial();
    let (img, data) = (frag_image(), content());
    let mut failures = 0;
    for n in 0..200 {
        load(&img);
        disk_fail_after(disk_stats().0 + n);
        let k = key(b"frag.bin");
        let mut buf = vec![0u8; SIZE + 10];
        match FAT.read_at(&k, 0, &mut buf) {
            Ok(got) => {
                assert!(buf[..got] == data[..], "read {n} failed and {got} bytes were served");
                assert!(failures > CHAIN.len() / 2, "the reads reach the device");
                return;
            }
            Err(e) => assert_eq!(e, FsErr::Io, "read {n}"),
        }
        assert!(matches!(FAT.stat(&k), Ok(_) | Err(FsErr::Io)), "read {n}: a name that could not be read is not absent");
        failures += 1;
    }
    panic!("the read never finished");
}

/// From any start the good bytes come, up to the bad sector exactly, and the ones after it read.
///
/// **Canary** `vfs-read-error-eof-canary`: 0, the end of the file. **Mutants** `vfs-bad-sector-hides-the-rest`, `fat-bad-start-is-end`.
#[test]
fn bad_sector_fails_vfs_read() {
    let _g = serial();
    let img = frag_image();
    for flags in [vfs::O_RDONLY, vfs::O_RDWR] {
        load(&img);
        bad_cluster(CHAIN[3]);
        let (bad, data) = (3 * SECTOR, content());
        let mut t = ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, PATH, flags);
        assert!(fd >= 0, "open");
        let mut buf = vec![0u8; SIZE];
        for start in [0, 100, SECTOR, bad - 1] {
            assert_eq!(vfs::vfs_lseek(&mut t, fd, start as i64, vfs::SEEK_SET), start as i64);
            let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), SIZE);
            assert_eq!(n, (bad - start) as i32, "flags {flags:#x}, from {start}");
            assert!(buf[..bad - start] == data[start..bad], "flags {flags:#x}, from {start}");
            for _ in 0..2 {
                assert_eq!(vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), SIZE), -1, "flags {flags:#x}, at the bad sector");
                assert_eq!(t.off(fd), bad as u64, "the offset does not move");
            }
        }
        let after = bad + SECTOR;
        assert_eq!(vfs::vfs_lseek(&mut t, fd, after as i64, vfs::SEEK_SET), after as i64);
        assert_eq!(vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), SIZE), (SIZE - after) as i32);
        assert!(buf[..SIZE - after] == data[after..]);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    }
}

#[test]
fn read_past_end_is_zero() {
    let _g = serial();
    load(&frag_image());
    let k = key(b"frag.bin");
    let mut buf = [0u8; 64];
    assert_eq!(FAT.read_at(&k, SIZE as u64, &mut buf), Ok(0));
    assert_eq!(FAT.read_at(&k, 1 << 40, &mut buf), Ok(0));
    assert_eq!(FAT.read_at(&k, SIZE as u64 - 10, &mut buf), Ok(10));
    assert_eq!(FAT.read_at(&key(b"nope.bin"), 0, &mut buf), Err(FsErr::Stale), "a name that is gone has no end");
}

/// What exec, the signed configuration and the key records read with.
/// **Canary** `whole-read-prefix-canary`: `Read` with the bytes before the failure.
#[test]
fn whole_read_all_or_failed() {
    let _g = serial();
    let (img, data) = (frag_image(), content());
    let whole = |len: usize| {
        let (mut buf, mut seen) = (vec![0u8; len], Vec::new());
        let r = vfs::vfs_read_whole(PATH, &mut buf, SECTOR, &mut |b| seen.extend_from_slice(b));
        if r == WholeFile::Read(SIZE) { assert!(buf[..SIZE] == data[..] && seen == data); }
        r
    };
    for &c in &CHAIN {
        load(&img);
        bad_cluster(c);
        assert_eq!(whole(SIZE + 10), WholeFile::Failed, "cluster {c}");
    }
    load(&img);
    bad_cluster(2);
    assert_eq!(whole(SIZE + 10), WholeFile::Failed, "an unreadable directory is not an absent file");

    load(&img);
    assert_eq!(whole(SIZE + 10), WholeFile::Read(SIZE));
    assert_eq!(whole(SIZE), WholeFile::Read(SIZE), "exactly full");
    assert_eq!(whole(SIZE - 1), WholeFile::TooLarge);
    assert_eq!(vfs::vfs_read_whole(b"/fat/NOPE.BIN", &mut [0u8; 8], 8, &mut |_| {}), WholeFile::Absent);
}

/// The boot reads its configuration and its topology with this, and judges them as unreadable when it says `Failed`.
/// Mutants `owned-read-no-heap-absent`, `owned-read-keeps-failed-bytes`, `owned-read-too-large-emptied`.
#[test]
fn no_heap_is_a_failed_read() {
    let _g = serial();
    let (img, data) = (frag_image(), content());
    load(&img);
    // No allocator has this much, so the reservation itself is refused.
    let none = isize::MAX as usize;
    assert_eq!(vfs::vfs_read_owned(PATH, none), (WholeFile::Failed, vec![]));
    assert_eq!(vfs::vfs_read_owned(b"/fat/NOPE.BIN", none), (WholeFile::Failed, vec![]), "not known to be absent");
    assert_eq!(vfs::vfs_read_owned(PATH, SIZE + 10), (WholeFile::Read(SIZE), data.clone()));
    assert_eq!(vfs::vfs_read_owned(PATH, SIZE - 1), (WholeFile::TooLarge, data[..SIZE - 1].to_vec()));
    assert_eq!(vfs::vfs_read_owned(b"/fat/NOPE.BIN", 8), (WholeFile::Absent, vec![]));
    load(&img);
    bad_cluster(CHAIN[1]);
    assert_eq!(vfs::vfs_read_owned(PATH, SIZE + 10), (WholeFile::Failed, vec![]));
}

#[test]
fn unreadable_page_not_filled() {
    let _g = serial();
    let (img, data) = (frag_image(), content());
    let back = FsPageBacking::new(&FAT);
    for g in [SECTOR, 2 * SECTOR] {
        for (i, &c) in CHAIN.iter().enumerate() {
            load(&img);
            bad_cluster(c);
            let pk = PageKey(key(b"frag.bin").bytes);
            for at in (0..SIZE).step_by(g) {
                let mut page = vec![0xFFu8; g];
                let r = fill_page(&back, &pk, at as u64, SIZE as u64, &mut page);
                if (at..at + g).contains(&(i * SECTOR)) {
                    assert_eq!(r, Err(PageIoError::Io), "page {at} of {g}, bad cluster {i}");
                } else {
                    assert_eq!(r, Ok(()), "page {at} of {g}, bad cluster {i}");
                    let n = g.min(SIZE - at);
                    assert!(page[..n] == data[at..at + n] && page[n..].iter().all(|&b| b == 0));
                }
            }
        }
    }
}

/// A file system that is not the volume: `read_at` serves `served` of `size` bytes, `stat` answers `stat`.
struct Fake {
    served: usize,
    stat: Result<u64, FsErr>,
}

static CREATED: AtomicU32 = AtomicU32::new(0);

impl FileSystem for Fake {
    fn fs_type(&self) -> u32 { 0x4641 }
    fn mount(&self) -> Result<(), FsErr> { Ok(()) }
    fn sync(&self) -> Result<(), FsErr> { Ok(()) }
    fn follows_links(&self) -> bool { false }
    fn streaming(&self) -> bool { true }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        let mut k = InodeKey { bytes: [0; vfs::INODE_KEY_LEN] };
        k.bytes[..name.len()].copy_from_slice(name);
        Some(k)
    }
    fn stat(&self, _: &InodeKey) -> Result<FileStat, FsErr> { self.stat.map(|size| FileStat::file(size, 0)) }
    fn read_all(&self, k: &InodeKey, _: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> { self.read_at(k, 0, dst) }
    fn write_all(&self, _: &InodeKey, _: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, _: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn read_at(&self, _: &InodeKey, off: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        let n = dst.len().min(self.served.saturating_sub(off as usize));
        dst[..n].fill(0x5A);
        Ok(n)
    }
    fn write_at(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_inside(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn create(&self, _: &InodeKey) -> Result<(), FsErr> {
        CREATED.fetch_add(1, SeqCst);
        Ok(())
    }
}

/// **Canary** `page-short-fill-canary`: the first page is taken, 100 bytes and zeros.
#[test]
fn short_page_is_refused() {
    static SHORT: Fake = Fake { served: 100, stat: Ok(4096) };
    static WHOLE: Fake = Fake { served: 100, stat: Ok(100) };
    static GONE: Fake = Fake { served: 0, stat: Err(FsErr::NotFound) };
    static BROKEN: Fake = Fake { served: 100, stat: Err(FsErr::Io) };
    let read = |fs: &'static Fake| FsPageBacking::new(fs).read_page(&PageKey([1; vfs::INODE_KEY_LEN]), 0, &mut [0u8; 4096]);
    assert_eq!(read(&SHORT), Err(PageIoError::Io), "short before the file's end");
    assert_eq!(read(&WHOLE), Ok(100), "the file ends there");
    assert_eq!(read(&GONE), Ok(0), "a destroyed file has no bytes");
    assert_eq!(read(&BROKEN), Err(PageIoError::Io), "no size to check it against");
}

/// **Canary** `create-on-stat-error-canary`: the unreadable name is created.
#[test]
fn only_absent_name_is_created() {
    static UNREADABLE: Fake = Fake { served: 0, stat: Err(FsErr::Io) };
    static ABSENT: Fake = Fake { served: 0, stat: Err(FsErr::NotFound) };
    let _g = serial();
    super::vfs_root_once();
    for (fs, made) in [(&UNREADABLE, 0), (&ABSENT, 1)] {
        vfs::vfs_mount_fs(b"/fake", fs).expect("the mount table has room");
        CREATED.store(0, SeqCst);
        let mut t = ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fake/a", vfs::O_RDWR | vfs::O_CREAT);
        let created = CREATED.load(SeqCst);
        if fd >= 0 { vfs::vfs_close(&mut t, fd); }
        vfs::vfs_unmount(b"/fake", false).expect("unmount");
        assert_eq!((created, fd >= 0), (made, made == 1));
    }
}

/// A root of two clusters, 2 then 8. The first is full but for a deleted slot 5. `KEPT.BIN` is in the second.
fn two_cluster_root() -> Vec<u8> {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, 8);
    set_fat(&mut img, &g, 8, EOC);
    for slot in 0..16 {
        let mut n = *b"F00     BIN";
        n[1] = b'0' + (slot / 10) as u8;
        n[2] = b'0' + (slot % 10) as u8;
        if slot == 5 { n[0] = 0xE5; }
        dirent(&mut img, 2, slot, &n, ATTR_FILE, 0, 0);
    }
    dirent(&mut img, 8, 0, b"KEPT    BIN", ATTR_FILE, 0, 0);
    img
}

fn root_sector() -> Vec<u8> {
    assert_eq!(fat32::fat32_sync(), Ok(()));
    disk_peek(cluster_sector(&Geom::default(), 2) as u64).expect("the root's first sector")
}

/// **Canary** `fat-dir-error-empty-canary`: a second `KEPT.BIN` goes into the free slot.
#[test]
fn unreadable_dir_takes_no_name() {
    let _g = serial();
    load(&two_cluster_root());
    let before = root_sector();
    bad_cluster(8);
    assert_eq!(FAT.stat(&key(b"kept.bin")).err(), Some(FsErr::Io), "unreadable is not absent");
    assert!(crate::root_io::write_file(b"KEPT    BIN", b"new").is_err());
    assert_eq!(FAT.create(&key(b"other.bin")), Err(FsErr::Io));
    let mut t = ScratchFds::new();
    assert!(vfs::vfs_open(&mut t, b"/fat/KEPT.BIN", vfs::O_RDWR | vfs::O_CREAT) < 0);
    assert_eq!(root_sector(), before, "the directory changed");
}

/// **Canary** `fat-dir-error-empty-canary`: the rename takes the name `KEPT.BIN` already has.
#[test]
fn rename_needs_whole_dir() {
    let _g = serial();
    load(&two_cluster_root());
    let before = root_sector();
    bad_cluster(8);
    assert_eq!(crate::root_io::rename(b"F01     BIN", b"KEPT    BIN"), Err(FsErr::Io));
    assert_eq!(root_sector(), before, "the directory changed");
}

/// **Canary** `fat-dir-error-empty-canary`: the listing ends after the first cluster.
#[test]
fn cut_listing_is_an_error() {
    let _g = serial();
    load(&two_cluster_root());
    bad_cluster(8);
    let (mut last, mut seen) = (0, 0);
    let end = FAT.readdir_each(b"", 0, &mut |_, next| {
        last = next;
        seen += 1;
        true
    });
    assert_eq!((seen, end), (15, Err(FsErr::Io)));
    assert_eq!(FAT.readdir_each(b"", last, &mut |_, _| true), Err(FsErr::Io), "the call that goes on answers the error");
    let mut it = fat32::fat32_opendir(fat32::Volume::assume_mounted(), b"/").expect("the root opens");
    for _ in 0..15 { assert!(matches!(it.next(), Ok(Some(_)))); }
    for _ in 0..2 { assert!(matches!(it.next(), Err(fat32::FsError::Io)), "asked again, still not the end"); }
}

/// `DIR` starts at a cluster whose link is in the second FAT sector, the one that fails.
/// **Canary** `fat-dir-error-empty-canary`: the directory is removed with the file in it.
#[test]
fn unreadable_dir_is_not_empty() {
    let _g = serial();
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    set_fat(&mut img, &g, 130, 131);
    set_fat(&mut img, &g, 131, EOC);
    dirent(&mut img, 2, 0, b"DIR        ", ATTR_DIR, 130, 0);
    dirent(&mut img, 130, 0, b".          ", ATTR_DIR, 130, 0);
    dirent(&mut img, 130, 1, b"..         ", ATTR_DIR, 0, 0);
    for slot in 2..16 { dirent(&mut img, 130, slot, b"\xE5ONE    BIN", ATTR_FILE, 0, 0); }
    dirent(&mut img, 131, 0, b"KEPT    BIN", ATTR_FILE, 0, 0);
    load(&img);
    let before = root_sector();
    disk_bad_sector(g.rsvd as u64 + 1);
    assert_eq!(FAT.rmdir(b"dir"), Err(FsErr::Io));
    assert_eq!(root_sector(), before, "the directory was removed");
}

/// **Canary** `append-unclaimed-canary`: two opens read the same size and one record covers another.
#[test]
fn two_opens_append_apart() {
    const WRITERS: usize = 4;
    const EACH: usize = 150;
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    super::vfs_open_close::vfs_once();
    assert_eq!(FAT.create(&key(b"log.txt")), Ok(()));
    let start = std::sync::Barrier::new(WRITERS);
    std::thread::scope(|s| {
        for w in 0..WRITERS {
            let start = &start;
            s.spawn(move || {
                let mut t = ScratchFds::new();
                start.wait();
                for i in 0..EACH {
                    let fd = vfs::vfs_open(&mut t, b"/fat/LOG.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_APPEND);
                    assert!(fd >= 0, "open");
                    let rec = format!("{w}:{i:04}\n");
                    assert_eq!(vfs::vfs_write(&mut t, fd, rec.as_ptr(), rec.len()), rec.len() as i32);
                    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
                }
            });
        }
    });
    let mut buf = vec![0u8; WRITERS * EACH * 7 + 1];
    let WholeFile::Read(n) = vfs::vfs_read_whole(b"/fat/LOG.TXT", &mut buf, 4096, &mut |_| {}) else { panic!("the log reads") };
    let mut lines: Vec<&str> = std::str::from_utf8(&buf[..n]).unwrap().lines().collect();
    lines.sort_unstable();
    lines.dedup();
    assert_eq!((n, lines.len()), (WRITERS * EACH * 7, WRITERS * EACH), "a record was written over");
}
