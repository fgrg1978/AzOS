// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A directory or a file that goes between the look-up of a name and what is done with it, its clusters another's by then: a change is
//! refused, and a read answers nothing of the other. Each row is red under its mutant in `tools/test/mutants.tsv`.

#![cfg(test)]

use super::dir_claim::race;
use super::vfs::{self, FileStat, FileSystem, FsErr, InodeKey};
use super::{fat32, image::*, serial};
use fat32::{open_flags as f, FAT32_FS as FAT};
use fs_test_drivers::{disk_before_flush, disk_before_read_of, disk_peek, disk_write_fail_clear, disk_write_fail_sector};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const EOC: u32 = 0x0FFF_FFFF;

fn mount(chains: &[(u32, u32)], change: impl FnOnce(&Geom, &mut Vec<u8>)) {
    let g = Geom::default();
    let mut img = build(&g);
    for &(c, next) in [(2, EOC)].iter().chain(chains) { set_fat(&mut img, &g, c, next); }
    change(&g, &mut img);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
}

fn empty_volume() {
    mount(&[], |_, _| {});
}

fn vol() -> fat32::Volume {
    fat32::Volume::assume_mounted()
}

fn key(name: &[u8]) -> InodeKey {
    FAT.key_for(name).expect("a legal 8.3 name")
}

fn make(name: &[u8], data: &[u8]) {
    assert_eq!(FAT.write_all(&key(name), data), Ok(()));
}

fn cluster_of(name: &[u8]) -> u32 {
    FAT.stat_brief(&key(name)).expect("it is there").2
}

fn bytes_of(name: &[u8]) -> Vec<u8> {
    let k = key(name);
    let mut got = vec![0; FAT.stat(&k).expect("it is there").size as usize];
    assert_eq!(FAT.read_at(&k, 0, &mut got), Ok(got.len()));
    got
}

fn free_clusters() -> u64 {
    FAT.statfs().expect("statfs").blocks_free
}

/// `f` once, when the first sector of `cluster` is next read from the device: after the reader's look-up, before its bytes.
fn before_read_of(cluster: u32, f: fn()) {
    let sector = cluster_sector(&Geom::default(), cluster);
    fat32::fat32_cache_invalidate(sector as u32);
    disk_before_read_of(sector as u64, f);
}

/// A change that puts an entry into `/D`.
type Entry = fn() -> Result<(), FsErr>;

const ENTRIES: [(&str, Entry); 4] = [
    ("create", || FAT.create(&key(b"D/X"))),
    ("open", || match fat32::fat32_open(vol(), b"/D/X", f::WRITE | f::CREATE) {
        Ok(h) => fat32::fat32_close(h).map_err(|_| FsErr::Io),
        Err(fat32::FsError::NotFound) => Err(FsErr::NotFound),
        Err(_) => Err(FsErr::Io),
    }),
    ("mkdir", || FAT.mkdir(b"D/X")),
    ("rename", || FAT.rename(b"W", b"D/X")),
];

/// The removal of `/D` comes first, and a file has its cluster next: no entry is written there.
///
/// Mutants: `fat-looks-up-before-the-claim`, `fat-open-looks-up-early`, `fat-mkdir-looks-up-early`, `fat-rename-target-looked-up-early`.
#[test]
fn removed_dir_takes_no_entry() {
    let _g = serial();
    let _wt = super::write_through();
    for (what, enter) in ENTRIES {
        empty_volume();
        assert_eq!(FAT.mkdir(b"D"), Ok(()));
        make(b"W", b"w");
        let old = cluster_of(b"D");
        let (removed, entered) = race(false, || {
            let r = FAT.rmdir(b"D");
            make(b"F", &[7; SECTOR]);
            r
        }, enter);
        assert_eq!((removed, entered), (Ok(()), Err(FsErr::NotFound)), "{what}");
        assert_eq!(cluster_of(b"F"), old, "premise: {what}: the file has the directory's cluster");
        fat32::fat32_cache_invalidate(cluster_sector(&Geom::default(), old) as u32);
        assert_eq!(bytes_of(b"F"), [7; SECTOR], "{what} wrote into the file");
        assert_eq!(bytes_of(b"W"), b"w", "{what}");
    }
}

/// The entry comes first: `/D` is not empty any more, and stays.
///
/// Mutant: `fat-rmdir-takes-no-claim`.
#[test]
fn entry_first_keeps_its_dir() {
    let _g = serial();
    let _wt = super::write_through();
    for (what, enter) in ENTRIES {
        empty_volume();
        assert_eq!(FAT.mkdir(b"D"), Ok(()));
        make(b"W", b"w");
        let (entered, removed) = race(false, enter, || FAT.rmdir(b"D"));
        assert_eq!((entered, removed), (Ok(()), Err(FsErr::NotEmpty)), "{what}");
        assert!(FAT.stat(&key(b"D/X")).is_ok(), "{what}: the entry went with its directory");
    }
}

/// `/D` becomes `/E` while a change of a name in it waits: that name is gone, and the one in `/E` keeps its file.
///
/// Mutants: `fat-looks-up-before-the-claim-moved`, `fat-unlink-looks-up-early`, `fat-truncate-looks-up-early`, `fat-lost-overwrite-leaks`.
#[test]
fn moved_dir_keeps_its_names() {
    let changes: [(&str, fn() -> Result<(), FsErr>); 5] = [
        ("unlink", || FAT.unlink(&key(b"D/X"))),
        ("truncate", || FAT.truncate(&key(b"D/X"), 0)),
        ("overwrite", || FAT.write_all(&key(b"D/X"), b"other")),
        ("times", || FAT.set_times(&key(b"D/X"), None, Some(1_600_000_000_000_000_000))),
        ("rmdir", || FAT.rmdir(b"D/S")),
    ];
    let _g = serial();
    let _wt = super::write_through();
    for (what, change) in changes {
        empty_volume();
        for d in [&b"D"[..], b"D/S"] { assert_eq!(FAT.mkdir(d), Ok(())); }
        make(b"D/X", &[5; SECTOR]);
        let (before, free) = (FAT.stat(&key(b"D/X")).expect("made").mtime, free_clusters());
        let (moved, changed) = race(false, || FAT.rename(b"D", b"E"), change);
        assert_eq!(moved, Ok(()), "{what}");
        assert!(changed.is_err(), "{what} of a name that is gone");
        assert_eq!(bytes_of(b"E/X"), [5; SECTOR], "{what}");
        assert_eq!(FAT.stat(&key(b"E/X")).expect("kept").mtime, before, "{what}");
        assert!(FAT.stat(&key(b"E/S")).is_ok(), "{what}");
        assert_eq!(free_clusters(), free, "{what} lost clusters");
    }
}

/// `/D` goes, and `/E` gets its cluster, with a file of the name asked for in `/D`.
fn d_becomes_e() {
    let old = cluster_of(b"D");
    assert_eq!(FAT.rmdir(b"D"), Ok(()));
    assert_eq!(FAT.mkdir(b"E"), Ok(()));
    assert_eq!(cluster_of(b"E"), old, "premise: the cluster is used again");
    make(b"E/X", b"of E");
}

/// Mutants: `fat-spoilt-look-is-kept`, `fat-freed-chain-is-not-told`.
#[test]
fn gone_dir_names_nothing() {
    let looks: [(&str, fn() -> Result<(), FsErr>, FsErr); 3] = [
        ("stat", || FAT.stat(&key(b"D/X")).map(|_| ()), FsErr::NotFound),
        ("write", || FAT.write_at(&key(b"D/X"), 0, b"zz").map(|_| ()), FsErr::Stale),
        ("list", || {
            let listed = FAT.readdir_each(b"D", 0, &mut |e, _| panic!("an entry of {} bytes is told", e.size));
            listed.map(|_| ())
        }, FsErr::NotFound),
    ];
    let _g = serial();
    let _wt = super::write_through();
    for (what, look, gone) in looks {
        empty_volume();
        assert_eq!(FAT.mkdir(b"D"), Ok(()));
        before_read_of(cluster_of(b"D"), d_becomes_e);
        assert_eq!(look(), Err(gone), "{what}");
        assert_eq!(bytes_of(b"E/X"), b"of E", "{what}");
    }
}

/// The directory goes after its first entries were told: none of the next owner's follow them.
///
/// Mutant: `fat-listing-goes-on-blind`.
#[test]
fn listing_ends_with_its_dir() {
    let _g = serial();
    let _wt = super::write_through();
    empty_volume();
    assert_eq!(FAT.mkdir(b"D"), Ok(()));
    make(b"D/A", b"");
    let mut told_after = None;
    let listed = FAT.readdir_each(b"D", 0, &mut |e, _| {
        if let Some(n) = &mut told_after { *n += 1; }
        if e.name() == b"A" {
            assert_eq!(FAT.unlink(&key(b"D/A")), Ok(()));
            d_becomes_e();
            make(b"E/Y", b"");
            told_after = Some(0);
        }
        true
    });
    assert_eq!((listed, told_after), (Err(FsErr::NotFound), Some(0)));
}

/// `/A` goes, and `/B` gets its cluster.
fn a_becomes_b() {
    let old = cluster_of(b"A");
    assert_eq!(FAT.unlink(&key(b"A")), Ok(()));
    make(b"B", &[b'B'; SECTOR]);
    assert_eq!(cluster_of(b"B"), old, "premise: the cluster is used again");
}

static HANDLE: AtomicU64 = AtomicU64::new(0);

/// Mutants: `fat-spoilt-read-is-kept`, `fat-spoilt-handle-read-is-kept`.
#[test]
fn gone_file_gives_no_bytes() {
    type Read = fn(&FileStat, &mut [u8]) -> Result<usize, FsErr>;
    let reads: [(&str, Read); 4] = [
        ("name", |_, b| FAT.read_at(&key(b"A"), 0, b)),
        ("cookie", |st, b| FAT.read_at_handle(&key(b"A"), HANDLE.load(SeqCst), st.size, 0, b)),
        ("whole", |st, b| FAT.read_all(&key(b"A"), st, b)),
        ("handle", |_, b| {
            let h = fat32::fat32_open(vol(), b"/A", f::READ).map_err(|_| FsErr::Busy)?;
            let r = fat32::fat32_read(h, b).map_err(|_| FsErr::Io);
            let _ = fat32::fat32_close(h);
            r
        }),
    ];
    let _g = serial();
    let _wt = super::write_through();
    for (what, read) in reads {
        empty_volume();
        make(b"A", &[b'A'; SECTOR]);
        let st = FAT.stat(&key(b"A")).expect("made");
        before_read_of(st.cookie, a_becomes_b);
        HANDLE.store(FAT.read_handle(st.cookie), SeqCst);
        let mut got = [0; SECTOR];
        let r = read(&st, &mut got);
        assert!(FAT.stat(&key(b"B")).is_ok(), "premise: {what}: the file went under the read");
        assert!(matches!(r, Err(e) if e != FsErr::Busy), "{what} answered {r:?}, {}", got[0]);
        assert_eq!(bytes_of(b"B"), [b'B'; SECTOR], "{what}");
    }
}

/// Between the `stat` and the read the name got another chain.
///
/// Mutant: `fat-whole-read-trusts-its-stat`.
#[test]
fn old_stat_reads_nothing() {
    let _g = serial();
    let _wt = super::write_through();
    empty_volume();
    make(b"A", &[b'A'; SECTOR]);
    let st = FAT.stat(&key(b"A")).expect("made");
    a_becomes_b();
    make(b"A", &[b'a'; SECTOR]);
    assert_eq!(FAT.read_all(&key(b"A"), &st, &mut [0; SECTOR]), Err(FsErr::Stale));
    let st = FAT.stat(&key(b"A")).expect("made again");
    let mut got = [0; SECTOR];
    assert_eq!((FAT.read_all(&key(b"A"), &st, &mut got), got), (Ok(SECTOR), [b'a'; SECTOR]));
}

/// Another volume is mounted under the read, with another file where the first was.
///
/// Mutant: `fat-mount-is-not-told`.
#[test]
fn other_medium_gives_no_bytes() {
    fn one_file(name: &'static [u8; 11], byte: u8) {
        mount(&[(3, EOC)], |g, img| {
            super::fat_losses::raw_dirent(img, cluster_sector(g, 2), 0, name, 3, SECTOR as u32);
            fill_cluster(img, g, 3, byte);
        });
    }
    let _g = serial();
    one_file(b"A          ", b'A');
    before_read_of(3, || one_file(b"B          ", b'B'));
    let r = FAT.read_at(&key(b"A"), 0, &mut [0; SECTOR]);
    assert_eq!(bytes_of(b"B"), [b'B'; SECTOR], "premise: the other volume is there");
    assert_eq!(r, Err(FsErr::Stale));
}

/// `/A` in clusters 3 and 5, and 5 on a sector that takes no write and still holds an earlier file's bytes. Its new bytes wait in
/// the cache. `taken`: the other clusters in use.
fn file_on_bad_sector(taken: &[(u32, u32)]) {
    let chains: Vec<_> = [(3, 5), (5, EOC)].iter().chain(taken).copied().collect();
    mount(&chains, |g, img| {
        super::fat_losses::raw_dirent(img, cluster_sector(g, 2), 0, b"A          ", 3, 2 * SECTOR as u32);
        fill_cluster(img, g, 3, b'A');
        fill_cluster(img, g, 5, b'S');
    });
    disk_write_fail_sector(cluster_sector(&Geom::default(), 5) as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A"), SECTOR as u64, &[7; SECTOR]), Ok(SECTOR));
}

/// Cluster 5 is marked bad on the medium.
fn marked_bad() -> bool {
    disk_peek(u64::from(Geom::default().rsvd)).expect("FAT sector")[20..24] == 0x0FFF_FFF7u32.to_le_bytes()
}

/// The second cluster moves while a read is at the first one.
///
/// Mutant: `fat-moved-cluster-is-not-told`.
#[test]
fn moved_cluster_is_read_anew() {
    let _g = serial();
    file_on_bad_sector(&[]);
    before_read_of(3, || { let _ = fat32::fat32_sync(); });
    let mut got = [0; 2 * SECTOR];
    let r = FAT.read_at(&key(b"A"), 0, &mut got);
    disk_write_fail_clear();
    assert!(marked_bad(), "premise: the cluster moved");
    assert_eq!((r, &got[SECTOR..]), (Ok(2 * SECTOR), &[7; SECTOR][..]));
}

static CUT: AtomicBool = AtomicBool::new(false);
static READ_ENDED: AtomicBool = AtomicBool::new(false);
static UNMOUNT: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

fn wait_for(what: &AtomicBool) -> bool {
    let t = Instant::now();
    while !what.load(SeqCst) && t.elapsed() < Duration::from_secs(5) { std::thread::sleep(Duration::from_millis(1)); }
    what.load(SeqCst)
}

/// No room to move to: the unmount cuts the file before the cluster, and the read ends before the unmount does.
///
/// Mutant: `fat-cut-cluster-is-not-told`.
#[test]
fn cut_cluster_is_not_read() {
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors - cluster_sector(&g, 2)) as u32 / u32::from(g.spc);
    let full: Vec<(u32, u32)> = (4..last).filter(|&c| c != 5).map(|c| (c, EOC)).collect();
    file_on_bad_sector(&full);
    for flag in [&CUT, &READ_ENDED] { flag.store(false, SeqCst); }
    disk_before_flush(Some(|| if marked_bad() {
        CUT.store(true, SeqCst);
        wait_for(&READ_ENDED);
    }));
    before_read_of(3, || {
        *UNMOUNT.lock().unwrap() = Some(std::thread::spawn(|| { let _ = fat32::fat32_unmount(vol()); }));
        wait_for(&CUT);
    });
    let mut got = [0; 2 * SECTOR];
    let r = FAT.read_at(&key(b"A"), 0, &mut got);
    let mounted = fat32::fat32_mounted();
    READ_ENDED.store(true, SeqCst);
    let unmount = UNMOUNT.lock().unwrap().take();
    unmount.expect("premise: the unmount began under the read").join().expect("unmount");
    disk_before_flush(None);
    disk_write_fail_clear();
    assert!(CUT.load(SeqCst) && mounted, "premise: the cluster was cut off, and the unmount not over");
    assert_eq!(r, Err(FsErr::Io), "the second half begins with {}", got[SECTOR]);
}

/// A file system whose one file gets another chain the first time a handle is made of it.
struct Moves;

static COOKIE: AtomicU32 = AtomicU32::new(3);
static READ_WITH: AtomicU64 = AtomicU64::new(u64::MAX);

impl FileSystem for Moves {
    fn fs_type(&self) -> u32 { 0x4d4f }
    fn mount(&self) -> Result<(), FsErr> { Ok(()) }
    fn sync(&self) -> Result<(), FsErr> { Ok(()) }
    fn follows_links(&self) -> bool { false }
    fn stream_reads(&self) -> bool { true }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        let mut k = InodeKey { bytes: [0; vfs::INODE_KEY_LEN] };
        k.bytes[..name.len()].copy_from_slice(name);
        Some(k)
    }
    fn stat(&self, _: &InodeKey) -> Result<FileStat, FsErr> { Ok(FileStat::file(4, COOKIE.load(SeqCst))) }
    fn read_handle(&self, cookie: u32) -> u64 {
        let _ = COOKIE.compare_exchange(3, 9, SeqCst, SeqCst);
        u64::from(cookie)
    }
    fn read_at_handle(&self, _: &InodeKey, handle: u64, _: u64, _: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        READ_WITH.store(handle, SeqCst);
        dst.fill(1);
        Ok(dst.len())
    }
    fn read_all(&self, _: &InodeKey, _: &FileStat, _: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_all(&self, _: &InodeKey, _: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, _: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn read_at(&self, _: &InodeKey, _: u64, _: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_at(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_inside(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
}

/// The first open meets the change and reads by name (0). The second keeps the handle it was given.
///
/// Mutant: `ro-open-keeps-an-old-cookie`.
#[test]
fn changed_file_gets_no_handle() {
    static FS: Moves = Moves;
    let _g = serial();
    super::vfs_root_once();
    super::mounted_anew(b"/fake", &FS);
    COOKIE.store(3, SeqCst);
    let read_with = || {
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fake/a", vfs::O_RDONLY);
        assert!(fd >= 0);
        let mut b = [0u8; 4];
        assert_eq!(vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), 4), 4);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        READ_WITH.load(SeqCst)
    };
    let with = [read_with(), read_with()];
    vfs::vfs_unmount(b"/fake", false).expect("unmount");
    assert_eq!(with, [0, 9]);
}
