// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One writer at a time per file of a device, in the order they came (`vfs_writers.rs`).
//!
//! Canary `append-unclaimed-canary` (nobody waits): `writers_go_in_order` and `lengtheners_keep_each_other` go red.
//! On the host a waiter spins, so a lost wake-up does not show here.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::vfs::{self, FileStat, FileSystem, FsErr, InodeKey, ScratchFds};
use super::{fat32, serial};

struct File {
    key: InodeKey,
    data: Vec<u8>,
    writing: bool,
    inode: u8,
}

/// Files by name on a device whose writes stop at a gate.
struct Dev {
    /// Takes no write, and its lookups stop at the gate instead.
    read_only: bool,
    /// Knows an open file by something that is not its path.
    inodes: bool,
}

static DEV: Dev = Dev { read_only: false, inodes: false };
static SLOW_SERVER: Dev = Dev { read_only: true, inodes: false };
static BY_INODE: Dev = Dev { read_only: false, inodes: true };

/// The last byte of an open file's key on [`BY_INODE`], until a test says another file has the name.
const INODE: u8 = 1;
static FILES: Mutex<Vec<File>> = Mutex::new(Vec::new());
static GATE: AtomicBool = AtomicBool::new(true);
static AT_GATE: AtomicUsize = AtomicUsize::new(0);
static OVERLAP: AtomicBool = AtomicBool::new(false);
/// The next unlink leaves another file of the same name.
static REUSED: AtomicBool = AtomicBool::new(false);
/// What another task does while the next stat waits for the device.
static ON_STAT: Mutex<Option<fn()>> = Mutex::new(None);
/// Writers of the file in its turn when the last cut reached the device.
static HELD_AT_CUT: AtomicU32 = AtomicU32::new(u32::MAX);

fn on<R>(key: &InodeKey, f: impl FnOnce(&mut File) -> R) -> Result<R, FsErr> {
    let mut name = *key;
    name.bytes[vfs::INODE_KEY_LEN - 1] = 0;
    FILES.lock().unwrap().iter_mut().find(|e| e.key == name).map(f).ok_or(FsErr::NotFound)
}

impl FileSystem for Dev {
    fn fs_type(&self) -> u32 { 0x4757 }
    fn mount(&self) -> Result<(), FsErr> { Ok(()) }
    fn sync(&self) -> Result<(), FsErr> { Ok(()) }
    fn follows_links(&self) -> bool { false }
    fn streaming(&self) -> bool { true }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> { Some(key(name)) }
    fn read_only(&self) -> bool { self.read_only }
    fn handle_key(&self, k: &InodeKey) -> Result<InodeKey, FsErr> {
        let mut key = *k;
        if self.inodes {
            key.bytes[vfs::INODE_KEY_LEN - 1] = on(k, |f| f.inode)?;
        }
        Ok(key)
    }
    fn stat(&self, k: &InodeKey) -> Result<FileStat, FsErr> {
        let other = ON_STAT.lock().unwrap().take();
        if let Some(other) = other { other(); }
        if self.read_only {
            AT_GATE.fetch_add(1, SeqCst);
            wait_for("the gate", || GATE.load(SeqCst));
            AT_GATE.fetch_sub(1, SeqCst);
        }
        on(k, |f| FileStat::file(f.data.len() as u64, 0))
    }
    fn read_all(&self, k: &InodeKey, _: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> { self.read_at(k, 0, dst) }
    fn write_all(&self, _: &InodeKey, _: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, k: &InodeKey) -> Result<(), FsErr> {
        let mut files = FILES.lock().unwrap();
        files.retain(|f| f.key != *k);
        if REUSED.swap(false, SeqCst) { files.push(File { key: *k, data: b"new file".to_vec(), writing: false, inode: INODE }); }
        Ok(())
    }
    /// What is under a directory. No stat here says that a name is one.
    fn rename(&self, from: &[u8], to: &[u8]) -> Result<(), FsErr> {
        for f in FILES.lock().unwrap().iter_mut() {
            let name = f.key.bytes.split(|&b| b == 0).next().unwrap().to_vec();
            if let Some(rest) = name.strip_prefix(from).filter(|r| r.starts_with(b"/")) { f.key = key(&[to, rest].concat()); }
        }
        Ok(())
    }
    fn read_at(&self, _: &InodeKey, _: u64, _: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_at(&self, k: &InodeKey, off: u64, src: &[u8]) -> Result<usize, FsErr> {
        if on(k, |f| std::mem::replace(&mut f.writing, true))? { OVERLAP.store(true, SeqCst); }
        // Files named `free` have no gate.
        if !k.bytes.starts_with(b"free") {
            AT_GATE.fetch_add(1, SeqCst);
            wait_for("the gate", || GATE.load(SeqCst));
            AT_GATE.fetch_sub(1, SeqCst);
        }
        on(k, |f| {
            let end = off as usize + src.len();
            if f.data.len() < end { f.data.resize(end, 0); }
            f.data[off as usize..end].copy_from_slice(src);
            f.writing = false;
            src.len()
        })
    }
    fn write_inside(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn create(&self, k: &InodeKey) -> Result<(), FsErr> {
        FILES.lock().unwrap().push(File { key: *k, data: Vec::new(), writing: false, inode: INODE });
        Ok(())
    }
    fn truncate(&self, k: &InodeKey, len: u64) -> Result<(), FsErr> {
        HELD_AT_CUT.store(vfs::vfs_writers_of(self, &self.handle_key(k)?), SeqCst);
        on(k, |f| f.data.resize(len as usize, 0))
    }
}

fn key(name: &[u8]) -> InodeKey {
    let mut k = InodeKey { bytes: [0; vfs::INODE_KEY_LEN] };
    k.bytes[..name.len()].copy_from_slice(name);
    k
}

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < Duration::from_secs(10), "waited too long for {what}");
        std::thread::sleep(Duration::from_micros(100));
    }
}

fn open(name: &str) -> (ScratchFds, i32) {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, format!("/dev1/{name}").as_bytes(), vfs::O_WRONLY | vfs::O_CREAT | vfs::O_APPEND);
    assert!(fd >= 0, "{name}: open");
    (t, fd)
}

fn append(name: &str, rec: &[u8]) {
    append_to(name, open(name), rec);
}

fn append_to(name: &str, (mut t, fd): (ScratchFds, i32), rec: &[u8]) {
    assert_eq!(vfs::vfs_write(&mut t, fd, rec.as_ptr(), rec.len()), rec.len() as i32, "{name}");
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

fn data(name: &str) -> Vec<u8> {
    on(&key(name.as_bytes()), |f| f.data.clone()).expect("the file is there")
}

/// `f` with the device mounted at `/dev1`, empty, its gate shut.
fn gated(f: impl FnOnce()) {
    let _g = serial();
    super::vfs_root_once();
    FILES.lock().unwrap().clear();
    OVERLAP.store(false, SeqCst);
    AT_GATE.store(0, SeqCst);
    GATE.store(false, SeqCst);
    vfs::vfs_mount_fs(b"/dev1", &DEV).expect("the mount table has room");
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    GATE.store(true, SeqCst);
    vfs::vfs_unmount(b"/dev1", false).expect("unmount");
    if let Err(e) = r { std::panic::resume_unwind(e); }
    assert!(!OVERLAP.load(SeqCst), "two writers of one file were in the device at once");
}

/// Four writers come one after another while the first is in the device: they write in that order, each alone.
///
/// Mutant: `file-writers-no-turn`.
#[test]
fn writers_go_in_order() {
    gated(|| {
        for round in 0..8 {
            let name = format!("log{round}");
            let k = key(name.as_bytes());
            GATE.store(false, SeqCst);
            // An open that may write takes a turn of its own: all of them first.
            let opened: Vec<_> = (0..4).map(|_| open(&name)).collect();
            std::thread::scope(|s| {
                for (w, file) in (0u32..).zip(opened) {
                    let name = &name;
                    s.spawn(move || append_to(name, file, &[b'0' + w as u8]));
                    let come = std::panic::catch_unwind(|| wait_for("the writer to come", || vfs::vfs_writers_of(&DEV, &k) == w + 1));
                    if come.is_err() {
                        GATE.store(true, SeqCst);
                        panic!("writer {w} is not in turn");
                    }
                }
                GATE.store(true, SeqCst);
            });
            assert_eq!(data(&name), b"0123", "round {round}");
        }
    });
}

/// The task that holds a file's turn is counted for it, so the panic path does not contain a task that holds one (`kernel/src/panic.rs`).
/// The host's `caller_tid` is `u32::MAX` on every thread: it is the writer here. Nobody else, and nobody once the turn is given up.
///
/// Mutants `file-writes-held-by-zero`, `file-writes-held-by-any`, `file-writes-held-by-zero-tid`.
#[test]
fn writer_in_turn_is_counted() {
    gated(|| {
        let writer = u32::MAX;
        assert_eq!(vfs::vfs_writes_held_by(writer), 0, "nothing is written yet");
        std::thread::scope(|s| {
            s.spawn(|| append("held", b"h"));
            wait_for("the writer in the device", || AT_GATE.load(SeqCst) == 1);
            let counted = [vfs::vfs_writes_held_by(writer), vfs::vfs_writes_held_by(7), vfs::vfs_writes_held_by(0)];
            GATE.store(true, SeqCst);
            assert_eq!(counted, [1, 0, 0], "the writer, a task that writes nothing, and no task");
        });
        wait_for("the turn to be given up", || vfs::vfs_writes_held_by(writer) == 0);
    });
}

/// A file whose writer is stuck in the device holds up nobody else's.
///
/// Mutant: `file-writers-one-for-all`.
#[test]
fn another_file_does_not_wait() {
    gated(|| {
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| append("slow", b"s"));
            while AT_GATE.load(SeqCst) == 0 { std::thread::yield_now(); }
            s.spawn(|| { append("free", b"f"); done.store(true, SeqCst); });
            let t = Instant::now();
            while !done.load(SeqCst) && t.elapsed() < Duration::from_secs(3) { std::thread::yield_now(); }
            let alone = done.load(SeqCst);
            GATE.store(true, SeqCst);
            assert!(alone, "the other file waited for this one's device");
        });
    });
}

/// More files at once than there are places: the rest wait in line, and every one is written.
#[test]
fn writers_past_the_places_wait() {
    const FILES_AT_ONCE: usize = 24;
    const PLACES: usize = 16;
    gated(|| {
        std::thread::scope(|s| {
            for i in 0..FILES_AT_ONCE { s.spawn(move || append(&format!("many{i}"), &[i as u8])); }
            let t = Instant::now();
            while AT_GATE.load(SeqCst) < PLACES && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
            std::thread::sleep(Duration::from_millis(50));
            let inside = AT_GATE.load(SeqCst);
            GATE.store(true, SeqCst);
            assert_eq!(inside, PLACES);
        });
        for i in 0..FILES_AT_ONCE { assert_eq!(data(&format!("many{i}")), [i as u8]); }
    });
}

/// A cut waits for the writer that has read the old size.
///
/// Mutant: `file-cut-in-a-turn`.
#[test]
fn cut_waits_for_the_writer() {
    gated(|| {
        std::thread::scope(|s| {
            s.spawn(|| append("cut", b"before"));
            while AT_GATE.load(SeqCst) == 0 { std::thread::yield_now(); }
            let cut = s.spawn(|| vfs::vfs_truncate(b"/dev1/cut", 2));
            let k = key(b"cut");
            let t = Instant::now();
            while !cut.is_finished() && vfs::vfs_writers_of(&DEV, &k) < 2 && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
            GATE.store(true, SeqCst);
            assert_eq!(cut.join().unwrap(), Ok(()));
        });
        assert_eq!(data("cut"), b"be");
    });
}

/// An open that cuts waits too where an open file is not known by its path.
///
/// Mutant: `file-open-cut-by-the-path`.
#[test]
fn cutting_open_waits_for_writer() {
    gated(|| {
        vfs::vfs_mount_fs(b"/fake", &BY_INODE).expect("the mount table has room");
        let k = key(b"cut2");
        assert_eq!(BY_INODE.create(&k), Ok(()));
        on(&k, |f| f.data = b"old".to_vec()).unwrap();
        let open = |flags| {
            let mut t = ScratchFds::new();
            let fd = vfs::vfs_open(&mut t, b"/fake/cut2", flags);
            assert!(fd >= 0);
            (t, fd)
        };
        let (mut t, fd) = open(vfs::O_WRONLY);
        std::thread::scope(|s| {
            s.spawn(move || assert_eq!(vfs::vfs_write(&mut t, fd, b"before".as_ptr(), 6), 6));
            while AT_GATE.load(SeqCst) == 0 { std::thread::yield_now(); }
            let cut = s.spawn(|| { open(vfs::O_WRONLY | vfs::O_TRUNC); });
            let held = BY_INODE.handle_key(&k).unwrap();
            let t = Instant::now();
            while !cut.is_finished() && vfs::vfs_writers_of(&BY_INODE, &held) < 2 && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
            GATE.store(true, SeqCst);
        });
        vfs::vfs_unmount(b"/fake", false).expect("unmount");
        assert_eq!(on(&k, |f| f.data.clone()).unwrap(), b"");
    });
}

/// `f`, which is to end though the gate is shut and `stuck` threads of `block` wait at it.
fn ends_beside(stuck: usize, block: impl Fn(usize) + Sync, f: impl FnOnce() + Send) {
    let done = AtomicBool::new(false);
    let block = &block;
    std::thread::scope(|s| {
        for i in 0..stuck { s.spawn(move || block(i)); }
        let t = Instant::now();
        while AT_GATE.load(SeqCst) < 16 && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
        std::thread::sleep(Duration::from_millis(50));
        s.spawn(|| { f(); done.store(true, SeqCst); });
        let t = Instant::now();
        while !done.load(SeqCst) && t.elapsed() < Duration::from_secs(3) { std::thread::yield_now(); }
        let alone = done.load(SeqCst);
        GATE.store(true, SeqCst);
        assert!(alone, "it waited for another device");
    });
}

/// Opens that wait for a slow read-only server have no turn, so they use up none of the writers' places.
///
/// Mutant: `file-readers-take-turns`.
#[test]
fn slow_server_holds_no_writer() {
    gated(|| {
        vfs::vfs_mount_fs(b"/fake", &SLOW_SERVER).expect("the mount table has room");
        for i in 0..20 { SLOW_SERVER.create(&key(format!("s{i}").as_bytes())).unwrap(); }
        ends_beside(20, |i| {
            let mut t = ScratchFds::new();
            let fd = vfs::vfs_open(&mut t, format!("/fake/s{i}").as_bytes(), vfs::O_RDONLY);
            assert!(fd >= 0);
            assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        }, || append("free", b"f"));
        vfs::vfs_unmount(b"/fake", false).expect("unmount");
    });
}

/// A device whose writers are all stuck does not stop a FAT32 volume, which has turns of its own.
///
/// Mutant: `fat-shares-the-turns`.
#[test]
fn another_volume_does_not_wait() {
    gated(|| {
        super::truncate_grow::mount_big_volume();
        super::vfs_open_close::vfs_once();
        ends_beside(20, |i| append(&format!("stuck{i}"), b"s"), || {
            let mut t = ScratchFds::new();
            let fd = vfs::vfs_open(&mut t, b"/fat/ALONE.BIN", vfs::O_RDWR | vfs::O_CREAT);
            assert!(fd >= 0);
            assert_eq!(vfs::vfs_write(&mut t, fd, b"x".as_ptr(), 1), 1);
            assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        });
    });
}

/// An unlink waits for the writer in the device, and the one behind it finds the name gone and does not write.
///
/// Mutant: `file-unlink-in-a-turn`.
#[test]
fn unlink_waits_for_the_writer() {
    gated(|| {
        let mut late = ScratchFds::new();
        assert_eq!(DEV.create(&key(b"gone")), Ok(()));
        let fd = vfs::vfs_open(&mut late, b"/dev1/gone", vfs::O_WRONLY);
        assert!(fd >= 0);
        let k = key(b"gone");
        let come = |n: u32| {
            let t = Instant::now();
            while vfs::vfs_writers_of(&DEV, &k) < n && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
        };
        let after = std::thread::scope(|s| {
            s.spawn(|| append("gone", b"in time"));
            while AT_GATE.load(SeqCst) == 0 { std::thread::yield_now(); }
            let unlink = s.spawn(|| vfs::vfs_unlink(b"/dev1/gone"));
            come(2);
            let write = s.spawn(move || vfs::vfs_write(&mut late, fd, b"late".as_ptr(), 4));
            come(3);
            GATE.store(true, SeqCst);
            assert_eq!(unlink.join().unwrap(), Ok(()));
            write.join().unwrap()
        });
        assert_eq!(after, FsErr::Stale.errno() as i32);
        assert!(on(&k, |_| ()).is_err(), "the name came back");
    });
}

/// A cut through a descriptor waits, and the file is unlinked first: the file that has the name then keeps its bytes.
///
/// Mutant: `file-late-key`.
#[test]
fn late_cut_spares_new_file() {
    gated(|| {
        let k = key(b"reused");
        assert_eq!(DEV.create(&k), Ok(()));
        let mut late = ScratchFds::new();
        let fd = vfs::vfs_open(&mut late, b"/dev1/reused", vfs::O_WRONLY);
        let file = vfs::fd_open_file(&late, fd).expect("open");
        let come = |n: u32| {
            let t = Instant::now();
            while vfs::vfs_writers_of(&DEV, &k) < n && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
        };
        REUSED.store(true, SeqCst);
        let cut = std::thread::scope(|s| {
            s.spawn(|| append("reused", b"in time"));
            while AT_GATE.load(SeqCst) == 0 { std::thread::yield_now(); }
            let unlink = s.spawn(|| vfs::vfs_unlink(b"/dev1/reused"));
            come(2);
            let cut = s.spawn(move || file.set_size(1));
            come(3);
            GATE.store(true, SeqCst);
            assert_eq!(unlink.join().unwrap(), Ok(()));
            cut.join().unwrap()
        });
        assert!(!REUSED.load(SeqCst), "premise: the name is another file's");
        assert_eq!(data("reused"), b"new file");
        assert_eq!(cut, Err(FsErr::Stale));
        assert_eq!(vfs::vfs_close(&mut late, fd), 0);
    });
}

/// A cut by name waits for a writer, and another file has the name when the turn comes: the cut takes that file's turn.
///
/// Mutant: `file-late-name`.
#[test]
fn cut_holds_the_file_there() {
    gated(|| {
        vfs::vfs_mount_fs(b"/fake", &BY_INODE).expect("the mount table has room");
        let k = key(b"swap");
        assert_eq!(BY_INODE.create(&k), Ok(()));
        let mut t = ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fake/swap", vfs::O_WRONLY);
        assert!(fd >= 0);
        HELD_AT_CUT.store(u32::MAX, SeqCst);
        std::thread::scope(|s| {
            s.spawn(move || assert_eq!(vfs::vfs_write(&mut t, fd, b"before".as_ptr(), 6), 6));
            while AT_GATE.load(SeqCst) == 0 { std::thread::yield_now(); }
            let held = BY_INODE.handle_key(&k).unwrap();
            let cut = s.spawn(|| vfs::vfs_truncate(b"/fake/swap", 1));
            let t = Instant::now();
            while vfs::vfs_writers_of(&BY_INODE, &held) < 2 && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
            on(&k, |f| f.inode = INODE + 1).unwrap();
            GATE.store(true, SeqCst);
            assert_eq!(cut.join().unwrap(), Ok(()));
        });
        vfs::vfs_unmount(b"/fake", false).expect("unmount");
        assert_eq!(HELD_AT_CUT.load(SeqCst), 1);
    });
}

/// The size of an open file is not that of a file which takes its name while the device answers.
///
/// Mutant: `file-stat-late-key`.
#[test]
fn stat_names_the_open_file() {
    fn replaced() {
        assert_eq!(vfs::vfs_unlink(b"/dev1/seen"), Ok(()));
        let k = key(b"seen");
        assert_eq!(DEV.create(&k), Ok(()));
        on(&k, |f| f.data = b"a longer one".to_vec()).unwrap();
    }
    gated(|| {
        assert_eq!(DEV.create(&key(b"seen")), Ok(()));
        let mut t = ScratchFds::new();
        let first = vfs::vfs_open(&mut t, b"/dev1/seen", vfs::O_WRONLY);
        let file = vfs::fd_open_file(&t, first).expect("open");
        *ON_STAT.lock().unwrap() = Some(replaced);
        assert_eq!(file.stat().map(|s| s.size), Err(FsErr::Stale));
        let second = vfs::vfs_open(&mut t, b"/dev1/seen", vfs::O_WRONLY);
        assert_eq!(vfs::vfs_lseek(&mut t, second, 0, vfs::SEEK_END), 12);
        *ON_STAT.lock().unwrap() = Some(replaced);
        assert_eq!(vfs::vfs_lseek(&mut t, second, 0, vfs::SEEK_END), -1);
        for fd in [first, second] { assert_eq!(vfs::vfs_close(&mut t, fd), 0); }
        assert_eq!(file.stat().map(|s| s.size), Err(FsErr::Stale), "its slot is free or another open's");
    });
}

/// The name was no directory when the rename looked at it: the open file beneath it goes along all the same.
///
/// Mutant: `rename-asks-for-a-directory`.
#[test]
fn child_follows_late_directory() {
    gated(|| {
        GATE.store(true, SeqCst);
        assert_eq!(DEV.create(&key(b"old/x")), Ok(()));
        let mut t = ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/dev1/old/x", vfs::O_WRONLY);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_rename(b"/dev1/old", b"/dev1/new"), Ok(()));
        assert_eq!(DEV.create(&key(b"old/x")), Ok(()));
        assert_eq!(vfs::vfs_write(&mut t, fd, b"mine".as_ptr(), 4), 4);
        assert_eq!((data("new/x"), data("old/x")), (b"mine".to_vec(), Vec::new()));
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    });
}

/// The volume's own unlink refuses a directory: the caller's look at the name is older than its wait.
///
/// Mutant: `fat-unlinks-a-directory`.
#[test]
fn unlink_spares_a_directory() {
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    let fat = &fat32::FAT32_FS;
    let k = fat.key_for(b"dir").expect("a legal name");
    assert_eq!(fat.mkdir(b"dir"), Ok(()));
    assert_eq!(fat.unlink(&k), Err(FsErr::Io));
    assert_eq!(fat.stat(&k).map(|s| s.is_dir), Ok(true));
}

/// Writers that lengthen one FAT32 file at places of their own, holes between them filled by the others: no byte is lost.
#[test]
fn lengtheners_keep_each_other() {
    const WRITERS: usize = 4;
    const EACH: usize = 40;
    const REC: usize = 700;
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    super::vfs_open_close::vfs_once();
    let fat = &fat32::FAT32_FS;
    let k = fat.key_for(b"long.bin").expect("a legal name");
    assert_eq!(fat.create(&k), Ok(()));
    let start = std::sync::Barrier::new(WRITERS);
    let byte = |n: usize| (n % 250) as u8 + 1;
    std::thread::scope(|s| {
        for w in 0..WRITERS {
            let start = &start;
            s.spawn(move || {
                let mut t = ScratchFds::new();
                let fd = vfs::vfs_open(&mut t, b"/fat/LONG.BIN", vfs::O_RDWR);
                assert!(fd >= 0, "open");
                start.wait();
                for i in 0..EACH {
                    let n = i * WRITERS + w;
                    let rec = [byte(n); REC];
                    assert_eq!(vfs::vfs_lseek(&mut t, fd, (n * REC) as i64, vfs::SEEK_SET), (n * REC) as i64);
                    assert_eq!(vfs::vfs_write(&mut t, fd, rec.as_ptr(), REC), REC as i32);
                }
                assert_eq!(vfs::vfs_close(&mut t, fd), 0);
            });
        }
    });
    let len = WRITERS * EACH * REC;
    assert_eq!(fat.stat(&k).map(|s| s.size), Ok(len as u64));
    let mut got = vec![0u8; len];
    assert_eq!(fat.read_at(&k, 0, &mut got), Ok(len));
    let lost: Vec<usize> = (0..WRITERS * EACH).filter(|&n| got[n * REC..][..REC] != [byte(n); REC]).collect();
    assert!(lost.is_empty(), "records written over: {lost:?}");
}

thread_local!(static SLOW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// The slow thread's first device write waits for the gate.
fn slow_write() {
    if SLOW.with(|s| s.replace(false)) {
        AT_GATE.fetch_add(1, SeqCst);
        wait_for("the gate", || GATE.load(SeqCst));
    }
}

/// The write-back of a page takes no turn of the file's, but the volume lets nothing cut, unlink, move or lengthen the file under
/// it: its clusters would be another file's by the time it writes them. A write through the volume's own handles waits too.
///
/// Mutants: `fat-unlink-under-a-write`, `fat-handle-write-in-no-turn`.
#[test]
fn volume_waits_for_page_write() {
    let fat = &fat32::FAT32_FS;
    let k = fat.key_for(b"slow.bin").expect("a legal name");
    let to = fat.key_for(b"moved.bin").expect("a legal name");
    let ways: [(&str, &(dyn Fn() + Sync)); 5] = [
        ("unlink", &|| assert_eq!(fat.unlink(&k), Ok(()))),
        ("cut", &|| assert_eq!(fat.truncate(&k, 0), Ok(()))),
        ("rename", &|| assert_eq!(fat.rename(b"slow.bin", b"moved.bin"), Ok(()))),
        ("write", &|| assert_eq!(fat.write_at(&k, 512, &[3; 600]), Ok(600))),
        ("handle", &|| {
            let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/SLOW.BIN", fat32::open_flags::WRITE).expect("open");
            assert_eq!(fat32::fat32_write(f, &[4; 50]), Ok(50));
            assert_eq!(fat32::fat32_close(f), Ok(()));
        }),
    ];
    let _g = serial();
    let _wt = super::write_through();
    for (what, change) in ways {
        super::truncate_grow::mount_big_volume();
        assert_eq!(fat.create(&k), Ok(()));
        assert_eq!(fat.write_at(&k, 0, &[1; 512]), Ok(512));
        AT_GATE.store(0, SeqCst);
        GATE.store(false, SeqCst);
        fs_test_drivers::disk_before_write(Some(slow_write));
        let early = std::thread::scope(|s| {
            let slow = s.spawn(|| {
                SLOW.with(|x| x.set(true));
                fat.write_inside(&k, 0, &[2; 100])
            });
            let t = Instant::now();
            while AT_GATE.load(SeqCst) == 0 && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
            let change = s.spawn(change);
            std::thread::sleep(Duration::from_millis(100));
            let early = change.is_finished();
            GATE.store(true, SeqCst);
            assert_eq!(slow.join().unwrap(), Ok(100), "{what}");
            change.join().unwrap();
            early
        });
        fs_test_drivers::disk_before_write(None);
        assert!(!early, "{what} went under a write of the file");
        if what == "write" {
            let mut got = vec![0u8; 1112];
            assert_eq!(fat.read_at(&k, 0, &mut got), Ok(1112));
            assert_eq!(got, [vec![2; 100], vec![1; 412], vec![3; 600]].concat());
        }
        if what == "rename" { assert_eq!(fat.stat(&to).map(|s| s.size), Ok(512)); }
    }
}

/// The flight recorder flushes in a task that may have a file's turn, its own log's too, while a directory's rename waits for that
/// very turn. Its writes, its sync and its cutting open end all the same.
///
/// Mutant: `fat-handle-write-takes-a-turn`.
#[test]
fn recorder_ends_inside_a_turn() {
    use fat32::{fat32_close, fat32_fsync, fat32_open, fat32_write, open_flags as f, Volume};
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    super::vfs_open_close::vfs_once();
    let fat = &fat32::FAT32_FS;
    let k = fat.key_for(b"log.bin").expect("a legal name");
    assert_eq!(fat.create(&k), Ok(()));
    assert_eq!(vfs::vfs_mkdir(b"/fat/OLD"), Ok(()));
    let mut turn = vfs::vfs_write_turn(fat, &k);
    let ended = AtomicBool::new(false);
    std::thread::scope(|s| {
        let rename = s.spawn(|| vfs::vfs_rename(b"/fat/OLD", b"/fat/NEW"));
        let t = Instant::now();
        while !vfs::vfs_writers_in_line(fat) && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
        let waits = vfs::vfs_writers_in_line(fat);
        s.spawn(|| {
            let log = fat32_open(Volume::assume_mounted(), b"/LOG.BIN", f::WRITE | f::CREATE | f::TRUNCATE).expect("open");
            assert_eq!(fat32_write(log, b"record"), Ok(6));
            assert_eq!(fat32_fsync(log), Ok(()));
            assert_eq!(fat32_close(log), Ok(()));
            ended.store(true, SeqCst);
        });
        let t = Instant::now();
        while !ended.load(SeqCst) && t.elapsed() < Duration::from_secs(3) { std::thread::yield_now(); }
        let alone = ended.load(SeqCst);
        drop(turn.take());
        assert_eq!(rename.join().unwrap(), Ok(()));
        assert!(waits, "premise: the rename waits for the turn");
        assert!(alone, "the recorder waited for a turn its own task has");
    });
    assert_eq!(fat.stat(&k).map(|s| s.size), Ok(6));
}

/// A cut ends the volume's own handles on the file: one that wrote before it does not put the old size back at its sync.
///
/// Mutant: `fat-cut-leaves-the-handle`.
#[test]
fn cut_ends_the_handle() {
    use fat32::{fat32_fsync, fat32_open, fat32_write, open_flags, Volume};
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    let fat = &fat32::FAT32_FS;
    let k = fat.key_for(b"short.bin").expect("a legal name");
    assert_eq!(fat.create(&k), Ok(()));
    let f = fat32_open(Volume::assume_mounted(), b"/SHORT.BIN", open_flags::WRITE).expect("open");
    assert_eq!(fat32_write(f, &[1; 1500]), Ok(1500));
    assert_eq!(fat32_fsync(f), Ok(()));
    assert_eq!(fat32_write(f, &[2; 100]), Ok(100));
    assert_eq!(fat.truncate(&k, 10), Ok(()));
    assert!(fat32_fsync(f).is_err());
    assert_eq!(fat.stat(&k).map(|s| s.size), Ok(10));
}

/// A rename ends the volume's own handles on the file and on what lies beneath a directory: one would write in the turn of the old
/// name, while an unlink of the new one frees its clusters.
///
/// Mutants: `fat-rename-leaves-the-handle`, `fat-rename-leaves-the-children`.
#[test]
fn rename_ends_the_handles() {
    use fat32::{fat32_open, fat32_write, open_flags, Volume};
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    let fat = &fat32::FAT32_FS;
    assert_eq!(fat.mkdir(b"log"), Ok(()));
    assert_eq!(fat.mkdir(b"logs"), Ok(()));
    let open = |path: &[u8]| {
        let f = fat32_open(Volume::assume_mounted(), path, open_flags::WRITE | open_flags::CREATE).expect("open");
        assert_eq!(fat32_write(f, &[1; 600]), Ok(600));
        f
    };
    let (file, beneath, beside) = (open(b"/OLD.BIN"), open(b"/LOG/R.BIN"), open(b"/LOGS/R.BIN"));
    assert_eq!(fat.rename(b"old.bin", b"new.bin"), Ok(()));
    assert_eq!(fat.rename(b"log", b"kept"), Ok(()));
    assert!(fat32_write(file, &[2; 10]).is_err(), "the file's handle");
    assert!(fat32_write(beneath, &[2; 10]).is_err(), "a handle beneath the directory");
    assert_eq!(fat32_write(beside, &[2; 10]), Ok(10), "a directory whose name begins the same");
}

/// A handle on a file that another one made longer writes inside it and is released last: the file keeps its new size.
///
/// **Canary** `fat-inside-write-entry-canary`: the size is the old one again.
#[test]
fn inside_write_keeps_new_size() {
    use fat32::{fat32_close, fat32_open, fat32_write, open_flags, Volume};
    let _g = serial();
    super::truncate_grow::mount_big_volume();
    let fat = &fat32::FAT32_FS;
    let k = fat.key_for(b"size.bin").expect("a legal name");
    assert_eq!(fat.create(&k), Ok(()));
    assert_eq!(fat.write_at(&k, 0, &[1; 512]), Ok(512));
    let old = fat32_open(Volume::assume_mounted(), b"/SIZE.BIN", open_flags::WRITE).expect("open");
    assert_eq!(fat.write_at(&k, 512, &[3; 600]), Ok(600));
    assert_eq!(fat32_write(old, &[2; 100]), Ok(100));
    assert_eq!(fat32_close(old), Ok(()));
    assert_eq!(fat.stat(&k).map(|s| s.size), Ok(1112));
    let mut got = vec![0u8; 1112];
    assert_eq!(fat.read_at(&k, 0, &mut got), Ok(1112));
    assert_eq!(got, [vec![2; 100], vec![1; 412], vec![3; 600]].concat());
}
