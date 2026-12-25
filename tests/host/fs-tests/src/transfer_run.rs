// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `fd_transfer_run`: one read or write in 4 KiB steps under one hold of the description's position,
//! on a streaming FAT32 descriptor (table released across the I/O) and a tmpfs one (I/O under the table lock).
//!
//! Canary `--features fd-pos-lock-canary` (no position lock): `shared_runs_never_interleave` and
//! `single_write_waits_for_runs` go red.

#![cfg(test)]

use std::sync::Mutex;

use super::{serial, vfs};
use azos_abi::fs::Place;
use vfs::{ScratchFds, O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SEEK_SET};

pub(super) const STEP: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Kind {
    Fat,
    Tmp,
}

pub(super) const KINDS: [Kind; 2] = [Kind::Fat, Kind::Tmp];

pub(super) fn path(k: Kind) -> &'static [u8] {
    match k {
        Kind::Fat => b"/fat/RUN.BIN",
        Kind::Tmp => b"/tmp/run.bin",
    }
}

pub(super) fn setup() {
    super::truncate_grow::mount_big_volume();
    super::vfs_open_close::vfs_once();
}

pub(super) fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ (i / 4096) as u8).collect()
}

pub(super) fn make(k: Kind, data: &[u8]) {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path(k), O_WRONLY | O_CREAT | O_TRUNC);
    assert!(fd >= 0, "{k:?}: create");
    if !data.is_empty() {
        assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    }
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

pub(super) fn contents(k: Kind) -> Vec<u8> {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path(k), O_RDONLY);
    assert!(fd >= 0);
    let (mut out, mut buf) = (Vec::new(), vec![0u8; STEP]);
    loop {
        let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len());
        assert!(n >= 0);
        if n == 0 { break; }
        out.extend_from_slice(&buf[..n as usize]);
    }
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    out
}

/// Open `k` read-write in `table`, checking which transfer path it takes.
pub(super) fn open_rw(k: Kind, table: &Mutex<ScratchFds>) -> i32 {
    let mut t = table.lock().unwrap();
    let fd = vfs::vfs_open(&mut t, path(k), O_RDWR);
    assert!(fd >= 0, "{k:?}: open");
    assert_eq!(vfs::fd_streams(&t, fd), k == Kind::Fat, "{k:?}: FAT32 streams, tmpfs stays under the table");
    fd
}

struct Read {
    ret: i64,
    sizes: Vec<usize>,
    got: Vec<u8>,
}

/// A read run of `total` through `fd`. `take(k, step)` answers how many bytes of step `k` the caller took.
fn read_run(
    table: &Mutex<ScratchFds>, fd: i32, total: usize,
    take: impl FnMut(usize, &[u8]) -> usize, proceed: impl FnMut() -> bool,
) -> Read {
    read_run_at(table, fd, Place::Cursor, total, take, proceed)
}

fn read_run_at(
    table: &Mutex<ScratchFds>, fd: i32, place: Place, total: usize,
    mut take: impl FnMut(usize, &[u8]) -> usize, mut proceed: impl FnMut() -> bool,
) -> Read {
    let with = |f: &mut dyn FnMut(&mut ScratchFds)| f(&mut table.lock().unwrap());
    let mut bounce = vec![0u8; STEP];
    let (mut sizes, mut got) = (Vec::new(), Vec::new());
    let ret = vfs::fd_transfer_run(table.lock().unwrap(), &with, || (), fd, place, false, total, None, &mut bounce, &mut proceed, &mut |b: &mut [u8]| {
        let k = sizes.len();
        sizes.push(b.len());
        assert!(table.try_lock().is_ok(), "a step runs with the table released");
        let a = take(k, b);
        got.extend_from_slice(&b[..a]);
        a
    });
    Read { ret, sizes, got }
}

pub(super) fn close(table: &Mutex<ScratchFds>, fds: &[i32]) {
    let mut t = table.lock().unwrap();
    for &fd in fds {
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    }
}

/// The tmpfs file leaves `/tmp`, whose entry count other tests read.
pub(super) fn forget(k: Kind) {
    if k == Kind::Tmp {
        let _ = vfs::vfs_unlink(path(k));
    }
}

#[test]
fn run_reads_whole_steps() {
    let _g = serial();
    setup();
    for k in KINDS {
        let data = pattern(3 * STEP + 17 + 100);
        make(k, &data);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let total = 3 * STEP + 17;
        let r = read_run(&table, fd, total, |_, b| b.len(), || true);
        assert_eq!(r.ret, total as i64, "{k:?}");
        assert_eq!(r.sizes, [STEP, STEP, STEP, 17], "{k:?}");
        assert!(r.got == data[..total], "{k:?}: the bytes, in order");
        assert_eq!(table.lock().unwrap().off(fd), total as u64, "{k:?}");
        close(&table, &[fd]);
        forget(k);
    }
}

#[test]
fn refused_step_rewinds_offset() {
    let _g = serial();
    setup();
    for k in KINDS {
        let data = pattern(4 * STEP);
        make(k, &data);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let r = read_run(&table, fd, 4 * STEP, |i, b| if i == 2 { 0 } else { b.len() }, || true);
        assert_eq!(r.ret, 2 * STEP as i64, "{k:?}");
        assert_eq!(r.sizes.len(), 3, "{k:?}: nothing after the refused step");
        assert_eq!(table.lock().unwrap().off(fd), 2 * STEP as u64, "{k:?}: not past what was taken");
        let again = read_run(&table, fd, STEP, |_, b| b.len(), || true);
        assert!(again.got == data[2 * STEP..3 * STEP], "{k:?}: the next read delivers the bytes not taken");
        close(&table, &[fd]);
        forget(k);
    }
}

/// A read that meets an unreadable sector after its first step answers every byte before it, whether a step starts there or holds it.
/// The call that starts there answers the error each time, never 0, and leaves the position where the good bytes end.
#[test]
fn failed_step_ends_run() {
    let _g = serial();
    for into in [0, 3] { bad_sector_in_second_step(into); }
    setup();
}

fn bad_sector_in_second_step(into: usize) {
    setup();
    let data = pattern(3 * STEP);
    make(Kind::Fat, &data);
    assert_eq!(super::fat32::fat32_sync(), Ok(()));
    let (first, _) = super::fat32::fat32_lookup_root(b"RUN     BIN").expect("the file is there");
    let g = super::image::Geom { fat_sz32: 32, total_sectors: 4096, ..Default::default() };
    for s in 0..4096 { super::fat32::fat32_cache_invalidate(s); }
    let fat = fs_test_drivers::disk_peek(g.rsvd as u64).expect("the first FAT sector");
    let bad = (0..STEP / 512 + into).fold(first as usize, |c, _| {
        u32::from_le_bytes(fat[4 * c..4 * c + 4].try_into().unwrap()) as usize & 0x0FFF_FFFF
    });
    let bad = super::image::cluster_sector(&g, bad as u32);
    fs_test_drivers::disk_bad_sector(bad as u64);
    let good = STEP + into * 512;

    let table = Mutex::new(ScratchFds::new());
    let fd = open_rw(Kind::Fat, &table);
    let r = read_run(&table, fd, 3 * STEP, |_, b| b.len(), || true);
    assert_eq!((r.ret, r.sizes.len()), (good as i64, good.div_ceil(STEP)), "the bytes before the bad sector");
    assert!(r.got == data[..good], "and only bytes that were read");
    for _ in 0..2 {
        assert_eq!(table.lock().unwrap().off(fd), good as u64, "just past the bytes delivered");
        let bad = read_run(&table, fd, 2 * STEP, |_, b| b.len(), || true);
        assert_eq!((bad.ret, bad.sizes.len()), (azos_abi::error::Status::Io.to_syscall_ret(), 0), "the device error, not the end of the file");
    }
    close(&table, &[fd]);
}

#[test]
fn refused_first_step_fails() {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, &pattern(2 * STEP));
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        assert_eq!(vfs::vfs_lseek(&mut table.lock().unwrap(), fd, 100, SEEK_SET), 100);
        let r = read_run(&table, fd, 2 * STEP, |_, _| 0, || true);
        assert_eq!(r.ret, -1, "{k:?}");
        assert_eq!(r.sizes.len(), 1, "{k:?}");
        assert_eq!(table.lock().unwrap().off(fd), 100, "{k:?}: the offset where the run began");
        close(&table, &[fd]);
        forget(k);
    }
}

#[test]
fn short_read_ends_run() {
    let _g = serial();
    setup();
    for k in KINDS {
        let data = pattern(STEP + 100);
        make(k, &data);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        // The file grows during the short step: a second read would find the new bytes.
        let r = read_run(&table, fd, 3 * STEP, |_, b| {
            if b.len() < STEP {
                let mut w = ScratchFds::new();
                let a = vfs::vfs_open(&mut w, path(k), O_WRONLY | O_APPEND);
                assert!(a >= 0);
                assert_eq!(vfs::vfs_write(&mut w, a, [7u8; 5000].as_ptr(), 5000), 5000);
                assert_eq!(vfs::vfs_close(&mut w, a), 0);
            }
            b.len()
        }, || true);
        assert_eq!(r.ret, (STEP + 100) as i64, "{k:?}");
        assert_eq!(r.sizes, [STEP, 100], "{k:?}: no read after the short one");
        assert_eq!(table.lock().unwrap().off(fd), (STEP + 100) as u64, "{k:?}");
        close(&table, &[fd]);
        forget(k);
    }
}

#[test]
fn proceed_false_stops_run() {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, &pattern(3 * STEP));
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let mut asked = 0;
        let r = read_run(&table, fd, 3 * STEP, |_, b| b.len(), || { asked += 1; false });
        assert_eq!(r.ret, STEP as i64, "{k:?}");
        assert_eq!((r.sizes.len(), asked), (1, 1), "{k:?}: asked before the second step only");
        assert_eq!(table.lock().unwrap().off(fd), STEP as u64, "{k:?}");
        close(&table, &[fd]);
        forget(k);
    }
}

#[test]
fn reused_fd_ends_the_run() {
    let _g = serial();
    setup();
    for k in KINDS {
        let other: &[u8] = if k == Kind::Fat { b"/fat/OTHER.BIN" } else { b"/tmp/other.bin" };
        make(k, &pattern(3 * STEP));
        {
            let mut w = ScratchFds::new();
            let o = vfs::vfs_open(&mut w, other, O_WRONLY | O_CREAT | O_TRUNC);
            assert!(o >= 0);
            assert_eq!(vfs::vfs_write(&mut w, o, [9u8; 3 * STEP].as_ptr(), 3 * STEP), (3 * STEP) as i32);
            assert_eq!(vfs::vfs_close(&mut w, o), 0);
        }
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        // Keeps the description and its inode, so the reopened number names others.
        let kept = vfs::fd_dup(&mut table.lock().unwrap(), fd);
        assert!(kept >= 0);
        let mut again = -1;
        let r = read_run(&table, fd, 3 * STEP, |i, b| {
            if i == 0 {
                let mut t = table.lock().unwrap();
                assert_eq!(vfs::vfs_close(&mut t, fd), 0);
                again = vfs::vfs_open(&mut t, other, O_RDWR);
            }
            b.len()
        }, || true);
        assert_eq!(again, fd, "{k:?}: the number now names another file");
        assert_eq!(r.ret, STEP as i64, "{k:?}");
        assert_eq!(r.sizes.len(), 1, "{k:?}: nothing read from the other file");
        close(&table, &[fd, kept]);
        forget(k);
        if k == Kind::Tmp {
            let _ = vfs::vfs_unlink(other);
        }
    }
}

#[test]
fn new_owner_ends_the_run() {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, &pattern(3 * STEP));
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let r = read_run(&table, fd, 3 * STEP, |i, b| {
            if i == 0 {
                let mut t = table.lock().unwrap();
                let owner = vfs::fd_owner(&t, fd).unwrap();
                vfs::fd_set_owner(&mut t, fd, 7);
                vfs::fd_set_owner(&mut t, fd, owner);
            }
            b.len()
        }, || true);
        assert_eq!(r.ret, STEP as i64, "{k:?}");
        assert_eq!(r.sizes.len(), 1, "{k:?}: the descriptor went to another task");
        close(&table, &[fd]);
        forget(k);
    }
}

#[test]
fn changed_flags_end_run() {
    let _g = serial();
    setup();
    make(Kind::Tmp, &pattern(2 * STEP));
    let table = Mutex::new(ScratchFds::new());
    let fd = open_rw(Kind::Tmp, &table);
    let r = read_run(&table, fd, 2 * STEP, |_, b| {
        table.lock().unwrap().fds[fd as usize].flags |= O_APPEND;
        b.len()
    }, || true);
    assert_eq!(r.ret, STEP as i64);
    close(&table, &[fd]);
    forget(Kind::Tmp);
}

#[test]
fn same_description_reused_fd() {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, &pattern(2 * STEP));
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let alias = vfs::fd_dup(&mut table.lock().unwrap(), fd);
        let r = read_run(&table, fd, 2 * STEP, |i, b| {
            if i == 0 {
                let mut t = table.lock().unwrap();
                assert_eq!(vfs::vfs_close(&mut t, fd), 0);
                assert_eq!(vfs::fd_dup(&mut t, alias), fd);
            }
            b.len()
        }, || true);
        assert_eq!(r.ret, STEP as i64);
        assert_eq!(table.lock().unwrap().off(alias), STEP as u64);
        close(&table, &[alias, fd]);
        forget(k);
    }
}

/// A write run of `blocks` steps of `byte`. `fill(k)` runs inside step `k`, before it is written.
fn write_run(
    table: &Mutex<ScratchFds>, fd: i32, byte: u8, blocks: usize, fill: impl FnMut(usize),
) -> i64 {
    write_run_at(table, fd, Place::Cursor, byte, blocks, fill)
}

fn write_run_at(
    table: &Mutex<ScratchFds>, fd: i32, place: Place, byte: u8, blocks: usize, mut fill: impl FnMut(usize),
) -> i64 {
    let with = |f: &mut dyn FnMut(&mut ScratchFds)| f(&mut table.lock().unwrap());
    let mut bounce = vec![0u8; STEP];
    let mut k = 0;
    vfs::fd_transfer_run(table.lock().unwrap(), &with, || (), fd, place, true, blocks * STEP, None, &mut bounce, &mut || true, &mut |b: &mut [u8]| {
        b.fill(byte);
        fill(k);
        k += 1;
        b.len()
    })
}

#[test]
fn shared_runs_never_interleave() {
    let _g = serial();
    setup();
    const BLOCKS: usize = 16;
    for k in KINDS {
        make(k, &[]);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let d = vfs::fd_dup(&mut table.lock().unwrap(), fd);
        assert!(d >= 0);
        let tref = &table;
        std::thread::scope(|s| {
            for (x, byte) in [(fd, b'A'), (d, b'B')] {
                s.spawn(move || {
                    let n = write_run(tref, x, byte, BLOCKS, |_| std::thread::sleep(std::time::Duration::from_millis(1)));
                    assert_eq!(n, (BLOCKS * STEP) as i64);
                });
            }
        });
        close(&table, &[fd, d]);
        let file = contents(k);
        assert_eq!(file.len(), 2 * BLOCKS * STEP, "{k:?}: two transfers at one offset");
        let half = BLOCKS * STEP;
        let whole = |s: &[u8]| s.iter().all(|&c| c == s[0]);
        assert!(whole(&file[..half]) && whole(&file[half..]) && file[0] != file[half], "{k:?}: the two runs interleaved");
        forget(k);
    }
}

#[test]
fn single_write_waits_for_runs() {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, &[]);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let d = vfs::fd_dup(&mut table.lock().unwrap(), fd);
        assert!(d >= 0);
        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let tref = &table;
        std::thread::scope(|s| {
            s.spawn(move || {
                let n = write_run(tref, fd, b'A', 4, |i| if i == 1 {
                    mid_tx.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                });
                assert_eq!(n, (4 * STEP) as i64);
            });
            s.spawn(move || {
                mid_rx.recv().unwrap();
                let with = |f: &mut dyn FnMut(&mut ScratchFds)| f(&mut tref.lock().unwrap());
                let n = vfs::fd_transfer(tref.lock().unwrap(), &with, || (), d, Place::Cursor, true, b"BBBB".as_ptr() as *mut u8, 4);
                assert_eq!(n, 4);
            });
        });
        // No run now: the single transfer goes straight through under the table.
        let with = |f: &mut dyn FnMut(&mut ScratchFds)| f(&mut table.lock().unwrap());
        assert_eq!(vfs::fd_transfer(table.lock().unwrap(), &with, || (), fd, Place::Cursor, true, b"CC".as_ptr() as *mut u8, 2), 2);
        close(&table, &[fd, d]);
        let file = contents(k);
        assert_eq!(file.len(), 4 * STEP + 6, "{k:?}");
        assert!(file[..4 * STEP].iter().all(|&c| c == b'A'), "{k:?}: a single write landed inside the run");
        assert_eq!(&file[4 * STEP..], b"BBBBCC", "{k:?}");
        forget(k);
    }
}

/// A run at an offset moves no cursor and waits for none, even from inside a run on the same descriptor.
/// Canary `file-place-moves-cursor-canary`: the outer run goes on from where the inner one ended.
#[test]
fn placed_runs_leave_the_cursor() {
    let _g = serial();
    setup();
    for k in KINDS {
        let data = pattern(4 * STEP);
        make(k, &data);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        let r = read_run(&table, fd, 2 * STEP, |i, b| {
            if i == 0 {
                let far = read_run_at(&table, fd, Place::At(3 * STEP as u64 - 5), STEP + 5, |_, b| b.len(), || true);
                assert_eq!(far.ret, (STEP + 5) as i64, "{k:?}");
                assert!(far.got == data[3 * STEP - 5..], "{k:?}: other bytes than the offset names");
                assert_eq!(write_run_at(&table, fd, Place::At(2 * STEP as u64), b'W', 1, |_| ()), STEP as i64, "{k:?}");
            }
            b.len()
        }, || true);
        assert!(r.got == data[..2 * STEP], "{k:?}: the run at the cursor lost its place");
        assert_eq!(table.lock().unwrap().off(fd), 2 * STEP as u64, "{k:?}");
        let past = read_run_at(&table, fd, Place::At(4 * STEP as u64), 16, |_, b| b.len(), || true);
        assert_eq!(past.ret, 0, "{k:?}: the end of the file");
        let short = read_run_at(&table, fd, Place::At(10), STEP, |_, _| 7, || true);
        assert_eq!((short.ret, &short.got[..]), (7, &data[10..17]), "{k:?}");
        assert_eq!(table.lock().unwrap().off(fd), 2 * STEP as u64, "{k:?}: a refused copy rewound the cursor");
        close(&table, &[fd]);
        let file = contents(k);
        assert!(file[..2 * STEP] == data[..2 * STEP] && file[3 * STEP..] == data[3 * STEP..], "{k:?}");
        assert!(file[2 * STEP..3 * STEP].iter().all(|&b| b == b'W'), "{k:?}");
        forget(k);
    }
}

/// The end is where the file ends when each step lands, and a descriptor opened to append writes nowhere else.
/// Canary `file-append-rewrites-canary`: the write at offset 0 replaces what the log holds.
#[test]
fn append_handles_only_add() {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, &[b'L'; 100]);
        let table = Mutex::new(ScratchFds::new());
        let log = vfs::vfs_open(&mut table.lock().unwrap(), path(k), O_WRONLY | O_APPEND);
        assert!(log >= 0);
        let invalid = vfs::FsErr::Invalid.errno();
        assert_eq!(write_run_at(&table, log, Place::At(0), b'X', 1, |_| ()), invalid, "{k:?}: rewrote its past");
        let rw = open_rw(k, &table);
        assert_eq!(write_run_at(&table, rw, Place::End, b'E', 1, |_| ()), STEP as i64, "{k:?}");
        assert_eq!(table.lock().unwrap().off(rw), 0, "{k:?}: an append moved the cursor");
        assert_eq!(write_run_at(&table, log, Place::End, b'F', 1, |_| ()), STEP as i64, "{k:?}");
        assert_eq!(read_run_at(&table, rw, Place::End, STEP, |_, b| b.len(), || true).ret, invalid, "{k:?}: nothing to read there");
        close(&table, &[log, rw]);
        let file = contents(k);
        assert_eq!(file.len(), 100 + 2 * STEP, "{k:?}");
        assert!(file[..100].iter().all(|&b| b == b'L'), "{k:?}");
        assert!(file[100..100 + STEP].iter().all(|&b| b == b'E') && file[100 + STEP..].iter().all(|&b| b == b'F'), "{k:?}");
        forget(k);
    }
}

/// **A file that is taken back ends with the step under way.** No reference names it from then on, the run it interrupts goes no
/// further, and its slot is nobody's until the step came back and it was closed.
///
/// **Canary (mutant `withdrawn-step-uncounted`).** The descriptor is closed with a read still at the device.
#[test]
fn withdrawn_file_ends_its_step() {
    let _g = serial();
    setup();
    make(Kind::Fat, &pattern(3 * STEP));
    let table = Mutex::new(ScratchFds::new());
    let fd = open_rw(Kind::Fat, &table);
    let file = vfs::fd_ref(&table.lock().unwrap(), fd);
    let taken = std::cell::Cell::new(None);
    let at_device = || {
        let mut t = table.lock().unwrap();
        assert_eq!(taken.replace(vfs::fd_withdraw(&mut *t, file)), None, "a second step");
        assert!(vfs::fd_step_under_way(&t, fd));
        assert_eq!((vfs::fd_live(&t, file), vfs::fd_owner(&t, fd)), (None, Some(vfs::FD_NO_OWNER)));
        let next = vfs::vfs_open(&mut t, path(Kind::Fat), O_RDWR);
        assert!(next >= 0 && next != fd, "its number is not given again");
        assert_eq!(vfs::vfs_close(&mut t, next), 0);
    };
    let with = |f: &mut dyn FnMut(&mut ScratchFds)| f(&mut table.lock().unwrap());
    let mut bounce = vec![0u8; STEP];
    let n = vfs::fd_transfer_run(
        table.lock().unwrap(), &with, at_device, fd, Place::At(0), false, 3 * STEP, None, &mut bounce, &mut || true, &mut |b: &mut [u8]| b.len(),
    );
    assert_eq!((n, taken.get()), (STEP as i64, Some(fd)));
    assert!(!vfs::fd_step_under_way(&table.lock().unwrap(), fd));
    assert!(vfs::fd_withdraw(&mut table.lock().unwrap(), file).is_none(), "once");
    close(&table, &[fd]);
}
