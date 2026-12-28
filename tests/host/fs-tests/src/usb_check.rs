// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The check of an unclean stick, run after its mount: what a reader and a writer see meanwhile, and what ends it.

use super::fat_losses::{plant_unsaved, raw_dirent, raw_record};
use super::usb_volume::{clean_bit, fat_entry, mount_checked, no_stick, partitioned, pulled_disk, read_file, write_file, Stick, Vast, AT, EOC};
use super::{fat32, image::*, serial, usbvol, vfs, vfs_open_close::fresh_volume};
use azos_drv_api::block::FlushError;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use usbvol::{Disk as _, Ejected};
use vfs::FileSystem as _;

const OP_OVERWRITE: u8 = 5;
const OP_RENAME: u8 = 6;
const LOST: usize = 9;

/// A stick pulled out while mounted: `A.DAT` is 512 bytes of 7 in cluster 3, cluster 9 is lost, and `change` is made to the volume.
fn pulled_stick(g: &Geom, change: impl FnOnce(&mut Vec<u8>)) -> &'static Stick {
    let mut vol = build(g);
    for (c, next) in [(1, 0x07FF_FFFF), (2, EOC), (3, EOC), (LOST as u32, EOC)] { set_fat(&mut vol, g, c, next); }
    raw_dirent(&mut vol, cluster_sector(g, 2), 0, b"A       DAT", 3, SECTOR as u32);
    fill_cluster(&mut vol, g, 3, 7);
    change(&mut vol);
    Stick::leak(partitioned(&vol, (vol.len() / SECTOR) as u32))
}

fn small_stick() -> &'static Stick {
    pulled_stick(&Geom::default(), |_| ())
}

fn writes_of(s: &Stick) -> u32 {
    s.writes.load(Ordering::SeqCst)
}

fn opens_for_writing(path: &[u8]) -> bool {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, vfs::O_WRONLY | vfs::O_CREAT);
    if fd >= 0 { vfs::vfs_close(&mut t, fd); }
    fd >= 0
}

/// Mounted, a stick that needs a check is read at once, and at every pause of the check. No writer comes in before the check ends, and
/// then every one does.
///
/// **Mutants** `usb-mount-waits-for-the-check`, `usb-check-lets-writers-in`, `usb-check-lets-swap-in`, `usb-check-never-opens`.
#[test]
fn unclean_stick_is_read_meanwhile() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let s = small_stick();
    assert!(usbvol::mount(s, AT).is_ok());
    let a = usbvol::USB_FS.key_for(b"A.DAT").unwrap();
    let pauses = Cell::new(0);
    let look = || {
        assert_eq!(read_file(b"/usb/A.DAT"), Some(vec![7; SECTOR]));
        assert!(!opens_for_writing(b"/usb/B.DAT") && !opens_for_writing(b"/usb/A.DAT"));
        let mut runs = [vfs::SectorRun { lba: 0, sectors: 0 }; 1];
        assert!(usbvol::USB_FS.swap_runs(&a, SECTOR as u64, &mut runs).is_err());
        assert_eq!(writes_of(s), 0);
    };
    look();
    usbvol::check(&|| { look(); pauses.set(pauses.get() + 1); true });
    assert!(pauses.get() > 0, "the mount waited for the check");
    let rep = fat32::fat32_mount_report_on(&usbvol::USB);
    assert!(rep.unclean && rep.complete && !rep.read_only && rep.marked_dirty, "{rep:?}");
    write_file(b"/usb/B.DAT", b"after the check");
    assert_eq!(read_file(b"/usb/B.DAT").as_deref(), Some(&b"after the check"[..]));
    no_stick();
}

/// The pauses of a whole check of a [`small_stick`].
fn pauses_of_a_check() -> u32 {
    let pauses = Cell::new(0);
    assert!(usbvol::mount(small_stick(), AT).is_ok());
    usbvol::check(&|| { pauses.set(pauses.get() + 1); true });
    no_stick();
    pauses.get()
}

/// Pulled at each pause: the check asks the disk nothing more, writes nothing, and judges nothing. Another stick in the same port is then
/// checked for itself.
///
/// **Mutant** `usb-pulled-check-is-judged`.
#[test]
fn pulled_stick_ends_its_check() {
    let _g = serial();
    fresh_volume();
    no_stick();
    fat32::set_removable_repair(true);
    let all = pauses_of_a_check();
    assert!(all > 4, "{all}");
    for at in 0..all {
        let s = small_stick();
        assert!(usbvol::mount(s, AT).is_ok());
        let (pauses, before) = (Cell::new(0), Cell::new((0, 0)));
        usbvol::check(&|| {
            let n = pauses.replace(pauses.get() + 1);
            if n == at {
                before.set((s.reads.load(Ordering::SeqCst), writes_of(s)));
                s.pulled.store(true, Ordering::SeqCst);
            }
            n < at
        });
        assert_eq!((s.reads.load(Ordering::SeqCst), writes_of(s)), before.get(), "pause {at}");
        let rep = fat32::fat32_mount_report_on(&usbvol::USB);
        assert!(!rep.checked && !fat32::fat32_read_only_on(&usbvol::USB), "pause {at}: {rep:?}");
        assert!(usbvol::USB_FS.read_only(), "pause {at}");
        usbvol::unplugged();
        assert!(!usbvol::mounted() && read_file(b"/usb/A.DAT").is_none() && !clean_bit(&s.image()), "pause {at}");
        let next = small_stick();
        assert!(!mount_checked(next).read_only, "pause {at}");
        assert_eq!(fat_entry(&next.image(), LOST), 0, "pause {at}");
        write_file(b"/usb/B.DAT", b"next stick");
        no_stick();
    }
    // Gone before its check began.
    assert!(usbvol::mount(small_stick(), AT).is_ok());
    no_stick();
    usbvol::check(&|| true);
    assert!(!usbvol::mounted());
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
}

/// The power goes off at each pause: the eject answers at once, nothing is written after it, and the next mount finds the stick unclean.
///
/// **Mutants** `usb-eject-misses-the-check`, `usb-check-outlives-the-eject`, `usb-cut-check-keeps-the-mount`.
#[test]
fn eject_ends_the_check() {
    let _g = serial();
    fresh_volume();
    no_stick();
    fat32::set_removable_repair(true);
    for at in 0..pauses_of_a_check() {
        let s = small_stick();
        assert!(usbvol::mount(s, AT).is_ok());
        let (pauses, wrote, answer) = (Cell::new(0), Cell::new(0), Cell::new(None));
        usbvol::check(&|| {
            if pauses.replace(pauses.get() + 1) == at {
                answer.set(usbvol::eject());
                wrote.set(writes_of(s));
                assert!(!usbvol::mounted());
            }
            true
        });
        assert_eq!((answer.get(), writes_of(s)), (Some(Ok(Ejected::Unchecked)), wrote.get()), "pause {at}");
        assert!(read_file(b"/usb/A.DAT").is_none() && !clean_bit(&s.image()), "pause {at}");
        assert_eq!(usbvol::eject(), None, "pause {at}");
        let rep = mount_checked(s);
        assert!(rep.unclean && !rep.read_only, "pause {at}: {rep:?}");
        no_stick();
    }
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
}

/// A stick in use is pulled, and the power goes off as the next one is about to be checked: that one was not marked in use by this mount, so
/// its flag is not this mount's to clear.
///
/// **Mutant** `usb-mark-of-the-last-stick`.
#[test]
fn unchecked_stick_stays_unclean() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let first = small_stick();
    assert!(mount_checked(first).marked_dirty);
    write_file(b"/usb/B.DAT", b"in use");
    first.pulled.store(true, Ordering::SeqCst);
    no_stick();
    let next = small_stick();
    assert!(usbvol::mount(next, AT).is_ok());
    let before = next.image();
    let answer = Cell::new(None);
    usbvol::check(&|| { if answer.get().is_none() { answer.set(usbvol::eject()); } true });
    assert_eq!(answer.get(), Some(Ok(Ejected::Unchecked)));
    assert!(!clean_bit(&next.image()) && next.image() == before, "an unchecked stick was written");
}

/// The task that mounted a disk lets go of it when its check was cut, and when it never came: the next one is mounted.
///
/// **Mutant** `usb-own-eject-keeps-the-mount`.
#[test]
fn own_eject_frees_the_place() {
    let _g = serial();
    fresh_volume();
    no_stick();
    for cut in [true, false] {
        let s = small_stick();
        assert!(usbvol::mount(s, AT).is_ok());
        if cut { usbvol::check(&|| false); }
        assert_eq!(usbvol::eject_own(), Some(Ok(Ejected::Unchecked)), "{cut}");
        assert!(read_file(b"/usb/A.DAT").is_none() && !clean_bit(&s.image()), "{cut}");
        assert!(usbvol::mount(small_stick(), AT).is_ok(), "{cut}");
        no_stick();
    }
}

/// A stick whose next flush finds the power going off.
struct Late {
    stick: &'static Stick,
    armed: AtomicBool,
    answer: Mutex<Option<Result<Ejected, ()>>>,
}

impl usbvol::Disk for Late {
    fn sectors(&self) -> u64 { self.stick.sectors() }
    fn block_shift(&self) -> u8 { self.stick.block_shift() }
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> { self.stick.read(sector, count, buf) }
    fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()> { self.stick.write(sector, count, buf, preflush) }
    fn flush(&self) -> Result<(), FlushError> {
        if self.armed.swap(false, Ordering::SeqCst) { *self.answer.lock().unwrap() = usbvol::eject(); }
        self.stick.flush()
    }
}

/// The eject comes after the last pause, while a sound stick is marked in use: the volume is the eject's, and no writer gets it.
///
/// **Mutant** `usb-check-takes-the-volume-back`.
#[test]
fn late_eject_keeps_the_volume() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let late: &'static Late = Box::leak(Box::new(Late { stick: small_stick(), armed: AtomicBool::new(false), answer: Mutex::new(None) }));
    assert!(usbvol::mount(late, AT).is_ok());
    late.armed.store(true, Ordering::SeqCst);
    usbvol::check(&|| true);
    assert_eq!(*late.answer.lock().unwrap(), Some(Ok(Ejected::Unchecked)), "precondition: a flush came");
    assert!(!usbvol::mounted() && read_file(b"/usb/A.DAT").is_none());
}

/// Two copies of a FAT of 128 sectors that differ in twelve of one run, with a lost cluster in each, and a directory of forty: the check
/// pauses before each request, a repair too, or pair of them to read the two copies.
///
/// **Mutants** `fat-copies-do-not-pause`, `fat-walk-does-not-pause`, `fat-lost-do-not-pause`, `fat-copy-repair-does-not-pause`,
/// `fat-reclaim-does-not-pause`.
#[test]
fn check_pauses_at_each_request() {
    const DIR: u32 = 100;
    const LONG: u32 = 40;
    let _g = serial();
    fresh_volume();
    no_stick();
    fat32::set_removable_repair(true);
    let g = Geom { fat_sz32: 128, total_sectors: 32 + 2 * 128 + 16_000, ..Geom::default() };
    let s = pulled_stick(&g, |vol| {
        for sector in 34..46 { set_fat(vol, &g, sector * 128, EOC); }
        for c in DIR..DIR + LONG {
            set_fat(vol, &g, c, if c == DIR + LONG - 1 { EOC } else { c + 1 });
            fill_cluster(vol, &g, c, 0xE5);
        }
        let entry = cluster_sector(&g, 2) * SECTOR + 32;
        raw_dirent(vol, cluster_sector(&g, 2), 1, b"D          ", DIR, 0);
        vol[entry + 11] = 0x10;
    });
    assert!(usbvol::mount(s, AT).is_ok());
    let asked = || s.reads.load(Ordering::SeqCst) + writes_of(s);
    let (seen, most) = (Cell::new(asked()), Cell::new(0));
    usbvol::check(&|| {
        let now = asked();
        most.set(most.get().max(now - seen.replace(now)));
        true
    });
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
    let rep = fat32::fat32_mount_report_on(&usbvol::USB);
    assert!(rep.complete && rep.reclaimed == 13 && rep.fat_mismatch >= 13, "{rep:?}");
    assert!((1..=2).contains(&most.get()), "{} requests with no pause", most.get());
    no_stick();
}

/// The stick refuses the mark that it is in use, at a clean mount and after a check that a recorded I/O error asked for: nobody writes behind
/// a flag that says clean.
///
/// **Mutant** `usb-unmarked-stick-is-writable`.
#[test]
fn unmarked_stick_is_read_only() {
    let _g = serial();
    fresh_volume();
    let g = Geom::default();
    for state in [EOC, 0x0BFF_FFFF] {
        no_stick();
        let s = pulled_stick(&g, |vol| set_fat(vol, &g, 1, state));
        s.bad_write.store(2048 + u64::from(g.rsvd), Ordering::SeqCst);
        let rep = mount_checked(s);
        assert_eq!((rep.checked, rep.failed(), rep.marked_dirty, rep.read_only), (state != EOC, false, false, true), "{rep:?}");
        assert!(!opens_for_writing(b"/usb/B.DAT") && clean_bit(&s.image()), "{state:#x}");
        assert_eq!(read_file(b"/usb/A.DAT"), Some(vec![7; SECTOR]));
    }
    no_stick();
}

/// The new `A.DAT` was written, and the stick pulled before its entry named it: the first reader finds the new one.
///
/// **Mutant** `usb-record-waits-for-the-check`.
#[test]
fn record_is_finished_before_reading() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let g = Geom::default();
    let s = pulled_stick(&g, |vol| {
        set_fat(vol, &g, 4, EOC);
        fill_cluster(vol, &g, 4, 9);
        raw_record(vol, OP_OVERWRITE, (4, 3), (cluster_sector(&g, 2), 0), 300, &[]);
    });
    assert!(usbvol::mount(s, AT).is_ok());
    assert_eq!(read_file(b"/usb/A.DAT"), Some(vec![9; 300]));
    usbvol::check(&|| true);
    let rep = fat32::fat32_mount_report_on(&usbvol::USB);
    assert_eq!((rep.lost_clusters, rep.read_only), (2, false), "{rep:?}");
    no_stick();
}

/// A record on `disk` of its root's first entry: the file of `size` bytes goes from the chain `old` to `new`. `extra`: the source of a rename.
fn far_record(disk: &Vast, g: &Geom, op: u8, (new, old): (u32, u32), size: u32, extra: &[u8]) {
    let mut far = disk.far.lock().unwrap();
    let root = cluster_sector(g, 2);
    let mut vol = vec![0; (root + 1) * SECTOR];
    vol[root * SECTOR..].copy_from_slice(&far[&(2048 + root as u64)]);
    raw_record(&mut vol, op, (new, old), (root, 0), size, extra);
    let at = fat32::JOURNAL_SECTOR as usize;
    far.insert(2048 + at as u64, vol[at * SECTOR..][..SECTOR].try_into().unwrap());
}

/// The new chain has more than a million clusters in a row, and more sectors of the FAT than a record has requests: read in runs, it is
/// followed to its end, the record is finished, and the disk is writable.
///
/// **Mutant** `fat-record-chain-by-sector`.
#[test]
fn long_file_record_is_finished() {
    const LONG: u32 = 1_050_000;
    const NEW: u32 = 10;
    let _g = serial();
    fresh_volume();
    no_stick();
    let chain = (NEW..NEW + LONG).map(|c| (c, if c == NEW + LONG - 1 { EOC } else { c + 1 }));
    let links: Vec<_> = chain.chain([(2, EOC), (3, EOC)]).collect();
    let clusters = 1_100_000;
    let disk = pulled_disk(clusters, &links, &[(2, 0, 3, false)]);
    let g = Geom { num_fats: 1, fat_sz32: (clusters + 2).div_ceil(128), ..Geom::default() };
    far_record(disk, &g, OP_OVERWRITE, (NEW, 3), LONG * SECTOR as u32, &[]);
    disk.far.lock().unwrap().insert(2048 + cluster_sector(&g, NEW) as u64, [9; SECTOR]);
    let rep = mount_checked(disk);
    assert!(!rep.replay_unfinished && !rep.read_only && rep.complete, "{rep:?}");
    assert_eq!(rep.lost_clusters, 1, "the old chain: {rep:?}");
    assert_eq!(read_file(b"/usb/N3").map(|d| d[..SECTOR].to_vec()), Some(vec![9; SECTOR]));
    no_stick();
}

/// A chain that goes to and fro in the FAT 9000 times, more than a record may take before the disk is shown: its first cluster, and the
/// links of a disk of [`SCATTERED`] clusters with the short chains 2, 3 and 5.
fn scattered_chain() -> (u32, Vec<(u32, u32)>) {
    const LONG: u32 = 9000;
    let place = |k: u32| 10_000 + k % 2 * 50_000 + k;
    let chain = (0..LONG).map(|k| (place(k), if k + 1 == LONG { EOC } else { place(k + 1) }));
    (place(0), chain.chain([(2, EOC), (3, EOC), (5, EOC)]).collect())
}

const SCATTERED: u32 = 200_000;

/// The [`scattered_chain`] in another file, or as the new chain itself: nobody knows whether the new data is there, so the old file stays,
/// and the check has the time for the rest. The disk is writable.
///
/// **Mutants** `usb-record-without-end`, `fat-record-chain-without-end`, `fat-long-overwrite-kept`.
#[test]
fn record_asks_have_an_end() {
    let _g = serial();
    fresh_volume();
    let (far, mut links) = scattered_chain();
    for own in [false, true] {
        no_stick();
        // Only the first record has the chain 5: in the second it would be lost too.
        if own { links.retain(|link| link.0 != 5); }
        let names = [(2, 0, 3, false), (2, 1, far, false)];
        let disk = pulled_disk(SCATTERED, &links, if own { &names[..1] } else { &names[..] });
        let g = Geom { num_fats: 1, fat_sz32: (SCATTERED + 2).div_ceil(128), ..Geom::default() };
        let new = if own { far } else { 5 };
        far_record(disk, &g, OP_OVERWRITE, (new, 3), 1, &[]);
        for (c, byte) in [(3, 7), (new, 9)] { disk.far.lock().unwrap().insert(2048 + cluster_sector(&g, c) as u64, [byte; SECTOR]); }
        assert!(usbvol::mount(disk, AT).is_ok());
        let took = disk.reads.load(Ordering::SeqCst);
        assert!(took < 8300, "{own}: {took} requests before the disk was shown");
        assert_eq!(read_file(b"/usb/N3"), Some(vec![7]), "{own}");
        usbvol::check(&|| true);
        let rep = fat32::fat32_mount_report_on(&usbvol::USB);
        assert_eq!((rep.complete, rep.limited, rep.read_only, rep.replay_unfinished), (true, false, false, false), "{own}: {rep:?}");
        assert_eq!(rep.lost_clusters, if own { 9000 } else { 1 }, "the new chain: {rep:?}");
        write_file(b"/usb/NEW.TXT", b"writable");
        assert_eq!(read_file(b"/usb/N3"), Some(vec![7]), "{own}");
    }
    no_stick();
}

/// The source of a rename for [`far_record`]: entry `slot` of the root, which was named after the cluster `first`.
fn rename_source(g: &Geom, slot: u8, first: u32) -> [u8; 17] {
    let mut from = [0u8; 17];
    from[..4].copy_from_slice(&(cluster_sector(g, 2) as u32).to_le_bytes());
    from[4] = slot * 32;
    from[6..].copy_from_slice(format!("N{first:<10}").as_bytes());
    from
}

/// The record of a rename onto `N3` whose source is deleted, on a disk with too much in it to look for another file on the new chain, and on one
/// with a directory that cannot be read to its end. The chain may be another file's by now, so `N3` keeps its old file, and the record stays.
///
/// **Mutants** `fat-unsure-rename-takes-the-old-file`, `fat-damaged-rename-takes-the-old-file`.
#[test]
fn unsure_rename_spares_old_file() {
    let _g = serial();
    fresh_volume();
    let (far, links) = scattered_chain();
    let g = Geom { num_fats: 1, fat_sz32: (SCATTERED + 2).div_ceil(128), ..Geom::default() };
    let root = 2048 + cluster_sector(&g, 2) as u64;
    // The chain of the directory `N6` breaks off after its first cluster, which is full: the entries that would follow may name anything.
    for (limited, other) in [(true, (2, 1, far, false)), (false, (2, 1, 6, true))] {
        no_stick();
        let disk = pulled_disk(SCATTERED, &links, &[(2, 0, 3, false), other, (2, 2, 5, false)]);
        disk.far.lock().unwrap().get_mut(&root).unwrap()[64] = 0xE5;
        for (c, byte) in [(3, 7), (6, 0xE5)] { disk.far.lock().unwrap().insert(2048 + cluster_sector(&g, c) as u64, [byte; SECTOR]); }
        far_record(disk, &g, OP_RENAME, (5, 3), 1, &rename_source(&g, 2, 5));
        let sector = |at: u64| disk.far.lock().unwrap()[&at];
        let before = sector(root);
        let rep = mount_checked(disk);
        assert!(sector(root) == before, "{limited}: an entry was written");
        assert_eq!(read_file(b"/usb/N3"), Some(vec![7]), "{limited}");
        assert_eq!(sector(2048 + u64::from(fat32::JOURNAL_SECTOR))[4], 1, "{limited}: the record");
        assert_eq!((rep.replay_unfinished, rep.replay_limited, rep.read_only), (true, limited, true), "{rep:?}");
    }
    no_stick();
}

/// The source of a rename onto `N3` is deleted, nobody else has its data, and another computer wrote to `N3` since. The record would take that
/// away, and without the record nothing names the new data: both stay.
///
/// **Mutant** `fat-rename-takes-an-edited-file`.
#[test]
fn edited_target_keeps_the_record() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let g = Geom { num_fats: 1, fat_sz32: (SCATTERED + 2).div_ceil(128), ..Geom::default() };
    let root = 2048 + cluster_sector(&g, 2) as u64;
    let disk = pulled_disk(SCATTERED, &[(2, EOC), (3, EOC), (5, EOC)], &[(2, 0, 3, false), (2, 1, 5, false)]);
    disk.far.lock().unwrap().get_mut(&root).unwrap()[32] = 0xE5;
    disk.far.lock().unwrap().insert(2048 + cluster_sector(&g, 3) as u64, [7; SECTOR]);
    // The stamp of the old file says no bytes. It has one now.
    let mut extra = [0u8; 37];
    extra[..17].copy_from_slice(&rename_source(&g, 1, 5));
    extra[28] = 1;
    far_record(disk, &g, OP_RENAME, (5, 3), 1, &extra);
    let sector = |at: u64| disk.far.lock().unwrap()[&at];
    let before = sector(root);
    let rep = mount_checked(disk);
    assert!(sector(root) == before, "an entry was written");
    assert_eq!(read_file(b"/usb/N3"), Some(vec![7]));
    assert_eq!(sector(2048 + u64::from(fat32::JOURNAL_SECTOR))[4], 1, "the record");
    assert_eq!((rep.replay_unfinished, rep.replay_limited, rep.read_only, rep.lost_clusters), (true, false, true, 1), "{rep:?}");
    no_stick();
}

/// A crafted record of a rename of `N3` onto itself: the only name of the file stays, and the record goes. Its new chain is the file's own,
/// or one too long to follow, for which the record would stay for good.
///
/// **Mutant** `fat-long-rename-of-itself`.
#[test]
fn rename_onto_itself_is_dropped() {
    let _g = serial();
    fresh_volume();
    let (far, links) = scattered_chain();
    let g = Geom { num_fats: 1, fat_sz32: (SCATTERED + 2).div_ceil(128), ..Geom::default() };
    let root = 2048 + cluster_sector(&g, 2) as u64;
    for (new, old) in [(3, 5), (far, 3)] {
        no_stick();
        let disk = pulled_disk(SCATTERED, &links, &[(2, 0, 3, false)]);
        disk.far.lock().unwrap().insert(2048 + cluster_sector(&g, 3) as u64, [7; SECTOR]);
        far_record(disk, &g, OP_RENAME, (new, old), 1, &rename_source(&g, 0, 3));
        let sector = |at: u64| disk.far.lock().unwrap()[&at];
        let before = sector(root);
        let rep = mount_checked(disk);
        assert!(sector(root) == before, "{new}: an entry was written");
        assert_eq!(read_file(b"/usb/N3"), Some(vec![7]), "{new}");
        assert_eq!(sector(2048 + u64::from(fat32::JOURNAL_SECTOR))[4], 0, "{new}: the record");
        assert!(!rep.replay_unfinished && !rep.read_only, "{new}: {rep:?}");
    }
    no_stick();
}

/// A rename onto `N3` of a file with the [`scattered_chain`], cut at each step. The record goes while a name still reaches the chain, and
/// no entry changes but a source whose file the target has too. With the record as the only one that knows the chain, it stays.
///
/// **Mutants** `fat-long-rename-kept`, `fat-long-rename-dropped`, `fat-long-rename-has-two-names`, `fat-long-rename-any-size`,
/// `fat-long-rename-reason-untold`.
#[test]
fn long_rename_keeps_a_name() {
    const GONE: u8 = 0xE5;
    let _g = serial();
    fresh_volume();
    let (far, links) = scattered_chain();
    let g = Geom { num_fats: 1, fat_sz32: (SCATTERED + 2).div_ceil(128), ..Geom::default() };
    let root = 2048 + cluster_sector(&g, 2) as u64;
    // The chain and the size in the entry of `N3`, the first byte of the source's entry before and after, and the slot the record has for it.
    for (what, target, source, slot, read_only) in [
        ("not begun", (3, 1), [b'N'; 2], 1, false),
        ("both names", (far, 1), [b'N', GONE], 1, false),
        ("both names, one longer", (far, 2), [b'N'; 2], 1, true),
        ("done", (far, 1), [GONE; 2], 1, false),
        ("source is the target", (far, 1), [GONE; 2], 0, false),
        ("only the record", (3, 1), [GONE; 2], 1, true),
    ] {
        no_stick();
        let disk = pulled_disk(SCATTERED, &links, &[(2, 0, 3, false), (2, 1, far, false)]);
        {
            let mut held = disk.far.lock().unwrap();
            let dir = held.get_mut(&root).unwrap();
            dir[20..22].copy_from_slice(&((target.0 >> 16) as u16).to_le_bytes());
            dir[26..28].copy_from_slice(&(target.0 as u16).to_le_bytes());
            dir[28..32].copy_from_slice(&u32::to_le_bytes(target.1));
            dir[32] = source[0];
        }
        far_record(disk, &g, OP_RENAME, (far, 3), 1, &rename_source(&g, slot, [3, far][slot as usize]));
        let sector = |at: u64| disk.far.lock().unwrap()[&at];
        let mut want = sector(root);
        want[32] = source[1];
        let rep = mount_checked(disk);
        assert_eq!(sector(root), want, "{what}: the entries");
        let only = what == "only the record";
        assert_eq!(sector(2048 + u64::from(fat32::JOURNAL_SECTOR))[4], u8::from(only), "{what}: the record");
        assert_eq!((rep.replay_unfinished, rep.replay_limited, rep.read_only), (only, only, read_only), "{what}: {rep:?}");
        assert_eq!(fat32::ReadOnlyWhy::of(&rep).reason().contains("more requests"), only, "{what}");
        assert_eq!(opens_for_writing(b"/usb/NEW.TXT"), !read_only, "{what}");
    }
    no_stick();
}

/// A sector of `A.DAT`, and one of a free cluster, are on the medium's list of what an earlier mount could not save. The file does not read,
/// before the check either. A sync marks the free cluster bad only once the check has ended. The search for the name pauses too, and on a
/// clean stick no writer waits for it.
///
/// **Mutants** `usb-listed-sector-reads-at-first`, `usb-sync-mends-under-the-check`, `fat-naming-does-not-pause`,
/// `usb-check-owed-for-good`.
#[test]
fn listed_sector_stays_unread() {
    let _g = serial();
    fresh_volume();
    let g = Geom::default();
    let bad = cluster_sector(&g, 3);
    for clean in [false, true] {
        no_stick();
        let s = pulled_stick(&g, |vol| {
            plant_unsaved(vol, &[bad, cluster_sector(&g, 20)]);
            if clean { set_fat(vol, &g, 1, EOC); }
        });
        assert!(usbvol::mount(s, AT).is_ok());
        assert_eq!(read_file(b"/usb/A.DAT"), Some(vec![]), "{clean}: the old bytes");
        assert_eq!(usbvol::USB_FS.read_only(), !clean);
        if !clean {
            let _ = fat32::fat32_sync_on(&usbvol::USB);
            assert_eq!(writes_of(s), 0);
        }
        let pauses = AtomicU32::new(0);
        usbvol::check(&|| { pauses.fetch_add(1, Ordering::SeqCst); true });
        assert!(!clean || pauses.load(Ordering::SeqCst) > 0);
        usbvol::check(&|| panic!("one mount, one check"));
        let mut told = Vec::new();
        fat32::fat32_unsaved_on(&usbvol::USB, &|| true, |path, sector| told.push((path.map(String::from), sector)));
        assert_eq!(told, [(Some("/A.DAT".to_string()), bad as u64)], "{clean}");
        write_file(b"/usb/B.DAT", b"writable");
        no_stick();
    }
}

/// A stick that is pulled after `left` reads.
struct Brief {
    stick: &'static Stick,
    left: AtomicU32,
}

impl Brief {
    fn here(&self) -> bool { self.left.load(Ordering::SeqCst) != 0 }
}

impl usbvol::Disk for Brief {
    fn sectors(&self) -> u64 { self.stick.sectors() }
    fn block_shift(&self) -> u8 { self.stick.block_shift() }
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).map_err(|_| ())?;
        self.stick.read(sector, count, buf)
    }
    fn write(&self, sector: u64, count: u32, buf: &[u8], preflush: bool) -> Result<(), ()> {
        if self.here() { self.stick.write(sector, count, buf, preflush) } else { Err(()) }
    }
    fn flush(&self) -> Result<(), FlushError> {
        if self.here() { self.stick.flush() } else { Err(FlushError::Io) }
    }
}

/// Pulled after each read of its mount, a sound stick is never told as damaged, nor as one without a FAT32 volume.
fn pull_in_each_read_of_a_mount() {
    let s = small_stick();
    let mut gone = 0;
    for left in 0.. {
        let disk: &'static Brief = Box::leak(Box::new(Brief { stick: s, left: AtomicU32::new(left) }));
        let r = usbvol::mount(disk, AT);
        let here = disk.here();
        no_stick();
        if here {
            assert!(r.is_ok(), "{r:?}");
            break;
        }
        assert!(matches!(r, Ok(_) | Err(usbvol::Why::Table(_) | usbvol::Why::Gone)), "after {left} reads: {r:?}");
        gone += u32::from(r == Err(usbvol::Why::Gone));
    }
    assert!(gone > 0, "premise: a pull after the table was read");
}

/// **Mutant** `usb-pulled-mount-has-no-fat32`.
#[test]
fn pulled_mount_is_gone() {
    let _g = serial();
    fresh_volume();
    no_stick();
    fat32::set_removable_repair(false);
    pull_in_each_read_of_a_mount();
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
}

/// With `FS_CHECK_FAILED_REFUSE` a stick with a broken chain is not mounted, and is not taken for one without a FAT32 volume. The next sticks are
/// judged for themselves, and one that is pulled during its check is not judged.
///
/// **Mutants** `usb-refused-stick-has-no-fat32`, `fat-pulled-stick-is-damaged`.
#[cfg(feature = "check-failed-refuse")]
#[test]
fn damaged_stick_is_refused() {
    let _g = serial();
    fresh_volume();
    no_stick();
    fat32::set_removable_repair(false);
    let g = Geom::default();
    let s = pulled_stick(&g, |vol| set_fat(vol, &g, 3, 50));
    assert_eq!(usbvol::mount(s, AT), Err(usbvol::Why::Damaged));
    assert!(!usbvol::mounted() && read_file(b"/usb/A.DAT").is_none());
    assert_eq!(writes_of(s), 0);
    assert_eq!(usbvol::mount(Stick::leak(vec![0; 4096 * SECTOR]), AT), Err(usbvol::Why::NoFat32));
    pull_in_each_read_of_a_mount();
    assert!(mount_checked(small_stick()).marked_dirty);
    assert_eq!(read_file(b"/usb/A.DAT"), Some(vec![7; SECTOR]));
    no_stick();
}
