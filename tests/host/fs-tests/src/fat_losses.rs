// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A write the device refuses: nothing the medium still names is freed, a journal record goes only once its work is
//! there, and a volume that lost a write is not marked clean. Each row is red under its mutant in `tools/test/mutants.tsv`.

#![cfg(test)]

use super::image::*;
use super::{fat32, serial};
use super::vfs::{FileSystem as _, InodeKey};
use fat32::FAT32_FS as FAT;
use fs_test_drivers::{
    disk_bad_sector, disk_discard, disk_discard_calls, disk_flush_fail_nth, disk_flush_mode, disk_image, disk_lossy, disk_peek, disk_poke, disk_refuse,
    disk_write_during_read_of, disk_write_fail_after, disk_write_fail_clear, disk_write_fail_next, disk_write_fail_nth, disk_write_fail_sector,
    disk_write_fail_sectors, disk_writeback, FlushMode,
};

const EOC: u32 = 0x0FFF_FFFF;
const FILE: u8 = 0x20;
const PENDING: u8 = 0x01;
const COMMITTED: u8 = 0x02;
const OP_OVERWRITE: u8 = 5;
const OP_RENAME: u8 = 6;
const FAT_CLEAN: u32 = 0x0800_0000;

pub(super) fn raw_dirent(img: &mut [u8], sector: usize, slot: usize, name83: &[u8; 11], cluster: u32, size: u32) {
    let off = sector * SECTOR + slot * 32;
    img[off..off + 32].fill(0);
    img[off..off + 11].copy_from_slice(name83);
    img[off + 11] = FILE;
    img[off + 20..off + 22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    img[off + 26..off + 28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
    img[off + 28..off + 32].copy_from_slice(&size.to_le_bytes());
}

/// A PENDING record: `(op, new chain, old chain, dirent sector, dirent offset, size)`, and `extra` at the reserved bytes. The name the
/// record keeps is the one its slot has now.
pub(super) fn raw_record(img: &mut [u8], op: u8, (cluster, old): (u32, u32), (sector, off): (usize, u16), size: u32, extra: &[u8]) {
    let j = fat32::JOURNAL_SECTOR as usize * SECTOR;
    img[j..j + SECTOR].fill(0);
    img[j..j + 4].copy_from_slice(b"JRNL");
    img[j + 4] = PENDING;
    img[j + 5] = op;
    img[j + 8..j + 12].copy_from_slice(&cluster.to_le_bytes());
    img[j + 12..j + 16].copy_from_slice(&old.to_le_bytes());
    img[j + 16..j + 20].copy_from_slice(&(sector as u32).to_le_bytes());
    img[j + 20..j + 22].copy_from_slice(&off.to_le_bytes());
    img[j + 22..j + 26].copy_from_slice(&size.to_le_bytes());
    img[j + 26..j + 26 + extra.len()].copy_from_slice(extra);
    let slot = sector * SECTOR + off as usize;
    img.copy_within(slot..slot + 11, j + 26 + 17);
}

/// Entry `c` of FAT copy 0, as the device holds it.
fn fat_entry(g: &Geom, c: u32) -> u32 {
    let s = disk_peek(g.rsvd as u64 + c as u64 / 128).expect("FAT sector");
    let o = (c as usize % 128) * 4;
    u32::from_le_bytes(s[o..o + 4].try_into().unwrap()) & 0x0FFF_FFFF
}

fn journal_state() -> u8 {
    disk_peek(fat32::JOURNAL_SECTOR as u64).expect("journal sector")[4]
}

fn marked_clean(g: &Geom) -> bool {
    let s = disk_peek(g.rsvd as u64).expect("FAT sector");
    u32::from_le_bytes(s[4..8].try_into().unwrap()) & FAT_CLEAN != 0
}

fn key(name: &[u8]) -> InodeKey {
    FAT.key_for(name).expect("a legal 8.3 name")
}

fn unmount() -> Result<(), fat32::FsError> {
    fat32::fat32_unmount(fat32::Volume::assume_mounted())
}

/// The mount serves what it reads and refuses every write.
fn mount_read_only() {
    assert_eq!(fat32::fat32_mount(), Ok(()), "a volume that reads is served");
    assert!(fat32::fat32_read_only() && fat32::fat32_mount_report().read_only);
}

fn volume(files: &[(&[u8; 11], u32)], chains: &[(u32, u32)]) -> (Geom, Vec<u8>) {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    for &(c, next) in chains { set_fat(&mut img, &g, c, next); }
    for (slot, (name, cluster)) in files.iter().enumerate() {
        raw_dirent(&mut img, cluster_sector(&g, 2), slot, name, *cluster, 1);
    }
    (g, img)
}

/// **Mutant** `fat-recover-overwrite-drops-dirent`: the failed entry update is dropped, the old chain is freed under the
/// name that still holds it, and the record goes.
#[test]
fn replay_overwrite_keeps_chain_record() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (4, EOC)]);
    let root = cluster_sector(&g, 2);
    raw_record(&mut img, OP_OVERWRITE, (4, 3), (root, 0), 9, &[]);
    super::swap_medium(img);
    disk_write_fail_sector(root as u64, 0);
    mount_read_only();
    assert_eq!(fat_entry(&g, 3), EOC, "the old chain was freed while the entry still names it");
    assert_eq!(journal_state(), PENDING, "the record went before its work was on the medium");
    disk_write_fail_clear();
    assert!(unmount().is_err());
    assert_eq!(fat32::fat32_mount(), Ok(()), "the next mount replays the record");
    assert!(!fat32::fat32_read_only());
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((4, 9)));
    assert_eq!(fat_entry(&g, 3), 0, "and frees the old chain");
    assert_eq!(journal_state(), 0);
}

/// **Mutant** `fat-recover-rename-drops-replay`: the destination lands, the source delete fails, the record goes,
/// and two names share one chain.
#[test]
fn replay_rename_keeps_record() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4)], &[(3, EOC), (4, EOC)]);
    let root = cluster_sector(&g, 2);
    rename_record(&mut img, root, (root, 0));
    super::swap_medium(img);
    disk_write_fail_sector(root as u64, 1);
    mount_read_only();
    assert_eq!(journal_state(), PENDING, "the record went with the source still named");
    assert_eq!(fat_entry(&g, 4), EOC, "the destination's old chain was freed before the rename was on the medium");
    disk_write_fail_clear();
    assert!(unmount().is_err());
    assert_eq!(fat32::fat32_mount(), Ok(()), "the next mount replays the record");
    assert!(!fat32::fat32_read_only());
    assert!(fat32::fat32_lookup_root(b"A       DAT").is_err(), "the source still names the chain");
    assert_eq!(fat32::fat32_lookup_root(b"B       DAT"), Ok((3, 1)));
    assert_eq!(fat_entry(&g, 4), 0);
    assert_eq!(journal_state(), 0);
}

/// **Mutants** `fat-replay-unfinished-untold` (the report does not say why the volume is read-only) and
/// `fat-replay-unfinished-refused` (with `FS_CHECK_FAILED_REFUSE` a volume whose check passed is not mounted).
#[test]
fn unfinished_replay_reads_only() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (4, EOC)]);
    let root = cluster_sector(&g, 2);
    raw_record(&mut img, OP_OVERWRITE, (4, 3), (root, 0), 9, &[]);
    super::swap_medium(img);
    disk_write_fail_sector(root as u64, 0);
    mount_read_only();
    let rep = fat32::fat32_mount_report();
    assert!(rep.replay_unfinished, "the mount does not say why the volume is read-only");
    assert!(rep.checked && !rep.failed(), "precondition: the check found no damage");
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 1)), "the old file is read");
    for (refuse, removable) in [(true, false), (true, true), (false, false)] {
        assert_eq!(fat32::check_verdict(&rep, refuse, removable), fat32::CheckVerdict::ReadOnly,
            "refuse {refuse}, removable {removable}: a record that could not be finished is not damage");
    }
    assert_eq!(fat32::check_verdict(&fat32::MountReport { replay_unfinished: false, ..rep }, true, false), fat32::CheckVerdict::Serve);
    disk_write_fail_clear();
    assert!(unmount().is_err());
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert!(!fat32::fat32_mount_report().replay_unfinished && !fat32::fat32_read_only(), "the next mount finishes the record");
}

/// **Mutant** `fat-free-chain-walks-on`: the failed write of the head is dropped, and the clusters it still links are freed.
#[test]
fn chain_free_stops_at_failure() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[], &[(3, 4), (4, 5), (5, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_nth(0);
    assert_eq!(fat32::fat32_free_chain(3), Err(()), "the failed write is the free's verdict");
    disk_write_fail_clear();
    assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4), fat_entry(&g, 5)), (4, 5, EOC),
        "the head still links clusters the allocator may now hand out");
}

/// A chain that runs into a cluster marked bad (a damaged volume): the free stops there, says so, and the mark stays.
///
/// **Mutant** `fat-free-erases-bad-mark`.
#[test]
fn chain_free_keeps_bad_mark() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[], &[(3, 4), (4, BAD), (6, BAD)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(fat32::fat32_free_chain(3), Err(()), "what followed the bad cluster is lost");
    assert_eq!(fat32::fat32_free_chain(6), Err(()), "a bad head");
    assert_eq!([3, 4, 6].map(|c| fat_entry(&g, c)), [0, BAD, BAD], "a free gave a bad cluster back");
}

/// **Mutant** `fat-unmount-drops-close`: the entry of a file closed at unmount is not written, and the volume is marked clean.
#[test]
fn failed_close_leaves_volume_dirty() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[], &[]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let vol = fat32::Volume::assume_mounted();
    let f = fat32::fat32_open(vol, b"/F.DAT", fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("create");
    assert_eq!(fat32::fat32_write(f, b"0123456789"), Ok(10));
    disk_write_fail_sector(cluster_sector(&g, 2) as u64, 0);
    assert!(fat32::fat32_unmount(vol).is_err(), "the size and chain of F reached no entry");
    disk_write_fail_clear();
    assert!(!marked_clean(&g), "a volume that lost a write was marked clean");
}

/// **Mutant** `fat-leak-not-noted`: a chain whose free failed after its name went leaks, and the volume is marked clean.
#[test]
fn leaked_chain_leaves_volume_dirty() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(g.rsvd as u64, 0);
    assert_eq!(crate::root_io::unlink_root(b"A       DAT"), Ok(()), "the name is gone");
    disk_write_fail_clear();
    assert_eq!(fat_entry(&g, 3), EOC, "precondition: the free failed");
    assert_eq!(unmount(), Err(fat32::FsError::LeftDirty), "all that was written is there");
    assert!(!marked_clean(&g), "the clean flag promises no lost space");
}

/// The record of a rename of `A.DAT` (chain 3, entry at `src`) over `B.DAT` (chain 4, root slot 1).
fn rename_record(img: &mut [u8], root: usize, src: (usize, u16)) {
    let mut extra = [0u8; 17];
    extra[0..4].copy_from_slice(&(src.0 as u32).to_le_bytes());
    extra[4..6].copy_from_slice(&src.1.to_le_bytes());
    extra[6..17].copy_from_slice(b"A       DAT");
    raw_record(img, OP_RENAME, (3, 4), (root, 32), 1, &extra);
}

/// **Mutant** `fat-strand-not-kept`: the unlink writes its own record over the rename's and frees the chain the source still names.
#[test]
fn half_rename_keeps_its_record() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4)], &[(3, EOC), (4, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 2) as u64, 1);
    assert!(crate::root_io::rename(b"A       DAT", b"B       DAT").is_err(), "the source delete failed");
    disk_write_fail_clear();
    assert_eq!(crate::root_io::unlink_root(b"B       DAT"), Err(()), "nothing is written over the record");
    assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4)), (EOC, EOC), "two names hold chain 3");
    assert_eq!(journal_state(), PENDING);
    assert!(unmount().is_err());
    assert!(!marked_clean(&g));
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert!(!fat32::fat32_read_only(), "the replay finished the rename");
    assert!(fat32::fat32_lookup_root(b"A       DAT").is_err());
    assert_eq!(fat32::fat32_lookup_root(b"B       DAT"), Ok((3, 1)));
    assert_eq!((fat_entry(&g, 4), journal_state()), (0, 0));
}

/// **Mutant** `fat-record-not-taken-back`: nothing was touched yet, and the volume goes read-only for one failed write.
#[test]
fn refused_record_is_taken_back() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    // Two FAT copies and the data, then the record.
    disk_write_fail_nth(3);
    assert_eq!(crate::root_io::write_file(b"A       DAT", b"new"), Err(()));
    assert_eq!(journal_state(), 0);
    assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4)), (EOC, 0), "the new chain goes back, the old one stays");
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 1)));
    assert_eq!(crate::root_io::write_file(b"A       DAT", b"new"), Ok(()), "the volume still takes writes");
    assert_eq!(unmount(), Ok(()));
    assert!(marked_clean(&g));
}

/// The entry an overwrite was replacing was damaged. Recovery has nothing to do with its chain.
#[test]
fn damaged_old_chain_still_mounts() {
    let _g = serial();
    let _wt = crate::write_through();
    const OUTSIDE: u32 = 5000;
    let (g, mut img) = volume(&[(b"A       DAT", OUTSIDE)], &[(4, EOC)]);
    raw_record(&mut img, OP_OVERWRITE, (4, OUTSIDE), (cluster_sector(&g, 2), 0), 9, &[]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert!(!fat32::fat32_read_only(), "{:?}", fat32::fat32_mount_report());
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((4, 9)));
    assert_eq!(journal_state(), 0);
    assert_eq!(unmount(), Ok(()), "nothing leaked");
    assert!(marked_clean(&g));
}

/// The entry of an overwrite, the FAT of its new chain, or the source of a rename does not read: that says nothing, and the record stays.
///
/// **Mutants** `fat-recover-slot-unreadable`, `fat-recover-overwrite-unreadable`, `fat-recover-rename-unreadable`.
#[test]
fn unread_entry_keeps_the_record() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut over) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (4, EOC)]);
    let (root, dir) = (cluster_sector(&g, 2), cluster_sector(&g, 5));
    raw_record(&mut over, OP_OVERWRITE, (4, 3), (root, 0), 9, &[]);
    // The entry of the new chain is in the second sector of the FAT. The rest of the tree is in the first.
    let (_, mut far) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (150, EOC)]);
    raw_record(&mut far, OP_OVERWRITE, (150, 3), (root, 0), 9, &[]);
    let second = g.rsvd as usize + 1;
    // The source of the rename is in a directory of its own.
    let (_, mut ren) = volume(&[(b"D          ", 5), (b"B       DAT", 4)], &[(3, EOC), (4, EOC), (5, EOC)]);
    ren[root * SECTOR + 11] = 0x10;
    ren[root * SECTOR + 28..root * SECTOR + 32].fill(0);
    raw_dirent(&mut ren, dir, 0, b"A       DAT", 3, 1);
    rename_record(&mut ren, root, (dir, 0));
    let cases = [(over, root, b"A       DAT", (4, 9)), (far, second, b"A       DAT", (150, 9)), (ren, dir, b"B       DAT", (3, 1))];
    for (img, bad, name, after) in cases {
        super::swap_medium(img);
        disk_bad_sector(bad as u64);
        mount_read_only();
        assert_eq!(journal_state(), PENDING, "sector {bad}");
        // The sector reads again.
        super::swap_medium(disk_image());
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert!(!fat32::fat32_read_only(), "{:?}", fat32::fat32_mount_report());
        assert_eq!((fat32::fat32_lookup_root(name), journal_state()), (Ok(after), 0));
    }
    assert_eq!(disk_peek(dir as u64).unwrap()[0], 0xE5, "the source is deleted");
}

/// A medium that takes no write and holds a record is read all the same.
#[test]
fn uncleared_record_mounts_read_only() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    raw_record(&mut img, OP_OVERWRITE, (3, 4), (cluster_sector(&g, 2), 0), 1, &[]);
    img[fat32::JOURNAL_SECTOR as usize * SECTOR + 4] = COMMITTED;
    super::swap_medium(img);
    disk_write_fail_after(0);
    mount_read_only();
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 1)));
    disk_write_fail_clear();
    assert!(unmount().is_err());
}

/// **Mutant** `fat-release-forgets`: the size and chain of a write reach no entry, and the volume is marked clean.
#[test]
fn failed_entry_keeps_volume_dirty() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 2) as u64, 0);
    assert!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 600]).is_err());
    disk_write_fail_clear();
    assert_eq!(unmount(), Err(fat32::FsError::Io), "bytes were given and are in no file");
    assert!(!marked_clean(&g));
}

/// **Mutants** `fat-undone-link-forgets`, `fat-undone-dir-link-forgets`: a link fails, so does its undoing, and the cluster is in no
/// chain behind a clean flag.
#[test]
fn stuck_link_keeps_volume_dirty() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, file) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    let (_, mut full) = volume(&[], &[]);
    for slot in 0..16 {
        let mut name = *b"FULL00  TXT";
        (name[4], name[5]) = (b'0' + slot as u8 / 10, b'0' + slot as u8 % 10);
        raw_dirent(&mut full, cluster_sector(&g, 2), slot, &name, 0, 0);
    }
    let grow: fn() -> bool = || FAT.write_at(&key(b"A.DAT"), 0, &[7; 600]).is_err();
    let create: fn() -> bool = || FAT.create(&key(b"NEW.DAT")).is_err();
    for (what, img, op) in [("a file's", file, grow), ("a directory's", full, create)] {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        // The cluster is taken, then the link and its undoing fail.
        disk_write_fail_sector(g.rsvd as u64, 1);
        assert!(op(), "{what} link");
        disk_write_fail_clear();
        assert!(unmount().is_err(), "{what} link");
        assert!(!marked_clean(&g), "{what} link");
    }
}

/// **Mutant** `fat-lost-not-marked`: the mount could not write the dirty flag, a chain leaks, and the medium still reads clean.
#[test]
fn late_loss_marks_volume_dirty() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    disk_write_fail_after(0);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_clear();
    assert!(!fat32::fat32_mount_report().marked_dirty && marked_clean(&g), "premise: the flag was refused");
    disk_write_fail_sector(g.rsvd as u64, 0);
    assert_eq!(crate::root_io::unlink_root(b"A       DAT"), Ok(()));
    disk_write_fail_clear();
    assert!(unmount().is_err());
    assert!(!marked_clean(&g), "the next mount would not look for chain 3");
}

/// A device that cannot flush refuses every journaled operation, and none of them costs the volume its other writes.
#[test]
fn flushless_volume_stays_writable() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4)], &[(3, EOC), (4, EOC)]);
    super::swap_medium(img);
    disk_flush_mode(FlushMode::Unsupported);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let truncated = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/A.DAT", fat32::open_flags::WRITE | fat32::open_flags::TRUNCATE);
    assert!(truncated.is_err());
    assert_eq!(crate::root_io::unlink_root(b"A       DAT"), Err(()));
    assert_eq!(crate::root_io::write_file(b"A       DAT", b"new"), Err(()));
    assert!(crate::root_io::rename(b"A       DAT", b"B       DAT").is_err());
    assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4), journal_state()), (EOC, EOC, 0));
    assert!(!fat32::fat32_read_only());
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, b"in place"), Ok(8));
    disk_flush_mode(FlushMode::Ok);
}

/// The disk loses what it had taken when a flush fails, and RAM still shows it: the next flush that passes would call it durable.
///
/// **Mutants** `fat-failed-flush-forgotten` (write-through), `fat-failed-ordering-flush-forgotten` (write-back).
#[test]
fn failed_flush_ends_the_writes() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        disk_lossy(0);
        disk_flush_fail_nth(0);
        let append = || FAT.write_at(&key(b"A.DAT"), 1, &[7; 1200]).is_ok() && fat32::fat32_sync().is_ok();
        assert!(!append(), "write-through {through}: premise, a flush failed");
        assert!(!append(), "write-through {through}: durable over a chain the disk lost");
        assert!(fat32::fat32_sync().is_err() && fat32::fat32_read_only(), "write-through {through}");
        assert_eq!(unmount(), Err(fat32::FsError::Io), "write-through {through}");
        assert!(!marked_clean(&g), "write-through {through}");
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert!(!fat32::fat32_read_only(), "write-through {through}: {:?}", fat32::fat32_mount_report());
        assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 1)), "write-through {through}");
        assert!(append(), "write-through {through}: the next mount writes again");
    }
}

/// The record's clear is in the disk's cache when a flush fails, and the disk drops it. The next mount replays the record, so the chain
/// it names must not have gone to another file.
///
/// **Mutant** `fat-clear-in-the-disks-cache`.
#[test]
fn lost_clear_is_not_replayed() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[], &[]);
    raw_dirent(&mut img, cluster_sector(&g, 2), 0, b"A       DAT", 0, 0);
    raw_dirent(&mut img, cluster_sector(&g, 2), 1, b"G       DAT", 0, 0);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_lossy(0);
    // The chain, the record, the entry, and then the clear.
    disk_flush_fail_nth(3);
    assert_eq!(crate::root_io::write_file(b"A       DAT", b"new"), Err(()));
    assert_eq!(journal_state(), PENDING, "premise: the clear is lost");
    let _ = FAT.truncate(&key(b"A.DAT"), 0);
    let _ = FAT.write_at(&key(b"G.DAT"), 0, b"another");
    assert!(unmount().is_err());
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let r = fat32::fat32_mount_report();
    assert!(r.checked && r.cross_linked == 0 && !r.read_only, "{r:?}");
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT").map(|(_, size)| size), Ok(3));
}

/// **Mutant** `fat-settle-looks-once`: the sync saw an operation's last step, and clears the record of the next one.
#[test]
fn sync_spares_a_new_record() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (4, EOC)]);
    let j = fat32::JOURNAL_SECTOR as usize * SECTOR;
    super::swap_medium(img.clone());
    assert_eq!(fat32::fat32_mount(), Ok(()));
    raw_record(&mut img, OP_OVERWRITE, (4, 3), (cluster_sector(&g, 2), 0), 9, &[]);
    let next = img[j..j + SECTOR].to_vec();
    let mut last = next.clone();
    last[4] = COMMITTED;
    disk_poke(fat32::JOURNAL_SECTOR as u64, &last);
    fat32::fat32_cache_invalidate(fat32::JOURNAL_SECTOR);
    disk_write_during_read_of(fat32::JOURNAL_SECTOR as u64, fat32::JOURNAL_SECTOR as u64, &next);
    assert_eq!(fat32::fat32_sync(), Ok(()));
    assert_eq!(journal_state(), PENDING, "the record of an operation in flight is gone");
}

/// A PC had the medium between the cut and this mount, and its repair gave the lost old chain a name.
///
/// **Mutant** `fat-replay-frees-the-old-chain`.
#[test]
fn replay_frees_no_chain() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        let (g, mut img) = volume(&[(b"A       DAT", 4), (b"FILE0000CHK", 3)], &[(3, EOC), (4, EOC)]);
        raw_record(&mut img, OP_OVERWRITE, (4, 3), (cluster_sector(&g, 2), 0), 1, &[]);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(fat_entry(&g, 3), EOC, "write-through {through}: another file's chain was freed");
        assert!(!fat32::fat32_read_only(), "write-through {through}: {:?}", fat32::fat32_mount_report());
        assert_eq!((fat32::fat32_lookup_root(b"FILE0000CHK"), journal_state()), (Ok((3, 1)), 0));
        assert_eq!(unmount(), Ok(()));
    }
}

/// **Mutants** `fat-replay-onto-any-chain`, `fat-replay-onto-any-name`: the entry gets a chain that was freed or cannot hold the file, or
/// another file's entry gets it.
#[test]
fn expired_medium_record_is_discarded() {
    let _g = serial();
    let _wt = crate::write_through();
    for (what, chain, size, renamed) in [("a free chain", 0, 9, false), ("a short chain", EOC, 600, false), ("another name", EOC, 9, true)] {
        let (g, mut img) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (4, chain)]);
        let root = cluster_sector(&g, 2);
        raw_record(&mut img, OP_OVERWRITE, (4, 3), (root, 0), size, &[]);
        if renamed { img[root * SECTOR] = b'Z'; }
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "{what}");
        let name = if renamed { b"Z       DAT" } else { b"A       DAT" };
        assert_eq!(fat32::fat32_lookup_root(name), Ok((3, 1)), "{what}");
        assert_eq!((fat_entry(&g, 3), journal_state()), (EOC, 0), "{what}");
        assert!(!fat32::fat32_read_only(), "{what}: {:?}", fat32::fat32_mount_report());
    }
}

/// A cut leaves a sound tail past a file's size, and a rename of that file is replayed like any other.
///
/// **Mutant** `fat-replay-wants-no-tail`: the source keeps its name, and the destination has it too.
#[test]
fn replay_takes_chain_with_tail() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 3)], &[(3, 5), (5, EOC), (4, EOC)]);
    let root = cluster_sector(&g, 2);
    rename_record(&mut img, root, (root, 0));
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert!(!fat32::fat32_read_only(), "{:?}", fat32::fat32_mount_report());
    assert!(fat32::fat32_lookup_root(b"A       DAT").is_err());
    assert_eq!(fat32::fat32_lookup_root(b"B       DAT"), Ok((3, 1)));
    assert_eq!((fat_entry(&g, 4), journal_state()), (0, 0), "the check gives the old chain back");
}

/// Another computer wrote to the file between the cut and this mount: the replay hides none of its bytes, and gives back none it cut off. The
/// record says 600 bytes. A rename whose two names both reach the file, and disagree about its size in a way the record does not explain, is
/// left for a person.
///
/// **Mutants** `fat-replay-overwrite-writes-the-old-size`, `fat-replay-rename-writes-the-old-size`, `fat-replay-shortened-file-does-not-fit`,
/// `fat-replay-ends-a-later-source`.
#[test]
fn replay_keeps_a_later_size() {
    let _g = serial();
    let _wt = crate::write_through();
    let long: &[(u32, u32)] = &[(3, 5), (5, 6), (6, EOC), (4, EOC)];
    let short: &[(u32, u32)] = &[(3, EOC), (4, EOC)];
    // The chains, A's size, B's first cluster and size, what they are afterwards, and whether the volume is read-only.
    let renames = [
        ("longer target", long, 600, (3, 1100), None, (3, 1100), false),
        ("shorter target", short, 600, (3, 10), None, (3, 10), false),
        ("longer source", long, 1100, (4, 1), Some((3, 1100)), (4, 1), false),
        ("longer source, both names", long, 1100, (3, 600), Some((3, 1100)), (3, 600), true),
    ];
    for (what, chains, a, (first, b), a_after, b_after, read_only) in renames {
        let (g, mut img) = volume(&[], chains);
        let root = cluster_sector(&g, 2);
        raw_dirent(&mut img, root, 0, b"A       DAT", 3, a);
        raw_dirent(&mut img, root, 1, b"B       DAT", first, b);
        rename_record(&mut img, root, (root, 0));
        let size = fat32::JOURNAL_SECTOR as usize * SECTOR + 22;
        img[size..size + 4].copy_from_slice(&600u32.to_le_bytes());
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "{what}");
        assert_eq!(fat32::fat32_lookup_root(b"A       DAT").ok(), a_after, "{what}");
        assert_eq!(fat32::fat32_lookup_root(b"B       DAT"), Ok(b_after), "{what}");
        assert_eq!((fat32::fat32_read_only(), journal_state()), (read_only, 0), "{what}: {:?}", fat32::fat32_mount_report());
    }
    for (chains, size) in [(long, 1100), (short, 10)] {
        let (g, mut img) = volume(&[], chains);
        let root = cluster_sector(&g, 2);
        raw_dirent(&mut img, root, 0, b"A       DAT", 3, size);
        raw_record(&mut img, OP_OVERWRITE, (3, 4), (root, 0), 600, &[]);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "{size}");
        assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, size)));
        assert_eq!((fat32::fat32_read_only(), journal_state()), (false, 0), "{size}: {:?}", fat32::fat32_mount_report());
    }
}

/// A rename of `A` over `B`, a save over `B` and one that empties it are cut with the record written and no entry changed. Another computer then
/// writes to `B`, longer or in place: what it wrote stays, and so does `A`. With `B` left alone the record is finished.
///
/// **Mutants** `fat-replay-over-an-edited-file`, `fat-record-has-no-stamp`, `fat-rename-over-an-edited-file`.
#[test]
fn replay_spares_edited_old_file() {
    let _g = serial();
    let _wt = crate::write_through();
    let cut: [(&str, fn() -> bool, Option<(u32, u32)>); 2] = [
        ("rename", || crate::root_io::rename(b"A       DAT", b"B       DAT").is_err(), None),
        ("save", || crate::root_io::write_file(b"B       DAT", b"new").is_err(), Some((3, 1))),
    ];
    for (what, cut, a_when_finished) in cut {
        // The bytes of the entry of `B` that the other computer changes, and its size afterwards.
        for (at, value, size) in [(28, 2u8, 2u32), (24, 0x21, 1), (11, FILE, 1)] {
            let left_alone = at == 11;
            let (g, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4)], &[(3, EOC), (4, EOC)]);
            let root = cluster_sector(&g, 2);
            super::swap_medium(img);
            assert_eq!(fat32::fat32_mount(), Ok(()));
            disk_write_fail_sector(root as u64, 0);
            assert!(cut(), "{what}: precondition: the entry was refused");
            disk_write_fail_clear();
            assert_eq!(journal_state(), PENDING, "{what}: precondition");
            let mut img = disk_image();
            img[root * SECTOR + 32 + at] = value;
            super::swap_medium(img);
            assert_eq!(fat32::fat32_mount(), Ok(()));
            let (a, b) = (fat32::fat32_lookup_root(b"A       DAT").ok(), fat32::fat32_lookup_root(b"B       DAT"));
            if left_alone {
                assert_eq!(a, a_when_finished, "{what}");
                assert_ne!(b, Ok((4, 1)), "{what}: the record was not finished");
            } else {
                assert_eq!((a, b), (Some((3, 1)), Ok((4, size))), "{what}, byte {at}");
                assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4)), (EOC, EOC), "{what}, byte {at}");
            }
            assert_eq!((journal_state(), fat32::fat32_read_only()), (0, false), "{what}, byte {at}");
        }
    }
}

/// More truncates than there are places to hold a chain, with no flush: on the medium every name still has its chain.
///
/// **Mutant** `fat-discard-before-the-flush`.
#[test]
fn full_hold_table_discards_nothing() {
    host_needs!(fs_test_drivers::blkdev::DISCARD, "CONFIG_BLK_DISCARD_OFF=n");
    let _g = serial();
    const FILES: usize = azos_limits::FS_DEFERRED_FREE_SLOTS + 1;
    let names: Vec<[u8; 11]> = (0..FILES).map(|i| { let mut n = *b"F0      DAT"; n[1] = b'0' + i as u8; n }).collect();
    let files: Vec<(&[u8; 11], u32)> = names.iter().zip(3..).collect();
    let chains: Vec<(u32, u32)> = files.iter().map(|&(_, c)| (c, EOC)).collect();
    let (g, mut img) = volume(&files, &chains);
    for &(_, c) in &files { fill_cluster(&mut img, &g, c, 0x5A); }
    super::swap_medium(img);
    disk_discard(true);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    for i in 0..FILES { assert_eq!(FAT.truncate(&key(&[b'F', b'0' + i as u8, b'.', b'D', b'A', b'T']), 0), Ok(())); }
    assert_eq!(fat32::fat32_held_clusters(), 0, "premise: the full table was emptied");
    assert_eq!(disk_discard_calls(), 0, "nothing was flushed");
    for &(_, c) in &files {
        assert_eq!(disk_peek(cluster_sector(&g, c) as u64), Some(vec![0x5A; SECTOR]), "cluster {c}, which the medium still names");
    }
}

/// **Mutant** `fat-check-by-hand-is-a-loss`: a count that meets a read error leaves a sound volume dirty.
#[test]
fn counting_check_loses_nothing() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_bad_sector(g.rsvd as u64 + 1);
    assert!(fat32::fat32_check().is_some());
    assert_eq!(unmount(), Ok(()));
    assert!(marked_clean(&g));
}

/// The name is in a sector that does not read, and there is a free slot ahead of it.
///
/// **Mutant** `fat-mkdir-unread-is-free`.
#[test]
fn mkdir_needs_the_whole_directory() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[], &[(2, 3), (3, EOC)]);
    let (root, more) = (cluster_sector(&g, 2), cluster_sector(&g, 3));
    for slot in 0..16 {
        raw_dirent(&mut img, root, slot, b"GONE    TXT", 0, 0);
        img[root * SECTOR + slot * 32] = 0xE5;
    }
    raw_dirent(&mut img, more, 0, b"D          ", 0, 0);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let before = disk_peek(root as u64);
    disk_bad_sector(more as u64);
    assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D"), Err(fat32::FsError::Io));
    assert_eq!(disk_peek(root as u64), before, "a second D");
}

/// A rename to a free name in another directory places an empty entry first. The device cannot flush, so the rename is refused.
///
/// **Mutant** `fat-refused-rename-leaves-a-name`.
#[test]
fn refused_rename_leaves_no_name() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3), (b"D          ", 4)], &[(3, EOC), (4, EOC)]);
    let root = cluster_sector(&g, 2) * SECTOR;
    img[root + 32 + 11] = 0x10;
    img[root + 32 + 28..root + 64].fill(0);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_flush_mode(FlushMode::Unsupported);
    assert!(FAT.rename(b"A.DAT", b"D/B.DAT").is_err());
    disk_flush_mode(FlushMode::Ok);
    assert!(FAT.stat(&key(b"D/B.DAT")).is_err(), "an empty file nobody made");
    assert_eq!(FAT.rename_as(b"A.DAT", b"D/B.DAT", azos_abi::fs::RenameMode::NoReplace), Ok(()));
    assert_eq!(FAT.stat(&key(b"D/B.DAT")).map(|st| st.size), Ok(1));
}

/// Block I/O is refused to a real-time task before the device sees it. Its call fails, and nobody else's.
///
/// **Mutants** `fat-refused-flush-ends-the-writes`, `fat-refused-record-ends-the-writes`, `fat-refused-is-a-leak`.
#[test]
fn refused_caller_ends_nothing() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        let (g, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4)], &[(3, EOC), (4, EOC)]);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        // The directory is in the cache, so an operation gets as far as its record.
        assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 1)));
        disk_refuse(true);
        assert!(FAT.fsync(&key(b"A.DAT")).is_err(), "write-through {through}");
        assert_eq!(crate::root_io::unlink_root(b"A       DAT"), Err(()), "write-through {through}");
        assert_eq!(crate::root_io::write_file(b"A       DAT", b"new"), Err(()), "write-through {through}");
        assert!(crate::root_io::rename(b"B       DAT", b"A       DAT").is_err(), "write-through {through}");
        assert!(!fat32::fat32_read_only(), "write-through {through}: one refused call ended everybody's writes");
        disk_refuse(false);
        for (name, chain) in [(b"A       DAT", 3), (b"B       DAT", 4)] {
            assert_eq!(fat32::fat32_lookup_root(name), Ok((chain, 1)), "write-through {through}");
        }
        assert_eq!(crate::root_io::write_file(b"A       DAT", b"new"), Ok(()));
        assert_eq!(crate::root_io::unlink_root(b"B       DAT"), Ok(()));
        assert_eq!(unmount(), Ok(()), "write-through {through}");
        assert!(marked_clean(&g), "write-through {through}");
    }
}

/// A caller that is refused needs lines written back to go on. They stay, for a caller that is not.
#[test]
fn refused_writeback_keeps_lines() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, b"x"), Ok(1));
    disk_refuse(true);
    let switched = fat32::fat32_set_writeback(false);
    let read_only = fat32::fat32_read_only();
    disk_refuse(false);
    assert_eq!(fat32::fat32_set_writeback(true), Ok(()));
    assert!(switched.is_err() && !read_only);
    assert_eq!(fat32::fat32_sync(), Ok(()), "nothing was lost");
    assert_eq!(disk_peek(cluster_sector(&g, 3) as u64).unwrap()[0], b'x');
}

/// One write command fails, wherever it falls: the sectors go again, and nobody notices.
///
/// **Mutant** `fat-write-error-is-a-lost-flush`.
#[test]
fn one_failed_write_ends_nothing() {
    let _g = serial();
    for n in 0..8 {
        let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        // The data and its chain, then the entry behind a flush.
        assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 1200]), Ok(1200));
        disk_write_fail_nth(n);
        assert_eq!(fat32::fat32_sync(), Ok(()), "write {n}");
        disk_write_fail_clear();
        assert!(!fat32::fat32_read_only(), "write {n}");
        assert_eq!(unmount(), Ok(()), "write {n}");
        assert!(marked_clean(&g), "write {n}");
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 1200)), "write {n}");
    }
}

/// A sector that is bad for good. In a file: one sync says so, and what other files wrote goes on to the disk.
///
/// **Mutants** `fat-bad-sector-holds-the-rest`, `fat-bad-sector-is-not-told`.
#[test]
fn bad_data_sector_costs_file() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4), (b"C       DAT", 5)], &[(3, EOC), (4, EOC), (5, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 3) as u64, 0);
    // Neighbours, so one command; the entry of the third follows behind a flush.
    for name in [&b"A.DAT"[..], b"B.DAT"] { assert_eq!(FAT.write_at(&key(name), 0, &[7]), Ok(1)); }
    assert_eq!(FAT.write_at(&key(b"C.DAT"), 0, &[7; 600]), Ok(600));
    assert!(fat32::fat32_sync().is_err(), "A's sector would not take its byte, and somebody has to be told");
    assert_eq!(disk_peek(cluster_sector(&g, 4) as u64).unwrap()[0], 7, "B's went with it");
    assert_eq!(fat32::fat32_sync(), Ok(()), "told once");
    assert!(!fat32::fat32_read_only());
    assert_eq!(unmount(), Ok(()), "A's cluster moved with its byte: everything is on the medium");
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(fat32::fat32_lookup_root(b"C       DAT"), Ok((5, 600)));
    let mut back = [0u8; 1];
    assert_eq!((FAT.read_at(&key(b"A.DAT"), 0, &mut back), back), (Ok(1), [7]));
}

/// In the volume's structure nothing written after it may stand.
///
/// **Mutant** `fat-bad-directory-is-data`.
#[test]
fn bad_directory_sector_ends_writes() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 2) as u64, 0);
    assert_eq!(FAT.create(&key(b"N.DAT")), Ok(()));
    assert!(fat32::fat32_sync().is_err());
    assert!(fat32::fat32_read_only());
    disk_write_fail_clear();
    assert_eq!(unmount(), Err(fat32::FsError::Io));
}

/// Every write fails for a while. That says nothing about a sector: the lines wait.
///
/// **Mutant** `fat-outage-is-a-bad-sector`.
#[test]
fn outage_costs_no_line() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 600]), Ok(600));
    disk_write_fail_after(0);
    for _ in 0..3 { assert!(fat32::fat32_sync().is_err()); }
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_sync(), Ok(()));
    assert_eq!(unmount(), Ok(()));
    assert!(marked_clean(&g));
    assert_eq!(disk_peek(cluster_sector(&g, 3) as u64).unwrap()[0], 7);
}

/// The device comes back between a sector's failed write and the proof that it takes writes: the sector is good and nothing is given up.
///
/// **Mutant** `fat-late-outage-is-a-bad-sector`.
#[test]
fn late_outage_costs_no_line() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 600]), Ok(600));
    disk_write_fail_next(2);
    assert_eq!(fat32::fat32_sync(), Ok(()));
    assert_eq!(unmount(), Ok(()));
    assert!(marked_clean(&g));
    assert_eq!(disk_peek(cluster_sector(&g, 3) as u64).unwrap()[0], 7);
}

/// A new cluster whose sector the device would not take: the chain and the size are on the medium, the sector still holds a deleted
/// file's bytes. A read fails or ends before them, until a write lands there.
///
/// **Mutants** `fat-given-up-sector-reads-old-bytes`, `fat-given-up-sector-never-written`.
#[test]
fn lost_sector_hides_old_bytes() {
    let _g = serial();
    let g = Geom::default();
    let first_free = 4;
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    let used: Vec<_> = (first_free + 1..last as u32).map(|c| (c, EOC)).chain([(3, EOC)]).collect();
    let (_, mut img) = volume(&[(b"A       DAT", 3)], &used);
    let new = cluster_sector(&g, first_free);
    img[new * SECTOR..(new + 1) * SECTOR].fill(b'S');
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(new as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 600]), Ok(600));
    assert!(fat32::fat32_sync().is_err(), "the lost bytes are told");
    assert!(!fat32::fat32_read_only(), "a file's sector ends no writes");
    assert_eq!(fat_entry(&g, 3), first_free, "precondition: the chain reached the medium");
    disk_write_fail_clear();
    let mut back = [0u8; 600];
    match FAT.read_at(&key(b"A.DAT"), 0, &mut back) {
        Ok(n) => assert!(n <= SECTOR && !back[..n].contains(&b'S'), "{n} bytes read: a deleted file's bytes are shown"),
        Err(_) => {}
    }
    // A whole sector: a part of one would read it first.
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 512, &[9; SECTOR]), Ok(SECTOR));
    assert_eq!(fat32::fat32_sync(), Ok(()));
    let mut back = [0u8; 2 * SECTOR];
    assert_eq!(FAT.read_at(&key(b"A.DAT"), 0, &mut back), Ok(2 * SECTOR), "the sector was written again");
    assert!(back[..SECTOR].iter().all(|&b| b == 7) && back[SECTOR..].iter().all(|&b| b == 9));
}

/// The sector is written again and the bytes still wait in the cache: they answer, and so do the good sectors around it. Before that,
/// only a read that asks for the sector fails.
///
/// **Mutants** `fat-bad-sector-fails-its-run`, `fat-single-read-skips-cache`.
#[test]
fn rewritten_given_up_sector_reads() {
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    // Free: 4, 5 and 6, right after the file's one cluster.
    let used: Vec<_> = (7..last as u32).map(|c| (c, EOC)).chain([(3, EOC)]).collect();
    let (_, img) = volume(&[(b"A       DAT", 3)], &used);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let bad = cluster_sector(&g, 5) as u64;
    disk_write_fail_sector(bad, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 4 * SECTOR]), Ok(4 * SECTOR));
    assert!(fat32::fat32_sync().is_err(), "the lost bytes are told");
    disk_write_fail_clear();
    assert_eq!([3, 4, 5].map(|c| fat_entry(&g, c)), [4, 5, 6], "precondition: one run");
    let forget = || for c in [3, 4, 6] { fat32::fat32_cache_invalidate(cluster_sector(&g, c) as u32); };

    forget();
    let mut back = [0u8; 4 * SECTOR];
    assert_eq!(FAT.read_at(&key(b"A.DAT"), 0, &mut back), Err(super::vfs::FsErr::Io), "the sector is asked for");
    for at in [0, SECTOR, 3 * SECTOR] {
        assert_eq!(FAT.read_at(&key(b"A.DAT"), at as u64, &mut back[..SECTOR]), Ok(SECTOR), "from {at}");
        assert_eq!(back[..SECTOR], [7; SECTOR], "from {at}");
    }

    assert_eq!(FAT.write_at(&key(b"A.DAT"), 2 * SECTOR as u64, &[9; SECTOR]), Ok(SECTOR));
    assert_ne!(disk_peek(bad).unwrap()[0], 9, "precondition: only the cache has them");
    forget();
    assert_eq!(FAT.read_at(&key(b"A.DAT"), SECTOR as u64, &mut back[..3 * SECTOR]), Ok(3 * SECTOR), "the sector before, on over it");
    let want: Vec<u8> = [7, 9, 7].into_iter().flat_map(|b| [b; SECTOR]).collect();
    assert!(back[..3 * SECTOR] == want[..]);
}

const BAD: u32 = 0x0FFF_FFF7;

/// The sync that tells the loss also moves the file to a new cluster and marks the old one bad, and the next mount reads the new
/// bytes, whatever the old sector holds by then.
///
/// **Mutants** `fat-bad-sector-not-moved`, `fat-bad-cluster-not-marked`.
#[test]
fn bad_sector_moves_its_cluster() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let old = cluster_sector(&g, 3) as u64;
    disk_write_fail_sector(old, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; SECTOR]), Ok(SECTOR));
    assert!(fat32::fat32_sync().is_err(), "the failed write is told");
    assert_eq!(fat_entry(&g, 3), BAD, "the old cluster is marked on the medium");
    let (new, size) = fat32::fat32_lookup_root(b"A       DAT").expect("A is there");
    assert!(new != 3 && size == SECTOR as u32, "A names cluster {new}, size {size}");
    assert_eq!(fat_entry(&g, new), EOC);
    assert_eq!(disk_peek(cluster_sector(&g, new) as u64).unwrap(), vec![7; SECTOR], "the bytes are on the medium");
    assert_eq!(fat32::fat32_sync(), Ok(()), "told once");
    assert_eq!(unmount(), Ok(()), "every byte moved");
    assert!(marked_clean(&g));
    disk_write_fail_clear();
    disk_poke(old, &[b'S'; SECTOR]);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let mut back = [0u8; SECTOR];
    assert_eq!(FAT.read_at(&key(b"A.DAT"), 0, &mut back), Ok(SECTOR));
    assert_eq!(back, [7; SECTOR], "the new bytes after a remount");
    assert_eq!(fat_entry(&g, 3), BAD, "a mount does not give the bad cluster back");
}

/// A sync gives up a sector of `A.DAT`, and in its window the file goes from the head or from the middle of its chain. Its release
/// frees every other cluster, marks the bad one, and a mount keeps both so.
///
/// **Mutants** `fat-release-frees-bad-cluster`, `fat-remap-blind-to-held`.
#[test]
fn held_chain_release_marks_bad() {
    let _g = serial();
    fn delete() -> bool { FAT.unlink(&key(b"A.DAT")).is_ok() }
    fn shorten() -> bool { FAT.truncate(&key(b"A.DAT"), SECTOR as u64).is_ok() }
    let scenes: [(&str, u32, fn() -> bool, &[u32]); 2] = [("head", 3, delete, &[4, 5]), ("middle", 5, shorten, &[4])];
    for (what, bad, op, freed) in scenes {
        let (g, mut img) = volume(&[], &[(3, 4), (4, 5), (5, EOC)]);
        raw_dirent(&mut img, cluster_sector(&g, 2), 0, b"A       DAT", 3, 3 * SECTOR as u32);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        disk_write_fail_sector(cluster_sector(&g, bad) as u64, 0);
        assert_eq!(FAT.write_at(&key(b"A.DAT"), u64::from(bad - 3) * SECTOR as u64, &[7; SECTOR]), Ok(SECTOR), "{what}");
        let (synced, done) = crate::dir_claim::race(false, fat32::fat32_sync, op);
        assert!(synced.is_err() && done, "{what}: the failed write is told, and the file went");
        disk_write_fail_clear();
        let _ = fat32::fat32_sync();
        let check = |when: &str| {
            assert_eq!(fat_entry(&g, bad), BAD, "{what}, {when}: the bad cluster is free to be handed out");
            for &c in freed { assert_eq!(fat_entry(&g, c), 0, "{what}, {when}: cluster {c} of the released chain is lost"); }
        };
        check("released");
        assert_eq!(unmount(), Ok(()), "{what}: no byte of a file is lost");
        assert_eq!(fat32::fat32_mount(), Ok(()));
        check("mounted again");
    }
}

/// The sector is written again while the sync that gives it up is writing it: the newer bytes wait in the cache, and move with the
/// cluster. Nothing more goes to the bad sector, so the next sync looks for nothing, and it and the unmount answer `Ok`.
///
/// **Mutants** `fat-moved-lines-kept`, `fat-moved-sector-unwritten`.
#[test]
fn moved_sector_ends_with_ok() {
    use std::sync::atomic::Ordering::SeqCst;
    let _g = serial();
    let (g, mut img) = volume(&[], &[(3, EOC)]);
    raw_dirent(&mut img, cluster_sector(&g, 2), 0, b"A       DAT", 3, SECTOR as u32);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let old = cluster_sector(&g, 3) as u64;
    disk_write_fail_sector(old, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; SECTOR]), Ok(SECTOR));
    let (synced, newer) = crate::dir_claim::race(false, fat32::fat32_sync, || FAT.write_at(&key(b"A.DAT"), 0, &[8; SECTOR]));
    assert!(synced.is_err() && newer == Ok(SECTOR), "the failed write is told, and the newer one is taken");
    let (new, _) = fat32::fat32_lookup_root(b"A       DAT").expect("A is there");
    assert!(new != 3 && fat_entry(&g, 3) == BAD, "precondition: the cluster moved, to {new}");
    let passes = fat32::GIVEN_UP_PASSES.load(SeqCst);
    assert_eq!(fat32::fat32_sync(), Ok(()), "every byte moved");
    assert_eq!(fat32::GIVEN_UP_PASSES.load(SeqCst), passes, "a moved line went to the bad sector and was given up again");
    assert_eq!(disk_peek(cluster_sector(&g, new) as u64).unwrap(), vec![8; SECTOR], "the newer bytes");
    assert_eq!(unmount(), Ok(()), "everything is on the medium");
    assert!(marked_clean(&g));
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let mut back = [0u8; SECTOR];
    assert_eq!((FAT.read_at(&key(b"A.DAT"), 0, &mut back), back), (Ok(SECTOR), [8; SECTOR]));
}

/// No free cluster to move to: the bytes stay given up while mounted, and the unmount ends the file before the bad cluster, so
/// the next mount never reads the old sector.
///
/// **Mutant** `fat-unmoved-bad-sector-kept`.
#[test]
fn unmoved_bad_sector_cuts_file() {
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    let used: Vec<_> = (5..last as u32).map(|c| (c, EOC)).chain([(3, EOC)]).collect();
    let (_, mut img) = volume(&[(b"A       DAT", 3)], &used);
    let bad = cluster_sector(&g, 4);
    img[bad * SECTOR..(bad + 1) * SECTOR].fill(b'S');
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(bad as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 600]), Ok(600));
    assert!(fat32::fat32_sync().is_err());
    assert_eq!(fat_entry(&g, 3), 4, "precondition: nowhere to move, the chain stays");
    assert_ne!(unmount(), Ok(()));
    assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4)), (EOC, BAD), "the file ends before the bad cluster");
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let mut back = [0u8; 600];
    match FAT.read_at(&key(b"A.DAT"), 0, &mut back) {
        Ok(n) => assert!(!back[..n].contains(&b'S'), "{n} bytes read: the old sector is shown"),
        Err(e) => assert_eq!(e, super::vfs::FsErr::Io),
    }
}

/// No free cluster to move to, and good bytes of the file behind the bad sector, or an entry that would be left empty: the unmount
/// takes nothing off the file and tells the error.
///
/// **Mutants** `fat-cut-loses-good-clusters`, `fat-cut-empties-the-file`.
#[test]
fn unmoved_sector_keeps_good_clusters() {
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    for bad in [3u32, 4] {
        let used: Vec<_> = (6..last as u32).map(|c| (c, EOC)).chain([(3, 4), (4, 5), (5, EOC)]).collect();
        let (_, img) = volume(&[(b"A       DAT", 3)], &used);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        disk_write_fail_sector(cluster_sector(&g, bad) as u64, 0);
        assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 3 * SECTOR]), Ok(3 * SECTOR));
        assert!(fat32::fat32_sync().is_err(), "the lost bytes are told");
        assert_ne!(unmount(), Ok(()), "and told again");
        assert!(!marked_clean(&g));
        assert_eq!([3, 4, 5].map(|c| fat_entry(&g, c)), [4, 5, EOC], "cluster {bad}: the chain is whole");
        disk_write_fail_clear();
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(fat32::fat32_lookup_root(b"A       DAT"), Ok((3, 3 * SECTOR as u32)), "cluster {bad}");
        for c in (3u32..6).filter(|&c| c != bad) {
            let mut back = [0u8; SECTOR];
            assert_eq!(FAT.read_at(&key(b"A.DAT"), u64::from(c - 3) * SECTOR as u64, &mut back), Ok(SECTOR), "cluster {c}");
            assert_eq!(back, [7; SECTOR], "cluster {c}: a good sector's bytes");
        }
    }
}

/// A file of three clusters on a full volume, and its middle sector: the device keeps its old bytes there, and the sync says so.
fn sector_not_saved(prepare: impl FnOnce(&mut Vec<u8>)) -> usize {
    sector_not_saved_on(prepare, |_| {})
}

/// `mounted` gets the sector once the volume is mounted.
fn sector_not_saved_on(prepare: impl FnOnce(&mut Vec<u8>), mounted: impl FnOnce(u64)) -> usize {
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    let used: Vec<_> = (6..last as u32).map(|c| (c, EOC)).chain([(3, 4), (4, 5), (5, EOC)]).collect();
    let (_, mut img) = volume(&[(b"A       DAT", 3)], &used);
    let bad = cluster_sector(&g, 4);
    img[bad * SECTOR..(bad + 1) * SECTOR].fill(b'S');
    prepare(&mut img);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    mounted(bad as u64);
    disk_write_fail_sector(bad as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 3 * SECTOR]), Ok(3 * SECTOR));
    assert!(fat32::fat32_sync().is_err(), "the lost bytes are told");
    disk_write_fail_clear();
    bad
}

fn unsaved() -> Vec<(String, u64)> {
    let mut got = Vec::new();
    fat32::fat32_unsaved(|path, sector| got.push((path.unwrap_or("?").to_string(), sector)));
    got
}

/// The mount after a cut, or after an unmount, names the file with the sector that was not saved, and the sector fails instead of
/// showing the old bytes. The loss was told, so the unmount passes, and the next mount still knows. A write there ends it, also one
/// of the very bytes the device held.
///
/// **Mutants** `fat-unsaved-not-listed`, `fat-unsaved-not-read`, `fat-unsaved-listed-for-good`.
#[test]
fn unsaved_sector_told_after_remount() {
    let _g = serial();
    for cut in [true, false] {
        let bad = sector_not_saved(|_| {});
        if !cut { assert_ne!(unmount(), Ok(())); }
        super::swap_medium(disk_image());
        for _ in 0..2 {
            assert_eq!(fat32::fat32_mount(), Ok(()));
            assert_eq!(unsaved(), vec![("/A.DAT".to_string(), bad as u64)], "cut {cut}");
            let mut back = [0u8; SECTOR];
            assert_eq!(FAT.read_at(&key(b"A.DAT"), SECTOR as u64, &mut back), Err(super::vfs::FsErr::Io), "cut {cut}: the old bytes are shown");
            for at in [0, 2 * SECTOR] {
                assert_eq!(FAT.read_at(&key(b"A.DAT"), at as u64, &mut back), Ok(SECTOR), "cut {cut}: from {at}");
                assert_eq!(back, [7; SECTOR], "cut {cut}: from {at}");
            }
            assert_eq!(unmount(), Ok(()), "cut {cut}: told already");
        }
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(FAT.write_at(&key(b"A.DAT"), SECTOR as u64, &[b'S'; SECTOR]), Ok(SECTOR));
        assert_eq!(fat32::fat32_sync(), Ok(()));
        assert!(unsaved().is_empty(), "cut {cut}: written again");
        assert_eq!(unmount(), Ok(()));
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert!(unsaved().is_empty(), "cut {cut}: written again, a mount ago");
        let mut back = [0u8; SECTOR];
        assert_eq!((FAT.read_at(&key(b"A.DAT"), SECTOR as u64, &mut back), back), (Ok(SECTOR), [b'S'; SECTOR]), "cut {cut}");
    }
}

/// Another system wrote the sector between the two mounts: it reads, and nothing is told.
///
/// **Mutant** `fat-unsaved-kept-over-a-write`.
#[test]
fn unsaved_sector_written_elsewhere_reads() {
    let _g = serial();
    let bad = sector_not_saved(|_| {});
    let mut img = disk_image();
    img[bad * SECTOR..(bad + 1) * SECTOR].fill(5);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert!(unsaved().is_empty());
    let mut back = [0u8; SECTOR];
    assert_eq!((FAT.read_at(&key(b"A.DAT"), SECTOR as u64, &mut back), back), (Ok(SECTOR), [5; SECTOR]));
}

/// The lost sector does not read once, when the list is written or at the next mount. It reads again later, with the old bytes, and
/// every mount still tells the loss.
///
/// **Mutants** `fat-unread-loss-unlisted`, `fat-unread-loss-is-a-write`, `fat-unknown-print-is-a-write`.
#[test]
fn unread_loss_stays_listed() {
    let _g = serial();
    for listing in [true, false] {
        let bad = sector_not_saved_on(|_| {}, |s| if listing { disk_bad_sector(s) }) as u64;
        super::swap_medium(disk_image());
        if !listing { disk_bad_sector(bad); }
        for mount in 0..3 {
            assert_eq!(fat32::fat32_mount(), Ok(()));
            assert_eq!(unsaved(), vec![("/A.DAT".to_string(), bad)], "listing {listing}, mount {mount}");
            let mut back = [0u8; SECTOR];
            assert_eq!(FAT.read_at(&key(b"A.DAT"), SECTOR as u64, &mut back), Err(super::vfs::FsErr::Io), "listing {listing}, mount {mount}");
            assert_eq!(unmount(), Ok(()), "listing {listing}, mount {mount}: told already");
            super::swap_medium(disk_image());
        }
    }
}

/// The sectors the medium's list names in `img`.
pub(super) fn listed(img: &[u8]) -> Vec<u64> {
    let list = &img[10 * SECTOR..11 * SECTOR];
    if list[..4] != *b"UNSV" { return Vec::new(); }
    list[8..SECTOR - 8].chunks_exact(16).map(|e| u64::from_le_bytes(e[..8].try_into().unwrap())).filter(|&s| s != 0).collect()
}

/// The list as a mount leaves it on the medium: each of `sectors`, with the bytes it has in `img`.
pub(super) fn plant_unsaved(img: &mut [u8], sectors: &[usize]) {
    const LIST: usize = 10 * SECTOR;
    const VOL_ID: usize = 67;
    let print = |b: &[u8]| b.iter().fold(0xCBF2_9CE4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3));
    let mut list = [0u8; SECTOR];
    list[..4].copy_from_slice(b"UNSV");
    list[4..8].copy_from_slice(&img[VOL_ID..VOL_ID + 4]);
    for (slot, &s) in list[8..].chunks_exact_mut(16).zip(sectors) {
        slot[..8].copy_from_slice(&(s as u64).to_le_bytes());
        slot[8..].copy_from_slice(&print(&img[s * SECTOR..][..SECTOR]).to_le_bytes());
    }
    let check = print(&list[..SECTOR - 8]);
    list[SECTOR - 8..].copy_from_slice(&check.to_le_bytes());
    img[LIST..LIST + SECTOR].copy_from_slice(&list);
}

/// Sectors looked up in the cache and read off the device so far: what a walk costs, whatever is cached.
fn steps() -> u32 {
    let (hits, misses) = fat32::fat32_cache_stats();
    hits + misses + fs_test_drivers::disk_stats().0
}

const DIR: u8 = 0x10;

fn raw_dir(img: &mut [u8], sector: usize, slot: usize, name83: &[u8; 11], cluster: u32) {
    raw_dirent(img, sector, slot, name83, cluster, 0);
    img[sector * SECTOR + slot * 32 + 11] = DIR;
}

/// 1000 clusters. The root, clusters 2 to 21, names `first` 320 times. Clusters 30 to 929 are one chain of deleted entries. The last eight
/// clusters are in use and nothing names them; the list has the sector of the last one.
fn crafted(first: u32, attr: u8) -> (Geom, Vec<u8>) {
    let g = Geom { total_sectors: 1048, ..Geom::default() };
    let mut img = build(&g);
    for (from, to) in [(2, 21), (30, 929)] {
        for c in from..=to { set_fat(&mut img, &g, c, if c == to { EOC } else { c + 1 }); }
    }
    for c in 994..=1001 { set_fat(&mut img, &g, c, EOC); }
    for i in 0..320usize {
        let name: [u8; 11] = format!("F{i:<10}").into_bytes().try_into().unwrap();
        let sector = cluster_sector(&g, 2 + i as u32 / 16);
        raw_dirent(&mut img, sector, i % 16, &name, first, 1);
        img[sector * SECTOR + i % 16 * 32 + 11] = attr;
    }
    for c in 30..=929 {
        let s = cluster_sector(&g, c) * SECTOR;
        for e in 0..16 { img[s + e * 32] = 0xE5; }
    }
    plant_unsaved(&mut img, &[cluster_sector(&g, 1001)]);
    (g, img)
}

/// Three hundred files on one chain, three hundred directories on one chain, or a directory that names itself: a clean volume whose tree
/// is far longer than its clusters. The mount gives it a walk as long as a sound tree's, tells the sector without a name, and serves.
///
/// **Mutants** `fat-tree-walk-has-no-end`, `fat-tree-directories-have-no-end`.
#[test]
fn crafted_tree_ends_the_naming() {
    let _g = serial();
    for (first, attr) in [(30, FILE), (30, DIR), (2, DIR)] {
        let (g, img) = crafted(first, attr);
        super::swap_medium(img);
        let before = steps();
        assert_eq!(fat32::fat32_mount(), Ok(()));
        let took = steps() - before;
        assert!(took < 40_000, "{first}, {attr:#x}: the mount looked at {took} sectors of a volume of 1048");
        assert_eq!(unsaved(), vec![("?".to_string(), cluster_sector(&g, 1001) as u64)], "{first}, {attr:#x}");
        assert!(!fat32::fat32_read_only());
    }
}

/// `D` has one entry, itself. No path is that deep, so the walk ends long before its budget.
///
/// **Mutant** `fat-tree-has-no-depth`.
#[test]
fn self_named_directory_ends_soon() {
    let _g = serial();
    let (g, mut img) = volume(&[], &[(3, EOC), (10, EOC)]);
    for dir in [2, 3] { raw_dir(&mut img, cluster_sector(&g, dir), 0, b"D          ", 3); }
    plant_unsaved(&mut img, &[cluster_sector(&g, 10)]);
    super::swap_medium(img);
    let before = steps();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let took = steps() - before;
    assert!(took < 2000, "the mount looked at {took} sectors");
    assert_eq!(unsaved(), vec![("?".to_string(), cluster_sector(&g, 10) as u64)]);
}

/// Every directory looked in names 320 more: what waits for its turn stays within its share of the heap.
///
/// **Mutant** `fat-tree-waits-without-end`.
#[test]
fn waiting_directories_are_bounded() {
    let _g = serial();
    // The sector cache is made by the first mount.
    super::swap_medium(volume(&[], &[]).1);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    super::swap_medium(crafted(2, DIR).1);
    crate::alloc_peak::reset();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let peak = crate::alloc_peak::largest();
    assert!(peak < 512 * 1024, "the mount took {peak} bytes in one piece");
}

/// An unclean volume of 1000 clusters. Sixty directories have a first cluster each, and all run into one chain of 900 full ones: it is
/// looked in once, for the first of them. The one after them is still looked in: of the eight clusters `crafted` leaves without a name, it has
/// one and its file another. The other six may be files of the directories that were not looked in, so they are not called lost.
///
/// **Mutants** `fat-check-looks-again-each-time`, `fat-check-queues-the-joined`, `fat-check-calls-unseen-files-lost`.
#[test]
fn joined_directories_are_seen_once() {
    let _g = serial();
    let (g, mut img) = crafted(30, DIR);
    img[10 * SECTOR..11 * SECTOR].fill(0);
    set_fat(&mut img, &g, 1, EOC & !FAT_CLEAN);
    for i in 0..320usize {
        let sector = cluster_sector(&g, 2 + i as u32 / 16);
        if i > 60 {
            img[sector * SECTOR + i % 16 * 32] = 0xE5;
            continue;
        }
        if i == 60 {
            raw_dir(&mut img, sector, i % 16, b"LAST       ", 995);
            raw_dirent(&mut img, cluster_sector(&g, 995), 0, b"F          ", 996, 1);
            continue;
        }
        let own = 930 + i as u32;
        let name: [u8; 11] = format!("D{i:<10}").into_bytes().try_into().unwrap();
        raw_dir(&mut img, sector, i % 16, &name, own);
        set_fat(&mut img, &g, own, 30);
        let s = cluster_sector(&g, own) * SECTOR;
        for e in 0..16 { img[s + e * 32] = 0xE5; }
    }
    super::swap_medium(img);
    let before = steps();
    mount_read_only();
    let took = steps() - before;
    assert!(took < 6 * 1048, "the check looked at {took} sectors of a volume of 1048");
    let r = fat32::fat32_mount_report();
    assert!(r.checked && !r.limited && !r.complete && r.reclaimed == 0, "{r:?}");
    assert_eq!((r.cross_linked, r.unseen_clusters, r.lost_clusters), (59, 6, 0), "{r:?}");
}

/// Sixty-six thousand directories in the root of an unclean volume, each sound: all wait for their turn at once, in little memory, and each
/// is looked in. The last one has a file.
///
/// **Mutant** `fat-check-forgets-directories`.
#[test]
fn every_waiting_directory_is_checked() {
    const DIRS: u32 = 66_000;
    let _g = serial();
    // The sector cache is made by the first mount.
    super::swap_medium(volume(&[], &[]).1);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let root = DIRS / 16;
    let fat_sz32 = (3 + root + DIRS).div_ceil(128);
    let g = Geom { fat_sz32, total_sectors: (33 + 2 * fat_sz32 + root + DIRS) as usize, ..Geom::default() };
    let mut img = build(&g);
    set_fat(&mut img, &g, 1, EOC & !FAT_CLEAN);
    for c in 2..2 + root { set_fat(&mut img, &g, c, if c == 1 + root { EOC } else { c + 1 }); }
    for i in 0..DIRS {
        let name: [u8; 11] = format!("D{i:<10}").into_bytes().try_into().unwrap();
        raw_dir(&mut img, cluster_sector(&g, 2 + i / 16), i as usize % 16, &name, 2 + root + i);
        set_fat(&mut img, &g, 2 + root + i, EOC);
    }
    let file = 2 + root + DIRS;
    raw_dirent(&mut img, cluster_sector(&g, file - 1), 0, b"F          ", file, 1);
    set_fat(&mut img, &g, file, EOC);
    super::swap_medium(img);
    crate::alloc_peak::reset();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let peak = crate::alloc_peak::largest();
    assert!(peak < 512 * 1024, "the check took {peak} bytes in one piece");
    let r = fat32::fat32_mount_report();
    assert!(r.complete && !r.limited && !r.read_only, "{r:?}");
    assert_eq!((r.cross_linked, r.broken_chains, r.lost_clusters), (0, 0, 0), "{r:?}");
}

/// Two sectors of one file and one of a file in a directory, with another directory looked in between.
///
/// **Mutants** `fat-unsaved-names-the-first`, `fat-unsaved-path-of-the-last`.
#[test]
fn one_walk_names_every_file() {
    let _g = serial();
    let (g, mut img) = volume(&[(b"A       DAT", 5)], &[(3, EOC), (4, EOC), (5, 6), (6, EOC), (7, EOC), (8, EOC)]);
    let root = cluster_sector(&g, 2);
    raw_dir(&mut img, root, 1, b"D          ", 3);
    raw_dir(&mut img, root, 2, b"E          ", 4);
    raw_dirent(&mut img, cluster_sector(&g, 3), 0, b"B       DAT", 7, 1);
    raw_dirent(&mut img, cluster_sector(&g, 4), 0, b"C       DAT", 8, 1);
    let lost = [5, 6, 7].map(|c| cluster_sector(&g, c));
    plant_unsaved(&mut img, &lost);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let want: Vec<_> = ["/A.DAT", "/A.DAT", "/D/B.DAT"].iter().zip(lost).map(|(path, s)| (path.to_string(), s as u64)).collect();
    assert_eq!(unsaved(), want);
}

/// The first sync of a mount stops every writer to look at the listed sectors. One in a cluster in use costs no walk, and eight in free
/// clusters of a crafted tree share one.
///
/// **Mutants** `fat-told-sector-walks-the-tree`, `fat-told-sectors-walk-each`.
#[test]
fn told_sector_sync_is_bounded() {
    let _g = serial();
    for (free, most) in [(false, 500), (true, 40_000)] {
        let (g, mut img) = crafted(30, DIR);
        if free {
            for c in 994..=1001 { set_fat(&mut img, &g, c, 0); }
            plant_unsaved(&mut img, &[994, 995, 996, 997, 998, 999, 1000, 1001].map(|c| cluster_sector(&g, c)));
        }
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(unsaved().len(), if free { 8 } else { 1 });
        let before = steps();
        assert_eq!(fat32::fat32_sync(), Ok(()));
        let took = steps() - before;
        assert!(took < most, "free {free}: the sync looked at {took} sectors");
        assert_eq!(fat_entry(&g, 1001), if free { 0 } else { EOC }, "free {free}: what names it is not known");
    }
}

/// To find what names a cluster the whole FAT is read, 126 sectors here, in runs: every writer waits for it.
///
/// **Mutant** `fat-predecessor-sector-by-sector`.
#[test]
fn fat_is_searched_in_runs() {
    let _g = serial();
    let g = Geom { fat_sz32: 126, total_sectors: 32 + 2 * 126 + 126 * 128 - 2, ..Geom::default() };
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    plant_unsaved(&mut img, &[cluster_sector(&g, 1001)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(unsaved(), [], "no file has it");
    for s in 0..126 { fat32::fat32_cache_invalidate(g.rsvd as u32 + s); }
    let before = fs_test_drivers::disk_stats().0;
    assert_eq!(fat32::fat32_sync(), Ok(()));
    let took = fs_test_drivers::disk_stats().0 - before;
    assert_eq!(fat_entry(&g, 1001), BAD, "nothing names the cluster");
    assert!(took < 60, "the sync read the device {took} times");
}

/// Eight sectors lost in earlier mounts, and one more goes bad: the volume still takes writes, the new bytes move, and none of the eight
/// is forgotten.
///
/// **Mutant** `fat-old-losses-take-the-room`.
#[test]
fn old_losses_leave_room() {
    let _g = serial();
    let chain: Vec<_> = (3..10).map(|c| (c, c + 1)).chain([(10, EOC), (11, EOC)]).collect();
    let (g, mut img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 11)], &chain);
    let lost: Vec<usize> = (3..=10).map(|c| cluster_sector(&g, c)).collect();
    for &s in &lost { img[s * SECTOR..(s + 1) * SECTOR].fill(b'S'); }
    raw_dirent(&mut img, cluster_sector(&g, 2), 0, b"A       DAT", 3, 8 * SECTOR as u32);
    plant_unsaved(&mut img, &lost);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let want: Vec<_> = lost.iter().map(|&s| ("/A.DAT".to_string(), s as u64)).collect();
    assert_eq!(unsaved(), want, "precondition: eight are told");
    disk_write_fail_sector(cluster_sector(&g, 11) as u64, 0);
    assert_eq!(FAT.write_at(&key(b"B.DAT"), 0, &[7; SECTOR]), Ok(SECTOR));
    assert!(fat32::fat32_sync().is_err(), "the failed write is told");
    assert!(!fat32::fat32_read_only(), "one bad sector ended the writes");
    assert_eq!(fat_entry(&g, 11), BAD, "the new bytes moved");
    disk_write_fail_clear();
    assert_eq!(unmount(), Ok(()));
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let mut back = [0u8; SECTOR];
    assert_eq!((FAT.read_at(&key(b"B.DAT"), 0, &mut back), back), (Ok(SECTOR), [7; SECTOR]));
    assert_eq!(unsaved(), want);
    for i in 0..8 {
        assert_eq!(FAT.read_at(&key(b"A.DAT"), i * SECTOR as u64, &mut back), Err(super::vfs::FsErr::Io), "sector {i}: the old bytes are shown");
    }
}

/// The ninth sector a mount would keep the bytes of, or the thirty-second in all, ends the volume's writes. Those given up before it are
/// on the medium's list all the same, also when the power goes right after, and so is the ninth, which has a place there. None listed shows
/// what the device still holds.
///
/// **Mutants** `fat-strand-before-the-list`, `fat-strand-list-unflushed`, `fat-ninth-loss-unlisted`.
#[test]
fn full_table_is_listed_first() {
    let _g = serial();
    for (old, new, kept) in [(0, 9, 9), (24, 8, 7)] {
        let link = |first: u32, n: u32| (first..first + n).map(move |c| (c, if c + 1 == first + n { EOC } else { c + 1 }));
        let chains: Vec<_> = link(3, new).chain(link(40, old.max(1))).collect();
        let (g, mut img) = volume(&[], &chains);
        let root = cluster_sector(&g, 2);
        raw_dirent(&mut img, root, 0, b"A       DAT", 3, new * SECTOR as u32);
        raw_dirent(&mut img, root, 1, b"B       DAT", 40, old.max(1) * SECTOR as u32);
        for c in 3..3 + new {
            let s = cluster_sector(&g, c) * SECTOR;
            img[s..s + SECTOR].fill(b'S');
        }
        let lost: Vec<_> = (40..40 + old).map(|c| cluster_sector(&g, c)).collect();
        plant_unsaved(&mut img, &lost);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(unsaved().len(), old as usize, "precondition: the earlier losses");
        disk_writeback();
        let first = cluster_sector(&g, 3) as u64;
        disk_write_fail_sectors(first..first + u64::from(new));
        let len = new as usize * SECTOR;
        assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &vec![7; len]), Ok(len));
        assert!(fat32::fat32_sync().is_err(), "{old} and {new}: the losses are told");
        assert!(fat32::fat32_read_only(), "{old} and {new}: precondition: one had no room");
        super::swap_medium(fs_test_drivers::disk_durable_image());
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(unsaved().len(), (old + kept) as usize, "{old} and {new}");
        let mut back = [0u8; SECTOR];
        let hidden = (0..new).filter(|&i| FAT.read_at(&key(b"A.DAT"), u64::from(i) * SECTOR as u64, &mut back).is_err()).count();
        assert_eq!(hidden, kept as usize, "{old} and {new}: the old bytes are shown");
    }
}

/// The sectors on the medium's list, lowest first.
fn on_the_list() -> Vec<u64> {
    let list = disk_peek(10).expect("the list");
    let mut on: Vec<_> = list[8..504].chunks_exact(16).map(|e| u64::from_le_bytes(e[..8].try_into().unwrap())).filter(|&s| s != 0).collect();
    on.sort_unstable();
    on
}

/// Eight sectors of a file have nowhere to go, and then the root's own sector does not store: that is no file's bytes, so it is not listed,
/// and the next mount reads it.
///
/// **Mutant** `fat-directory-on-the-list`.
#[test]
fn directory_sector_is_never_listed() {
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    let chain = (3..11u32).map(|c| (c, if c == 10 { EOC } else { c + 1 }));
    let used: Vec<_> = chain.chain((11..last as u32).map(|c| (c, EOC))).collect();
    let (_, mut img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 11), (b"C       DAT", 12)], &used);
    let root = cluster_sector(&g, 2);
    raw_dirent(&mut img, root, 0, b"A       DAT", 3, 8 * SECTOR as u32);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sectors(root as u64 + 1..root as u64 + 9);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 8 * SECTOR]), Ok(8 * SECTOR));
    assert!(fat32::fat32_sync().is_err());
    // The medium lists what is not stored, and `unsaved` tells those of them whose bytes are not here.
    let of_the_file: Vec<_> = (root as u64 + 1..root as u64 + 9).collect();
    assert_eq!((on_the_list(), unsaved().len(), fat32::fat32_read_only()), (of_the_file.clone(), 0, false), "precondition: every place for bytes is taken");
    disk_write_fail_sectors(root as u64..root as u64 + 9);
    let _ = crate::root_io::unlink_root(b"B       DAT");
    let _ = fat32::fat32_sync();
    assert!(fat32::fat32_read_only(), "precondition: the root's sector was not stored");
    assert_eq!(on_the_list(), of_the_file, "the root's sector is on the list");
    super::swap_medium(disk_image());
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(unsaved().len(), 8);
    // The mount read the root before the list, and still has it.
    fat32::fat32_cache_invalidate(root as u32);
    let mut back = [0u8; 1];
    assert_eq!(FAT.read_at(&key(b"C.DAT"), 0, &mut back), Ok(1), "the root reads");
}

/// The file of a listed sector is deleted: its cluster is marked bad, and the list has room again.
///
/// **Mutant** `fat-told-sector-kept-when-gone`.
#[test]
fn deleted_file_leaves_the_list() {
    let _g = serial();
    let (g, mut img) = volume(&[(b"A       DAT", 3)], &[(3, EOC)]);
    plant_unsaved(&mut img, &[cluster_sector(&g, 3)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(unsaved().len(), 1);
    assert!(FAT.unlink(&key(b"A.DAT")).is_ok());
    assert_eq!(fat32::fat32_sync(), Ok(()));
    assert_eq!(unmount(), Ok(()));
    assert_eq!(fat_entry(&g, 3), BAD);
    assert_eq!(disk_peek(10).unwrap()[8..24], [0; 16], "the list still has the sector");
}

/// The list's sector holds something else, a boot loader's code: it stays.
///
/// **Mutant** `fat-unsaved-list-over-code`.
#[test]
fn unsaved_list_spares_foreign_sector() {
    const LIST: usize = 10;
    let _g = serial();
    sector_not_saved(|img| img[LIST * SECTOR..(LIST + 1) * SECTOR].fill(0xEB));
    let _ = unmount();
    assert_eq!(disk_peek(LIST as u64).unwrap(), vec![0xEB; SECTOR]);
}

/// Neither move nor cut: the FAT sector that names the bad cluster does not read. The unmount leaves the volume dirty, so the next
/// mount checks it rather than trust a file whose sector holds the device's old bytes.
///
/// **Mutant** `fat-given-up-sector-marked-clean`.
#[test]
fn failed_cut_leaves_volume_dirty() {
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    let used: Vec<_> = (3..last as u32).filter(|c| !(130..132).contains(c)).map(|c| (c, EOC)).chain([(130, 131), (131, EOC)]).collect();
    let (_, img) = volume(&[(b"A       DAT", 130)], &used);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 131) as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 2 * SECTOR]), Ok(2 * SECTOR));
    assert!(fat32::fat32_sync().is_err());
    disk_write_fail_clear();
    let names_bad = g.rsvd as u64 + 131 / 128;
    disk_bad_sector(names_bad);
    fat32::fat32_cache_invalidate(names_bad as u32);
    assert_ne!(unmount(), Ok(()));
    assert!(!marked_clean(&g), "a file over a sector given up was marked clean");
    assert_eq!(fat_entry(&g, 130), 131, "precondition: no cut reached the medium");
}

/// A sector with nowhere to go is not looked up again at every sync, with every writer stopped: only once a cluster was freed, and
/// then it moves.
///
/// **Mutant** `fat-stuck-sector-retried-every-sync`.
#[test]
fn stuck_sector_waits_for_room() {
    use std::sync::atomic::Ordering::SeqCst;
    let _g = serial();
    let g = Geom::default();
    let last = 2 + (g.total_sectors as usize - cluster_sector(&g, 2)) / g.spc as usize;
    let used: Vec<_> = (6..last as u32).map(|c| (c, EOC)).chain([(3, 4), (4, EOC), (5, EOC)]).collect();
    let (_, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 5)], &used);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 4) as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; 2 * SECTOR]), Ok(2 * SECTOR));
    let passes = fat32::GIVEN_UP_PASSES.load(SeqCst);
    assert!(fat32::fat32_sync().is_err());
    assert_eq!(fat32::GIVEN_UP_PASSES.load(SeqCst), passes + 1, "precondition: the sync looked once");
    assert_eq!(fat_entry(&g, 3), 4, "precondition: nowhere to move");
    for _ in 0..3 { let _ = fat32::fat32_sync(); }
    assert_eq!(fat32::GIVEN_UP_PASSES.load(SeqCst), passes + 1, "nothing changed, nothing was looked up again");
    assert_eq!(crate::root_io::unlink_root(b"B       DAT"), Ok(()));
    for _ in 0..4 {
        if fat_entry(&g, 4) == BAD { break; }
        let _ = fat32::fat32_sync();
    }
    assert_eq!((fat_entry(&g, 3), fat_entry(&g, 4)), (5, BAD), "the freed cluster took the bad one's place");
    disk_write_fail_clear();
    assert_eq!(disk_peek(cluster_sector(&g, 5) as u64).unwrap(), vec![7; SECTOR]);
}

/// A sector that cannot move because its neighbour does not read: other files grow, the FAT changes at every sync, and it is not
/// looked up again. The unmount tries once more, and moves it if the neighbour reads by then.
///
/// **Mutant** `fat-unreadable-neighbour-retried`.
#[test]
fn unreadable_neighbour_waits_for_unmount() {
    use std::sync::atomic::Ordering::SeqCst;
    let _g = serial();
    let g = Geom { spc: 2, ..Geom::default() };
    let mut img = build(&g);
    for (c, next) in [(2, EOC), (3, EOC), (4, EOC)] { set_fat(&mut img, &g, c, next); }
    for (slot, name, c) in [(0, b"A       DAT", 3), (1, b"B       DAT", 4)] {
        raw_dirent(&mut img, cluster_sector(&g, 2), slot, name, c, 2 * SECTOR as u32);
    }
    let first = cluster_sector(&g, 3);
    img[(first + 1) * SECTOR..(first + 2) * SECTOR].fill(5);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(first as u64, 0);
    disk_bad_sector(first as u64 + 1);
    fat32::fat32_cache_invalidate(first as u32 + 1);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; SECTOR]), Ok(SECTOR));
    let passes = fat32::GIVEN_UP_PASSES.load(SeqCst);
    assert!(fat32::fat32_sync().is_err(), "the lost bytes are told");
    assert_eq!(fat32::GIVEN_UP_PASSES.load(SeqCst), passes + 1, "precondition: the sync looked once");
    for i in 1..4u64 {
        assert_eq!(FAT.write_at(&key(b"B.DAT"), i * 2 * SECTOR as u64, &[9; 2 * SECTOR]), Ok(2 * SECTOR));
        assert_eq!(fat32::fat32_sync(), Ok(()));
    }
    assert_ne!(fat_entry(&g, 4), EOC, "precondition: the FAT changed");
    assert_eq!(fat32::GIVEN_UP_PASSES.load(SeqCst), passes + 1, "nothing that could move it changed");
    assert_eq!(fat_entry(&g, 3), EOC);
    disk_bad_sector(u64::MAX);
    assert_eq!(unmount(), Ok(()), "the unmount moved every byte");
    assert_eq!(fat_entry(&g, 3), BAD, "the unmount moved it");
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let mut back = [0u8; 2 * SECTOR];
    assert_eq!(FAT.read_at(&key(b"A.DAT"), 0, &mut back), Ok(2 * SECTOR));
    assert!(back[..SECTOR].iter().all(|&b| b == 7) && back[SECTOR..].iter().all(|&b| b == 5), "both sectors of the cluster");
}

/// A new file whose first cluster only its open handle names, the entry still empty: the sync moves the cluster and the handle with
/// it, and the close writes the new cluster in the entry. Marking it bad in place would leave the whole file unreadable.
///
/// **Mutant** `fat-remap-blind-to-handles`.
#[test]
fn bad_sector_moves_its_handle() {
    let _g = serial();
    let (g, mut img) = volume(&[], &[]);
    for c in 3..6 {
        let s = cluster_sector(&g, c);
        img[s * SECTOR..(s + 1) * SECTOR].fill(b'S');
    }
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let vol = fat32::Volume::assume_mounted();
    let f = fat32::fat32_open(vol, b"/N.DAT", fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("create");
    disk_write_fail_sector(cluster_sector(&g, 3) as u64, 0);
    assert_eq!(fat32::fat32_write(f, &[7; SECTOR]), Ok(SECTOR));
    assert_eq!(fat32::fat32_lookup_root(b"N       DAT"), Ok((0, 0)), "precondition: only the handle names the cluster");
    assert!(fat32::fat32_sync().is_err(), "the failed write is told");
    assert_eq!(fat_entry(&g, 3), BAD, "the bad cluster is marked");
    let _ = fat32::fat32_close(f);
    let (new, size) = fat32::fat32_lookup_root(b"N       DAT").expect("N is there");
    assert!(new != 3 && size == SECTOR as u32, "N names cluster {new}, size {size}");
    assert_eq!(unmount(), Ok(()), "every byte moved");
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let mut back = [0u8; SECTOR];
    assert_eq!(FAT.read_at(&key(b"N.DAT"), 0, &mut back), Ok(SECTOR), "the file reads after a remount");
    assert_eq!(back, [7; SECTOR]);
}

/// Two names on one cluster (a damaged volume that reads clean): moving it for one and marking it bad would take the other's bytes.
/// It stays, and both errors are told.
///
/// **Mutant** `fat-remap-takes-shared-cluster`.
#[test]
fn cluster_with_two_names_stays() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3), (b"B       DAT", 3)], &[(3, EOC)]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 3) as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; SECTOR]), Ok(SECTOR));
    assert!(fat32::fat32_sync().is_err(), "the failed write is told");
    assert_eq!(fat_entry(&g, 3), EOC, "a cluster B still names was marked bad");
    assert_ne!(unmount(), Ok(()));
    assert_eq!(fat_entry(&g, 3), EOC, "the unmount marked it");
    assert!(!marked_clean(&g));
}

/// A file's only cluster is free in the FAT (a damaged volume that reads clean): marking it bad would take what the file still reads.
///
/// **Mutant** `fat-remap-marks-named-free-cluster`.
#[test]
fn named_free_cluster_unmarked() {
    let _g = serial();
    let (g, img) = volume(&[(b"A       DAT", 3)], &[]);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    disk_write_fail_sector(cluster_sector(&g, 3) as u64, 0);
    assert_eq!(FAT.write_at(&key(b"A.DAT"), 0, &[7; SECTOR]), Ok(SECTOR));
    assert!(fat32::fat32_sync().is_err(), "the failed write is told");
    assert_eq!(fat32::fat32_lookup_root(b"A       DAT").map(|e| e.0), Ok(3));
    assert_eq!(fat_entry(&g, 3), 0, "a cluster A still names was marked bad");
}

/// A PC had the medium after the cut: it freed the new chain, which no name reached yet, and gave it to `X`.
///
/// **Mutant** `fat-replay-adopts-a-chain`.
#[test]
fn stale_record_adopts_no_chain() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut over) = volume(&[(b"A       DAT", 3), (b"X       DAT", 4)], &[(3, EOC), (4, EOC)]);
    let root = cluster_sector(&g, 2);
    raw_record(&mut over, OP_OVERWRITE, (4, 3), (root, 0), 1, &[]);
    // A rename of `A.DAT` over `B.DAT`, cut with the source deleted and `B.DAT` as it was. With `X`, and with nobody on the chain.
    let (_, mut ren) = volume(&[(b"A       DAT", 3), (b"B       DAT", 4), (b"X       DAT", 3)], &[(3, EOC), (4, EOC)]);
    rename_record(&mut ren, root, (root, 0));
    ren[root * SECTOR] = 0xE5;
    let mut alone = ren.clone();
    alone[root * SECTOR + 64] = 0xE5;
    for (what, img, want) in [
        ("overwrite", over, [(b"A       DAT", Ok((3, 1))), (b"X       DAT", Ok((4, 1)))]),
        ("rename", ren, [(b"B       DAT", Ok((4, 1))), (b"X       DAT", Ok((3, 1)))]),
        ("rename alone", alone, [(b"B       DAT", Ok((3, 1))), (b"X       DAT", Err(()))]),
    ] {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "{what}");
        for (name, holds) in want { assert_eq!(fat32::fat32_lookup_root(name), holds, "{what}"); }
        assert_eq!(journal_state(), 0, "{what}");
        assert!(!fat32::fat32_read_only(), "{what}: {:?}", fat32::fat32_mount_report());
    }
}

/// The directory that may name the new chain does not read. An overwrite is dropped, as the old file is whole.
///
/// **Mutant** `fat-replay-unsure-goes-on`.
#[test]
fn unwalked_tree_keeps_old_file() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut img) = volume(&[(b"A       DAT", 3), (b"D          ", 5)], &[(3, EOC), (4, EOC), (5, EOC)]);
    let root = cluster_sector(&g, 2);
    img[root * SECTOR + 32 + 11] = 0x10;
    img[root * SECTOR + 32 + 28..root * SECTOR + 64].fill(0);
    raw_record(&mut img, OP_OVERWRITE, (4, 3), (root, 0), 9, &[]);
    super::swap_medium(img);
    disk_bad_sector(cluster_sector(&g, 5) as u64);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!((fat32::fat32_lookup_root(b"A       DAT"), journal_state()), (Ok((3, 1)), 0));
}
