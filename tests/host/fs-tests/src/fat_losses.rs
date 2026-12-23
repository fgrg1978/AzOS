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
    disk_write_during_read_of, disk_write_fail_after, disk_write_fail_clear, disk_write_fail_next, disk_write_fail_nth, disk_write_fail_sector, FlushMode,
};

const EOC: u32 = 0x0FFF_FFFF;
const FILE: u8 = 0x20;
const PENDING: u8 = 0x01;
const COMMITTED: u8 = 0x02;
const OP_OVERWRITE: u8 = 5;
const OP_RENAME: u8 = 6;
const FAT_CLEAN: u32 = 0x0800_0000;

fn raw_dirent(img: &mut [u8], sector: usize, slot: usize, name83: &[u8; 11], cluster: u32, size: u32) {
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
fn raw_record(img: &mut [u8], op: u8, (cluster, old): (u32, u32), (sector, off): (usize, u16), size: u32, extra: &[u8]) {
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

/// **Mutants** `fat-recover-overwrite-unreadable`, `fat-recover-rename-unreadable`: an entry that does not read passes for another
/// one, and the record goes.
#[test]
fn unread_entry_keeps_the_record() {
    let _g = serial();
    let _wt = crate::write_through();
    let (g, mut over) = volume(&[(b"A       DAT", 3)], &[(3, EOC), (4, EOC)]);
    let (root, dir) = (cluster_sector(&g, 2), cluster_sector(&g, 5));
    raw_record(&mut over, OP_OVERWRITE, (4, 3), (root, 0), 9, &[]);
    // The source of the rename is in a directory of its own.
    let (_, mut ren) = volume(&[(b"D          ", 5), (b"B       DAT", 4)], &[(3, EOC), (4, EOC), (5, EOC)]);
    ren[root * SECTOR + 11] = 0x10;
    ren[root * SECTOR + 28..root * SECTOR + 32].fill(0);
    raw_dirent(&mut ren, dir, 0, b"A       DAT", 3, 1);
    rename_record(&mut ren, root, (dir, 0));
    for (img, bad, name, after) in [(over, root, b"A       DAT", (4, 9)), (ren, dir, b"B       DAT", (3, 1))] {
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

/// More truncates than there are places to hold a chain, with no flush: on the medium every name still has its chain.
///
/// **Mutant** `fat-discard-before-the-flush`.
#[test]
fn full_hold_table_discards_nothing() {
    if !fs_test_drivers::blkdev::DISCARD { return; }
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
    assert!(fat32::fat32_sync().is_err(), "A's byte is lost and somebody has to be told");
    assert_eq!(disk_peek(cluster_sector(&g, 4) as u64).unwrap()[0], 7, "B's went with it");
    assert_eq!(fat32::fat32_sync(), Ok(()), "told once");
    assert!(!fat32::fat32_read_only());
    assert_eq!(unmount(), Err(fat32::FsError::Io), "not everything is on the medium");
    assert!(!marked_clean(&g));
    disk_write_fail_clear();
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(fat32::fat32_lookup_root(b"C       DAT"), Ok((5, 600)));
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
