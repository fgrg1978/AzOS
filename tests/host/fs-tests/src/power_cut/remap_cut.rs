// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A sector the device would not store, and its cluster on its way to a new place. The power goes at every step of that: the file is
//! whole, with the bytes from before the write or the ones written, and no name reaches the cluster marked bad.

use super::*;
use super::super::vfs::FileSystem as _;
use core::cell::Cell;
use fs_test_drivers::{disk_write_fail_clear, disk_write_fail_sector};

const N83: [u8; 11] = *b"REC     DAT";
const PATH: &[u8] = b"/REC.DAT";
const BAD: u32 = 0x0FFF_FFF7;

fn key() -> super::super::vfs::InodeKey {
    fat32::FAT32_FS.key_for(b"REC.DAT").expect("a legal name")
}

/// Three clusters: the first is named by the entry, the others by the FAT.
///
/// **Mutants** `fat-remap-link-before-its-chain`, `fat-remap-marks-before-the-link`.
#[test]
fn sector_move_cut_keeps_file() {
    let _g = serial();
    let g = Geom::default();
    let old = pattern(3 * SECTOR, 0x11);
    for place in 0..3usize {
        let img = with_file(&N83, &old);
        let was = chain(&img, &N83).expect("sound")[place];
        let mut new = old.clone();
        new[place * SECTOR..(place + 1) * SECTOR].fill(0x77);
        let moved = Cell::new(0);
        cut_everywhere(
            img,
            || {
                disk_write_fail_sector(cluster_sector(&g, was) as u64, 0);
                let at = place * SECTOR;
                assert_eq!(fat32::FAT32_FS.write_at(&key(), at as u64, &new[at..at + SECTOR]), Ok(SECTOR));
                assert!(fat32::fat32_sync().is_err(), "the failed write is told");
                disk_write_fail_clear();
            },
            |img| {
                if !chain(img, &N83)?.contains(&was) { moved.set(moved.get() + 1); }
                one_of_content(PATH, &[Some(&old[..]), Some(&new[..])])?;
                if chain(img, &N83)?.contains(&was) == (read_back(PATH).as_deref() == Some(&new[..])) {
                    return Err("the bytes are not the ones of the cluster the file names".into());
                }
                Ok(())
            },
        );
        assert!(moved.get() > 0, "place {place}: no cut fell after the move");
        let last = disk_durable_image();
        assert_eq!(fat(&last, was), BAD, "place {place}: the old cluster is marked");
        assert_eq!(read_back(PATH).as_deref(), Some(&new[..]), "place {place}: the written bytes");
    }
}

fn delete() -> bool { fat32::FAT32_FS.unlink(&key()).is_ok() }
fn empty() -> bool { fat32::FAT32_FS.truncate(&key(), 0).is_ok() }
fn shorten() -> bool { fat32::FAT32_FS.truncate(&key(), SECTOR as u64).is_ok() }
fn replace() -> bool { fat32::FAT32_FS.write_all(&key(), b"fresh").is_ok() }

/// A write into a saved file is given up by a sync, and in that sync's window the file is deleted, emptied, shortened or replaced:
/// the chain is held while the medium still names it. Nothing marks it bad then, and its release frees every cluster but the bad one,
/// which it marks.
///
/// **Mutants** `fat-held-cut-marked-early`, `fat-held-cut-release-frees-bad`.
#[test]
fn held_chain_cut_keeps_file() {
    let _g = serial();
    let g = Geom::default();
    let old = pattern(3 * SECTOR, 0x11);
    let scenes: [(&str, usize, fn() -> bool, [Option<&[u8]>; 2]); 4] = [
        ("delete", 0, delete, [Some(&old[..]), None]),
        ("empty", 0, empty, [Some(&old[..]), Some(&[][..])]),
        ("replace", 0, replace, [Some(&old[..]), Some(&b"fresh"[..])]),
        ("shorten", 1, shorten, [Some(&old[..]), Some(&old[..SECTOR])]),
    ];
    for (what, place, op, legal) in scenes {
        let img = with_file(&N83, &old);
        let was = chain(&img, &N83).expect("sound");
        let bad = was[place];
        cut_everywhere(
            img,
            || {
                disk_write_fail_sector(cluster_sector(&g, bad) as u64, 0);
                let at = place * SECTOR;
                assert_eq!(fat32::FAT32_FS.write_at(&key(), at as u64, &[0x77; SECTOR]), Ok(SECTOR), "{what}");
                let (synced, done) = crate::dir_claim::race(false, fat32::fat32_sync, op);
                assert!(synced.is_err() && done, "{what}: the failed write is told, and the operation is done");
                disk_write_fail_clear();
            },
            |img| {
                // The size lands before the links go: a shorten cut between them leaves a sound tail past the size.
                let (_, tail) = chain_and_tail(img, &N83)?;
                if tail > 0 && what != "shorten" { return Err(format!("{what}: {tail} clusters past the size")); }
                one_of_content(PATH, &legal)
            },
        );
        let last = disk_durable_image();
        let named = chain(&last, &N83).expect("sound");
        assert_eq!(fat(&last, bad), BAD, "{what}: the bad cluster is marked, and never handed out");
        for &c in was.iter().filter(|&&c| c != bad && !named.contains(&c)) {
            assert_eq!(fat(&last, c) & 0x0FFF_FFFF, 0, "{what}: cluster {c} of the released chain is lost");
        }
    }
}

/// Nowhere to move to: the unmount ends the file before the bad cluster. The bytes of the cluster before it are there after any cut.
///
/// **Mutant** `fat-cut-leaves-the-link`.
#[test]
fn sector_end_cut_keeps_rest() {
    let _g = serial();
    let g = Geom::default();
    let whole = pattern(2 * SECTOR, 0x35);
    let mut img = with_file(&N83, &whole[..SECTOR]);
    let free: Vec<u32> = (2..2 + data_clusters()).filter(|&c| fat(&img, c) & 0x0FFF_FFFF == 0).collect();
    add_filler(&mut img, &free[1..]);
    cut_everywhere(
        img,
        || {
            disk_write_fail_sector(cluster_sector(&g, free[0]) as u64, 0);
            assert_eq!(fat32::FAT32_FS.write_at(&key(), SECTOR as u64, &whole[SECTOR..]), Ok(SECTOR));
            assert!(fat32::fat32_sync().is_err(), "the failed write is told");
            assert_ne!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()), "and told again");
            disk_write_fail_clear();
        },
        |_| {
            let mut back = [0u8; SECTOR];
            if fat32::FAT32_FS.read_at(&key(), 0, &mut back) != Ok(SECTOR) || back[..] != whole[..SECTOR] {
                return Err("the cluster before the bad one lost its bytes".into());
            }
            Ok(())
        },
    );
    assert_eq!(fat(&disk_durable_image(), free[0]), BAD, "the last state is the cut file");
}
