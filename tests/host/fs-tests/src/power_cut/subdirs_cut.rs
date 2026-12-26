// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A cross-directory rename onto a free name first makes an empty target entry, then one rename record moves the chain: source whole with the target absent or empty, or target whole with the source gone. Never both names on one chain, never neither.

use super::*;
use super::repair_cut::{pending, settle};
use vfs::FileSystem as _;

use super::super::vfs;

fn key(sub: &[u8]) -> vfs::InodeKey {
    fat32::FAT32_FS.key_for(sub).expect("a legal path")
}

fn image_with(files: &[(&[u8], &[u8])]) -> Vec<u8> {
    remount(fresh_image());
    for d in [&b"/D1"[..], b"/D2"] {
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), d), Ok(()));
    }
    for (path, data) in files {
        assert_eq!(fat32::FAT32_FS.write_all(&key(path), data), Ok(()));
    }
    assert_eq!(fat32::fat32_sync(), Ok(()));
    disk_durable_image()
}

fn got(path: &[u8]) -> Option<Vec<u8>> {
    read_back(path)
}

#[test]
fn a_create_in_a_subdirectory_cut_anywhere_leaves_nothing_or_the_whole_file() {
    let _g = serial();
    let data = pattern(OLD, 0x31);
    let flushes = cut_everywhere(
        image_with(&[]),
        || assert_eq!(fat32::FAT32_FS.write_all(&key(b"D1/REC.DAT"), &data), Ok(())),
        |_| one_of_content(b"/D1/REC.DAT", &[None, Some(&data[..])]),
    );
    println!("create in a subdirectory: {flushes} flushes");
}

#[test]
fn an_overwrite_in_a_subdirectory_cut_anywhere_leaves_the_old_or_the_new_file() {
    let _g = serial();
    let (old, new) = (pattern(OLD, 0x11), pattern(NEW, 0x77));
    let flushes = cut_everywhere(
        image_with(&[(b"D1/REC.DAT", &old)]),
        || assert_eq!(fat32::FAT32_FS.write_all(&key(b"D1/REC.DAT"), &new), Ok(())),
        |_| one_of_content(b"/D1/REC.DAT", &[Some(&old[..]), Some(&new[..])]),
    );
    println!("overwrite in a subdirectory: {flushes} flushes");
}

#[test]
fn an_unlink_in_a_subdirectory_cut_anywhere_leaves_the_file_or_nothing() {
    let _g = serial();
    let old = pattern(OLD, 0x11);
    let flushes = cut_everywhere(
        image_with(&[(b"D1/REC.DAT", &old)]),
        || assert_eq!(fat32::FAT32_FS.unlink(&key(b"D1/REC.DAT")), Ok(())),
        |_| one_of_content(b"/D1/REC.DAT", &[Some(&old[..]), None]),
    );
    println!("unlink in a subdirectory: {flushes} flushes");
}

#[test]
fn a_rename_over_a_file_in_a_subdirectory_cut_anywhere_never_loses_the_source() {
    let _g = serial();
    let (old, new) = (pattern(OLD, 0x11), pattern(NEW, 0x77));
    let flushes = cut_everywhere(
        image_with(&[(b"D1/LIVE.BIN", &old), (b"D1/STAGE.BIN", &new)]),
        || assert_eq!(fat32::FAT32_FS.rename(b"D1/STAGE.BIN", b"D1/LIVE.BIN"), Ok(())),
        |_| {
            let (live, stage) = (got(b"/D1/LIVE.BIN"), got(b"/D1/STAGE.BIN"));
            one_of_content(b"/D1/LIVE.BIN", &[Some(&old[..]), Some(&new[..])])?;
            one_of_content(b"/D1/STAGE.BIN", &[Some(&new[..]), None])?;
            if live.as_deref() == Some(&old[..]) && stage.is_none() {
                return Err("both names lost the new image".into());
            }
            if live.as_deref() == Some(&new[..]) && stage.is_some() {
                return Err("both names on one chain".into());
            }
            Ok(())
        },
    );
    println!("rename over a file in a subdirectory: {flushes} flushes");
}

#[test]
fn a_rename_to_a_free_name_in_another_directory_cut_anywhere_has_one_name_on_the_chain() {
    let _g = serial();
    let data = pattern(OLD, 0x45);
    let flushes = cut_everywhere(
        image_with(&[(b"D1/STAGE.BIN", &data)]),
        || assert_eq!(fat32::FAT32_FS.rename(b"D1/STAGE.BIN", b"D2/LIVE.BIN"), Ok(())),
        |_| {
            let (src, dst) = (got(b"/D1/STAGE.BIN"), got(b"/D2/LIVE.BIN"));
            match (src.as_deref(), dst.as_deref()) {
                (Some(s), None) | (Some(s), Some(&[])) if s == &data[..] => Ok(()),
                (None, Some(d)) if d == &data[..] => Ok(()),
                (Some(_), Some(d)) if d == &data[..] => Err("both names on one chain".into()),
                (None, _) => Err(format!("the source is gone and the target holds {:?} bytes", dst.map(|v| v.len()))),
                _ => Err(format!("source {:?} bytes, target {:?} bytes", src.map(|v| v.len()), dst.map(|v| v.len()))),
            }
        },
    );
    println!("rename across directories to a free name: {flushes} flushes");
}

#[test]
fn a_rename_from_a_subdirectory_to_the_root_cut_anywhere_has_one_name_on_the_chain() {
    let _g = serial();
    let (old, new) = (pattern(OLD, 0x11), pattern(NEW, 0x77));
    let flushes = cut_everywhere(
        image_with(&[(b"D1/STAGE.BIN", &new), (b"LIVE.BIN", &old)]),
        || assert_eq!(fat32::FAT32_FS.rename(b"D1/STAGE.BIN", b"LIVE.BIN"), Ok(())),
        |_| {
            let (live, stage) = (got(b"/LIVE.BIN"), got(b"/D1/STAGE.BIN"));
            match (live.as_deref(), stage.as_deref()) {
                (Some(l), Some(s)) if l == &old[..] && s == &new[..] => Ok(()),
                (Some(l), None) if l == &new[..] => Ok(()),
                (Some(l), Some(_)) if l == &new[..] => Err("both names on one chain".into()),
                _ => Err(format!("live {:?} bytes, staged {:?} bytes", live.map(|v| v.len()), stage.map(|v| v.len()))),
            }
        },
    );
    println!("rename from a subdirectory to the root: {flushes} flushes");
}

const D1: [u8; 11] = *b"D1         ";
const STAGE: [u8; 11] = *b"STAGE   BIN";
const LIVE: [u8; 11] = *b"LIVE    BIN";

/// `STAGE.BIN` in `D1` renamed over the file `to`: the medium before it, and what the disk was asked since.
fn rename_log(to: &[u8]) -> (Vec<u8>, Vec<LogEntry>) {
    let (old, new) = (pattern(OLD, 0x11), pattern(NEW, 0x77));
    remount(image_with(&[(b"D1/STAGE.BIN", &new), (b"D1/LIVE.BIN", &old), (b"LIVE.BIN", &old)]));
    let start = disk_durable_image();
    let _ = disk_take_log();
    assert_eq!(fat32::FAT32_FS.rename(b"D1/STAGE.BIN", to), Ok(()));
    settle();
    (start, disk_take_log())
}

/// The first cluster in the entry of `D1/STAGE.BIN`, off the image.
fn staged(img: &[u8]) -> Option<u32> {
    let dir = cluster_sector(&Geom::default(), dirent(img, &D1)?.0) * SECTOR;
    img[dir..dir + SECTOR].chunks(32).find(|d| d[..11] == STAGE).map(|d| u32::from(u16::from_le_bytes([d[26], d[27]])))
}

/// Between two flushes the disk writes in any order. On the medium of every cut, before a mount looks at the record, the source or the target
/// names the new data. The replay of a cut rename keeps to that too, where its device still has the target's entry in its cache alone as well.
///
/// **Mutants** `fat-rename-deletes-source-unordered`, `fat-replay-trusts-the-cached-target`.
#[test]
fn rename_cut_leaves_a_name() {
    let _g = serial();
    let root = cluster_sector(&Geom::default(), 2);
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        let (start, log) = rename_log(b"LIVE.BIN");
        let new = staged(&start).expect("premise: the source is there");
        let named = |img: &[u8]| (staged(img) == Some(new), dirent(img, &LIVE).is_some_and(|d| d.0 == new));
        let judged = |from: &[u8], log: &[LogEntry]| {
            let states = crash_states(from, log);
            for (k, mask, img) in &states {
                assert_ne!(named(img), (false, false), "write-through {through}, cut in epoch {k} subset {mask:#b}: no name has the new data");
            }
            assert!(states.iter().any(|(_, _, img)| named(img) == (false, true)), "premise: the rename was finished");
            states
        };
        let states = judged(&start, &log);
        let cut_at = |names| states.iter().find(|(_, _, img)| pending(img) && named(img) == names).expect("a cut before each entry").2.clone();
        let (recorded, both) = (cut_at((true, false)), cut_at((true, true)));
        let cached = LogEntry::Write(root as u64, both[root * SECTOR..][..SECTOR].to_vec());
        for (img, mut log) in [(recorded.clone(), Vec::new()), (both, vec![cached])] {
            remount(img);
            settle();
            log.extend(disk_take_log());
            judged(&recorded, &log);
        }
    }
}

/// Two entries in one sector are in order as they are: only a rename from sector to sector pays for a flush between them, and for one.
///
/// **Mutant** `fat-rename-flushes-in-one-sector`.
#[test]
fn one_sector_rename_flushes_less() {
    let _g = serial();
    let _wt = crate::write_through();
    let flushes = |to: &[u8]| rename_log(to).1.iter().filter(|e| **e == LogEntry::Flush).count();
    assert_eq!(flushes(b"LIVE.BIN"), flushes(b"D1/LIVE.BIN") + 1);
}
