// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Listings taken a few entries at a time while the directory changes: every entry there throughout is listed once.

#![cfg(test)]

use std::collections::BTreeSet;

use super::{serial, vfs};
use vfs::{FsErr, ScratchFds, O_CREAT, O_WRONLY};

const FILES: usize = 40;

fn make(path: &str) {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path.as_bytes(), O_WRONLY | O_CREAT);
    assert!(fd >= 0, "{path}");
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

/// Up to `take` entries of `dir` from `cookie` on, and whether they are the last. The cookie moves past them.
fn batch(dir: &str, cookie: &mut u64, take: usize) -> Result<(Vec<String>, bool), FsErr> {
    let mut names = Vec::new();
    let end = vfs::vfs_readdir_each(vfs::ROOT_DIR, dir.as_bytes(), *cookie, &mut |e, next| {
        if names.len() == take { return false; }
        names.push(String::from_utf8(e.name().to_vec()).unwrap());
        *cookie = next;
        true
    })?;
    names.retain(|n| n != "." && n != "..");
    Ok((names, end))
}

fn all(dir: &str) -> BTreeSet<String> {
    let (names, end) = batch(dir, &mut 0, usize::MAX).unwrap();
    assert!(end);
    names.into_iter().collect()
}

/// List `dir` seven at a time, removing every other file as it is listed and making one new file per batch.
pub(super) fn once_each(dir: &str) {
    assert_eq!(vfs::vfs_mkdir(dir.as_bytes()), Ok(()));
    let first: BTreeSet<String> = (0..FILES).map(|i| format!("F{i:02}.TXT")).collect();
    for n in &first {
        make(&format!("{dir}/{n}"));
    }
    let (mut cookie, mut seen, mut end, mut made) = (0, BTreeSet::new(), false, 0);
    while !end {
        let (names, last) = batch(dir, &mut cookie, 7).unwrap();
        end = last;
        for n in names.into_iter().filter(|n| first.contains(n)) {
            if seen.len() % 2 == 0 {
                assert_eq!(vfs::vfs_unlink(format!("{dir}/{n}").as_bytes()), Ok(()));
            }
            assert!(seen.insert(n.clone()), "{dir}: {n} listed twice");
        }
        assert!(made < FILES, "{dir}: the listing does not end");
        make(&format!("{dir}/N{made:02}.TXT"));
        made += 1;
    }
    assert_eq!(seen, first, "{dir}: an entry was passed over");

    // A cookie from ring 3 is any word: the listing goes on from a real entry, ends or is refused.
    let there = all(dir);
    for c in (0..200).chain([4095, 4097, 1 << 40, u64::MAX - 1, u64::MAX]) {
        if let Ok((names, _)) = batch(dir, &mut { c }, usize::MAX) {
            assert!(names.iter().all(|n| there.contains(n)), "{dir}: cookie {c} lists {names:?}");
        }
    }
    for n in there {
        assert_eq!(vfs::vfs_unlink(format!("{dir}/{n}").as_bytes()), Ok(()));
    }
    assert_eq!(vfs::vfs_rmdir(dir.as_bytes()), Ok(()));
}

/// Canary `dir-cursor-canary`: the second batch of the FAT32 listing starts over.
/// **Canary.** Count live entries instead of slots in `Fat32DirIter::next`: each removal passes one over.
#[test]
fn listing_survives_deletions() {
    let _g = serial();
    super::vfs_open_close::fresh_volume();
    super::vfs_open_close::vfs_once();
    for dir in ["/fat/LST", "/tmp/lst"] {
        once_each(dir);
    }
}
