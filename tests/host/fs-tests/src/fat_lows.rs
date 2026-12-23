// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary: `--features fat-low-hardening-canary` turns all of it off; each
//! test here fails alone (the limit verdict is
//! `the_check_verdict_follows_the_policy`).

#![cfg(test)]

use super::image::*;
use super::{fat32, serial};

const EOC: u32 = 0x0FFF_FFFF;
const ATTR_DIR: u8 = 0x10;

fn raw_dirent(img: &mut [u8], sector: usize, slot: usize, name83: &[u8; 11], attr: u8, cluster: u32, size: u32) {
    let off = sector * SECTOR + slot * 32;
    img[off..off + 32].fill(0);
    img[off..off + 11].copy_from_slice(name83);
    img[off + 11] = attr;
    img[off + 20..off + 22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    img[off + 26..off + 28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
    img[off + 28..off + 32].copy_from_slice(&size.to_le_bytes());
}

/// Entry `c` of the first FAT sector (`fat` is that sector).
fn fat_of(fat: &[u8], c: u32) -> u32 {
    let o = c as usize * 4;
    u32::from_le_bytes(fat[o..o + 4].try_into().unwrap()) & 0x0FFF_FFFF
}

fn mount(img: Vec<u8>) {
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
}

#[test]
fn the_mount_check_walks_a_directory_whose_name_starts_with_a_dot() {
    let _g = serial();
    let g = Geom::default();
    let mut img = build(&g);
    for c in [2, 3, 4] { set_fat(&mut img, &g, c, EOC); }
    // FAT[1] bit 27 clear: not shut down cleanly.
    let fat1 = g.rsvd as usize * SECTOR + 4;
    img[fat1..fat1 + 4].copy_from_slice(&0x07FF_FFFFu32.to_le_bytes());
    raw_dirent(&mut img, cluster_sector(&g, 2), 0, b".X         ", ATTR_DIR, 3, 0);
    raw_dirent(&mut img, cluster_sector(&g, 3), 0, b".          ", ATTR_DIR, 3, 0);
    raw_dirent(&mut img, cluster_sector(&g, 3), 1, b"..         ", ATTR_DIR, 0, 0);
    raw_dirent(&mut img, cluster_sector(&g, 3), 2, b"F       DAT", 0x20, 4, 5);
    mount(img);
    let r = fat32::fat32_mount_report();
    assert!(r.unclean && r.checked && r.complete, "{r:?}");
    assert_eq!((r.lost_clusters, r.reclaimed), (0, 0), "the subtree was walked, nothing is lost: {r:?}");
    let fat = fs_test_drivers::disk_peek(g.rsvd as u64).unwrap();
    assert_eq!((fat_of(&fat, 3), fat_of(&fat, 4)), (EOC, EOC), "the subtree's clusters stay allocated");
}

#[test]
fn an_overwrite_record_with_a_misaligned_offset_is_discarded() {
    let _g = serial();
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    set_fat(&mut img, &g, 3, EOC);
    let root = cluster_sector(&g, 2);
    raw_dirent(&mut img, root, 0, b"A       DAT", 0x20, 3, 1);
    // Offset 16 reads its start cluster from B's name[4..6], the last extension byte and the attribute, all zero.
    raw_dirent(&mut img, root, 1, b"BBBB\0\0  DA\0", 0, 0, 0);
    // And its name from A's stamps on: no end marker, or the slot would be refused as a free one.
    img[root * SECTOR + 16] = b'A';
    set_fat(&mut img, &g, 4, EOC);
    let before = img[root * SECTOR..(root + 1) * SECTOR].to_vec();
    let j = fat32::JOURNAL_SECTOR as usize * SECTOR;
    img[j..j + 4].copy_from_slice(b"JRNL");
    img[j + 4] = 0x01; // PENDING
    img[j + 5] = 5; // OVERWRITE
    img[j + 8..j + 12].copy_from_slice(&4u32.to_le_bytes()); // the new chain
    img[j + 12..j + 16].copy_from_slice(&0u32.to_le_bytes()); // the old chain: none, as offset 16 reads
    img[j + 16..j + 20].copy_from_slice(&(root as u32).to_le_bytes());
    img[j + 20..j + 22].copy_from_slice(&16u16.to_le_bytes());
    img[j + 22..j + 26].copy_from_slice(&0x0101u32.to_le_bytes());
    img.copy_within(root * SECTOR + 16..root * SECTOR + 27, j + 26 + 17); // the slot's name
    mount(img);
    let after = fs_test_drivers::disk_peek(root as u64).unwrap();
    assert_eq!(after, before, "the record was replayed across two entries");
    let fat = fs_test_drivers::disk_peek(g.rsvd as u64).unwrap();
    assert_eq!(fat_of(&fat, 3), EOC, "A's chain is whole");
}

#[test]
fn a_name_with_a_slash_or_a_nul_is_not_listed() {
    let _g = serial();
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    let root = cluster_sector(&g, 2);
    raw_dirent(&mut img, root, 0, b"A/B     TXT", 0x20, 0, 0);
    raw_dirent(&mut img, root, 1, b"OK      TXT", 0x20, 0, 0);
    raw_dirent(&mut img, root, 2, b"C\0D     TXT", 0x20, 0, 0);
    mount(img);
    let mut it = fat32::fat32_opendir(fat32::Volume::assume_mounted(), b"/").expect("opendir");
    let mut listed = Vec::new();
    while let Some(e) = it.next().expect("the directory reads") {
        listed.push(e.name[..e.name_len as usize].to_vec());
    }
    assert_eq!(listed, vec![b"OK.TXT".to_vec()]);
    let mut root_ls = Vec::new();
    fat32::fat32_ls_root(|n, _, _| root_ls.push(n.to_vec()));
    assert_eq!(root_ls, vec![b"OK.TXT".to_vec()]);
}

#[test]
fn unread_journal_mounts_read_only() {
    let _g = serial();
    let first = Geom { spc: 2, rsvd: 40, total_sectors: 512, ..Geom::default() };
    let mut a = build(&first);
    for c in [2, 3] { set_fat(&mut a, &first, c, EOC); }
    raw_dirent(&mut a, cluster_sector(&first, 2), 0, b"A       TXT", 0x20, 3, 5);
    super::swap_medium(a);
    fs_test_drivers::disk_bad_sector(fat32::JOURNAL_SECTOR as u64);
    assert_eq!(fat32::fat32_mount(), Ok(()), "what can be read is served");
    assert!(fat32::fat32_read_only() && fat32::fat32_mount_report().read_only, "a record nobody read may be there");
    assert_eq!(fat32::fat32_lookup_root(b"A       TXT"), Ok((3, 5)));
    assert_eq!(crate::root_io::unlink_root(b"A       TXT"), Err(()));
    assert!(fat32::fat32_unmount(fat32::Volume::assume_mounted()).is_err());

    let g = Geom::default();
    let mut b = build(&g);
    set_fat(&mut b, &g, 2, EOC);
    set_fat(&mut b, &g, 3, EOC);
    raw_dirent(&mut b, cluster_sector(&g, 2), 0, b"C       TXT", 0x20, 3, 5);
    fs_test_drivers::disk_load(b);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert!(!fat32::fat32_read_only());
    assert_eq!(fat32::fat32_lookup_root(b"C       TXT"), Ok((3, 5)), "the second medium was read with the first one's geometry");
}

#[test]
fn a_failed_write_does_not_free_the_clusters_another_handle_added() {
    let _g = serial();
    let _wt = crate::write_through();
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    mount(img);
    let vol = fat32::Volume::assume_mounted();
    let rw = fat32::open_flags::WRITE | fat32::open_flags::CREATE;
    let a = fat32::fat32_open(vol, b"/F.DAT", rw).expect("A");
    assert_eq!(fat32::fat32_write(a, b"x"), Ok(1));
    assert_eq!(fat32::fat32_fsync(a), Ok(()));
    let b = fat32::fat32_open(vol, b"/F.DAT", fat32::open_flags::WRITE).expect("B");
    assert_eq!(fat32::fat32_seek(b, fat32::SeekFrom::Start(1)), Ok(1));
    assert_eq!(fat32::fat32_write(b, &[7u8; 600]), Ok(600));
    // Every other cluster goes to a third file.
    let x = fat32::fat32_open(vol, b"/X.DAT", rw).expect("X");
    let _ = fat32::fat32_write(x, &vec![1u8; 300 * 512]);
    let before = fs_test_drivers::disk_peek(g.rsvd as u64).unwrap();
    let (c0, c1) = (3u32, fat_of(&before, 3));
    assert!((2..210).contains(&c1) && fat_of(&before, c1) == EOC, "premise: F is two clusters ({c1})");
    assert_eq!(fat32::fat32_seek(a, fat32::SeekFrom::Start(1024)), Ok(1024));
    assert!(fat32::fat32_write(a, b"y").is_err(), "the volume is full");
    let after = fs_test_drivers::disk_peek(g.rsvd as u64).unwrap();
    assert_eq!(fat_of(&after, c0), c1, "A's failure cut B's cluster out of the chain");
    assert_eq!(fat_of(&after, c1), EOC, "B's cluster was freed");
}

#[test]
fn a_handle_of_a_removed_entry_is_closed_even_when_the_name_comes_back() {
    let _g = serial();
    let _wt = crate::write_through();
    mount(build_empty());
    let vol = fat32::Volume::assume_mounted();
    let rw = fat32::open_flags::WRITE | fat32::open_flags::CREATE;
    let old = fat32::fat32_open(vol, b"/F.TXT", rw).expect("create F");
    assert_eq!(fat32::fat32_write(old, b"old data"), Ok(8));
    assert_eq!(crate::root_io::unlink_root(b"F       TXT"), Ok(()));
    let new = fat32::fat32_open(vol, b"/F.TXT", rw).expect("create F again, in the same slot");
    assert_eq!(fat32::fat32_close(new), Ok(()));
    assert!(fat32::fat32_close(old).is_err(), "the removed entry's handle is closed");
    assert_eq!(fat32::fat32_lookup_root(b"F       TXT"), Ok((0, 0)), "the new F keeps its own cluster and size");
}

fn build_empty() -> Vec<u8> {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    img
}
