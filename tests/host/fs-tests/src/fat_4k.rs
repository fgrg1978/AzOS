// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Volumes whose own sectors are 1, 2 or 4 KiB. The images are built and read back here in the volume's sectors, so the driver's
//! arithmetic is not checked with itself.

#![cfg(test)]

use super::image::*;
use super::{fat32, serial};

const EOC: u32 = 0x0FFF_FFFF;
const RSVD: usize = 32;
const FATS: usize = 2;
pub(super) const TOTAL: usize = 200;
const FS_INFO: usize = 1;
const BACKUP: usize = 6;

/// A volume of [`TOTAL`] sectors of `own` bytes with one of them for each table, as mkfs.fat lays it out.
pub(super) fn volume(own: usize, spc: u8) -> Vec<u8> {
    let mut img = vec![0u8; TOTAL * own];
    let boot = build(&Geom { spc, rsvd: RSVD as u16, num_fats: FATS as u8, fat_sz32: 1, root_clus: 2, total_sectors: TOTAL });
    img[..SECTOR].copy_from_slice(&boot[..SECTOR]);
    let put = |img: &mut [u8], at: usize, v: u16| img[at..at + 2].copy_from_slice(&v.to_le_bytes());
    put(&mut img, OFF_BYTES_PER_SEC, own as u16);
    put(&mut img, OFF_FS_INFO, FS_INFO as u16);
    put(&mut img, OFF_BK_BOOT_SEC, BACKUP as u16);
    img[FS_INFO * own..][..4].copy_from_slice(b"RRaA");
    img[FS_INFO * own + 484..][..4].copy_from_slice(b"rrAa");
    img.copy_within(..SECTOR, BACKUP * own);
    for t in 0..FATS {
        for (c, v) in [(0, 0x0FFF_FFF8), (1, EOC), (2, EOC)] {
            img[(RSVD + t) * own + c * 4..][..4].copy_from_slice(&u32::to_le_bytes(v));
        }
    }
    img
}

/// The clusters and the bytes of root file `name`, from the image alone.
fn read(img: &[u8], own: usize, spc: usize, name: &[u8; 11]) -> (Vec<u32>, Vec<u8>) {
    let cluster = |c: u32| &img[(RSVD + FATS + (c as usize - 2) * spc) * own..][..spc * own];
    let e = cluster(2).chunks(32).find(|e| &e[..11] == name).expect("the root lists it");
    let u16_at = |o: usize| u32::from(u16::from_le_bytes([e[o], e[o + 1]]));
    let size = u32::from_le_bytes(e[28..32].try_into().unwrap()) as usize;
    let mut c = u16_at(20) << 16 | u16_at(26);
    let (mut chain, mut bytes) = (Vec::new(), Vec::new());
    while c < 0x0FFF_FFF8 {
        chain.push(c);
        bytes.extend_from_slice(cluster(c));
        c = u32::from_le_bytes(img[RSVD * own + c as usize * 4..][..4].try_into().unwrap()) & EOC;
    }
    assert_eq!(chain.len(), size.div_ceil(spc * own), "as many clusters as the size needs");
    bytes.truncate(size);
    (chain, bytes)
}

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251 + 1) as u8).collect()
}

/// **Canary** `fat-4k-journal-canary`: the FSInfo is gone after the first file.
#[test]
fn large_sectors_read_and_write() {
    let _g = serial();
    for (own, spc) in [(1024, 1), (2048, 4), (4096, 1), (4096, 2)] {
        let before = volume(own, spc);
        super::swap_medium(before.clone());
        assert_eq!(fat32::fat32_mount(), Ok(()), "{own}");
        let want = bytes(3 * own * spc as usize + 700);
        assert_eq!(crate::root_io::write_file(b"BIG     BIN", &want), Ok(()));
        assert_eq!(crate::root_io::write_file(b"GONE    BIN", &want), Ok(()));
        assert_eq!(crate::root_io::write_file(b"GONE    BIN", b"short"), Ok(()), "over the first one");
        assert_eq!(super::vfs_open_close::on_disk(b"big.bin"), want, "{own}: read by the driver");
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));

        let img = fs_test_drivers::disk_image();
        let spc = spc as usize;
        let (big, got) = read(&img, own, spc, b"BIG     BIN");
        assert_eq!(got, want, "{own}: read from the image");
        let (small, got) = read(&img, own, spc, b"GONE    BIN");
        assert_eq!(got, b"short");
        let table = &img[RSVD * own..][..own];
        assert_eq!(table, &img[(RSVD + 1) * own..][..own], "{own}: both tables are the same");
        let used = table.chunks(4).filter(|e| e != &[0; 4]).count();
        assert_eq!(used, 3 + big.len() + small.len(), "{own}: the first chain of the short file was freed");
        for keep in [FS_INFO, BACKUP] {
            assert_eq!(img[keep * own..][..own], before[keep * own..][..own], "{own}: sector {keep} is not ours to write");
        }
        assert_eq!(&img[fat32::JOURNAL_SECTOR as usize * own..][..4], b"JRNL", "{own}: the journal is in the volume's sector 8");
    }
}

/// A record left by a cut is found where it was written.
/// Canary (by hand): `fat32_journal_read` at `JOURNAL_SECTOR`.
#[test]
fn journal_is_replayed_at_4k() {
    let _g = serial();
    let own = 4096;
    let mut img = volume(own, 1);
    // An overwrite whose old chain (3) was not freed yet: the entry names the new one (4).
    for t in 0..FATS {
        for c in [3, 4] {
            img[(RSVD + t) * own + c * 4..][..4].copy_from_slice(&EOC.to_le_bytes());
        }
    }
    let root = (RSVD + FATS) * own;
    img[root..root + 11].copy_from_slice(b"A       DAT");
    img[root + 11] = 0x20;
    img[root + 26..root + 28].copy_from_slice(&4u16.to_le_bytes());
    img[root + 28..root + 32].copy_from_slice(&5u32.to_le_bytes());
    let j = fat32::JOURNAL_SECTOR as usize * own;
    img[j..j + 6].copy_from_slice(b"JRNL\x01\x05");
    img[j + 8..j + 12].copy_from_slice(&4u32.to_le_bytes());
    img[j + 12..j + 16].copy_from_slice(&3u32.to_le_bytes());
    img[j + 16..j + 20].copy_from_slice(&((root / SECTOR) as u32).to_le_bytes());
    img[j + 22..j + 26].copy_from_slice(&5u32.to_le_bytes());
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
    let img = fs_test_drivers::disk_image();
    let entry = |c: usize| u32::from_le_bytes(img[RSVD * own + c * 4..][..4].try_into().unwrap());
    assert_eq!((entry(3), entry(4)), (0, EOC), "the old chain was freed, the new one kept");
    assert_eq!(img[j + 4], 0, "the record is done");
}

/// Canary (by hand): each check of `validate_bpb` on its own.
#[test]
fn impossible_sectors_are_refused() {
    let _g = serial();
    let refused = |img: Vec<u8>, what: &str| {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Err(()), "{what}");
    };
    for own in [0u16, 256, 513, 1536, 8192] {
        let mut img = volume(4096, 1);
        img[OFF_BYTES_PER_SEC..OFF_BYTES_PER_SEC + 2].copy_from_slice(&own.to_le_bytes());
        refused(img, &format!("sectors of {own}"));
    }
    refused(volume(4096, 32), "clusters of 128 KiB");
    let mut img = volume(4096, 1);
    img[OFF_TOT_SEC32..OFF_TOT_SEC32 + 4].copy_from_slice(&(0x2000_0000u32 + TOTAL as u32).to_le_bytes());
    refused(img, "a size that wraps to the right one");
    let mut img = volume(4096, 1);
    img.truncate((TOTAL - 1) * 4096);
    refused(img, "more than the disk has");
}
