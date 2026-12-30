// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file read in small pieces goes on from where the last piece stopped, and a FAT write makes the next piece look again from the start.

#![cfg(test)]

use super::image::*;
use super::{fat32, serial};
use core::sync::atomic::Ordering::Relaxed;
use fat32::open_flags::{CREATE, READ, WRITE};

const CLUSTERS: usize = 40;
const BYTES: usize = CLUSTERS * 512;

fn open(path: &[u8], flags: u32) -> fat32::Fat32File {
    fat32::fat32_open(fat32::Volume::assume_mounted(), path, flags).expect("open")
}

fn byte_at(i: usize) -> u8 { (i / 512) as u8 ^ i as u8 }

/// `/B.BIN`, forty clusters of its own bytes, open for reading.
fn long_file() -> fat32::Fat32File {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    let f = open(b"/B.BIN", WRITE | CREATE);
    let data: Vec<u8> = (0..BYTES).map(byte_at).collect();
    assert_eq!(fat32::fat32_write(f, &data), Ok(BYTES));
    fat32::fat32_close(f).expect("close");
    open(b"/B.BIN", READ)
}

fn read_piece(f: fat32::Fat32File, from: usize, len: usize) {
    let mut buf = vec![0u8; len];
    assert_eq!(fat32::fat32_read(f, &mut buf), Ok(len));
    assert!(buf.iter().enumerate().all(|(i, b)| *b == byte_at(from + i)), "wrong bytes at {from}");
}

#[test]
fn small_reads_keep_their_place() {
    let _g = serial();
    let _wt = crate::write_through();
    let f = long_file();
    let walks = fat32::CHAIN_WALKS.load(Relaxed);
    // 256 bytes: a piece starts now inside a cluster, now on the next one.
    for at in (0..BYTES).step_by(256) { read_piece(f, at, 256); }
    assert_eq!(fat32::CHAIN_WALKS.load(Relaxed), walks, "a piece was looked for from the start of the file");
}

#[test]
fn fat_write_forgets_the_place() {
    let _g = serial();
    let _wt = crate::write_through();
    let f = long_file();
    read_piece(f, 0, 10 * 512);
    let other = open(b"/O.BIN", WRITE | CREATE);
    assert_eq!(fat32::fat32_write(other, b"x"), Ok(1));
    let walks = fat32::CHAIN_WALKS.load(Relaxed);
    read_piece(f, 10 * 512, 512);
    assert_eq!(fat32::CHAIN_WALKS.load(Relaxed), walks + 1, "the place outlived a change of the FAT");
}

#[test]
fn seek_reads_the_right_cluster() {
    let _g = serial();
    let _wt = crate::write_through();
    let f = long_file();
    read_piece(f, 0, 30 * 512);
    for at in [3 * 512, 29 * 512, 512, 0] {
        assert_eq!(fat32::fat32_seek(f, fat32::SeekFrom::Start(at as u32)), Ok(at as u32));
        read_piece(f, at, 512);
    }
}
