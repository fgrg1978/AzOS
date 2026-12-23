// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `fat-pi-io-probe` count (`[LAT] fat pi_io_all`) sees every device read of the volume, file data included.
//! Run with `--features fat-pi-io-probe`. Canary: `--features fat-pi-io-probe,fat-pi-run-unprobed-canary`
//! (multi-sector reads skip the count): `every_device_read_is_counted` fails alone.

#![cfg(feature = "fat-pi-io-probe")]

use super::vfs_open_close::fresh_volume;
use super::{fat32, serial, vfs};
use fs_test_drivers::disk_stats;

const NAME: [u8; 11] = *b"PIP     ELF";
const PATH: &[u8] = b"/fat/PIP.ELF";
/// Several clusters on the fixture volume: the read is a run, not a sector.
const LEN: usize = 24 * 1024;

/// A `Mutex` held by this thread for the guard's life.
struct Holding;

impl Holding {
    fn one() -> Self {
        azos_sync::held::set_held(1);
        Holding
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        azos_sync::held::set_held(0);
    }
}

/// Image written and flushed, every cached line dropped, then read whole as `read_whole` reads it.
/// Returns the device reads it took and the counts the probe gained.
fn cold_read() -> (u32, u32) {
    fresh_volume();
    let body: Vec<u8> = (0..LEN).map(|i| (i as u32).wrapping_mul(13) as u8).collect();
    assert_eq!(crate::root_io::write_file(&NAME, &body), Ok(()));
    fat32::fat32_cache_invalidate_all();
    let reads0 = disk_stats().0;
    let probed0 = fat32::fat32_pi_io_counts().1;
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDONLY);
    assert!(fd >= 0, "the open must succeed");
    let mut got = vec![0u8; LEN];
    assert_eq!(vfs::vfs_read(&mut t, fd, got.as_mut_ptr(), LEN), LEN as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    assert_eq!(got, body, "the image reads back");
    (disk_stats().0 - reads0, fat32::fat32_pi_io_counts().1 - probed0)
}

/// **A device read under a held `Mutex` is counted, whatever its size.** The cold read of a multi-cluster
/// image issues the directory, FAT and data reads; each one the probe sees, the data run included.
///
/// **Canary.** `fat-pi-run-unprobed-canary`: the data run goes uncounted and the two numbers differ.
#[test]
fn every_device_read_is_counted() {
    let _g = serial();
    let _held = Holding::one();
    let (reads, counted) = cold_read();
    assert!(reads > 1, "the cold read must reach the device, {reads} reads");
    assert_eq!(counted, reads, "{reads} device reads, {counted} counted");
}

/// With no `Mutex` held the same read counts nothing: the count is the held one, not every read.
#[test]
fn no_mutex_means_no_count() {
    let _g = serial();
    let (reads, counted) = cold_read();
    assert!(reads > 1, "the cold read must reach the device, {reads} reads");
    assert_eq!(counted, 0);
}
