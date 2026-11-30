// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary: `page_cache_installed` answering `true` always (or the install
//! not storing the table) -> red.
//! Canary: `fat32_read` passing `retain: true` -> the installed half red.

#![cfg(test)]

use super::{fat32, image::Geom, serial, vfs, vfs_open_close};
use fs_test_drivers::disk_stats;
use vfs::{FsErr, InodeKey, PageCacheHooks};

/// A table whose cache serves nothing: the install is what is under test.
static NONE: PageCacheHooks = PageCacheHooks {
    read: |_, _, _, _, _| None,
    write: |_, _, _, _, _| None,
    writeback: |_, _| -> Result<(), FsErr> { Ok(()) },
    flush_fs: |_| Ok(()),
    drop: |_, _: Option<&InodeKey>, _| {},
    capacity_pages: || 1,
    domain: || 0,
    domain_budget: |_| usize::MAX,
    now_ms: || 1,
    wake: || {},
};

#[test]
fn installing_and_removing_the_hooks_is_what_page_cache_installed_says() {
    let _g = serial();
    vfs::vfs_page_cache_hooks(None);
    assert!(!vfs::page_cache_installed(), "no kernel, no cache");
    vfs::vfs_page_cache_hooks(Some(&NONE));
    assert!(vfs::page_cache_installed());
    vfs::vfs_page_cache_hooks(None);
    assert!(!vfs::page_cache_installed(), "removed again");
}

fn handle_read(name: &[u8], len: usize) -> Vec<u8> {
    let h = fat32::fat32_open(fat32::Volume::assume_mounted(), name, fat32::open_flags::READ).expect("open");
    let mut buf = vec![0u8; len];
    assert_eq!(fat32::fat32_read(h, &mut buf), Ok(len));
    assert_eq!(fat32::fat32_close(h), Ok(()));
    buf
}

#[test]
fn the_handle_api_retains_nothing_when_a_page_cache_is_installed() {
    let _g = serial();
    let data: Vec<u8> = (0..4096usize).map(|p| (p % 251 + 1) as u8).collect();
    vfs_open_close::fresh_volume();
    assert_eq!(crate::root_io::write_file(b"HND     BIN", &data), Ok(()));
    assert_eq!(fat32::fat32_sync(), Ok(()));
    let total = Geom::default().total_sectors as u32;

    for installed in [true, false] {
        for s in 0..total { fat32::fat32_cache_invalidate(s); }
        vfs::vfs_page_cache_hooks(installed.then_some(&NONE));
        assert_eq!(handle_read(b"/HND.BIN", data.len()), data);
        let (r1, _) = disk_stats();
        assert_eq!(handle_read(b"/HND.BIN", data.len()), data);
        let again = disk_stats().0 - r1;
        vfs::vfs_page_cache_hooks(None);
        if installed {
            assert!(again > 0, "with a page cache the block cache retains no file data read through the handle API");
        } else {
            assert_eq!(again, 0, "without one it keeps the data, as before");
        }
    }
}
