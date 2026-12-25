// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::list_read::{judge, Bad};

const N: usize = 64;

fn disk() -> Vec<u8> {
    (0..N * 512).map(|i| (i / 512 * 7 + i % 251) as u8).collect()
}

#[test]
fn a_quiet_disk_matches_and_nothing_moved() {
    let d = disk();
    assert_eq!(judge(&d, &d, &d), Ok(0));
}

/// The boot of 24-12: the FAT32 volume took its first free cluster, in sector 69, between two reads.
#[test]
fn a_sector_written_meanwhile_is_counted_whichever_side_the_list_read_saw() {
    let (old, mut new) = (disk(), disk());
    new[37 * 512 + 3] ^= 0xff;
    assert_eq!(judge(&old, &old, &new), Ok(1));
    assert_eq!(judge(&old, &new, &new), Ok(1));
}

#[test]
fn a_steady_sector_the_list_read_got_wrong_is_named() {
    let d = disk();
    let mut bad = disk();
    bad[34 * 512 + 511] ^= 1;
    assert_eq!(judge(&d, &bad, &d), Err(Bad::Differs(34)));
}

#[test]
fn a_writer_elsewhere_does_not_hide_a_wrong_page() {
    let (old, mut new, mut long) = (disk(), disk(), disk());
    new[37 * 512] ^= 0xff;
    long.copy_within(8 * 512..16 * 512, 16 * 512);
    assert_eq!(judge(&old, &long, &new), Err(Bad::Differs(16)));
}

#[test]
fn a_page_with_no_steady_sector_does_not_pass() {
    let (old, mut new) = (disk(), disk());
    for s in 40..48 {
        new[s * 512] ^= 0xff;
    }
    assert_eq!(judge(&old, &old, &new), Err(Bad::PageUnjudged(5)));
}
