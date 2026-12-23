// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file that grows by a run of clusters. A cut anywhere, inside the run too, leaves the file as it was or as it is now, over
//! a chain that ends and covers it: what the mount's check and `fat32_check_root_chain` accept. At most a sound tail is left
//! past the old size.

use super::*;
use super::super::vfs::FileSystem as _;
use core::cell::Cell;

const N83: [u8; 11] = *b"REC     DAT";
const PATH: &[u8] = b"/REC.DAT";
/// Ends inside a sector.
const BEFORE: usize = 300;
/// Six clusters more, the last one partly.
const MORE: usize = 5 * SECTOR + 400;

fn grow(at: usize, data: &[u8]) {
    let key = fat32::FAT32_FS.key_for(b"REC.DAT").expect("a legal name");
    assert_eq!(fat32::FAT32_FS.write_at(&key, at as u64, data), Ok(data.len()));
}

/// [`BEFORE`] bytes grown to all of [`whole`], in one write, with every cut judged. The clusters `taken` hold another file.
fn cut_a_growth(taken: core::ops::Range<u32>) -> Vec<u32> {
    let whole = pattern(BEFORE + MORE, 0x35);
    let mut img = fresh_image();
    if !taken.is_empty() { add_filler(&mut img, &taken.collect::<Vec<_>>()); }
    remount(img);
    assert_eq!(crate::root_io::write_file(&N83, &whole[..BEFORE]), Ok(()));
    assert_eq!(fat32::fat32_sync(), Ok(()));
    let tails = Cell::new(0);
    cut_everywhere(
        disk_durable_image(),
        || grow(BEFORE, &whole[BEFORE..]),
        |img| {
            let (_, tail) = chain_and_tail(img, &N83)?;
            if tail > 0 { tails.set(tails.get() + 1); }
            fat32::fat32_check_root_chain(&N83).map_err(|why| format!("fat32_check_root_chain: {why}"))?;
            one_of_content(PATH, &[Some(&whole[..BEFORE]), Some(&whole[..])])
        },
    );
    assert!(tails.get() > 0, "no cut fell between the run and the entry that names it");
    chain(&disk_durable_image(), &N83).expect("the last state is the whole file")
}

/// Mutant: `fat-run-without-an-end`.
#[test]
fn growth_cut_within_run_safe() {
    let _g = serial();
    let c = cut_a_growth(0..0);
    assert_eq!(c.len(), (BEFORE + MORE).div_ceil(SECTOR));
    assert!(c.windows(2).all(|w| w[1] == w[0] + 1), "premise: one run: {c:?}");
}

/// The same with every device write in order and its own cut, the sectors of one command included.
#[test]
fn write_through_growth_cut_safe() {
    let _g = serial();
    let _wt = crate::write_through();
    cut_a_growth(0..0);
}

/// The run that starts the next FAT sector is a second one, linked after its own entries are on the medium.
#[test]
fn growth_cut_across_fat_sectors() {
    let _g = serial();
    let c = cut_a_growth(3..124);
    assert!(c.contains(&127) && c.contains(&128), "premise: two FAT sectors: {c:?}");
}

/// Eight clusters: one write of each FAT copy for the run, one for its link, one command for the data.
///
/// Mutants: `fat-hangs-one-by-one`, `fat-writes-one-by-one`.
#[test]
fn growth_one_fat_write_command() {
    let _g = serial();
    let _wt = crate::write_through();
    let g = Geom::default();
    let whole = pattern(9 * SECTOR, 0x21);
    remount(with_file(&N83, &whole[..SECTOR]));
    let _ = disk_events();
    grow(SECTOR, &whole[SECTOR..]);
    let fats = g.rsvd as u64..g.rsvd as u64 + (g.num_fats as u32 * g.fat_sz32) as u64;
    let data = cluster_sector(&g, 3) as u64;
    let wrote: Vec<u64> = disk_events().into_iter().filter_map(|e| if let DiskEvent::Write(s) = e { Some(s) } else { None }).collect();
    assert_eq!(wrote.iter().filter(|s| fats.contains(s)).count(), 2 * g.num_fats as usize, "{wrote:?}");
    assert_eq!(wrote.iter().filter(|&&s| s >= data).count(), 1, "{wrote:?}");
    assert_eq!(read_back(PATH).as_deref(), Some(&whole[..]));
}

/// Free clusters that are no neighbours: each run lands in its own, and the file between them keeps its bytes.
///
/// Mutant: `fat-run-over-a-gap`.
#[test]
fn growth_over_scattered_clusters() {
    let _g = serial();
    for through in [false, true] {
        let _wt = through.then(crate::write_through);
        let whole = pattern(8 * SECTOR + 9, 0x4C);
        remount(fresh_image());
        let taken: Vec<u32> = (0..24).map(|_| fat32::fat32_alloc_cluster().expect("room")).collect();
        let other = pattern(SECTOR, 0x99);
        for c in taken.iter().skip(1).step_by(3) {
            fs_test_drivers::disk_poke(cluster_sector(&Geom::default(), *c) as u64, &other);
        }
        // Two free, one taken, and so on.
        for (i, &c) in taken.iter().enumerate() {
            if i % 3 != 1 { fat32::fat32_free_chain(c).expect("the free lands"); }
        }
        assert_eq!(crate::root_io::write_file(&N83, &whole[..7]), Ok(()));
        grow(7, &whole[7..]);
        assert_eq!(fat32::fat32_sync(), Ok(()));
        assert_eq!(read_back(PATH).as_deref(), Some(&whole[..]), "{through}");
        let img = fs_test_drivers::disk_image();
        let c = chain(&img, &N83).expect("sound");
        assert!(c.windows(2).any(|w| w[1] != w[0] + 1), "premise: more than one run: {c:?}");
        for c in taken.iter().skip(1).step_by(3) {
            let at = cluster_sector(&Geom::default(), *c) * SECTOR;
            assert_eq!(img[at..at + SECTOR], other[..], "cluster {c} is another file's");
        }
    }
}
