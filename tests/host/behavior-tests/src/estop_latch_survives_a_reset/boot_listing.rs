// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot finds the newest log by the directory listing: a missing file hides nothing.
use super::*;

/// Files 0 to 7, each opening with its own state, and a stop recorded in file 7.
fn run_with_stop_in_the_newest() -> Vec<Option<Vec<u8>>> {
    let stop = [estop(2)];
    (0..8u32).map(|i| Some(state_file(i, &[], if i == 7 { &stop } else { &[] }))).collect()
}

/// A file missing anywhere below the newest hides nothing: the newest is found by the listing, not by probing for names in turn.
/// **Mutant** `boot-list-lowest`: the lowest listed name taken as the newest, red.
#[test]
fn a_deleted_file_hides_nothing() {
    for hole in 0..7usize {
        let mut files = run_with_stop_in_the_newest();
        files[hole] = None;
        let r = replay_boot(&mut Disk::of(files));
        assert_eq!(r.latch, BootLatch::Armed(2), "file {hole} deleted");
        assert_eq!(r.next_serial, 8, "file {hole} deleted");
    }
}

/// Deleting only the first file used to read as a blank medium.
#[test]
fn the_first_file_is_gone() {
    let mut files = run_with_stop_in_the_newest();
    files[0] = None;
    assert_eq!(boot(files), BootLatch::Armed(2));
}

/// **Mutant** `boot-walk-no-hole`: the walk steps to the name before, which is missing and reads as unreadable, not as the file below it.
#[test]
fn the_walk_skips_a_hole() {
    let files = vec![Some(file(&[estop(2)])), Some(file(&[])), None, Some(file(&[]))];
    let mut d = Disk::of(files);
    assert_eq!(replay_boot_latch(&mut d), BootLatch::Armed(2));
    assert_eq!(d.opened, vec![0, 3, 1, 0]);
}

/// A wrapped run that lost a file cannot say which lap is the newest, so the boot starts latched.
/// **Mutant** `boot-wrap-hole-unchecked`: the highest name taken as the newest, red.
#[test]
fn a_wrapped_hole_latches() {
    let w = LOG_SERIAL_WRAP;
    let mut files: Vec<Option<Vec<u8>>> = (0..w)
        .map(|name| Some(state_file(if name < 5_000 { w + name } else { name }, &[], &[])))
        .collect();
    files[3] = None;
    let r = replay_boot(&mut Disk::of(files));
    assert_eq!(r.latch, BootLatch::Unreadable);
}
