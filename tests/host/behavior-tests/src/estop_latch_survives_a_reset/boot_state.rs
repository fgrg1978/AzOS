// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot decides from the stop state, not from the log: no listing, no walk, and no name a program could make changes the answer.
use super::*;

/// The sequence uses all of its 24 bits.
fn pin(b: u8) -> OperatorPin {
    OperatorPin { fp: [b; OPERATOR_KEY_FP_BYTES], sequence: u32::from(b) << 16 | 0x0102 }
}

fn copy(seq: u32, latch: Option<u8>, next_serial: u32) -> Option<Vec<u8>> {
    let mut raw = [0u8; STOP_STATE_BYTES];
    StopState { latch, nonce: 40, pin: Some(pin(7)), next_serial, no_key_change: true }.encode(seq, &[0; 32], &mut raw);
    Some(raw.to_vec())
}

fn disk(a: Option<Vec<u8>>, b: Option<Vec<u8>>, files: Vec<Option<Vec<u8>>>) -> Disk {
    Disk { files, with_state: true, copies: [a, b], ..Default::default() }
}

/// The newest valid copy answers alone: the latch, the floor, the pin, the serial. The log is not listed and no file is opened.
/// **Mutant** `boot-state-oldest`: the older copy taken, red.
#[test]
fn the_state_decides_boot() {
    let mut d = disk(copy(5, Some(7), 9), copy(4, None, 8), vec![]);
    let r = replay_boot(&mut d);
    assert_eq!(r.latch, BootLatch::Armed(7));
    assert_eq!((r.next_serial, r.release_nonce_floor, r.operator_key_pin, r.state_seq), (9, 40, Some(pin(7)), 5));
    assert_eq!((d.lists, d.opened.len()), (0, 0), "no listing and no file");
}

/// A log file named high and written by a program says nothing the boot reads.
/// **Mutant** `boot-state-ignored`: the log walked while a state is valid, red.
#[test]
fn a_forged_name_is_ignored() {
    let mut files: Vec<Option<Vec<u8>>> = (0..5).map(|_| None).collect();
    files[4] = Some(state_file(4, &[], &[]));
    let mut d = disk(copy(2, Some(7), 3), copy(1, Some(7), 3), files);
    let r = replay_boot(&mut d);
    assert_eq!(r.latch, BootLatch::Armed(7), "a newest file that says nothing does not release");
    assert_eq!(r.next_serial, 3);
}

/// A copy that does not check out sits next to a good one: the latch stands and the serial moves one on, since the good copy may be one open behind.
/// **Mutant** `boot-state-torn-serial`: the serial not moved, red.
#[test]
fn a_torn_copy_moves_serial() {
    let mut torn = copy(6, None, 10).unwrap();
    torn[20] ^= 1;
    let r = replay_boot(&mut disk(copy(5, Some(7), 9), Some(torn), vec![]));
    assert_eq!(r.latch, BootLatch::Armed(7));
    assert_eq!(r.next_serial, 10);
}

/// A copy that cannot be read after a second try starts the machine latched, even when the other says released.
/// **Mutant** `boot-state-read-error-ok`: the failed read taken as absent, red.
#[test]
fn an_unread_copy_latches() {
    let mut d = disk(copy(5, None, 9), copy(4, None, 8), vec![]);
    d.copy_errs[1] = 2;
    assert_eq!(replay_boot(&mut d).latch, BootLatch::Unreadable);
}

/// One failed read is asked again.
/// **Mutant** `boot-state-no-retry`: the first failure taken as final, red.
#[test]
fn one_read_error_retries() {
    let mut d = disk(copy(5, None, 9), copy(4, None, 8), vec![]);
    d.copy_errs[1] = 1;
    assert_eq!(replay_boot(&mut d).latch, BootLatch::Released);
}

/// No valid copy and log files on the card: the state was lost. The machine starts latched, the serial follows the highest name, the floor and the pin come from the newest file.
/// **Mutant** `boot-state-lost-released`: released, red.
#[test]
fn a_lost_state_latches() {
    let carried = [record(LOG_EVT_SAFETY_VIOLATION, SAFETY_RELEASE_NONCE, 0), record(LOG_EVT_SAFETY_VIOLATION, SAFETY_OPERATOR_KEY, 0)];
    let files = vec![Some(state_file(0, &[], &[])), Some(state_file(1, &carried, &[]))];
    let r = replay_boot(&mut disk(None, None, files));
    assert_eq!(r.latch, BootLatch::Unreadable);
    assert_eq!(r.next_serial, 2);
    assert_eq!(r.state_seq, 0);
    assert!(r.operator_key_pin.is_some(), "the pin the newest file carries is a lower bound");
}

/// Neither copy and no log: a blank card.
#[test]
fn a_blank_card_boots_released() {
    assert_eq!(replay_boot(&mut disk(None, None, vec![])).latch, BootLatch::NoRecord);
}

/// A copy made at full size and never written reads as absent, so a cut at the first boot does not latch a new card.
/// **Mutant** `boot-state-empty-torn`: the zero-filled copy taken as damaged, red.
#[test]
fn an_empty_copy_is_absent() {
    let r = replay_boot(&mut disk(Some(vec![0; 512]), Some(vec![0; 512]), vec![]));
    assert_eq!(r.latch, BootLatch::NoRecord);
}

/// A damaged copy and no log: the machine still starts latched.
#[test]
fn a_damaged_copy_latches() {
    let mut bad = copy(1, None, 1).unwrap();
    bad[3] ^= 1;
    assert_eq!(replay_boot(&mut disk(Some(bad), None, vec![])).latch, BootLatch::Unreadable);
}

/// Without a stop state a source decides from the log, as before.
#[test]
fn no_state_means_the_log() {
    let mut d = Disk::of(vec![Some(state_file(0, &[], &[estop(2)]))]);
    assert_eq!(replay_boot(&mut d).latch, BootLatch::Armed(2));
    assert_eq!(d.state_reads, 0);
}

/// The walk after the wrap goes back by serial: a newest file that is empty does not send it to the older lap.
/// **Mutant** `boot-walk-lap-jump`: the walk compares a header serial with names, red.
#[test]
fn the_wrapped_walk_steps_back() {
    let w = LOG_SERIAL_WRAP;
    let mut files: Vec<Option<Vec<u8>>> = (0..w)
        .map(|name| Some(state_file(if name < 5_000 { w + name } else { name }, &[], &[])))
        .collect();
    files[4_999] = Some(Vec::new());
    files[4_998] = Some(state_file(w + 4_998, &[], &[estop(2)]));
    let r = replay_boot(&mut Disk::of(files));
    assert_eq!(r.latch, BootLatch::Armed(2), "the stop in the file before the empty newest one");
}
