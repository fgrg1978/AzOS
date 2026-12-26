// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A change of a key is on the medium before it is made: what a boot finds after a power cut at each step of it.
use crate::logger::*;
use crate::medium::{self, PowerCut};
use crate::tests::{fresh, fresh_in_place};
use azos_decision::numbers::KeyAct;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

const ROTATE: KeyChange = KeyChange { act: KeyAct::ChainRotate, subject: 7, key: 0x0102_0304_0506_0708 };
const SET: KeyChange = KeyChange { act: KeyAct::SshKeySet, subject: 7, key: 0x1112_1314_1516_1718 };

struct Files {
    files: Vec<Vec<u8>>,
    open: usize,
    at: usize,
}

impl LogReplaySource for Files {
    fn list(&mut self, f: &mut dyn FnMut(u32)) -> Result<(), LogStorageError> {
        (0..self.files.len() as u32).for_each(f);
        Ok(())
    }
    fn open(&mut self, serial: u32) -> Result<(), LogStorageError> {
        (self.open, self.at) = (serial as usize, 0);
        Ok(())
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LogStorageError> {
        let left = &self.files[self.open][self.at..];
        let n = left.len().min(buf.len());
        buf[..n].copy_from_slice(&left[..n]);
        self.at += n;
        Ok(n)
    }
    fn close(&mut self) {}
}

fn found_in(files: Vec<Vec<u8>>) -> Result<OpenKeyChanges, LogStorageError> {
    open_key_changes(&mut Files { files, open: 0, at: 0 })
}

/// What a boot finds after a power cut now.
fn found() -> OpenKeyChanges {
    found_in(medium::durable()).expect("the files read")
}

/// A medium whose file names are the serials.
fn restart() {
    fresh_in_place();
    logger_shutdown();
    medium::reset();
    set_serial_for_test(0);
    logger_init().expect("the host medium mounts");
}

/// **Whatever the step the power goes at, a key that changed has its record or is told by the next boot, and a boot tells
/// nothing of a change that has it.**
///
/// Mutants `key-change-end-unwritten`, `key-change-unflushed`.
#[test]
fn each_cut_step_is_told() {
    let _g = fresh();
    // The key on the disk, and the decision record of its change.
    static CHANGED: AtomicBool = AtomicBool::new(false);
    static RECORDED: AtomicBool = AtomicBool::new(false);
    let (mut told_unchanged, mut told_changed, mut whole) = (0, 0, 0);
    for cut_at in 1..=14 {
        restart();
        CHANGED.store(false, SeqCst);
        RECORDED.store(false, SeqCst);
        medium::with(|m| m.cut_in = Some(cut_at));
        let run = catch_unwind(AssertUnwindSafe(|| {
            assert!(key_change_begin(&ROTATE));
            medium::step();
            CHANGED.store(true, SeqCst);
            medium::step();
            RECORDED.store(true, SeqCst);
            medium::step();
            key_change_end(&ROTATE, true);
        }));
        medium::with(|m| m.cut_in = None);
        if let Err(p) = &run {
            assert!(p.is::<PowerCut>(), "cut at {cut_at}: the run failed for another reason");
        }
        let open = found()[0];
        assert!(open.is_none_or(|c| c == ROTATE), "cut at {cut_at}: {open:?}");
        let (changed, recorded) = (CHANGED.load(SeqCst), RECORDED.load(SeqCst));
        assert!(open.is_some() || !changed || recorded, "cut at {cut_at}: the key changed and nothing says so");
        assert!(run.is_err() || open.is_none(), "a change that is over is told again");
        told_unchanged += u32::from(open.is_some() && !changed);
        told_changed += u32::from(open.is_some() && changed);
        whole += u32::from(run.is_ok());
    }
    assert!(told_unchanged > 0 && told_changed > 0 && whole > 0, "{told_unchanged} {told_changed} {whole}");
}

/// Mutant `key-change-unflushed`.
#[test]
fn unkept_intent_says_so() {
    let _g = fresh();
    restart();
    medium::with(|m| m.fsync_fails = true);
    assert!(!key_change_begin(&SET), "the medium did not confirm it");
    restart();
    logger_set_rt_probe(|| true);
    assert!(!key_change_begin(&SET), "a caller that may not wait");
    logger_set_rt_probe(|| false);
    restart();
    logger_shutdown();
    assert!(!key_change_begin(&SET), "no recorder");
    logger_seed_key_changes([None; 2]);
}

/// **The next session keeps telling it until it is closed, and the two stores do not close each other's.**
///
/// Mutant `key-change-not-carried`.
#[test]
fn next_session_carries_open_change() {
    let _g = fresh();
    restart();
    assert!(key_change_begin(&ROTATE) && key_change_begin(&SET));
    let open = [Some(ROTATE), Some(SET)];
    assert_eq!(found(), open);
    logger_shutdown();
    logger_seed_key_changes(open);
    logger_init().expect("a second file");
    assert_eq!((medium::durable().len(), found()), (2, open));
    key_change_end(&SET, false);
    assert_eq!((found(), key_changes_open()), ([Some(ROTATE), None], [Some(ROTATE), None]));
    key_change_end(&ROTATE, true);
    assert_eq!(found(), [None; 2]);
}

/// Mutant `key-change-old-end-closes`.
#[test]
fn older_end_closes_nothing() {
    let _g = fresh();
    restart();
    let next = KeyChange { subject: 8, ..ROTATE };
    assert!(key_change_begin(&ROTATE) && key_change_begin(&next));
    key_change_end(&ROTATE, true);
    assert_eq!((found()[0], key_changes_open()[0]), (Some(next), Some(next)));
}

/// **A file cut while it was opened does not hide what the one before it holds, and a damaged one is not an answer.**
///
/// Mutant `key-change-torn-file-trusted`.
#[test]
fn torn_new_file_hides_nothing() {
    let _g = fresh();
    restart();
    assert!(key_change_begin(&ROTATE));
    let old = medium::durable().remove(0);
    logger_shutdown();
    logger_seed_key_changes([Some(ROTATE), None]);
    logger_init().expect("a second file");
    let new = medium::durable().remove(1);
    assert_eq!(new.len(), LOG_FILE_HEADER_BYTES + LOG_RECORD_SIZE);
    for cut in [0, LOG_FILE_HEADER_BYTES, new.len() - 1, new.len()] {
        assert_eq!(found_in(vec![old.clone(), new[..cut].to_vec()]), Ok([Some(ROTATE), None]), "{cut} bytes");
    }
    assert!(found_in(vec![old, vec![0xEE; 64]]).is_err());
    assert_eq!(found_in(vec![]), Ok([None; 2]), "a blank medium");
}

/// **A file longer than the recorder makes is damaged: the boot does not read on for as long as the disk is large.**
///
/// Mutant `replay-reads-any-length`.
#[test]
fn oversized_file_is_refused() {
    let _g = fresh();
    restart();
    assert!(key_change_begin(&ROTATE));
    let mut file = medium::durable().remove(0);
    file.resize(LOG_FILE_HEADER_BYTES + REPLAY_FILE_RECORDS * LOG_RECORD_SIZE, 0);
    assert_eq!(found_in(vec![file.clone()]), Ok([Some(ROTATE), None]));
    file.resize(file.len() + LOG_RECORD_SIZE, 0);
    assert!(found_in(vec![file]).is_err());
}

/// The record holds eight bytes of a hash and no more of a key.
#[test]
fn key_change_record_layout() {
    let _g = fresh();
    restart();
    assert!(key_change_begin(&SET));
    key_change_end(&SET, false);
    let file = medium::durable().remove(0);
    let said: Vec<[u8; LOG_PAYLOAD_BYTES]> = file[LOG_FILE_HEADER_BYTES..]
        .chunks_exact(LOG_RECORD_SIZE)
        .map(|r| LogRecord::decode(r.try_into().unwrap()).payload)
        .filter(|p| p[0] == 0x26)
        .collect();
    let with_step = |step: u8| [0x26, step << 4 | 5, 0, 0, 7, 0, 0, 0, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0, 0, 0, 0];
    assert_eq!(said, [with_step(0), with_step(2)]);
}
