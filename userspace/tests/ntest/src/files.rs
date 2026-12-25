// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Area `files`: writers and a reader of one file at once, a full RAM volume, names that go under an open handle, TCP streams of
//! this node. The checks run in `NTFILES.ELF`, whose row alone holds the directories and the ports they need: this program starts
//! it by mode and adds up what each child reports. The gate row `ntest: power cut` boots that image by itself.

use crate::{end, reap, run_child_as, spawn_as, Tap};

const IMAGE: &[u8] = b"/fat/NTFILES.ELF\0";
const AREA: &[u8] = b"files";
/// The exit code of a race task that saw what it should (`bin/ntfiles/race.rs`).
const PASSED: isize = 0x40;

pub fn run(t: &mut Tap) {
    race(t);
    t.absorb(b"full: the child reports", run_child_as(IMAGE, AREA, b"full", 120_000));
    t.absorb(b"names: the child reports", run_child_as(IMAGE, AREA, b"names", 60_000));
    t.absorb(b"tcp: the child reports", run_child_as(IMAGE, AREA, b"tcp", 150_000));
}

/// Two tasks append records and a third rewrites the first while a fourth reads the file over and over; a last one judges the
/// file they leave. Kernel faults: an append that takes its end outside the file's turn (two records on one place, the size
/// short), a size published before its bytes (a zero record), a read older than one before it. Mutants: `vfs_writers` grants a
/// turn without waiting; tmpfs `put` sets the size before the copy.
fn race(t: &mut Tap) {
    let made = run_child_as(IMAGE, AREA, b"race-make", 30_000);
    t.check(b"race: the file starts with its first record", made == PASSED, made);
    let mut refused = 0;
    let modes: [&[u8]; 4] = [b"race-read", b"race-append-a", b"race-append-b", b"race-over"];
    let tasks = modes.map(|mode| match spawn_as(IMAGE, AREA, mode, 0, &[]) {
        Ok(task) => Some(task),
        Err(rc) => {
            refused = rc;
            None
        }
    });
    t.check(b"race: four tasks start", refused == 0, refused);
    let [reader, writers @ ..] = tasks.map(|task| {
        let Some(task) = task else { return refused };
        match reap(&task, 120_000) {
            Some(note) => note.code() as isize,
            None => {
                end(task);
                -1
            }
        }
    });
    let odd = writers.iter().copied().find(|&code| code != PASSED);
    t.check(b"race: every append and overwrite takes its whole record", odd.is_none(), odd.unwrap_or(PASSED));
    t.check(b"race: every read during the writes is whole records in order", reader == PASSED, reader);
    t.absorb(b"race: the judge reports", run_child_as(IMAGE, AREA, b"race-judge", 30_000));
}
