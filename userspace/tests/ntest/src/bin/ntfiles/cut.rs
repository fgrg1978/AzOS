// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One boot of the power-cut proof, under the `autorun` row. With no log on the volume it appends numbered records, each durable
//! before its line is printed, and the gate kills the machine after one of those lines. The boot that finds the log judges it, and
//! the gate compares its count with the last line the first boot printed. Canary `fsync-answers-first`: a sync answers and writes
//! nothing, so records that were announced are gone.

use azos_abi::call_error::FsError;
use azos_libsys as sys;
use ntest::{Line, Tap};
use sys::fs;
use sys::targets::File;
use sys::{CapRef, OpenFlags};

use crate::record::{file_size, holds, write_rec, REC, RW};

const LOG: &[u8] = b"/fat/NTEST.D/CUT.LOG\0";
/// Past what the first boot writes before the gate gives it up.
const RECORDS: u32 = 4096;
/// Leaves the gate time to cut between two records, well within the age at which the volume writes back by itself.
const PACE_MS: u64 = 50;

pub fn run() -> ! {
    let mut t = Tap::new(b"cut");
    match fs::open_root(LOG, RW) {
        Ok(log) => judge(&mut t, log.as_ref()),
        Err(FsError::NotFound) => write(&mut t),
        Err(e) => t.check(b"the log opens", false, e.word()),
    }
    sys::exit(t.done())
}

fn say(what: &[u8], n: u32) {
    let mut l = Line::new();
    l.put(what);
    l.int(i64::from(n));
    l.end();
}

fn write(t: &mut Tap) {
    let log = match fs::open_root(LOG, RW.union(OpenFlags::CREATE)) {
        Ok(log) => log,
        Err(e) => return t.check(b"the log is made", false, e.word()),
    };
    for n in 1..=RECORDS {
        if !write_rec(log.as_ref(), u64::from(n - 1), b'C', n) || fs::fsync(log.as_ref()).is_err() {
            return t.check(b"a record is written and synced", false, n as isize);
        }
        say(b"[NTEST] cut: synced record ", n);
        sys::sleep(PACE_MS);
    }
}

/// Every record from the first on is whole and in order, and at most one record's worth of bytes follows the last whole one: the
/// write the cut tore.
fn judge(t: &mut Tap, log: CapRef<'_, File>) {
    let size = file_size(log).unwrap_or(0);
    let mut n = 0u32;
    while u64::from(n + 1) * REC as u64 <= size && holds(log, u64::from(n), b'C', n + 1) {
        n += 1;
    }
    say(b"[NTEST] cut: whole records ", n);
    let tail = size - u64::from(n) * REC as u64;
    t.check(b"only the record the cut tore follows the whole ones", n > 0 && tail <= REC as u64, tail as isize);
}
