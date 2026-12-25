// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tasks that share one RAM file, each a process with a handle of its own, and the check of the file they leave.

use azos_libsys as sys;
use ntest::{Deadline, Tap};
use sys::fs;
use sys::targets::File;
use sys::{Cap, CapRef};

use crate::record::{file_size, holds, parse, ram_dir, read_rec, rec, write_rec, MAKE, REC, RW};

/// How a task ended; [`PASSED`] is the one the parent wants.
const PASSED: i32 = 0x40;
const REFUSED: i32 = 0x41;
const SHORT: i32 = 0x42;
const TORN: i32 = 0x43;
const ORDER: i32 = 0x44;
const OLDER: i32 = 0x45;
const SHRANK: i32 = 0x46;
const RAGGED: i32 = 0x47;
const SLOW: i32 = 0x48;

const ROUNDS: u32 = 200;
const RACE: &[u8] = b"race\0";

/// The exit code of the task `mode` names; `None` for no such task.
pub fn task(mode: &[u8]) -> Option<i32> {
    let work: fn(CapRef<'_, File>) -> i32 = match mode {
        b"race-make" => return Some(make()),
        b"race-append-a" => |f| appender(f, b'A'),
        b"race-append-b" => |f| appender(f, b'B'),
        b"race-over" => overwriter,
        b"race-read" => reader,
        _ => return None,
    };
    Some(open().map_or(REFUSED, |f| work(f.as_ref())))
}

fn open() -> Option<Cap<File>> {
    fs::open_at(ram_dir()?, RACE, RW).ok()
}

fn make() -> i32 {
    let made = ram_dir().and_then(|dir| fs::open_at(dir, RACE, MAKE).ok());
    if made.is_some_and(|f| write_rec(f.as_ref(), 0, b'O', 0)) { PASSED } else { REFUSED }
}

fn appender(f: CapRef<'_, File>, tag: u8) -> i32 {
    for seq in 1..=ROUNDS {
        match fs::append(f, &rec(tag, seq)) {
            Ok(REC) => {}
            Ok(_) => return SHORT,
            Err(_) => return REFUSED,
        }
        if seq % 16 == 0 {
            sys::yield_now();
        }
    }
    PASSED
}

fn overwriter(f: CapRef<'_, File>) -> i32 {
    for seq in 1..=ROUNDS {
        if !write_rec(f, 0, b'O', seq) {
            return SHORT;
        }
        if seq % 16 == 0 {
            sys::yield_now();
        }
    }
    PASSED
}

/// Read the file whole until every record is in it. Each read sees whole records, each appender's in its own order, and a first
/// record never older than one read before.
fn reader(f: CapRef<'_, File>) -> i32 {
    let mut buf = [0u8; 4096];
    let mut newest = 0u32;
    let d = Deadline::in_ms(100_000);
    loop {
        let Some(size) = file_size(f) else { return REFUSED };
        if size % REC as u64 != 0 {
            return RAGGED;
        }
        let (mut at, mut next, mut first) = (0u64, [1u32; 2], None);
        while at < size {
            let n = match fs::read_at(f, at, &mut buf) {
                Ok(0) => return SHRANK,
                Ok(n) => n,
                Err(_) => return REFUSED,
            };
            for r in buf[..n - n % REC].chunks_exact(REC) {
                match parse(r) {
                    Some((b'O', seq)) if at == 0 => {
                        if seq < newest {
                            return OLDER;
                        }
                        newest = seq;
                        first = Some(seq);
                    }
                    Some((tag @ (b'A' | b'B'), seq)) if at > 0 => {
                        let k = usize::from(tag - b'A');
                        if seq != next[k] {
                            return ORDER;
                        }
                        next[k] += 1;
                    }
                    _ => return TORN,
                }
                at += REC as u64;
            }
            if n < REC && d.expired() {
                return SLOW;
            }
        }
        if first == Some(ROUNDS) && next == [ROUNDS + 1; 2] {
            return PASSED;
        }
        if d.expired() {
            return SLOW;
        }
        sys::yield_now();
    }
}

/// The size is every append, each record is whole and in its writer's order, and the last overwrite holds.
pub fn judge(t: &mut Tap) {
    let Some(file) = open() else {
        t.check(b"race: the file is there afterwards", false, -1);
        return;
    };
    let f = file.as_ref();
    let size = file_size(f).unwrap_or(0);
    t.check(b"race: the size is the sum of every append", size == (2 * u64::from(ROUNDS) + 1) * REC as u64, size as isize);
    let (mut next, mut bad) = ([1u32; 2], 0isize);
    for slot in 1..size / REC as u64 {
        match read_rec(f, slot).and_then(|r| parse(&r)) {
            Some((tag @ (b'A' | b'B'), seq)) if seq == next[usize::from(tag - b'A')] => next[usize::from(tag - b'A')] += 1,
            _ => bad += 1,
        }
    }
    let whole = bad == 0 && next == [ROUNDS + 1; 2] && holds(f, 0, b'O', ROUNDS);
    t.check(b"race: afterwards each record is whole and the last overwrite holds", whole, bad);
    drop(file);
    let _ = ram_dir().map(|dir| fs::unlink_at(dir, RACE));
}
