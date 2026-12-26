// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `std` program asked to stop while it writes to a full pipe: `std`'s own `write_all`, over a pipe where a stop cuts each wait.

use azos_abi::error::Status;
use azos_stdrt::stopped::{heard, REST_NS};
use std::io::{Error, ErrorKind, Result, Write};

const SECOND: u64 = 1_000_000_000;

/// A pipe with no room until `room_at`, on a clock that only a rest moves.
struct Full {
    now: u64,
    room_at: u64,
    tries: u64,
}

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.tries += 1;
        if self.now >= self.room_at {
            return Ok(buf.len());
        }
        if self.tries > SECOND / REST_NS + 1 {
            return Err(Error::other("the program spins"));
        }
        assert_eq!(heard(Status::Interrupted, u64::MAX, |ns| self.now += ns), Status::Interrupted);
        Err(ErrorKind::Interrupted.into())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Mutant `std-stopped-write-spins`.
#[test]
fn stopped_write_rests() {
    let mut pipe = Full { now: 0, room_at: SECOND, tries: 0 };
    pipe.write_all(b"late").unwrap();
    assert_eq!((pipe.now, pipe.tries), (SECOND, SECOND / REST_NS + 1), "one try for each rest, and the bytes arrive");
}

/// Mutant `std-stopped-rest-past-limit`.
#[test]
fn rest_keeps_the_time_limit() {
    let rested = |status, limit| {
        let mut ns = 0;
        assert_eq!(heard(status, limit, |n| ns = n), status);
        ns
    };
    assert_eq!(rested(Status::Interrupted, 1_000), 1_000);
    assert_eq!(rested(Status::Interrupted, u64::MAX), REST_NS);
    for status in Status::ALL.into_iter().filter(|&s| s != Status::Interrupted) {
        assert_eq!(rested(status, u64::MAX), 0, "{status:?} is told at once");
    }
}

/// Each `std` error made from a status, and each wait of a `std` lock, goes through the rest, which no request to stop ends.
/// Mutants `std-error-without-rest`, `std-lock-without-rest`.
#[test]
fn std_waits_rest() {
    let errors = include_str!("../../../../sdk/std/sys/pal/azos/mod.rs");
    let locks = include_str!("../../../../crates/core/stdrt/src/futex.rs");
    let time = include_str!("../../../../crates/core/stdrt/src/time.rs");
    assert!(errors.contains("let s = stopped::heard(s.into(), u64::MAX, time::rest);\n    io::Error::from(KINDS[s.index()].1)"));
    assert!(locks.contains(".map_err(|s| stopped::heard(s, limit, time::rest)) != Err(Status::TimedOut)"));
    assert!(time.contains("pub fn rest(ns: u64) {\n    sleep(ns, SLEEP_RELATIVE);"));
}
