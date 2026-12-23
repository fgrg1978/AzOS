// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The place a library keeps for an open file.

use azos_abi::error::Status;
use azos_abi::fs::{Cursor, Place};

fn never() -> Result<u64, Status> {
    panic!("the file was asked its size")
}

/// **Canary.** Move by the length asked instead of the count answered in `Cursor::read`: the second read skips bytes.
#[test]
fn cursor_moves_by_the_count() {
    let mut c = Cursor::new(100, false);
    assert_eq!(c.read(never, |at| { assert_eq!(at, 100); Ok(7) }), Ok(7));
    assert_eq!(c.write(false, never, |p| { assert_eq!(p, Place::At(107)); Ok(3) }), Ok(3));
    assert_eq!(c.read(never, |_| Err(Status::Io)), Err(Status::Io));
    assert_eq!(c.write(false, never, |_| Err(Status::Io)), Err(Status::Io));
    assert_eq!(c.seek(0, 1, never), Ok(110), "a failure moves nothing");
}

/// A handle opened to append takes the end, and any refusal is the caller's: `Invalid` is never read as a mode.
/// **Canary.** Write again at the end after `Invalid` in `Cursor::write`: a bad call changes the file.
#[test]
fn append_handles_take_the_end() {
    let mut c = Cursor::new(0, true);
    assert_eq!(c.write(false, never, |p| { assert_eq!(p, Place::End); Ok(4) }), Ok(4));
    assert_eq!(c.seek(0, 1, || Ok(8)), Ok(8), "past what was added");
    assert_eq!(c.write(false, never, |p| { assert_eq!(p, Place::End); Err(Status::Invalid) }), Err(Status::Invalid));

    let mut c = Cursor::new(0, false);
    assert_eq!(c.write(false, never, |p| { assert_eq!(p, Place::At(0)); Err(Status::Invalid) }), Err(Status::Invalid));
    assert_eq!(c.write(true, never, |p| { assert_eq!(p, Place::End); Ok(2) }), Ok(2));
    assert_eq!(c.write(false, || Ok(2), |p| { assert_eq!(p, Place::At(2)); Ok(1) }), Ok(1), "appending was the call's, not the handle's");
}

/// **Canary.** Drop the `checked_add` in `Cursor::seek`: the overflow wraps to an offset.
#[test]
fn seek_refuses_bad_offsets() {
    let mut c = Cursor::new(5, false);
    assert_eq!(c.seek(-2, 1, never), Ok(3));
    assert_eq!(c.seek(-1, 2, || Ok(50)), Ok(49));
    for (offset, whence) in [(-50, 1), (-1, 0), (i64::MAX, 1), (0, 3), (0, u32::MAX)] {
        assert_eq!(c.seek(offset, whence, never), Err(Status::Invalid), "{offset} from {whence}");
    }
    assert_eq!(c.seek(0, 2, || Err(Status::CapStale)), Err(Status::CapStale));
    assert_eq!(c.seek(0, 1, never), Ok(49), "a refusal moved the place");
    assert_eq!(c.seek(i64::MAX, 0, never), Ok(i64::MAX as u64));
}
