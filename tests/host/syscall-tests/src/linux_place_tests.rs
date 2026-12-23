// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the Linux personality reads next in an open file.

use crate::linux_place::with;
use azos_abi::fs::Place;

fn read(open: u64, n: usize) -> u64 {
    let mut from = 0;
    let read = with(open, false, |c| c.read(|| panic!("no size is asked"), |at| { from = at; Ok(n) }));
    assert_eq!(read, Ok(n));
    from
}

#[test]
fn sharers_read_one_after_another() {
    let (open, other) = (1 << 16 | 3, 1 << 16 | 4);
    assert_eq!((read(open, 10), read(open, 5), read(open, 0)), (0, 10, 15));
    assert_eq!(read(other, 1), 0, "another open has its own place");
}

/// Canary `linux-place-stays-canary`: a file opened in a slot that was closed begins where the last one stopped.
#[test]
fn reopened_number_starts_at_zero() {
    let (old, new) = (1 << 16 | 5, 2 << 16 | 5);
    assert_eq!(read(old, 10), 0);
    assert_eq!(read(new, 10), 0);
    assert_eq!(read(new, 10), 10);
}

#[test]
fn append_open_writes_the_end() {
    let wrote = with(1 << 16 | 6, true, |c| c.write(false, || panic!("no size is asked"), |p| { assert_eq!(p, Place::End); Ok(1) }));
    assert_eq!(wrote, Ok(1));
}
