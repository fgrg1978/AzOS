// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::swap_hold::{Hold, Refusal, ROW_MAX};

/// **A second control call is turned away while one runs.**
///
/// **Canary.** Build with `swap-claim-shared-canary`: the second claim is let in.
#[test]
fn a_second_call_is_busy() {
    let h: Hold<u32> = Hold::new();
    let first = h.claim().expect("the first call runs");
    assert_eq!(h.claim().err(), Some(Refusal::Busy));
    drop(first);
    assert!(h.claim().is_ok(), "the next call runs once the first ended");
}

/// **An area attached for one row is not given back to another.** The hold stays, and the row it was made for still takes it.
///
/// **Canary.** Build with `swap-hold-any-row-canary`: the other row takes it.
#[test]
fn a_foreign_row_keeps_out() {
    let h: Hold<u32> = Hold::new();
    h.put(b"swap0", 7).unwrap();
    assert_eq!(h.take(b"swap1"), Err(Refusal::NotHeld));
    assert!(h.holds(b"swap0") && !h.holds(b"swap1"));
    assert_eq!(h.take(b"swap0"), Ok(7));
    assert!(!h.is_held());
}

/// **An attached area is not replaced.** The refused hold comes back to its owner, who frees it.
#[test]
fn an_attached_area_is_kept() {
    let h: Hold<u32> = Hold::new();
    h.put(b"swap0", 1).unwrap();
    assert_eq!(h.put(b"swap1", 2).err(), Some((Refusal::Held, 2)));
    assert_eq!(h.take(b"swap0"), Ok(1));
}

/// **A name longer than a row name holds nothing.**
#[test]
fn a_long_name_is_refused() {
    let h: Hold<u32> = Hold::new();
    let long = [b'a'; ROW_MAX + 1];
    assert_eq!(h.put(&long, 3).err(), Some((Refusal::Row, 3)));
    assert!(!h.is_held());
}
