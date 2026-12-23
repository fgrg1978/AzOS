// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ABI probe's wait for one child through a wait for any (`userspace/tests/abichild/src/notes.rs`).

use crate::child_notes::Notes;
use std::collections::VecDeque;

const RUNNING: isize = -(azos_abi::error::Status::TimedOut as isize);

/// The kernel's side: the ended children nobody reaped, first to end first.
fn reap(ended: &mut VecDeque<(u32, i32)>) -> Result<(u32, i32), isize> {
    ended.pop_front().ok_or(RUNNING)
}

#[test]
fn leftover_child_hides_no_other() {
    let mut notes = Notes::new();
    let mut ended = VecDeque::from([(1856, 0), (1857, 21)]);
    assert_eq!(notes.wait_for(1857, || reap(&mut ended)), Err(RUNNING), "the leftover child came first");
    assert_eq!(notes.wait_for(1857, || reap(&mut ended)), Ok(21));
    ended.push_back((1860, 3));
    assert_eq!(notes.wait_for(1860, || reap(&mut ended)), Ok(3), "a kept note does not stand in the way");
    assert_eq!(notes.take_first(), Some((1856, 0)), "the leftover note is kept");
    assert_eq!(notes.take_first(), None);
}

#[test]
fn kept_note_answers_its_child() {
    let mut notes = Notes::new();
    let mut ended = VecDeque::from([(5, 50), (6, 60)]);
    assert_eq!(notes.wait_for(6, || reap(&mut ended)), Err(RUNNING));
    assert_eq!(notes.wait_for(5, || panic!("the note is already here")), Ok(50));
    assert_eq!(notes.wait_for(6, || reap(&mut ended)), Ok(60));
    assert_eq!(notes.wait_for(5, || reap(&mut ended)), Err(RUNNING), "taken once");
}

#[test]
fn wait_refusal_is_handed_on() {
    assert_eq!(Notes::new().wait_for(5, || Err(-37)), Err(-37));
}
