// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Who may answer for a USB device that waits (crates/core/syscall/src/device_answer.rs).

use super::first_user::{code, first, fresh};
use super::*;
use azos_decision::numbers::UsbWhy;
use std::sync::Mutex;

/// What reached the USB host.
static ASKED: Mutex<Vec<(u64, u32, bool)>> = Mutex::new(Vec::new());
const LEFT: u64 = 9;

fn host(device: u64, by: u32, yes: bool) -> u32 {
    ASKED.lock().unwrap().push((device, by, yes));
    if device == LEFT { outcome::GONE } else { outcome::OK }
}

fn asked() -> Vec<(u64, u32, bool)> {
    std::mem::take(&mut ASKED.lock().unwrap())
}

/// The USB host asks, and the login service's task.
fn waiting() -> Holder {
    reset();
    crate::device_answer::install(host);
    asked();
    Holder::new(0, IMAGE_X, 44, CapPerms::EXEC, 0)
}

fn answer(rows: &[azos_topology::types::LoginSpec<'_>], tid: u32, device: u64, yes: u32) -> Out<()> {
    crate::device_answer::answer_in(Some(rows), tid, device, yes)
}

/// Alice is a user and bob an administrator.
fn admins() -> [azos_topology::types::LoginSpec<'static>; 2] {
    let mut rows = table();
    rows[1].admin = true;
    rows
}

fn not_administrator(mark: u64) -> usize {
    let mut n = 0;
    azos_decision::for_each(|r| n += usize::from(r.rule == Rule::UsbAuthorize as u8 && r.seq > mark && r.n == [0, 0, UsbWhy::NotAdministrator.code()]));
    n
}

#[test]
fn only_an_administrator_answers() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    let mark = azos_decision::total();
    assert_eq!(login(&rows, h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::err(outcome::DENIED));
    assert_eq!((asked(), not_administrator(mark)), (vec![], 1));
    assert_eq!(login(&rows, h.tid, b"bob", &credential(0xB2)), Out::ok(2));
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::ok(()));
    assert_eq!(asked(), vec![(7, 2, true)], "with the row of who answered");
    // The open console of a machine with no user is nobody's.
    assert_eq!(login(&[], h.tid, b"", &credential(0)), Out::ok(0));
    assert_eq!(answer(&[], h.tid, 7, 1), Out::err(outcome::DENIED));
    assert_eq!(asked(), vec![]);
    tidy();
}

#[test]
fn each_answer_takes_a_passphrase() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    let mark = azos_decision::total();
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::err(outcome::DENIED), "nobody logged in");
    assert_eq!(not_administrator(mark), 1, "a try with no login leaves its record");
    let bob = || assert_eq!(login(&rows, h.tid, b"bob", &credential(0xB2)), Out::ok(2));
    bob();
    assert_eq!(answer(&rows, h.tid, 7, 0), Out::ok(()));
    assert_eq!(answer(&rows, h.tid, 8, 1), Out::err(outcome::DENIED), "one login, one answer");
    bob();
    assert_eq!(answer(&rows, h.tid, LEFT, 1), Out::err(outcome::GONE));
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::err(outcome::DENIED), "an answer nobody waited for is spent too");
    bob();
    assert_eq!(answer(&rows, h.tid, 7, 2), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(asked(), vec![(7, 2, false), (LEFT, 2, true)]);
    tidy();
}

/// The user the device made administers it, until signed rows say who does.
#[test]
fn first_user_answers_without_rows() {
    let _g = serial();
    let h = fresh();
    crate::device_answer::install(host);
    asked();
    at_second(100);
    let made = || first(true, h.tid, b"alice", &credential(0xA1), code());
    assert_eq!(made(), Out::ok(1));
    assert_eq!(answer(&[], h.tid, 7, 1), Out::ok(()));
    assert_eq!(asked(), vec![(7, 0, true)]);
    assert_eq!(crate::keys::login_under(true, Some(&[]), h.tid, &name(b"alice"), &credential(0xA1)), Out::ok(1));
    let rows = [account(2, b"bob", &[verifier(2, b"bob", &credential(0xB2))])];
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::err(outcome::DENIED));
    assert_eq!(asked(), vec![]);
    tidy();
}

#[test]
fn device_answer_needs_its_right() {
    let _g = serial();
    drop(waiting());
    let rw = Holder::new(0, IMAGE_X, 44, CapPerms::READ.union(CapPerms::WRITE), 0);
    assert_eq!(rw.client().device_answer(7, 1).unwrap(), Out::err(outcome::DENIED), "READ and WRITE are not EXEC");
    drop(rw);
    let ssh = Holder::new(0, IMAGE_X, 44, CapPerms::EXEC, wire::SSH_OPS);
    assert!(ssh.client().device_answer(7, 1).is_err(), "the SSH server's mask has no such bit");
    drop(ssh);
    assert_eq!(asked(), vec![]);
    tidy();
}
