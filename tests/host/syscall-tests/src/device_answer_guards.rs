// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Who may answer for a USB device that waits (crates/core/syscall/src/device_answer.rs).

use super::first_user::{code, first, fresh};
use super::*;
use azos_decision::numbers::{LoginMethod, UsbWhy, OVER_SSH};
use azos_sched::domain::LoginOrigin;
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
    crate::device_answer::answer_in(true, Some(rows), tid, device, yes, &[0; 32])
}

/// A yes about device 7 with the passphrase of `cred`, from the SSH server's task that just started a session of `root`.
fn answer_over_ssh(on: bool, rows: &[azos_topology::types::LoginSpec<'_>], tid: u32, root: u64, cred: u8) -> Out<()> {
    let dom = azos_sched::task_domain(azos_sched::idx_for_tid(tid).unwrap());
    assert!(crate::keys::arm(dom, tid, root, LoginOrigin::Ssh, crate::keys::now_s()));
    crate::device_answer::answer_in(on, Some(rows), tid, 7, 1, &credential(cred))
}

/// The refusals after `mark` of an answer over SSH for this reason, whose second number says so.
fn refused_over_ssh(mark: u64, why: UsbWhy) -> usize {
    let mut n = 0;
    azos_decision::for_each(|r| n += usize::from(r.rule == Rule::UsbAuthorize as u8 && r.seq > mark && r.n == [0, 1 << 32, why.code()]));
    n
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

/// Mutants `ssh-answer-no-passphrase`, `ssh-answer-origin-lost`, `ssh-answer-login-method`, `ssh-answer-as-login`.
#[test]
fn answer_over_ssh_takes_the_passphrase() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    at_second(100);
    let mark = azos_decision::total();
    for wrong in [0, 0xA1] {
        assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, wrong), Out::err(outcome::REFUSED));
    }
    assert_eq!((asked(), refused_over_ssh(mark, UsbWhy::NoPassphrase)), (vec![], 2));
    let mut tries = 0;
    azos_decision::for_each(|r| tries += usize::from(r.rule == Rule::Login as u8 && r.seq > mark && r.n[0] == LoginMethod::PassphraseAgain.code()));
    assert_eq!(tries, 2, "each is a failed login too");
    assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, 0xB2), Out::ok(()));
    assert_eq!(asked(), vec![(7, 2 | OVER_SSH, true)], "who, and from where");
    let mut admitted = 0;
    azos_decision::for_each(|r| admitted += usize::from(r.rule == Rule::Login as u8 && r.seq > mark && r.verdict == Verdict::Admit as u8));
    assert_eq!(admitted, 0, "an answer is no login");
    let again = crate::device_answer::answer_in(true, Some(&rows), h.tid, 7, 1, &credential(0xB2));
    assert_eq!(again, Out::err(outcome::DENIED), "the passphrase alone, with the grant spent, answers nothing");
    assert_eq!(asked(), vec![]);
    tidy();
}

/// Mutants `ssh-answer-option-ignored`, `device-answer-anyone`.
#[test]
fn answer_over_ssh_needs_an_administrator_and_the_option() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    at_second(100);
    let mark = azos_decision::total();
    assert_eq!(answer_over_ssh(true, &rows, h.tid, 1, 0xA1), Out::err(outcome::DENIED), "alice is a user");
    assert_eq!(refused_over_ssh(mark, UsbWhy::NotAdministrator), 1);
    assert_eq!(answer_over_ssh(false, &rows, h.tid, 2, 0xB2), Out::err(outcome::REFUSED), "a build without the option");
    assert_eq!(asked(), vec![]);
    tidy();
}

/// Each way in has its own count. Mutants `ssh-answer-one-count`, `console-login-clears-ssh-count`.
#[test]
fn wrong_passphrases_over_ssh_leave_the_console_open() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    at_second(100);
    for _ in 0..MAX_FAILS {
        assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, 1), Out::err(outcome::REFUSED));
    }
    assert_eq!(login(&rows, h.tid, b"bob", &credential(0xB2)), Out::ok(2), "the console still opens");
    assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, 0xB2), Out::err(outcome::REFUSED), "and SSH stays locked");
    assert_eq!(asked(), vec![]);
    for _ in 0..MAX_FAILS {
        assert_eq!(login(&rows, h.tid, b"bob", &credential(1)), Out::err(outcome::DENIED));
    }
    at_second(100 + azos_limits::LOGIN_LOCKOUT_S as u64);
    assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, 0xB2), Out::ok(()), "the lock of SSH ended");
    assert_eq!(asked(), vec![(7, 2 | OVER_SSH, true)]);
    tidy();
}

/// Mutants `device-answer-asks-ssh-alone`, `ssh-confirm-place-not-said`.
#[test]
fn only_a_console_login_answers_without_a_passphrase() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    at_second(100);
    let dom = azos_sched::task_domain(azos_sched::idx_for_tid(h.tid).unwrap());
    let answered = |origin, cred| {
        assert!(crate::keys::arm(dom, h.tid, 2, origin, crate::keys::now_s()));
        crate::device_answer::answer_in(true, Some(&rows), h.tid, 7, 1, &credential(cred))
    };
    assert_eq!(answered(LoginOrigin::Unproven, 0), Out::err(outcome::REFUSED));
    assert_eq!(asked(), vec![]);
    assert_eq!(answered(LoginOrigin::Unproven, 0xB2), Out::ok(()));
    assert_eq!(answered(LoginOrigin::Console, 0), Out::ok(()));
    assert_eq!(asked(), vec![(7, 2, true); 2]);
    assert_eq!(answered(LoginOrigin::SshConfirmed([0; 2]), 0), Out::err(outcome::REFUSED), "a passphrase given for an order");
    assert_eq!(answered(LoginOrigin::SshConfirmed([0; 2]), 0xB2), Out::ok(()));
    assert_eq!(asked().last(), Some(&(7, 2 | OVER_SSH, true)));
    tidy();
}

/// **A right passphrase leaves a record also when its answer comes to nothing, so nobody tries one unseen.**
///
/// Mutant `device-answer-spent-unrecorded`.
#[test]
fn answer_to_nobody_is_recorded() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    at_second(100);
    let mark = azos_decision::total();
    let dom = azos_sched::task_domain(azos_sched::idx_for_tid(h.tid).unwrap());
    assert!(crate::keys::arm(dom, h.tid, 2, LoginOrigin::Ssh, crate::keys::now_s()));
    let left = crate::device_answer::answer_in(true, Some(&rows), h.tid, LEFT, 1, &credential(0xB2));
    assert_eq!((left, asked()), (Out::err(outcome::GONE), vec![(LEFT, 2 | OVER_SSH, true)]));
    assert_eq!(refused_over_ssh(mark, UsbWhy::NotWaiting), 1);
    tidy();
}

/// Mutants `contained-yes-counts`, `contained-no-refused`.
#[test]
fn contained_machine_takes_no_yes() {
    let _g = serial();
    let h = waiting();
    let rows = admins();
    at_second(100);
    let bob = || assert_eq!(login(&rows, h.tid, b"bob", &credential(0xB2)), Out::ok(2));
    azos_caps::cap::degraded_set(true);
    let mark = azos_decision::total();
    assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, 1), Out::err(outcome::REFUSED), "a wrong passphrase is told nothing more");
    assert_eq!(answer_over_ssh(true, &rows, h.tid, 2, 0xB2), Out::err(outcome::NOT_READY));
    assert_eq!(refused_over_ssh(mark, UsbWhy::Contained), 1);
    bob();
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::err(outcome::NOT_READY), "nor from the console");
    assert_eq!(asked(), vec![]);
    bob();
    assert_eq!(answer(&rows, h.tid, 8, 0), Out::ok(()), "a no is taken");
    azos_caps::cap::degraded_set(false);
    bob();
    assert_eq!(answer(&rows, h.tid, 7, 1), Out::ok(()));
    assert_eq!(asked(), vec![(8, 2, false), (7, 2, true)]);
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
    assert_eq!(answer_over_ssh(true, &[], h.tid, 1, 0xB2), Out::err(outcome::REFUSED));
    assert_eq!(answer_over_ssh(true, &[], h.tid, 1, 0xA1), Out::ok(()));
    assert_eq!(asked(), vec![(7, OVER_SSH, true)]);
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
    assert_eq!(rw.client().device_answer(7, 1, wire::Credential::none()).unwrap(), Out::err(outcome::DENIED), "READ and WRITE are not EXEC");
    drop(rw);
    let ssh = Holder::new(0, IMAGE_X, 44, CapPerms::EXEC, wire::SSH_OPS);
    assert!(ssh.client().device_answer(7, 1, wire::Credential::none()).is_err(), "the SSH server's mask has no such bit");
    drop(ssh);
    assert_eq!(asked(), vec![]);
    tidy();
}
