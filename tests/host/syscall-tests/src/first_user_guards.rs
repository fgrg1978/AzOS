// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The first user of a device whose topology lists none (crates/core/syscall/src/first_user.rs).

use super::*;
use azos_topology::first_user::{nobody, FirstUser, Made, Record, LEN};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

/// What reached the medium.
static KEPT: Mutex<Option<(Accounts, [u8; LEN])>> = Mutex::new(None);
static FAILS: AtomicBool = AtomicBool::new(false);
/// The medium cannot confirm the flush.
static UNSURE: AtomicBool = AtomicBool::new(false);
/// Another writer holds the records.
static HELD: AtomicBool = AtomicBool::new(false);

/// The medium as `azos_topology::first_user::make` sees it (tested there with a sector pair).
fn keep(add: &mut dyn FnMut(&mut Accounts) -> Option<[u8; LEN]>) -> Made {
    if HELD.load(Ordering::SeqCst) {
        return Made::Busy;
    }
    let mut held = KEPT.lock().unwrap().as_ref().map_or_else(Accounts::new, |k| k.0.clone());
    let Some(record) = add(&mut held) else { return Made::Not };
    if FAILS.load(Ordering::SeqCst) {
        return Made::Not;
    }
    *KEPT.lock().unwrap() = Some((held.clone(), record));
    if UNSURE.load(Ordering::SeqCst) { Made::NextBoot } else { Made::Now(held) }
}

fn seal() -> [u8; 32] {
    ks::first_user_key(&boot_root(), ks::FIRST_USER_SEAL).unwrap()
}

/// A provisioned device of the test seed with no user, and the login service's task.
fn fresh() -> Holder {
    reset();
    crate::keys::install_accounts(Accounts::new());
    crate::first_user::install(nobody(&seal()), keep);
    *KEPT.lock().unwrap() = None;
    FAILS.store(false, Ordering::SeqCst);
    UNSURE.store(false, Ordering::SeqCst);
    HELD.store(false, Ordering::SeqCst);
    Holder::new(0, IMAGE_X, 44, CapPerms::EXEC, 0)
}

fn code() -> u64 {
    ks::first_user_code(&boot_root()).unwrap()
}

fn first(asked: bool, tid: u32, who: &[u8], cred: &[u8; 32], code: u64) -> Out<u64> {
    azos_sched::set_current_task_tid(tid);
    crate::first_user::first_in(asked, Some(&[]), tid, &name(who), cred, code)
}

fn login_asked(rows: &[azos_topology::types::LoginSpec<'_>], tid: u32, who: &[u8], cred: &[u8; 32]) -> Out<u64> {
    azos_sched::set_current_task_tid(tid);
    crate::keys::login_under(true, Some(rows), tid, &name(who), cred)
}

/// **A device with no user opens for nobody: the empty name, the system's session, is refused and recorded.**
///
/// **Canary.** Mutant `first-user-opens-the-console`: the first assertion reads `Ok(0)`.
#[test]
fn no_user_opens_no_session() {
    let _g = serial();
    let h = fresh();
    let n = azos_decision::total();
    assert_eq!(login_asked(&[], h.tid, b"", &credential(0)), Out::err(outcome::DENIED));
    assert_eq!(login_records(n), vec![(REFUSE, 0, [4, 0, 3])]);
    assert_eq!(crate::keys::take_login_grant(h.tid), None);
    // General opens as it did.
    assert_eq!(login(&[], h.tid, b"", &credential(0)), Out::ok(0));
    tidy();
}

/// **The device's code makes the one user, whose session starts, and who logs in from then on, after a restart too.**
///
/// **Canary.** Mutant `first-user-any-code`: the wrong code makes a user.
#[test]
fn code_makes_one_first_user() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    assert_eq!(first(true, h.tid, b"", &credential(0), 0), Out::ok(0), "one can be made");
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code() ^ 1), Out::err(outcome::DENIED));
    assert!(KEPT.lock().unwrap().is_none(), "nothing was written");
    let n = azos_decision::total();
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::ok(1));
    assert_eq!(login_records(n), vec![(ADMIT, 1, [4, 1, 0])], "recorded with the refusal before it");
    assert_eq!(crate::keys::take_login_grant(h.tid), Some(1));
    assert_eq!(first(true, h.tid, b"bob", &credential(0xB2), code()), Out::err(outcome::NO_RESOURCE), "the code makes one user");
    assert_eq!(first(true, h.tid, b"", &credential(0), 0), Out::err(outcome::NO_RESOURCE));
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA2)), Out::err(outcome::DENIED));
    assert_eq!(login_asked(&[], h.tid, b"bob", &credential(0xA1)), Out::err(outcome::DENIED));

    let (accounts, record) = KEPT.lock().unwrap().clone().unwrap();
    let restart = |accounts: Accounts, record: [u8; LEN]| {
        crate::keys::__keys_clear_for_tests();
        crate::keys::install_accounts(accounts);
        crate::first_user::install(record, keep);
    };
    restart(accounts.clone(), record);
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1), "after a restart");
    // A record this board did not seal, and one whose account is gone, name nobody.
    let mut forged = record;
    forged[30] ^= 1;
    restart(accounts, forged);
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::err(outcome::DENIED));
    restart(Accounts::new(), record);
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::err(outcome::DENIED));
    at_second(0);
    tidy();
}

/// **A user the medium lost is not "nobody yet": with its record zeroed, damaged or another board's, or its account gone, the
/// label's code makes nobody and nobody logs in.**
///
/// **Canary.** Mutant `first-user-lost-is-nobody`: the zeroed record makes a second first user.
#[test]
fn a_lost_record_makes_nobody() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::ok(1));
    let (accounts, record) = KEPT.lock().unwrap().clone().unwrap();
    let mut torn = record;
    torn[60] ^= 1;
    for (what, accounts, record) in [
        ("zeroed", accounts.clone(), [0; LEN]),
        ("torn", accounts.clone(), torn),
        ("another board's", accounts.clone(), nobody(&[7; 32])),
        ("its account gone", Accounts::new(), record),
    ] {
        crate::keys::__keys_clear_for_tests();
        crate::keys::install_accounts(accounts);
        crate::first_user::install(record, keep);
        assert!(!crate::first_user::is_vouched(), "{what}");
        assert_eq!(first(true, h.tid, b"", &credential(0), 0), Out::err(outcome::NOT_READY), "{what}: none can be made");
        assert_eq!(first(true, h.tid, b"eve", &credential(0xEE), code()), Out::err(outcome::NOT_READY), "{what}");
        assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::err(outcome::DENIED), "{what}");
        assert_eq!(login_asked(&[], h.tid, b"", &credential(0)), Out::err(outcome::DENIED), "{what}");
    }
    at_second(0);
    tidy();
}

/// **Wrong codes lock it, the right one among them; the lock lapses.**
///
/// **Canary.** Mutant `first-user-code-unlimited`: the right code is taken while locked.
#[test]
fn wrong_codes_lock_the_user() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    for _ in 0..azos_limits::LOGIN_MAX_FAILURES {
        assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code() ^ 1), Out::err(outcome::DENIED));
    }
    let n = azos_decision::total();
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::err(outcome::DENIED), "locked");
    assert_eq!(login_records(n)[0].2[2], 2, "recorded as locked out");
    at_second(100 + azos_limits::LOGIN_LOCKOUT_S as u64);
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::ok(1));
    at_second(0);
    tidy();
}

/// **Nobody is made where nobody may be: a build that opens, a topology with users, none read, a board with no root, a
/// medium that refuses the write, a name no row could have.**
///
/// **Canary.** Mutant `first-user-unwritten`: the user the medium refused logs in.
#[test]
fn first_user_needs_a_root() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    let cred = credential(0xA1);
    assert_eq!(first(false, h.tid, b"alice", &cred, code()), Out::err(outcome::UNSUPPORTED));
    let rows = table();
    assert_eq!(crate::first_user::first_in(true, Some(&rows), h.tid, &name(b"zoe"), &cred, code()), Out::err(outcome::NO_RESOURCE));
    assert_eq!(crate::first_user::first_in(true, None, h.tid, &name(b"zoe"), &cred, code()), Out::err(outcome::NOT_READY));
    assert_eq!(first(true, h.tid, b"bad name!", &cred, code()), Out::err(outcome::BAD_ARGUMENT));
    FAILS.store(true, Ordering::SeqCst);
    assert_eq!(first(true, h.tid, b"alice", &cred, code()), Out::err(outcome::NOT_READY));
    assert_eq!(crate::keys::take_login_grant(h.tid), None);
    assert_eq!(login_asked(&[], h.tid, b"alice", &cred), Out::err(outcome::DENIED));
    FAILS.store(false, Ordering::SeqCst);
    crate::keys::__keys_clear_for_tests();
    crate::keys::install_accounts(Accounts::new());
    crate::first_user::install(nobody(&seal()), keep);
    crate::link_key::set_link_key_read_hook(no_seed_hook);
    assert_eq!(first(true, h.tid, b"alice", &cred, code()), Out::err(outcome::NOT_READY), "no root, no code");
    at_second(0);
    tidy();
}

/// **A first user written with a flush the medium cannot confirm logs in from the next boot, not at this one, and no second
/// user is made meanwhile.**
///
/// Mutant `first-user-unconfirmed-used`.
#[test]
fn unconfirmed_first_user_waits() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    UNSURE.store(true, Ordering::SeqCst);
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::err(outcome::NOT_READY));
    assert_eq!(crate::keys::take_login_grant(h.tid), None);
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::err(outcome::DENIED), "keyed before it is durable");
    assert_eq!(first(true, h.tid, b"bob", &credential(0xB2), code()), Out::err(outcome::NOT_READY), "a second user");
    let (accounts, record) = KEPT.lock().unwrap().clone().unwrap();
    assert!(accounts.secret(2).is_none(), "bob reached the medium");
    crate::keys::__keys_clear_for_tests();
    crate::keys::install_accounts(accounts);
    crate::first_user::install(record, keep);
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1), "the next boot");
    at_second(0);
    tidy();
}

/// **While another writer holds the records the person is told busy, nothing is made and no code is counted; the next try makes
/// the user.**
///
/// Mutant `first-user-busy-not-said`.
#[test]
fn held_records_say_busy() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    HELD.store(true, Ordering::SeqCst);
    for _ in 0..azos_limits::LOGIN_MAX_FAILURES {
        assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::err(outcome::BUSY));
    }
    assert!(KEPT.lock().unwrap().is_none() && crate::keys::take_login_grant(h.tid).is_none(), "made while busy");
    HELD.store(false, Ordering::SeqCst);
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::ok(1), "the next try");
    assert_eq!(crate::keys::take_login_grant(h.tid), Some(1));
    at_second(0);
    tidy();
}

/// **The record provisioning writes for this seed (`tools/sign/companion_pin_provision.py`, whose test pins the same tag).**
#[test]
fn provisioning_and_kernel_agree() {
    let tag = &nobody(&seal())[LEN - 32..];
    assert_eq!(tag.iter().map(|b| format!("{b:02x}")).collect::<String>(), "940222642f43e12c49ec648bae6957d8781cf9a6aadf25de43685757c5c2e273");
}

/// **The record's bytes are pinned, and every one of them is under the seal.**
#[test]
fn changed_byte_opens_no_record() {
    let user = FirstUser { id: 7, name: name_bytes(b"alice"), public: [9; 32] };
    let record = user.seal(&[5; 32]);
    assert_eq!(FirstUser::open(&record, &[5; 32]), Some(Record::User(user)));
    assert_eq!(FirstUser::open(&nobody(&[5; 32]), &[5; 32]), Some(Record::Nobody));
    assert_eq!(FirstUser::open(&FirstUser { id: 0, ..user }.seal(&[5; 32]), &[5; 32]), None, "a user has an id");
    assert_eq!(FirstUser::open(&record, &[6; 32]), None, "another board");
    assert_eq!(FirstUser::open(&[0; LEN], &[5; 32]), None);
    for i in 0..LEN {
        let mut r = record;
        r[i] ^= 1;
        assert_eq!(FirstUser::open(&r, &[5; 32]), None, "byte {i}");
    }
    let mut sector = [0xEE; 512];
    azos_topology::first_user::into_sector(&mut sector, &record);
    assert_eq!(azos_topology::first_user::of_sector(&sector), record);
    assert!(sector.iter().filter(|&&b| b == 0xEE).count() >= 512 - LEN, "nothing else moved");
    assert!(azos_topology::first_user::AT >= azos_topology::device_record::BOOT_COUNT_AT + 16, "past the boot count");
}
