// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The first user of a device whose topology lists none (crates/core/syscall/src/first_user.rs).

use super::*;
use crate::first_user::Changes;
use azos_topology::first_user::{nobody, FirstUser, Made, Record, LEN};
use std::sync::atomic::{AtomicBool, AtomicU64};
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
pub(super) fn fresh() -> Holder {
    reset();
    crate::keys::install_accounts(Accounts::new());
    crate::first_user::install(nobody(&seal()), keep);
    *KEPT.lock().unwrap() = None;
    FAILS.store(false, Ordering::SeqCst);
    UNSURE.store(false, Ordering::SeqCst);
    HELD.store(false, Ordering::SeqCst);
    Holder::new(0, IMAGE_X, 44, CapPerms::EXEC, 0)
}

pub(super) fn code() -> u64 {
    ks::first_user_code(&boot_root()).unwrap()
}

pub(super) fn first(asked: bool, tid: u32, who: &[u8], cred: &[u8; 32], code: u64) -> Out<u64> {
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

use azos_topology::paired::Flush;
use azos_topology::ssh_key;

const DEVICE: [u8; 16] = [9; 16];
/// The SSH key record that reached the medium, and what is listed.
static SSH_KEPT: Mutex<[u8; ssh_key::LEN]> = Mutex::new(ssh_key::NONE);
static LISTED: Mutex<(String, [u8; 32])> = Mutex::new((String::new(), [0; 32]));
/// What a TPM would count; `u64::MAX`: it fails.
static COUNT: AtomicU64 = AtomicU64::new(0);

fn keep_ssh(make: &mut dyn FnMut() -> Option<[u8; ssh_key::LEN]>) -> Option<Flush> {
    if HELD.load(Ordering::SeqCst) {
        return None;
    }
    let Some(record) = make() else { return Some(Flush::Failed) };
    if FAILS.load(Ordering::SeqCst) {
        return Some(Flush::Failed);
    }
    *SSH_KEPT.lock().unwrap() = record;
    Some(if UNSURE.load(Ordering::SeqCst) { Flush::Unconfirmed } else { Flush::Durable })
}

fn count() -> Option<u64> {
    let n = COUNT.load(Ordering::SeqCst);
    (n != u64::MAX).then(|| COUNT.fetch_add(1, Ordering::SeqCst) + 1)
}

fn list(user: &str, key: &[u8; 32]) {
    *LISTED.lock().unwrap() = (user.into(), *key);
}

fn listed() -> (String, [u8; 32]) {
    LISTED.lock().unwrap().clone()
}

fn nobody_listed() -> (String, [u8; 32]) {
    (String::new(), [0; 32])
}

/// A device whose first user is alice, with no SSH key and no grant left.
fn with_alice() -> Holder {
    super::super::subtree_policy::topology();
    let h = fresh();
    at_second(100);
    *SSH_KEPT.lock().unwrap() = ssh_key::NONE;
    crate::first_user::install_ssh(ssh_key::NONE, DEVICE, keep_ssh);
    crate::first_user::install_ssh_show(list);
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::ok(1));
    assert_eq!(crate::keys::take_login_grant(h.tid), Some(1));
    h
}

fn set_key(tid: u32, key: &[u8; 32]) -> Out<()> {
    azos_sched::set_current_task_tid(tid);
    crate::first_user::set_ssh_key(true, Some(&[]), tid, key)
}

/// The passphrase, then the key.
fn give(h: &Holder, key: &[u8; 32]) -> Out<()> {
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    set_key(h.tid, key)
}

fn key_of(seed: u8) -> [u8; 32] {
    azos_crypto::ed25519::public_from_seed(&[seed; 32])
}

/// **A key is taken only right after the passphrase: with none, or a wrong one, nothing is written; one passphrase is good for
/// one change. Each answer is a `login` record.**
///
/// Mutants `ssh-key-any-passphrase`, `ssh-key-not-shown`.
#[test]
fn key_needs_fresh_passphrase() {
    let _g = serial();
    let h = with_alice();
    let n = azos_decision::total();
    assert_eq!(set_key(h.tid, &key_of(1)), Out::err(outcome::DENIED), "no passphrase");
    assert_eq!(login_records(n), vec![(REFUSE, 0, [8, 0, 1])]);
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA2)), Out::err(outcome::DENIED));
    assert_eq!(set_key(h.tid, &key_of(1)), Out::err(outcome::DENIED), "a wrong one");
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    let n = azos_decision::total();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert_eq!(login_records(n).last(), Some(&(ADMIT, 1, [8, 0, 0])));
    assert_eq!(listed(), ("alice".into(), key_of(1)));
    assert_eq!(set_key(h.tid, &key_of(2)), Out::err(outcome::DENIED), "the same passphrase again");
    assert_eq!(listed().1, key_of(1));
    let rw = Holder::new(0, IMAGE_X, 45, CapPerms::READ.union(CapPerms::WRITE), 0);
    assert_eq!(rw.client().ssh_key(words(&key_of(1))).unwrap(), Out::err(outcome::DENIED), "READ and WRITE are not EXEC");
    at_second(0);
    tidy();
}

/// Mutant `ssh-key-any-grant`.
#[test]
fn other_user_sets_no_key() {
    let _g = serial();
    let h = with_alice();
    assert!(azos_sched::domain::arm_login_grant(h.doms[0], 2, 200));
    assert_eq!(set_key(h.tid, &key_of(1)), Out::err(outcome::DENIED));
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    assert_eq!(crate::keys::take_login_grant(h.tid), None, "a refusal leaves no grant");
    at_second(0);
    tidy();
}

/// **The key outlives a restart, on its own device; it goes with the account.**
///
/// Mutant `ssh-key-outlives-account`.
#[test]
fn erased_account_lists_no_key() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let (accounts, record) = KEPT.lock().unwrap().clone().unwrap();
    let kept = *SSH_KEPT.lock().unwrap();
    let boot = |accounts: Accounts, device: [u8; 16]| {
        crate::keys::__keys_clear_for_tests();
        crate::keys::install_accounts(accounts);
        crate::first_user::install(record, keep);
        crate::first_user::install_ssh(kept, device, keep_ssh);
        crate::first_user::install_ssh_show(list);
        listed()
    };
    assert_eq!(boot(accounts.clone(), DEVICE), ("alice".into(), key_of(1)), "after a restart");
    assert_eq!(boot(accounts, [8; 16]), nobody_listed(), "another device");
    assert_eq!(boot(Accounts::new(), DEVICE), nobody_listed(), "the account is erased");
    assert_eq!(set_key(h.tid, &key_of(2)), Out::err(outcome::NO_RESOURCE));
    at_second(0);
    tidy();
}

/// **The accounts are cleared and the machine is given to somebody else: the next first user has the number of the last one and
/// not its key.**
///
/// Mutants `ssh-key-for-next-owner`, `ssh-key-any-number`.
#[test]
fn next_owner_has_no_old_key() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let old = *SSH_KEPT.lock().unwrap();
    crate::keys::install_accounts(Accounts::new());
    crate::first_user::install(nobody(&seal()), keep);
    *KEPT.lock().unwrap() = None;
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA3), code()), Out::ok(1), "the same name and number");
    assert!(crate::first_user::held_ssh_key(Some(&[])).is_none(), "before a restart");
    crate::first_user::install_ssh(old, DEVICE, keep_ssh);
    assert!(crate::first_user::held_ssh_key(Some(&[])).is_none(), "after one");

    let mut mine = ks::first_user_key(&boot_root(), ks::SSH_KEY_SEAL).unwrap();
    assert!(crate::keys::bind_to_account(1, &mut mine));
    for (id, is_held) in [(1, true), (2, false)] {
        let record = ssh_key::SshKey::of(id, &key_of(1)).unwrap().seal(0, &DEVICE, &mine);
        crate::first_user::install_ssh(record, DEVICE, keep_ssh);
        assert_eq!(crate::first_user::held_ssh_key(Some(&[])).is_some(), is_held, "the key of user {id}");
    }
    at_second(0);
    tidy();
}

/// **Where a TPM counts the changes, a removed key stays removed with the old disk put back, and when the disk fails.**
///
/// Mutants `ssh-key-count-ignored`, `ssh-key-counted-removal-unsure`, `ssh-key-uncounted-removal-told`.
#[test]
fn old_disk_brings_no_key_back() {
    let _g = serial();
    let h = with_alice();
    COUNT.store(5, Ordering::SeqCst);
    crate::first_user::install_changes(Changes::Counted(5), count);
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let old = *SSH_KEPT.lock().unwrap();
    crate::first_user::install_ssh(old, DEVICE, keep_ssh);
    assert!(crate::first_user::held_ssh_key(Some(&[])).is_some(), "its own change");
    FAILS.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &[0; 32]), Out::ok(()), "the count alone ends it");
    FAILS.store(false, Ordering::SeqCst);
    assert_eq!(*SSH_KEPT.lock().unwrap(), old, "still on the disk");
    crate::first_user::install_ssh(old, DEVICE, keep_ssh);
    assert!(crate::first_user::held_ssh_key(Some(&[])).is_none());

    assert_eq!(give(&h, &key_of(2)), Out::ok(()));
    let (old, number) = (*SSH_KEPT.lock().unwrap(), COUNT.swap(u64::MAX, Ordering::SeqCst));
    let n = azos_decision::total();
    assert_eq!(give(&h, &[0; 32]), Out::err(outcome::FAULT), "the TPM did not count the removal");
    assert_eq!(login_records(n).last(), Some(&(REFUSE, 1, [9, 0, 6])));
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    crate::first_user::install_changes(Changes::Counted(number), count);
    crate::first_user::install_ssh(old, DEVICE, keep_ssh);
    assert!(crate::first_user::held_ssh_key(Some(&[])).is_some(), "what the person was told: an old copy may bring it back");
    assert_eq!(give(&h, &key_of(3)), Out::err(outcome::FAULT), "a TPM that does not count");
    assert_eq!(listed(), nobody_listed());
    at_second(0);
    tidy();
}

/// **A key set while nothing counted opens on no machine whose TPM counts, and while the TPM does not answer no key does.**
///
/// Mutant `ssh-key-silent-tpm-trusted`.
#[test]
fn silent_tpm_opens_no_key() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let held = || crate::first_user::held_ssh_key(Some(&[])).is_some();
    assert!(held(), "no TPM");
    crate::first_user::install_changes(Changes::Silent, count);
    assert!(!held(), "a TPM that does not answer");
    crate::first_user::install_changes(Changes::Counted(1), count);
    assert!(!held(), "a TPM that counts");
    crate::first_user::install_changes(Changes::Silent, count);
    COUNT.store(7, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::ok(()), "it answers again");
    assert!(held());
    at_second(0);
    tidy();
}

/// **A TPM the firmware names and that does not start, or does not answer, is not a machine without one: there a key set where
/// nothing counted does not open, no key can be set, and a removal is not told as done.**
///
/// Mutants `ssh-key-failed-tpm-is-none`, `ssh-key-count-zero-trusted`.
#[test]
fn failed_tpm_is_not_no_tpm() {
    use crate::first_user::changes;
    for (found, started, answer, said) in [
        (false, false, None, Changes::NoTpm),
        (true, false, None, Changes::Silent),
        (true, true, None, Changes::Silent),
        (true, true, Some(0), Changes::Silent),
        (true, true, Some(1), Changes::Counted(1)),
        (true, true, Some(9), Changes::Counted(9)),
        (true, false, Some(9), Changes::Silent),
        (false, true, None, Changes::Silent),
        (false, false, Some(9), Changes::Silent),
    ] {
        assert_eq!(changes(found, started, answer), said, "found {found}, started {started}, answer {answer:?}");
    }
    let _g = serial();
    let h = with_alice();
    let held = || crate::first_user::held_ssh_key(Some(&[])).is_some();
    crate::first_user::install_changes(changes(false, false, None), count);
    assert!(!crate::first_user::counts_changes());
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert!(held(), "no TPM");
    let old = *SSH_KEPT.lock().unwrap();
    crate::first_user::install_changes(changes(true, false, None), count);
    assert!(crate::first_user::counts_changes() && !held(), "a TPM that did not start");
    COUNT.store(u64::MAX, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::FAULT));
    crate::first_user::install_ssh(old, DEVICE, keep_ssh);
    assert_eq!(give(&h, &[0; 32]), Out::err(outcome::FAULT), "the removal is not counted");
    at_second(0);
    tidy();
}

/// **A key that changes while a login is being kept, after [`crate::login_proof::end_user`] looked, leaves no session and no grant.**
///
/// Mutants `ssh-key-session-not-looked-at-again`, `ssh-key-grant-not-looked-at-again`.
#[test]
fn key_changed_during_login_keeps_nothing() {
    use super::login_proof::{prove, ssh_key as public, ssh_proof};
    use azos_devif::keys::report_kind::KEY;
    let _g = serial();
    let h = with_alice();
    let proof = ssh_proof(b"alice", b"alice", 1);
    let admit = || crate::keys::report_in(Some(&[]), h.tid, KEY, true, 1, 0, &name(b"alice"));
    let gone = || crate::first_user::install_ssh(ssh_key::NONE, DEVICE, keep_ssh);
    assert_eq!(give(&h, &public(b"alice")), Out::ok(()));
    assert_eq!(prove(&[], h.tid, b"alice", &proof), Out::ok(()));
    gone();
    let n = azos_decision::total();
    assert_eq!(admit(), Out::err(outcome::DENIED));
    assert_eq!(login_records(n).last().map(|r| r.0), Some(REFUSE));
    assert!(crate::login_proof::session(h.tid).is_none());

    assert_eq!(give(&h, &public(b"alice")), Out::ok(()));
    assert_eq!(prove(&[], h.tid, b"alice", &proof), Out::ok(()));
    assert_eq!(admit(), Out::ok(()));
    gone();
    assert_eq!(crate::keys::grant_in(Some(&[]), h.tid, &name(b"alice")), Out::err(outcome::DENIED));
    assert_eq!(crate::keys::take_login_grant(h.tid), None);
    at_second(0);
    tidy();
}

/// **The key a user set on the console logs that user in, and nobody else. Another key, or none, ends what the old one opened.**
///
/// Mutants `ssh-key-opens-nothing`, `ssh-key-session-stays`.
#[test]
fn console_key_logs_in_until_changed() {
    use super::login_proof::{prove, ssh_key as public, ssh_proof};
    use azos_devif::keys::report_kind::KEY;
    let _g = serial();
    let h = with_alice();
    let proof = ssh_proof(b"alice", b"alice", 1);
    let admit = || crate::keys::report_in(Some(&[]), h.tid, KEY, true, 1, 0, &name(b"alice"));
    let grant = || crate::keys::grant_in(Some(&[]), h.tid, &name(b"alice"));
    assert_eq!(prove(&[], h.tid, b"alice", &proof), Out::err(outcome::DENIED), "no key yet");
    assert_eq!(give(&h, &public(b"alice")), Out::ok(()));
    assert_eq!(prove(&[], h.tid, b"bob", &ssh_proof(b"alice", b"bob", 1)), Out::err(outcome::DENIED), "nobody is bob");
    assert_eq!(prove(&[], h.tid, b"alice", &ssh_proof(b"bob", b"alice", 1)), Out::err(outcome::DENIED), "another key");
    assert_eq!(prove(&[], h.tid, b"alice", &proof), Out::ok(()));
    assert_eq!((admit(), grant()), (Out::ok(()), Out::ok(1)));

    assert_eq!(give(&h, &key_of(2)), Out::ok(()));
    assert_eq!(grant(), Out::err(outcome::DENIED), "the session of the key before it");
    assert_eq!(prove(&[], h.tid, b"alice", &proof), Out::err(outcome::DENIED), "the key before it");
    assert_eq!(give(&h, &public(b"alice")), Out::ok(()));
    assert_eq!(prove(&[], h.tid, b"alice", &proof), Out::ok(()));
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    assert_eq!(admit(), Out::err(outcome::DENIED), "removed between the proof and the login");
    at_second(0);
    tidy();
}

/// Mutant `ssh-key-given-contained`.
#[test]
fn containment_takes_keys_and_gives_none() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    azos_caps::cap::degraded_set(true);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::REFUSED), "and says why");
    assert_eq!(listed().1, key_of(1));
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    azos_caps::cap::degraded_set(false);
    assert_eq!(listed(), nobody_listed());
    at_second(0);
    tidy();
}

/// Mutant `ssh-key-beside-row`.
#[test]
fn signed_row_replaces_console_key() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let rows = table();
    assert!(crate::first_user::held_ssh_key(Some(&rows[1..])).is_some(), "a row of another name");
    assert!(crate::first_user::held_ssh_key(Some(&rows)).is_none(), "a row of alice's");
    assert!(crate::first_user::held_ssh_key(None).is_none(), "no topology");
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    assert_eq!(crate::first_user::set_ssh_key(true, Some(&rows), h.tid, &key_of(2)), Out::err(outcome::NO_RESOURCE));
    at_second(0);
    tidy();
}

/// **A change the medium cannot confirm lists no key, one while the records are held changes nothing, and zeros remove it. Only
/// a change that was kept is recorded as made, and one that failed is told from one that may still arrive.**
///
/// Mutants `ssh-key-unconfirmed-listed`, `ssh-key-recorded-before`, `ssh-key-failed-as-unsure`.
#[test]
fn unconfirmed_key_is_not_listed() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &[0; 32]), Out::ok(()), "none to remove");
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let one = core::array::from_fn(|i| u8::from(i == 0));
    assert_eq!(give(&h, &one), Out::err(outcome::BAD_ARGUMENT), "a point of small order");
    // The passphrase's own record, then the change's.
    let only = |n: u64, method: u64| {
        let mut r = login_records(n);
        assert_eq!(r.remove(0).0, ADMIT);
        assert_eq!(r, vec![(REFUSE, 1, [method, 0, 6])]);
    };
    let n = azos_decision::total();
    HELD.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::BUSY));
    HELD.store(false, Ordering::SeqCst);
    only(n, 8);
    assert_eq!(listed().1, key_of(1));
    let n = azos_decision::total();
    UNSURE.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::NOT_READY));
    UNSURE.store(false, Ordering::SeqCst);
    only(n, 8);
    assert_eq!(listed(), nobody_listed());
    assert_eq!(give(&h, &key_of(3)), Out::ok(()));
    let n = azos_decision::total();
    FAILS.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &[0; 32]), Out::err(outcome::FAULT), "it may be back at the next boot");
    FAILS.store(false, Ordering::SeqCst);
    only(n, 9);
    let n = azos_decision::total();
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    assert_eq!(login_records(n).last(), Some(&(ADMIT, 1, [9, 0, 0])));
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    assert_eq!(crate::first_user::set_ssh_key(false, Some(&[]), h.tid, &key_of(1)), Out::err(outcome::UNSUPPORTED));
    at_second(0);
    tidy();
}
