// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The first user of a device whose topology lists none (crates/core/syscall/src/first_user.rs).

use super::*;
use crate::first_user::Changes;
use azos_decision::numbers::KeyAct;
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
    let grant = crate::keys::take_grant(h.tid).map(|g| (g.root, g.origin));
    assert_eq!(grant, Some((1, azos_sched::domain::LoginOrigin::Console)), "a session at the console");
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
/// Mutants `first-user-unconfirmed-used`, `first-user-unconfirmed-as-unwritten`.
#[test]
fn unconfirmed_first_user_waits() {
    let _g = serial();
    let h = fresh();
    at_second(100);
    UNSURE.store(true, Ordering::SeqCst);
    assert_eq!(first(true, h.tid, b"alice", &credential(0xA1), code()), Out::err(outcome::FAULT), "written: not the answer of one that was not");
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
/// The SSH key records that reached the medium, and what is listed.
static SSH_KEPT: Mutex<[u8; ssh_key::LEN]> = Mutex::new(ssh_key::NONE);
static LISTED: Mutex<(String, [u8; 32])> = Mutex::new((String::new(), [0; 32]));
/// What a TPM would count; `u64::MAX`: it fails.
static COUNT: AtomicU64 = AtomicU64::new(0);

/// What the recorder was told, whether it keeps it, and the medium's record and the TPM's count when a change was about to come.
static TOLD: Mutex<Vec<(KeyAct, u32, u64, Option<bool>)>> = Mutex::new(Vec::new());
static DEAF: AtomicBool = AtomicBool::new(false);
static BEFORE: Mutex<([u8; ssh_key::LEN], u64)> = Mutex::new((ssh_key::NONE, 0));

fn tell(act: KeyAct, user: u32, key: u64, end: Option<bool>) -> bool {
    if end.is_none() {
        *BEFORE.lock().unwrap() = (*SSH_KEPT.lock().unwrap(), COUNT.load(Ordering::SeqCst));
    }
    TOLD.lock().unwrap().push((act, user, key, end));
    !DEAF.load(Ordering::SeqCst)
}

fn told() -> Vec<(KeyAct, u32, u64, Option<bool>)> {
    core::mem::take(&mut *TOLD.lock().unwrap())
}

/// The `key-change` records past `mark`, as [`login_records`] gives the others.
fn key_records(mark: u64) -> Vec<(u8, u32, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::KeyChange as u8 && r.seq > mark {
            v.push((r.verdict, r.subject, r.n));
        }
    });
    v
}

fn id_of(seed: u8) -> u64 {
    u64::from_be_bytes(azos_crypto::sha256::sha256(&key_of(seed))[..8].try_into().unwrap())
}

/// Writes the medium takes before it fails.
static PUTS_LEFT: AtomicU64 = AtomicU64::new(u64::MAX);
/// The medium and the TPM's count after each write and each count.
static STATES: Mutex<Vec<State>> = Mutex::new(Vec::new());

fn keep_ssh(change: &mut dyn FnMut(ssh_key::Put<'_>) -> Flush) -> Option<Flush> {
    if HELD.load(Ordering::SeqCst) {
        return None;
    }
    Some(change(&mut |records| {
        let left = PUTS_LEFT.load(Ordering::SeqCst);
        if FAILS.load(Ordering::SeqCst) || left == 0 {
            return Flush::Failed;
        }
        PUTS_LEFT.store(if left == u64::MAX { left } else { left - 1 }, Ordering::SeqCst);
        *SSH_KEPT.lock().unwrap() = *records;
        STATES.lock().unwrap().push(state());
        if UNSURE.load(Ordering::SeqCst) { Flush::Unconfirmed } else { Flush::Durable }
    }))
}

fn count() -> Option<u64> {
    let n = COUNT.load(Ordering::SeqCst);
    if n == u64::MAX {
        return None;
    }
    COUNT.store(n + 1, Ordering::SeqCst);
    STATES.lock().unwrap().push(state());
    Some(n + 1)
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
pub(super) fn with_alice() -> Holder {
    super::super::subtree_policy::topology();
    let h = fresh();
    at_second(100);
    *SSH_KEPT.lock().unwrap() = ssh_key::NONE;
    DEAF.store(false, Ordering::SeqCst);
    PUTS_LEFT.store(u64::MAX, Ordering::SeqCst);
    told();
    crate::first_user::install_ssh_change(tell);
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
pub(super) fn give(h: &Holder, key: &[u8; 32]) -> Out<()> {
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    set_key(h.tid, key)
}

pub(super) fn key_of(seed: u8) -> [u8; 32] {
    azos_crypto::ed25519::public_from_seed(&[seed; 32])
}

/// **A key is taken only right after the passphrase: with none, or a wrong one, nothing is written; one passphrase is good for
/// one change. Each answer is a `key-change` record, and none a `login` one.**
///
/// Mutants `ssh-key-any-passphrase`, `ssh-key-not-shown`, `key-change-as-login`.
#[test]
fn key_needs_fresh_passphrase() {
    let _g = serial();
    let h = with_alice();
    let n = azos_decision::total();
    assert_eq!(set_key(h.tid, &key_of(1)), Out::err(outcome::DENIED), "no passphrase");
    assert_eq!((login_records(n), key_records(n)), (vec![], vec![(REFUSE, 0, [5, id_of(1), 1])]));
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA2)), Out::err(outcome::DENIED));
    assert_eq!(set_key(h.tid, &key_of(1)), Out::err(outcome::DENIED), "a wrong one");
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    let n = azos_decision::total();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert_eq!(login_records(n), vec![(ADMIT, 1, [4, 1, 0])], "the passphrase's own");
    assert_eq!(key_records(n), vec![(ADMIT, 1, [5, id_of(1), 0])]);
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
    assert!(crate::keys::arm(h.doms[0], h.tid, 2, azos_sched::domain::LoginOrigin::Console, 100));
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
        crate::first_user::install_ssh(ssh_key::both(Some(record), None), DEVICE, keep_ssh);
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
    assert_eq!(key_records(n), vec![(REFUSE, 1, [6, id_of(2), 3])]);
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

/// Mutants `ssh-key-silent-unrecorded`, `ssh-key-late-count-unrecorded`.
#[test]
fn lost_count_is_recorded() {
    use crate::first_user::count_verdict;
    use azos_decision::Verdict;
    for (said, tries, recorded) in [
        (Changes::Silent, 1, Some(Verdict::Refuse)),
        (Changes::Silent, 3, Some(Verdict::Refuse)),
        (Changes::Counted(4), 1, None),
        (Changes::Counted(4), 2, Some(Verdict::Admit)),
        (Changes::NoTpm, 1, None),
    ] {
        assert_eq!(count_verdict(said, tries), recorded, "{said:?} after {tries}");
    }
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
    // Beside the passphrase's own record.
    let only = |n: u64, act: u64, key: u64| {
        assert_eq!((login_records(n).len(), key_records(n)), (1, vec![(REFUSE, 1, [act, key, 3])]));
    };
    let n = azos_decision::total();
    HELD.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::BUSY));
    HELD.store(false, Ordering::SeqCst);
    only(n, 5, id_of(2));
    assert_eq!(listed().1, key_of(1));
    let n = azos_decision::total();
    UNSURE.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::NOT_READY));
    UNSURE.store(false, Ordering::SeqCst);
    only(n, 5, id_of(2));
    assert_eq!(listed(), nobody_listed());
    assert_eq!(give(&h, &key_of(3)), Out::ok(()));
    let n = azos_decision::total();
    FAILS.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &[0; 32]), Out::err(outcome::FAULT), "it may be back at the next boot");
    FAILS.store(false, Ordering::SeqCst);
    only(n, 6, id_of(3));
    let n = azos_decision::total();
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    assert_eq!(key_records(n), vec![(ADMIT, 1, [6, 0, 0])]);
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    assert_eq!(login_asked(&[], h.tid, b"alice", &credential(0xA1)), Out::ok(1));
    assert_eq!(crate::first_user::set_ssh_key(false, Some(&[]), h.tid, &key_of(1)), Out::err(outcome::UNSUPPORTED));
    at_second(0);
    tidy();
}

/// **The recorder hears of a change before the TPM counts it and before the medium is written, and that it is over only once it is
/// known to be made. One that failed stays open.**
///
/// Mutants `key-change-ssh-told-late`, `key-change-ssh-closed-unsure`.
#[test]
fn key_change_told_before_made() {
    let _g = serial();
    let h = with_alice();
    COUNT.store(5, Ordering::SeqCst);
    crate::first_user::install_changes(Changes::Counted(5), count);
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert_eq!(*BEFORE.lock().unwrap(), (ssh_key::NONE, 5), "nothing had changed yet");
    assert_eq!(told(), vec![(KeyAct::SshKeySet, 1, id_of(1), None), (KeyAct::SshKeySet, 1, id_of(1), Some(true))]);
    FAILS.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::FAULT));
    FAILS.store(false, Ordering::SeqCst);
    assert_eq!(told(), vec![(KeyAct::SshKeySet, 1, id_of(2), None)]);
    HELD.store(true, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::BUSY));
    HELD.store(false, Ordering::SeqCst);
    assert_eq!(told(), vec![], "nothing was about to change");
    at_second(0);
    tidy();
}

/// **A change the recorder cannot keep sets no key and leaves the one before as it was; a removal goes on, because the key may be
/// stolen.**
///
/// Mutants `key-change-ssh-untold-set`, `key-change-ssh-untold-removal`.
#[test]
fn unkept_intent_sets_no_key() {
    let _g = serial();
    let h = with_alice();
    COUNT.store(5, Ordering::SeqCst);
    crate::first_user::install_changes(Changes::Counted(5), count);
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let (kept, counted) = (*SSH_KEPT.lock().unwrap(), COUNT.load(Ordering::SeqCst));
    told();
    DEAF.store(true, Ordering::SeqCst);
    let n = azos_decision::total();
    assert_eq!(give(&h, &key_of(2)), Out::err(outcome::BUSY));
    assert_eq!(key_records(n), vec![(REFUSE, 1, [5, id_of(2), 4])]);
    assert_eq!((*SSH_KEPT.lock().unwrap(), COUNT.load(Ordering::SeqCst), listed().1), (kept, counted, key_of(1)));
    assert_eq!(told().last(), Some(&(KeyAct::SshKeySet, 1, id_of(2), Some(false))));
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    assert_eq!((*SSH_KEPT.lock().unwrap(), listed()), (ssh_key::NONE, nobody_listed()));
    DEAF.store(false, Ordering::SeqCst);
    at_second(0);
    tidy();
}

type State = ([u8; ssh_key::LEN], u64);

/// A boot on that disk and that count.
fn boot_on((records, counted): State) {
    COUNT.store(counted, Ordering::SeqCst);
    crate::first_user::install_changes(Changes::Counted(counted), count);
    crate::first_user::install_ssh(records, DEVICE, keep_ssh);
}

fn key_held() -> Option<[u8; 32]> {
    crate::first_user::held_ssh_key(Some(&[])).map(|(_, k)| *k.key())
}

fn state() -> State {
    (*SSH_KEPT.lock().unwrap(), COUNT.load(Ordering::SeqCst))
}

/// Alice's key 1, then what a power cut leaves after each step of its change to key 2.
fn cut_swap() -> (Holder, Vec<State>) {
    let h = with_alice();
    boot_on((ssh_key::NONE, 5));
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    let mut cuts = vec![state()];
    STATES.lock().unwrap().clear();
    assert_eq!(give(&h, &key_of(2)), Out::ok(()));
    cuts.append(&mut STATES.lock().unwrap());
    (h, cuts)
}

/// **Whatever the step of a change the power goes at, the old key or the new one logs in, and the next boot says rightly which. While
/// the TPM does not answer, nobody can say.**
///
/// Mutants `ssh-key-old-not-ahead`, `ssh-key-new-not-ahead`, `key-change-ssh-any-key`, `key-change-ssh-silent-tpm`,
/// `key-change-none-left-unseen`.
#[test]
fn cut_key_change_told_right() {
    let _g = serial();
    let (_h, cuts) = cut_swap();
    let mut held = vec![];
    for &cut in &cuts {
        boot_on(cut);
        assert!(crate::first_user::has_ssh_key(), "no key at count {}", cut.1);
        let is_new = key_held() == Some(key_of(2));
        assert!(is_new || key_held() == Some(key_of(1)));
        assert_eq!(crate::first_user::end_ssh_change(KeyAct::SshKeySet, 1, id_of(2)), Some(is_new));
        assert_eq!(key_held(), Some(key_of(1 + u8::from(is_new))), "what was told");
        held.push(is_new);
    }
    assert_eq!(held, [false, false, false, false, true, true], "before, then written, counted, written, counted, written");
    boot_on((cuts[0].0, cuts[5].1));
    assert!(!crate::first_user::has_ssh_key(), "an old disk");
    crate::first_user::install_changes(Changes::Silent, count);
    assert_eq!(crate::first_user::end_ssh_change(KeyAct::SshKeyRemoved, 1, id_of(2)), None);
    at_second(0);
    tidy();
}

/// **After a change was cut anywhere, a removal, one that was itself cut and that the next boot ends, or another key leaves nothing to
/// put back: no disk the machine had until then brings a key it no longer has.**
///
/// Mutants `ssh-key-removal-counts-once`, `ssh-key-set-counts-once`, `key-change-removal-half-counted`.
#[test]
fn cut_change_leaves_nothing_back() {
    let _g = serial();
    let (h, cuts) = cut_swap();
    let no_way_back = |last: usize, what: &str| {
        let now = COUNT.load(Ordering::SeqCst);
        for (at, old) in cuts[..=last].iter().enumerate() {
            boot_on((old.0, now));
            assert_eq!(key_held(), None, "{what}: the disk of step {at}");
        }
    };
    for (at, &cut) in cuts.iter().enumerate() {
        boot_on(cut);
        assert_eq!(give(&h, &[0; 32]), Out::ok(()));
        no_way_back(at, "removed");
        boot_on((ssh_key::NONE, cut.1 + 1));
        assert_eq!(crate::first_user::end_ssh_change(KeyAct::SshKeyRemoved, 1, id_of(1)), Some(true));
        no_way_back(at, "a removal cut between its counts");
        for disk in [cut.0, ssh_key::NONE] {
            boot_on((disk, cut.1));
            assert_eq!(give(&h, &key_of(3)), Out::ok(()));
            assert_eq!(key_held(), Some(key_of(3)));
            no_way_back(at, "another key");
        }
    }
    at_second(0);
    tidy();
}

/// Ends that change and gives what a power cut leaves after each step of the end.
fn end_cut(act: KeyAct, id: u64) -> (Option<bool>, Vec<State>) {
    STATES.lock().unwrap().clear();
    let said = crate::first_user::end_ssh_change(act, 1, id);
    (said, core::mem::take(&mut *STATES.lock().unwrap()))
}

/// **A key told as not set, or removed, opens at no later count on any disk the machine had, and the boot that ends the change may be
/// cut as well: the old key stays, or the removal is made by the next one. An end that is not kept is not told while the disk holds
/// the refused key.**
///
/// Mutants `key-change-left-ahead`, `key-change-removal-not-ended`, `key-change-unkept-end-told`.
#[test]
fn refused_key_never_comes() {
    let _g = serial();
    let (h, cuts) = cut_swap();
    let left = cuts[3];
    boot_on((left.0, left.1 + 1));
    assert_eq!(key_held(), Some(key_of(2)), "what a cut change leaves for the next count");
    let gone = |disks: &[State], what: &str| {
        let now = COUNT.load(Ordering::SeqCst);
        for (at, disk) in disks.iter().enumerate() {
            for count in now..now + 3 {
                boot_on((disk.0, count));
                assert_ne!(key_held(), Some(key_of(2)), "{what}: the disk of step {at}, count {count}");
            }
        }
        COUNT.store(now, Ordering::SeqCst);
    };
    for (at, &cut) in cuts[..4].iter().enumerate() {
        boot_on(cut);
        let (said, steps) = end_cut(KeyAct::SshKeySet, id_of(2));
        assert_eq!((said, key_held()), (Some(false), Some(key_of(1))));
        for &step in &steps {
            boot_on(step);
            assert_eq!(key_held(), Some(key_of(1)), "the end was cut");
            assert_eq!(end_cut(KeyAct::SshKeySet, id_of(2)).0, Some(false));
            gone(&cuts[..=at], "ended at the second try");
        }
        boot_on(cut);
        end_cut(KeyAct::SshKeySet, id_of(2));
        gone(&cuts[..=at], "not set");
    }
    for counted in 0..2 {
        boot_on((left.0, left.1 + counted));
        assert_eq!(end_cut(KeyAct::SshKeyRemoved, id_of(1)).0, Some(true));
        assert_eq!((key_held(), listed(), *SSH_KEPT.lock().unwrap()), (None, nobody_listed(), ssh_key::NONE));
        gone(&cuts[..=3], "a removal cut after that change");
    }
    FAILS.store(true, Ordering::SeqCst);
    boot_on(left);
    assert_eq!(end_cut(KeyAct::SshKeySet, id_of(2)).0, None, "its record is there");
    boot_on(cuts[2]);
    assert_eq!(end_cut(KeyAct::SshKeySet, id_of(2)).0, Some(false), "it never was");
    FAILS.store(false, Ordering::SeqCst);

    boot_on((ssh_key::NONE, 5));
    STATES.lock().unwrap().clear();
    assert_eq!(give(&h, &key_of(2)), Out::ok(()));
    let first = core::mem::take(&mut *STATES.lock().unwrap());
    boot_on(first[1]);
    assert_eq!(key_held(), None, "the first key, written and not counted");
    assert_eq!(end_cut(KeyAct::SshKeySet, id_of(2)).0, Some(false));
    gone(&first, "a first key");
    at_second(0);
    tidy();
}

/// **With no TPM the boot makes a removal that was cut, and touches nothing for a key that was not set. The change of an account that is
/// gone takes nothing from the one that is there.**
///
/// Mutants `key-change-uncounted-removal-left`, `key-change-other-user-ended`.
#[test]
fn uncounted_removal_is_made() {
    let _g = serial();
    let h = with_alice();
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert_eq!(end_cut(KeyAct::SshKeySet, id_of(2)), (Some(false), vec![]));
    assert_eq!(end_cut(KeyAct::SshKeyRemoved, id_of(1)).0, Some(true));
    assert_eq!((key_held(), *SSH_KEPT.lock().unwrap()), (None, ssh_key::NONE));
    assert_eq!(end_cut(KeyAct::SshKeyRemoved, id_of(1)), (Some(true), vec![]), "nothing left to remove");

    boot_on((ssh_key::NONE, 5));
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert_eq!(crate::first_user::end_ssh_change(KeyAct::SshKeyRemoved, 2, id_of(2)), Some(true));
    assert_eq!(key_held(), Some(key_of(1)));
    at_second(0);
    tidy();
}

/// **A new key the disk does not take, or does not confirm, leaves the old one logging in, now and at the next boot; one that is
/// there and counted stands when the last write fails.**
///
/// Mutants `ssh-key-counted-unconfirmed`, `ssh-key-last-write-decides`.
#[test]
fn failed_swap_keeps_old_key() {
    let _g = serial();
    let h = with_alice();
    boot_on((ssh_key::NONE, 5));
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    for fault in [&FAILS, &UNSURE] {
        fault.store(true, Ordering::SeqCst);
        let counted = COUNT.load(Ordering::SeqCst);
        assert_eq!(give(&h, &key_of(2)), Out::err(outcome::FAULT));
        fault.store(false, Ordering::SeqCst);
        assert_eq!((COUNT.load(Ordering::SeqCst), listed().1), (counted, key_of(1)));
        boot_on(state());
        assert_eq!(key_held(), Some(key_of(1)), "the next boot");
    }
    PUTS_LEFT.store(2, Ordering::SeqCst);
    assert_eq!(give(&h, &key_of(2)), Out::ok(()), "only the write that takes the old one off failed");
    PUTS_LEFT.store(u64::MAX, Ordering::SeqCst);
    assert_eq!(listed().1, key_of(2));
    boot_on(state());
    assert_eq!(key_held(), Some(key_of(2)));
    at_second(0);
    tidy();
}
