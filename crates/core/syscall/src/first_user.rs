// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The first user of a device whose topology lists none, made on the console with the device's own code (Kconfig
//! `CONSOLE_FIRST_USER`). The code comes from the board's root: it is on the device's label, or on the trusted screen of a
//! machine that made its own identity, and in no store.

use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::keystore::{self as ks, Backend};
use azos_decision::numbers::{record_key_change, KeyAct, KeyWhy, LoginWhy};
use azos_decision::Verdict;
use azos_devif::keys::NAME_WORDS;
use azos_devif::{outcome, Out};
use azos_sched::domain::LoginOrigin;
use azos_sync::SpinLock;
use azos_topology::accounts::Accounts;
use azos_topology::device_record::DEVICE_ID_LEN;
use azos_topology::first_user::{FirstUser, Made, Record, LEN};
use azos_topology::paired::Flush;
use azos_topology::ssh_key::{self, Put, SshKey};
use azos_topology::types::{LoginSpec, LOGIN_ID_MAX};
use azos_topology::MaybeStr;

use crate::keys::{
    account_kept, bind_to_account, bytes_of, install_accounts, login_name_ok, login_rows, now_s, record_login, root_for, take_login_grant, LoginRows, Root,
    LOGIN_NAME_MAX,
};

/// The record as the medium holds it. Opened at each use: the board's root may come after it.
static RECORD: SpinLock<Option<[u8; LEN]>> = SpinLock::new(None);
/// Wrong codes in a row, and the second the lock lapses (0: not locked).
static CODES: SpinLock<(u32, u64)> = SpinLock::new((0, 0));

/// Writes the accounts on the medium with the first user the closure adds, then the record it returns ([`azos_topology::first_user::make`]).
pub type Store = fn(&mut dyn FnMut(&mut Accounts) -> Option<[u8; LEN]>) -> Made;

azos_common::ro_hook! {
    static STORE: Store;
}

/// The SSH key's records as the medium holds them, and the device it is bound to. Opened at each use, as [`RECORD`] is.
static SSH: SpinLock<Option<([u8; ssh_key::LEN], [u8; DEVICE_ID_LEN])>> = SpinLock::new(None);

/// Lets the closure write the records on the medium ([`azos_topology::ssh_key::write`]).
pub type SshStore = fn(&mut dyn FnMut(Put<'_>) -> Flush) -> Option<Flush>;
/// Lists the user and its key for whoever serves SSH; an empty name and zeros: none.
pub type SshShow = fn(&str, &[u8; 32]);

azos_common::ro_hook! {
    static SSH_STORE: SshStore;
}
azos_common::ro_hook! {
    static SSH_SHOW: SshShow;
}

/// Hears that the key of a user is about to change (`None`), before anything of it does, and then whether it did. The third
/// argument is [`key_id`]. False for a change that is about to come: the medium does not hold it.
pub type SshChange = fn(KeyAct, u32, u64, Option<bool>) -> bool;

azos_common::ro_hook! {
    static SSH_CHANGE: SshChange;
}

/// Called once by the boot, before [`install_ssh`]. Without it no key is set.
pub fn install_ssh_change(tell: SshChange) {
    SSH_CHANGE.set(tell);
}

fn tell_change(act: KeyAct, user: u32, key: u64, end: Option<bool>) -> bool {
    SSH_CHANGE.get().is_some_and(|tell| tell(act, user, key, end))
}

/// A key as the records name it: the first eight bytes of its fingerprint, big endian.
fn key_id(key: &[u8; 32]) -> u64 {
    azos_crypto::key_handover::fingerprint(key).iter().take(8).fold(0, |id, b| id << 8 | u64::from(*b))
}

/// Ends a change that was begun and not ended, and says whether it was made. A removal is made, whatever step it was cut at. A key that
/// was not set is ended with every copy of its record, and the one in force stays. `None`: the board's root, the topology, the record or
/// the TPM does not say, or the medium or the TPM did not take the end. After [`install_ssh`].
pub fn end_ssh_change(act: KeyAct, user: u32, key: u64) -> Option<bool> {
    let rows = login_rows();
    if rows.is_none() || SSH.lock().is_none() || change_now() == UNKNOWN_CHANGE || root_for(Backend::Boot).is_none() {
        return None;
    }
    let removed = act == KeyAct::SshKeyRemoved;
    let (records, device) = (*SSH.lock())?;
    let root = root_for(Backend::Boot)?;
    let owner = held(&root);
    // The account of the change is gone, and its records with it.
    if owner.as_ref().is_some_and(|u| u.id != user) {
        return Some(removed);
    }
    let mut seal = owner.and_then(|u| ssh_seal(&root, &u));
    let opens = |change| seal.as_ref().and_then(|s| SshKey::open_either(&records, change, &device, s)).filter(|k| k.id == user);
    let (now, ahead) = (opens(change_now()), opens(change_now() + 1));
    let made = if !removed && now.as_ref().is_some_and(|k| key_id(k.key()) == key) {
        Some(true)
    } else if counts_changes() || (removed && now.is_some()) {
        let is_left = ahead.is_some_and(|a| now.as_ref().is_none_or(|n| n.key() != a.key()));
        let stays = now.as_ref().filter(|_| !removed);
        let sealed = seal.as_ref().unwrap_or(&[0; 32]);
        let ended = SSH_STORE.get().and_then(|store| store(&mut |put| make_change(stays, stays, &device, sealed, put)));
        show_ssh_key();
        match ended {
            Some(Flush::Durable) => Some(removed),
            _ if removed || is_left => None,
            _ => Some(false),
        }
    } else {
        Some(removed)
    };
    if let Some(seal) = &mut seal {
        secure_zero(seal);
    }
    made
}

/// Whether an SSH key logs the first user in now. After [`install_ssh`].
pub fn has_ssh_key() -> bool {
    held_ssh_key(login_rows()).is_some()
}

/// Counts one more change of the SSH key, in a TPM, and gives its number. `None`: the TPM did not say it did.
pub type NextChange = fn() -> Option<u64>;

/// The number of the last change of the SSH key, and how the next one is counted. `None`: no TPM counts them.
static CHANGES: SpinLock<Option<(u64, NextChange)>> = SpinLock::new(None);
/// No change has this number, so no record opens under it.
const UNKNOWN_CHANGE: u64 = u64::MAX;

/// What the machine's TPM says of the changes of the SSH key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changes {
    /// The number of the last one.
    Counted(u64),
    /// There is a TPM and it does not say. No key is good before a change it counts, not even one from before it counted.
    Silent,
    /// There is no TPM.
    NoTpm,
}

/// `found`: the firmware names a TPM. `started`: it works. `answer`: what its counter holds, never 0 once the boot has made the
/// first count.
pub fn changes(found: bool, started: bool, answer: Option<u64>) -> Changes {
    match (found, started, answer) {
        (_, true, Some(n)) if n != 0 => Changes::Counted(n),
        (false, false, None) => Changes::NoTpm,
        _ => Changes::Silent,
    }
}

/// What the boot records once it asked the TPM `tries` times: a refusal while no key logs in for it, and an admission when the first
/// answer was lost and a later one counts.
pub fn count_verdict(said: Changes, tries: u32) -> Option<Verdict> {
    match said {
        Changes::Silent => Some(Verdict::Refuse),
        Changes::Counted(_) if tries > 1 => Some(Verdict::Admit),
        Changes::Counted(_) | Changes::NoTpm => None,
    }
}

/// Called once by the boot, before [`install_ssh`].
pub fn install_changes(said: Changes, next: NextChange) {
    let now = match said {
        Changes::Counted(n) => n,
        Changes::Silent => UNKNOWN_CHANGE,
        Changes::NoTpm => return,
    };
    *CHANGES.lock() = Some((now, next));
}

/// Whether an old copy of the medium cannot bring back a key that was removed.
pub fn counts_changes() -> bool {
    CHANGES.lock().is_some()
}

fn change_now() -> u64 {
    (*CHANGES.lock()).map_or(0, |(now, _)| now)
}

/// The number of a new change, 0 where nothing counts them. `None`: the TPM failed, and no key is good until the next boot
/// or the next change it counts.
fn count_change() -> Option<u64> {
    let Some((_, next)) = *CHANGES.lock() else { return Some(0) };
    let now = next();
    *CHANGES.lock() = Some((now.unwrap_or(UNKNOWN_CHANGE), next));
    now
}

/// Ends every record sealed so far, also one a cut change left for the count to come. As [`count_change`].
fn count_past_all() -> Option<u64> {
    count_change().and_then(|_| count_change())
}

/// Called once by the boot with the records' bytes and the device's id. A device with no id keeps no key.
pub fn install_ssh(records: [u8; ssh_key::LEN], device: [u8; DEVICE_ID_LEN], store: SshStore) {
    *SSH.lock() = Some((records, device));
    SSH_STORE.set(store);
}

/// Called once by the boot after the accounts are settled: `show` hears the key now and at each change.
pub fn install_ssh_show(show: SshShow) {
    SSH_SHOW.set(show);
    show_ssh_key();
}

/// Called once by the boot with the record's bytes, all zero when the medium gives none.
pub fn install(record: [u8; LEN], store: Store) {
    *RECORD.lock() = Some(record);
    STORE.set(store);
}

/// What the record says, while the board's root vouches for it and the account of its user is kept. `None`: it was taken
/// away or changed, or the board has no root, and the console opens for nobody.
fn vouched(root: &Root) -> Option<Record> {
    let record = (*RECORD.lock())?;
    let mut seal = ks::first_user_key(root, ks::FIRST_USER_SEAL)?;
    let said = FirstUser::open(&record, &seal);
    secure_zero(&mut seal);
    said.filter(|r| match r {
        Record::Nobody => true,
        Record::User(u) => account_kept(u.id, &u.name),
    })
}

/// The user this device made.
pub(crate) fn held(root: &Root) -> Option<FirstUser> {
    match vouched(root)? {
        Record::User(u) => Some(u),
        Record::Nobody => None,
    }
}

/// The SSH key of the user this device made. None once the account is erased or a signed row has the name.
pub(crate) fn held_ssh_key(rows: LoginRows<'_>) -> Option<(FirstUser, SshKey)> {
    let (records, device) = (*SSH.lock())?;
    let root = root_for(Backend::Boot)?;
    let user = held(&root).filter(|u| is_unlisted(rows, u))?;
    let mut seal = ssh_seal(&root, &user)?;
    let key = SshKey::open_either(&records, change_now(), &device, &seal);
    secure_zero(&mut seal);
    key.filter(|k| k.id == user.id).map(|k| (user, k))
}

/// What vouches for the SSH key of `user`: the board's root with the secret of the account, so the key goes with the account
/// and not to the next user with its number.
fn ssh_seal(root: &Root, user: &FirstUser) -> Option<[u8; 32]> {
    let mut seal = ks::first_user_key(root, ks::SSH_KEY_SEAL)?;
    bind_to_account(user.id.into(), &mut seal).then_some(seal)
}

fn is_unlisted(rows: LoginRows<'_>, user: &FirstUser) -> bool {
    rows.is_some_and(|r| r.iter().all(|l| l.padded_name() != user.name))
}

fn show_ssh_key() {
    let Some(show) = SSH_SHOW.get() else { return };
    match held_ssh_key(login_rows()) {
        Some((user, key)) => {
            let len = user.name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
            show(core::str::from_utf8(&user.name[..len]).unwrap_or(""), key.key());
        }
        None => show("", &[0; 32]),
    }
}

/// Put `new` in the place of `old`, and give what the medium holds. The number of a record is that of the count it opens after. So
/// `old` is sealed for the next count before that one is made, and `new` for the one after it: whatever the step the power goes at, one
/// of the two opens. While `old` still opens, a medium that does not confirm a write ends the change there. With no `old`
/// the two counts are made as well: a copy of the disk may hold a record for the first.
fn replace_key(new: &SshKey, old: Option<&SshKey>, device: &[u8; DEVICE_ID_LEN], seal: &[u8; 32], put: Put<'_>) -> ([u8; ssh_key::LEN], Flush) {
    let sealed = |key: &SshKey, change: u64| Some(key.seal(change, device, seal));
    if !counts_changes() {
        let only = ssh_key::both(sealed(new, 0), None);
        let flushed = put(&only);
        return (if flushed == Flush::Durable { only } else { ssh_key::NONE }, flushed);
    }
    let is_kept = |f: Flush| f == Flush::Durable || (f == Flush::Unconfirmed && old.is_none());
    let mut held = SSH.lock().map_or(ssh_key::NONE, |(records, _)| records);
    if let Some(old) = old {
        let now = change_now();
        let next = ssh_key::both(sealed(old, now), sealed(old, now + 1));
        if !is_kept(put(&next)) {
            return (held, Flush::Failed);
        }
        held = next;
    }
    let Some(first) = count_change() else { return (held, Flush::Failed) };
    let next = ssh_key::both(old.and_then(|k| sealed(k, first)), sealed(new, first + 1));
    let flushed = put(&next);
    if !is_kept(flushed) {
        return (held, Flush::Failed);
    }
    let Some(second) = count_change() else { return (next, Flush::Failed) };
    // It takes the ended key off the disk. The new one is there already.
    let last = ssh_key::both(sealed(new, second), None);
    match put(&last) {
        _ if flushed == Flush::Durable && second == first + 1 => (last, Flush::Durable),
        Flush::Durable => (last, Flush::Durable),
        other => (ssh_key::NONE, other),
    }
}

/// Take the key away. Counted, it is gone whatever the medium still holds; not counted, the TPM may still hold its number and a copy
/// of the disk the key.
fn remove_key(put: Put<'_>) -> Flush {
    let counted = count_past_all();
    match (counted, put(&ssh_key::NONE)) {
        (None, _) => Flush::Failed,
        (Some(0), flushed) => flushed,
        (Some(_), _) => Flush::Durable,
    }
}

/// Put `new` in the place of `old`, or no key, and hold what the medium is known to hold.
fn make_change(new: Option<&SshKey>, old: Option<&SshKey>, device: &[u8; DEVICE_ID_LEN], seal: &[u8; 32], put: Put<'_>) -> Flush {
    let (records, flushed) = match new {
        Some(new) => replace_key(new, old, device, seal, put),
        None => (ssh_key::NONE, remove_key(put)),
    };
    *SSH.lock() = Some((records, *device));
    flushed
}

/// [`Keys::ssh_key`](azos_devif::Keys::ssh_key) under `asked`, Kconfig `CONSOLE_FIRST_USER`. The caller checks the right.
pub(crate) fn set_ssh_key(asked: bool, rows: LoginRows<'_>, tid: u32, key: &[u8; 32]) -> Out<()> {
    let by = take_login_grant(tid);
    if !asked {
        return Out::err(outcome::UNSUPPORTED);
    }
    let removed = *key == [0; 32];
    let act = if removed { KeyAct::SshKeyRemoved } else { KeyAct::SshKeySet };
    // Of a removal, the key that goes.
    let id = if removed { held_ssh_key(rows).map_or(0, |(_, k)| key_id(k.key())) } else { key_id(key) };
    let said = |user: u32, why| record_key_change(act, user, id, why);
    // Containment gives nobody a lasting way in. Taking one away is always safe.
    if !removed && azos_caps::cap::degraded_active() {
        said(0, KeyWhy::NotAllowed);
        return Out::err(outcome::REFUSED);
    }
    let root = root_for(Backend::Boot);
    let user = root.as_ref().and_then(held).filter(|u| is_unlisted(rows, u));
    let (Some(root), Some(user)) = (root, user) else {
        said(0, KeyWhy::NotAllowed);
        return Out::err(outcome::NO_RESOURCE);
    };
    if by != Some(u64::from(user.id)) {
        said(0, KeyWhy::WrongSecret);
        return Out::err(outcome::DENIED);
    }
    let new = SshKey::of(user.id, key);
    if new.is_none() && !removed {
        said(user.id, KeyWhy::NotAllowed);
        return Out::err(outcome::BAD_ARGUMENT);
    }
    let device = SSH.lock().map(|(_, device)| device);
    let (Some(device), Some(store), Some(mut seal)) = (device, SSH_STORE.get(), ssh_seal(&root, &user)) else {
        said(user.id, KeyWhy::NotKept);
        return Out::err(outcome::NOT_READY);
    };
    let mut told = true;
    let kept = store(&mut |put| {
        told = tell_change(act, user.id, id, None);
        // Refused, a removal would leave a stolen key good.
        if !told && !removed {
            return Flush::Failed;
        }
        make_change(new.as_ref(), held_ssh_key(rows).map(|(_, k)| k).as_ref(), &device, &seal, put)
    });
    secure_zero(&mut seal);
    if !told && !removed {
        said(user.id, KeyWhy::NotAnnounced);
        tell_change(act, user.id, id, Some(false));
        return Out::err(outcome::BUSY);
    }
    let out = match kept {
        None => {
            said(user.id, KeyWhy::NotKept);
            return Out::err(outcome::BUSY);
        }
        Some(Flush::Durable) => Out::ok(()),
        Some(Flush::Unconfirmed) => Out::err(outcome::NOT_READY),
        Some(Flush::Failed) => Out::err(outcome::FAULT),
    };
    crate::login_proof::end_user(user.id);
    show_ssh_key();
    said(user.id, if out.is_ok() { KeyWhy::Made } else { KeyWhy::NotKept });
    // One that failed or was not confirmed stays open: the next boot says what the medium holds.
    if out.is_ok() {
        tell_change(act, user.id, id, Some(true));
    }
    out
}

/// Whether the board's root vouches for a record. False: the console opens for nobody.
pub fn is_vouched() -> bool {
    root_for(Backend::Boot).as_ref().and_then(vouched).is_some()
}

/// The code, while the board's root vouches that nobody is the user yet. For the trusted screen alone.
pub fn code_while_nobody() -> Option<u64> {
    let root = root_for(Backend::Boot)?;
    matches!(vouched(&root)?, Record::Nobody).then(|| ks::first_user_code(&root))?
}

/// Take one try at the code: how many failed before it, or `None` while locked. Counted as failed until [`forget`].
fn try_code(now: u64) -> Option<u32> {
    let mut c = CODES.lock();
    if c.1 != 0 && now >= c.1 {
        *c = (0, 0);
    }
    if c.1 != 0 {
        return None;
    }
    c.0 = c.0.saturating_add(1);
    if c.0 as usize >= azos_limits::LOGIN_MAX_FAILURES {
        c.1 = now + azos_limits::LOGIN_LOCKOUT_S as u64;
    }
    Some(c.0 - 1)
}

fn forget() {
    *CODES.lock() = (0, 0);
}

/// [`Keys::first_user`](azos_devif::Keys::first_user) under `asked`, Kconfig `CONSOLE_FIRST_USER`. The caller checks the
/// right and wipes its credential copy.
pub(crate) fn first_in(
    asked: bool,
    rows: LoginRows<'_>,
    tid: u32,
    user: &[u64; NAME_WORDS],
    cred: &[u8; ks::KEY_LEN],
    code: u64,
) -> Out<u64> {
    if !asked {
        return Out::err(outcome::UNSUPPORTED);
    }
    let Some(dom) = azos_sched::tid_domain(tid) else { return Out::err(outcome::NOT_READY) };
    let Some(rows) = rows else { return Out::err(outcome::NOT_READY) };
    if !rows.is_empty() {
        return Out::err(outcome::NO_RESOURCE);
    }
    let root = root_for(Backend::Boot);
    match root.as_ref().and_then(vouched) {
        Some(Record::Nobody) => {}
        Some(Record::User(_)) => return Out::err(outcome::NO_RESOURCE),
        None => {
            record_login(Verdict::Refuse, 0, 0, LoginWhy::NoSecretToVerify);
            return Out::err(outcome::NOT_READY);
        }
    }
    let name: [u8; ks::NAME_LEN] = bytes_of(user);
    let len = name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
    if name[len..].iter().any(|&b| b != 0) || !login_name_ok(&name[..len]) {
        return Out::err(outcome::BAD_ARGUMENT);
    }
    if len == 0 {
        return Out::ok(0);
    }
    let Some(root) = root else { return Out::err(outcome::NOT_READY) };
    let now = now_s();
    let Some(fails) = try_code(now) else {
        record_login(Verdict::Refuse, 0, azos_limits::LOGIN_MAX_FAILURES as u32, LoginWhy::LockedOut);
        return Out::err(outcome::DENIED);
    };
    if !ks::first_user_code(&root).is_some_and(|want| ct_eq(&want.to_be_bytes(), &code.to_be_bytes())) {
        record_login(Verdict::Refuse, 0, fails + 1, LoginWhy::WrongSecret);
        return Out::err(outcome::DENIED);
    }
    // The code is right: what follows is the device's failure, not the person's.
    forget();
    let id = match make(&root, &name, len, cred) {
        Ok(id) => id,
        Err(why) => return Out::err(why),
    };
    let armed = crate::keys::arm(dom, tid, id.into(), LoginOrigin::Console, now);
    record_login(Verdict::Admit, id, fails, LoginWhy::Admitted);
    if armed { Out::ok(id.into()) } else { Out::err(outcome::NOT_READY) }
}

/// Give `name` an account and its record, on the medium first. `BUSY` while another writer holds the records (nothing made, the
/// person asks again), `NOT_READY` when nobody was made, `FAULT` when the medium has not confirmed the user, who waits for the next boot.
fn make(root: &Root, name: &[u8; ks::NAME_LEN], len: usize, cred: &[u8; ks::KEY_LEN]) -> Result<u32, u32> {
    let store = STORE.get().ok_or(outcome::NOT_READY)?;
    let mut made = None;
    let mut add = |accounts: &mut Accounts| {
        let id = accounts.last_id().checked_add(1).filter(|&id| id <= LOGIN_ID_MAX)?;
        let public = ks::login_public(root, id.into(), name, cred)?;
        let mut row = LoginSpec::empty();
        (row.name, row.id, row.keys[0], row.keys_len) = (MaybeStr::from_bytes(&name[..len]), id, public, 1);
        let draw = |s: &mut [u8; azos_topology::accounts::SECRET_LEN]| crate::entropy::fill_for(azos_crypto::seed_policy::Use::Key, 0, s);
        if !accounts.settle(&[row], draw).changed {
            return None;
        }
        let mut seal = ks::first_user_key(root, ks::FIRST_USER_SEAL)?;
        let record = FirstUser { id, name: *name, public }.seal(&seal);
        secure_zero(&mut seal);
        made = Some((id, record));
        Some(record)
    };
    let kept = store(&mut add);
    if matches!(kept, Made::Busy) {
        return Err(outcome::BUSY);
    }
    let (id, record) = made.ok_or(outcome::NOT_READY)?;
    let now = match kept {
        Made::Now(accounts) => {
            install_accounts(accounts);
            true
        }
        Made::NextBoot => false,
        Made::Not | Made::Busy => return Err(outcome::NOT_READY),
    };
    // Also when it waits for the next boot: another first user made meanwhile would orphan this one's entry.
    *RECORD.lock() = Some(record);
    if now { Ok(id) } else { Err(outcome::FAULT) }
}

#[cfg(test)]
pub fn clear_for_tests() {
    *RECORD.lock() = None;
    STORE.clear_for_tests();
    *SSH.lock() = None;
    SSH_STORE.clear_for_tests();
    SSH_SHOW.clear_for_tests();
    SSH_CHANGE.clear_for_tests();
    *CHANGES.lock() = None;
    forget();
}
