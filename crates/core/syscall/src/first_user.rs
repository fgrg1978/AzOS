// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The first user of a device whose topology lists none, made on the console with the device's own code (Kconfig
//! `CONSOLE_FIRST_USER`). The code comes from the board's root, so it is on the device's label and nowhere on the device.

use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::keystore::{self as ks, Backend};
use azos_decision::numbers::LoginWhy;
use azos_decision::Verdict;
use azos_devif::keys::NAME_WORDS;
use azos_devif::{outcome, Out};
use azos_sync::SpinLock;
use azos_topology::accounts::Accounts;
use azos_topology::first_user::{FirstUser, Record, LEN};
use azos_topology::types::{LoginSpec, LOGIN_ID_MAX};
use azos_topology::MaybeStr;

use crate::keys::{account_kept, bytes_of, held_accounts, install_accounts, login_name_ok, now_s, record_login, root_for, LoginRows, Root, LOGIN_NAME_MAX};

/// The record as the medium holds it. Opened at each use: the board's root may come after it.
static RECORD: SpinLock<Option<[u8; LEN]>> = SpinLock::new(None);
/// Wrong codes in a row, and the second the lock lapses (0: not locked).
static CODES: SpinLock<(u32, u64)> = SpinLock::new((0, 0));

azos_common::ro_hook! {
    /// Write the accounts and the record, durable before it answers. False: neither may be used.
    static STORE: fn(&Accounts, &[u8; LEN]) -> bool;
}

/// Called once by the boot with the record's bytes, all zero when the medium gives none.
pub fn install(record: [u8; LEN], store: fn(&Accounts, &[u8; LEN]) -> bool) {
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

/// Whether the board's root vouches for a record. False: the console opens for nobody.
pub fn is_vouched() -> bool {
    root_for(Backend::Boot).as_ref().and_then(vouched).is_some()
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
) -> Out<u32> {
    if !asked {
        return Out::err(outcome::UNSUPPORTED);
    }
    let Some(dom) = azos_sched::idx_for_tid(tid).map(azos_sched::task_domain) else { return Out::err(outcome::NOT_READY) };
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
    let Some(id) = make(&root, &name, len, cred) else { return Out::err(outcome::NOT_READY) };
    let armed = azos_sched::domain::arm_login_grant(dom, id, now + azos_limits::LOGIN_GRANT_TTL_S as u64);
    record_login(Verdict::Admit, id, fails, LoginWhy::Admitted);
    if armed { Out::ok(id) } else { Out::err(outcome::NOT_READY) }
}

/// Give `name` an account and its record, on the medium first. `None`, with nothing changed here, when any step fails.
fn make(root: &Root, name: &[u8; ks::NAME_LEN], len: usize, cred: &[u8; ks::KEY_LEN]) -> Option<u32> {
    let store = STORE.get()?;
    let mut accounts = held_accounts()?;
    let id = accounts.last_id().checked_add(1).filter(|&id| id <= LOGIN_ID_MAX)?;
    let public = ks::login_public(root, id, name, cred)?;
    let mut row = LoginSpec::empty();
    (row.name, row.id, row.keys[0], row.keys_len) = (MaybeStr::from_bytes(&name[..len]), id, public, 1);
    let draw = |s: &mut [u8; azos_topology::accounts::SECRET_LEN]| crate::entropy::fill_for(azos_crypto::seed_policy::Use::Key, 0, s);
    if !accounts.settle(&[row], draw).changed {
        return None;
    }
    let mut seal = ks::first_user_key(root, ks::FIRST_USER_SEAL)?;
    let record = FirstUser { id, name: *name, public }.seal(&seal);
    secure_zero(&mut seal);
    if !store(&accounts, &record) {
        return None;
    }
    install_accounts(accounts);
    *RECORD.lock() = Some(record);
    Some(id)
}

#[cfg(test)]
pub fn clear_for_tests() {
    *RECORD.lock() = None;
    STORE.clear_for_tests();
    forget();
}
