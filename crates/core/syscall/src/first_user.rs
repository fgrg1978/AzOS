// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The first user of a device whose topology lists none, made on the console with the device's own code (Kconfig
//! `CONSOLE_FIRST_USER`). The code comes from the board's root: it is on the device's label, or on the trusted screen of a
//! machine that made its own identity, and in no store.

use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::keystore::{self as ks, Backend};
use azos_decision::numbers::LoginWhy;
use azos_decision::Verdict;
use azos_devif::keys::NAME_WORDS;
use azos_devif::{outcome, Out};
use azos_sync::SpinLock;
use azos_topology::accounts::Accounts;
use azos_topology::first_user::{FirstUser, Made, Record, LEN};
use azos_topology::types::{LoginSpec, LOGIN_ID_MAX};
use azos_topology::MaybeStr;

use crate::keys::{account_kept, bytes_of, install_accounts, login_name_ok, now_s, record_login, root_for, LoginRows, Root, LOGIN_NAME_MAX};

/// The record as the medium holds it. Opened at each use: the board's root may come after it.
static RECORD: SpinLock<Option<[u8; LEN]>> = SpinLock::new(None);
/// Wrong codes in a row, and the second the lock lapses (0: not locked).
static CODES: SpinLock<(u32, u64)> = SpinLock::new((0, 0));

/// Writes the accounts on the medium with the first user the closure adds, then the record it returns ([`azos_topology::first_user::make`]).
pub type Store = fn(&mut dyn FnMut(&mut Accounts) -> Option<[u8; LEN]>) -> Made;

azos_common::ro_hook! {
    static STORE: Store;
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
    let id = match make(&root, &name, len, cred) {
        Ok(id) => id,
        Err(why) => return Out::err(why),
    };
    let armed = azos_sched::domain::arm_login_grant(dom, id.into(), now + azos_limits::LOGIN_GRANT_TTL_S as u64);
    record_login(Verdict::Admit, id, fails, LoginWhy::Admitted);
    if armed { Out::ok(id.into()) } else { Out::err(outcome::NOT_READY) }
}

/// Give `name` an account and its record, on the medium first. `BUSY` while another writer holds the records (nothing made, the
/// person asks again), `NOT_READY` when it cannot log in at this boot.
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
    if now { Ok(id) } else { Err(outcome::NOT_READY) }
}

#[cfg(test)]
pub fn clear_for_tests() {
    *RECORD.lock() = None;
    STORE.clear_for_tests();
    forget();
}
