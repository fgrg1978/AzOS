// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one user a device makes for itself, when its signed topology lists none and the console asks for one
//! (Kconfig `CONSOLE_FIRST_USER`).
//!
//! The record lies in the device sector, past the device record and the boot count ([`crate::device_record`]), and the
//! account's secret is in [`crate::accounts`] like any other's:
//!
//! ```text
//!   128  4   magic "KFUS"
//!   132  4   version 1, zeros
//!   136  4   id, u32 little-endian; 0, with the rest zero: nobody yet
//!   140  16  name
//!   156  32  the public half of the login key (`azos_crypto::keystore::login_public`)
//!   188  32  HMAC-SHA256(key of the board's root, bytes 128..188)
//! ```
//!
//! Provisioning seals the "nobody yet" record with the board's root (`tools/sign/companion_pin_provision.py`), and only
//! that one lets a first user be made: bytes the board did not seal, zeros among them, are a record somebody took away.
//! Somebody who kept a copy of the sector from before the first user can put it back.

use azos_crypto::ct::ct_eq;
use azos_crypto::hkdf::hmac_sha256;

use crate::accounts::{self, Accounts};
use crate::paired::{self, Flush, Medium};
use crate::ssh_key;
use crate::types::{LOGIN_ID_MAX, LOGIN_NAME_MAX};

/// First byte of the record in the device sector.
pub const AT: usize = 128;
const BODY: usize = 60;
/// Bytes of the record.
pub const LEN: usize = BODY + 32;
const MAGIC: [u8; 4] = *b"KFUS";
const HEAD: [u8; 4] = [1, 0, 0, 0];
const _: () = assert!(AT + LEN <= 512);

/// The user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstUser {
    /// The account's id, given by the device: above every earlier one.
    pub id: u32,
    /// The login name, padded with zeros.
    pub name: [u8; LOGIN_NAME_MAX],
    /// What a credential must derive.
    pub public: [u8; 32],
}

/// What a record this board sealed says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    /// No user was made yet.
    Nobody,
    /// The user the device made.
    User(FirstUser),
}

const NOBODY: FirstUser = FirstUser { id: 0, name: [0; LOGIN_NAME_MAX], public: [0; 32] };

/// The record provisioning leaves, sealed under `seal`.
pub fn nobody(seal: &[u8; 32]) -> [u8; LEN] {
    NOBODY.seal(seal)
}

impl FirstUser {
    /// The record, sealed under `seal`.
    pub fn seal(&self, seal: &[u8; 32]) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        out[..4].copy_from_slice(&MAGIC);
        out[4..8].copy_from_slice(&HEAD);
        out[8..12].copy_from_slice(&self.id.to_le_bytes());
        out[12..28].copy_from_slice(&self.name);
        out[28..BODY].copy_from_slice(&self.public);
        let tag = hmac_sha256(seal, &[&out[..BODY]]);
        out[BODY..].copy_from_slice(&tag);
        out
    }

    /// What a record this board sealed says; `None` for anything else.
    pub fn open(record: &[u8; LEN], seal: &[u8; 32]) -> Option<Record> {
        if !ct_eq(&record[BODY..], &hmac_sha256(seal, &[&record[..BODY]])) {
            return None;
        }
        let id = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
        if record[..4] != MAGIC || record[4..8] != HEAD || id > LOGIN_ID_MAX {
            return None;
        }
        let mut u = Self { id, name: [0; LOGIN_NAME_MAX], public: [0; 32] };
        u.name.copy_from_slice(&record[12..28]);
        u.public.copy_from_slice(&record[28..BODY]);
        if u == NOBODY {
            return Some(Record::Nobody);
        }
        (id != 0).then_some(Record::User(u))
    }
}

/// The record's bytes in the device sector.
pub fn of_sector(sector: &[u8; 512]) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    out.copy_from_slice(&sector[AT..AT + LEN]);
    out
}

/// The device sector with the record, every other byte as it was.
pub fn into_sector(sector: &mut [u8; 512], record: &[u8; LEN]) {
    sector[AT..AT + LEN].copy_from_slice(record);
}

/// What [`make`] came to.
pub enum Made {
    /// Both writes are durable: the accounts to use from now on.
    Now(Accounts),
    /// Both written, one the medium cannot confirm: nothing is keyed with the new secret before a boot reads it back.
    NextBoot,
    /// Nothing usable was written.
    Not,
    /// Another writer holds the records: nothing was read or written, and the person asks again.
    Busy,
}

/// Write the accounts on `floor` with the first user `add` puts in, then the record `add` returns on `device`, holding `claim`
/// (the claim of both pairs) throughout. The accounts are those on the medium, never a set held in memory: that one may
/// already lack an entry whose erase a boot not yet confirmed ordered. A record that does not read whole writes nothing.
/// When the record cannot be written, the record before it goes back on `device` and then the accounts before it on `floor`,
/// so no entry is left that no record names; the accounts stay when the record could not be put back, since it may name
/// the new user.
pub fn make(floor: &impl Medium, device: &impl Medium, claim: &paired::Claim, add: impl FnOnce(&mut Accounts) -> Option<[u8; LEN]>) -> Made {
    let Some(_writing) = claim.try_take() else { return Made::Busy };
    let mut held = match paired::read(floor).map(|cur| Accounts::decode(&cur.sector)) {
        Ok(accounts::Record::Whole(a)) => a,
        Ok(accounts::Record::Absent) => Accounts::new(),
        Ok(accounts::Record::Damaged) | Err(_) => return Made::Not,
    };
    let before_record = match paired::read(device) {
        Ok(cur) if cur.sure() => of_sector(&cur.sector),
        _ => return Made::Not,
    };
    let before = held.clone();
    let Some(record) = add(&mut held) else { return Made::Not };
    let first = paired::rewrite(floor, |s| held.encode(s));
    if first == Flush::Failed {
        return Made::Not;
    }
    // A key left by an earlier user must not open for this one.
    let put = |s: &mut [u8; 512]| {
        into_sector(s, &record);
        ssh_key::into_sector(s, &ssh_key::NONE);
    };
    match (first, paired::rewrite(device, put)) {
        (_, Flush::Failed) => {
            if paired::rewrite_both(device, |s| into_sector(s, &before_record)) == Flush::Durable {
                paired::rewrite_both(floor, |s| before.encode(s));
            }
            Made::Not
        }
        (Flush::Durable, Flush::Durable) => Made::Now(held),
        _ => Made::NextBoot,
    }
}
