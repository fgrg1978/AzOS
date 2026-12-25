// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the device remembers of the accounts the signed topology has named: per account its id, its name and a
//! random secret, and the highest id ever given.
//!
//! The secret goes into every persistent key of the account (`azos_crypto::keystore::bind_account`), so destroying it
//! destroys those keys: no topology, no other account and no holder of the board's root can derive them again.
//!
//! * A row that is removed leaves its entry: nobody can log in as it, and the same id with the same name brings it back.
//!   A missing row never frees an entry, whatever the record lacks: a mistyped id must not destroy a user's keys. New
//!   accounts that find the record full are refused, all of them, and the boot names the ids no row names.
//! * `erased = true` drops the entry, and with it the keys. It is the only way an entry is freed.
//! * An id is one account's for ever. A known id under another name, and an unknown id that is not above the highest one
//!   given, are refused.
//!
//! The record shares the sector of the topology counter floor (`TOPOLOGY_FLOOR_SECTOR`, [`crate::device_record`]):
//!
//! ```text
//!   64   4   magic "KACC"
//!   68   1   version 1
//!   69   1   entries in use
//!   70   2   zero
//!   72   4   highest id given, u32 little-endian
//!   76  52n  entries: id (u32 little-endian), name (16), secret (32); unused ones are zero
//!  492   4   first 4 bytes of SHA-256(bytes 64..492)
//! ```
//!
//! The tag catches a damaged record, not somebody who can write it. The sector is kept twice ([`crate::paired`]), so a power cut loses
//! no secret, and erasing one rewrites both copies.

use crate::types::{ErasedLogin, LoginSpec, LOGIN_ID_MAX, LOGIN_NAME_MAX, MAX_LOGINS};
use azos_crypto::ct::secure_zero;
use azos_crypto::sha256::sha256;

/// Bytes of an account secret.
pub const SECRET_LEN: usize = 32;
/// Accounts the record holds, the removed ones that were not erased included.
pub const MAX_HELD: usize = 8;
/// First byte of the record in its sector.
pub const RECORD_AT: usize = 64;

const MAGIC: [u8; 4] = *b"KACC";
const VERSION: u8 = 1;
const ENTRIES_AT: usize = RECORD_AT + 12;
const ENTRY_LEN: usize = 4 + LOGIN_NAME_MAX + SECRET_LEN;
const TAG_AT: usize = ENTRIES_AT + MAX_HELD * ENTRY_LEN;
/// First byte after the record.
pub const RECORD_END: usize = TAG_AT + 4;
const _: () = assert!(RECORD_END <= 512 && MAX_HELD >= MAX_LOGINS && crate::device_record::TOPO_FLOOR_LEN <= RECORD_AT);

#[derive(Clone, Copy)]
struct Held {
    id: u32,
    name: [u8; LOGIN_NAME_MAX],
    secret: [u8; SECRET_LEN],
}

const FREE: Held = Held { id: 0, name: [0; LOGIN_NAME_MAX], secret: [0; SECRET_LEN] };

/// The accounts a device holds. Wiped when dropped.
#[derive(Clone)]
pub struct Accounts {
    last_id: u32,
    len: usize,
    held: [Held; MAX_HELD],
}

/// What a sector holds in the record's place.
pub enum Record {
    /// Nothing was ever written there.
    Absent,
    /// Something that is not a whole record: the secrets are not known.
    Damaged,
    /// The accounts.
    Whole(Accounts),
}

/// What [`Accounts::settle`] did with the rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    /// The record changed and must be written before it is used.
    pub changed: bool,
    /// Rows refused, by place in the topology.
    pub refused: [Option<Refused>; MAX_LOGINS],
}

/// What [`Accounts::at_confirm`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmed {
    /// Entries destroyed because a row says `erased = true`.
    pub erased: usize,
    /// New accounts the boot did not write: the record was full, or the boot's draw or write failed.
    pub added: usize,
    /// New accounts still refused because the record is full: none was added.
    pub full: bool,
}

impl Confirmed {
    /// The record changed and must be written.
    pub fn changed(&self) -> bool {
        self.erased + self.added > 0
    }
}

/// Why a row names no account of this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The device knows the id under another name.
    OtherName,
    /// The id is not above the highest one given, and no account the device holds has it.
    OldId,
    /// No room for another account until a removed one is erased.
    Full,
    /// The entropy pool gave no secret.
    NoSecret,
}

impl Drop for Accounts {
    fn drop(&mut self) {
        for h in &mut self.held {
            secure_zero(&mut h.secret);
        }
    }
}

impl Default for Accounts {
    fn default() -> Self {
        Self::new()
    }
}

impl Accounts {
    /// No account was ever given.
    pub const fn new() -> Self {
        Self { last_id: 0, len: 0, held: [FREE; MAX_HELD] }
    }

    /// Read the record out of its sector.
    pub fn decode(sector: &[u8; 512]) -> Record {
        let rec = &sector[RECORD_AT..RECORD_END];
        if rec.iter().all(|&b| b == 0) {
            return Record::Absent;
        }
        let len = sector[RECORD_AT + 5] as usize;
        let whole = sector[RECORD_AT..RECORD_AT + 4] == MAGIC
            && sector[RECORD_AT + 4] == VERSION
            && len <= MAX_HELD
            && sector[TAG_AT..RECORD_END] == sha256(&sector[RECORD_AT..TAG_AT])[..4];
        if !whole {
            return Record::Damaged;
        }
        let u32_at = |at: usize| u32::from_le_bytes([sector[at], sector[at + 1], sector[at + 2], sector[at + 3]]);
        let mut out = Self::new();
        out.last_id = u32_at(RECORD_AT + 8);
        out.len = len;
        for (i, h) in out.held[..len].iter_mut().enumerate() {
            let at = ENTRIES_AT + i * ENTRY_LEN;
            h.id = u32_at(at);
            h.name.copy_from_slice(&sector[at + 4..at + 4 + LOGIN_NAME_MAX]);
            h.secret.copy_from_slice(&sector[at + 4 + LOGIN_NAME_MAX..at + ENTRY_LEN]);
        }
        Record::Whole(out)
    }

    /// Write the record into `sector` and touch nothing else of it. The place of an erased entry is overwritten.
    pub fn encode(&self, sector: &mut [u8; 512]) {
        sector[RECORD_AT..RECORD_END].fill(0);
        sector[RECORD_AT..RECORD_AT + 4].copy_from_slice(&MAGIC);
        sector[RECORD_AT + 4] = VERSION;
        sector[RECORD_AT + 5] = self.len as u8;
        sector[RECORD_AT + 8..ENTRIES_AT].copy_from_slice(&self.last_id.to_le_bytes());
        for (i, h) in self.held[..self.len].iter().enumerate() {
            let at = ENTRIES_AT + i * ENTRY_LEN;
            sector[at..at + 4].copy_from_slice(&h.id.to_le_bytes());
            sector[at + 4..at + 4 + LOGIN_NAME_MAX].copy_from_slice(&h.name);
            sector[at + 4 + LOGIN_NAME_MAX..at + ENTRY_LEN].copy_from_slice(&h.secret);
        }
        let tag = sha256(&sector[RECORD_AT..TAG_AT]);
        sector[TAG_AT..RECORD_END].copy_from_slice(&tag[..4]);
    }

    fn find(&self, id: u32) -> Option<usize> {
        self.held[..self.len].iter().position(|h| h.id == id)
    }

    /// The highest id ever given on this device.
    pub fn last_id(&self) -> u32 {
        self.last_id
    }

    /// Whether `id` is the account `name` of this device.
    pub fn holds(&self, id: u32, name: &[u8; LOGIN_NAME_MAX]) -> bool {
        self.find(id).is_some_and(|i| self.held[i].name == *name)
    }

    /// The secret of account `id`.
    pub fn secret(&self, id: u32) -> Option<&[u8; SECRET_LEN]> {
        self.find(id).map(|i| &self.held[i].secret)
    }

    /// Whether `row` may become a new account, given the highest id before this topology.
    fn judge(&self, row: &LoginSpec<'_>) -> Result<bool, Refused> {
        // **Canary** `account-id-reuse-canary`: whoever holds the id holds the account.
        let any_name = cfg!(feature = "account-id-reuse-canary");
        match self.find(row.id) {
            Some(i) if self.held[i].name == row.padded_name() || any_name => Ok(false),
            Some(_) => Err(Refused::OtherName),
            None if row.id > self.last_id || any_name => Ok(true),
            None => Err(Refused::OldId),
        }
    }

    /// A boot's accounts: `rows` settled, the record written by `write` when it changed (`false`: not written, and the new accounts are
    /// not used), and the `erased` ones out of reach. The record on the medium keeps those: a boot that is never confirmed destroys
    /// nothing, so the topology before still finds its users' keys.
    pub fn at_boot(
        mut self,
        rows: &[LoginSpec<'_>],
        erased: &[ErasedLogin<'_>],
        draw: impl FnMut(&mut [u8; SECRET_LEN]) -> bool,
        write: impl FnOnce(&Accounts) -> bool,
    ) -> (Accounts, Settled) {
        let mut next = self.clone();
        let mut settled = next.settle(rows, draw);
        if settled.changed && !write(&next) {
            settled.changed = false;
        }
        if settled.changed {
            self = next;
        }
        self.erase(erased);
        (self, settled)
    }

    /// Give every row of the signed topology that names a new account its entry, with a secret from `draw`.
    /// The new rows enter together or not at all, so a failed draw does not use up an id.
    pub fn settle(&mut self, rows: &[LoginSpec<'_>], mut draw: impl FnMut(&mut [u8; SECRET_LEN]) -> bool) -> Settled {
        let mut out = Settled { changed: false, refused: [None; MAX_LOGINS] };
        let mut new = [false; MAX_LOGINS];
        for (i, row) in rows.iter().enumerate().take(MAX_LOGINS) {
            match self.judge(row) {
                Ok(fresh) => new[i] = fresh,
                Err(why) => out.refused[i] = Some(why),
            }
        }
        let wanted = new.iter().filter(|&&n| n).count();
        if wanted == 0 {
            return out;
        }
        let mut next = self.clone();
        let mut why = (next.len + wanted > MAX_HELD).then_some(Refused::Full);
        for (row, _) in rows.iter().zip(new).filter(|(_, n)| *n) {
            if why.is_some() {
                break;
            }
            let h = &mut next.held[next.len];
            (h.id, h.name) = (row.id, row.padded_name());
            if !draw(&mut h.secret) || h.secret == [0; SECRET_LEN] {
                why = Some(Refused::NoSecret);
            }
            next.len += 1;
            next.last_id = next.last_id.max(row.id);
        }
        if why.is_some() {
            for (r, n) in out.refused.iter_mut().zip(new) {
                if n {
                    *r = why;
                }
            }
            return out;
        }
        *self = next;
        out.changed = true;
        out
    }

    /// Whether the device holds the id of the erased row `row` under another name: that account is not erased.
    pub fn held_by_other_name(&self, row: &ErasedLogin<'_>) -> bool {
        self.find(row.id).is_some_and(|i| self.held[i].name != row.padded_name())
    }

    /// The accounts held that neither a login row nor an erased row names, by id and name: their keys stay derivable, and
    /// only an erased row with that id and name frees their entries.
    pub fn unnamed(&self, rows: &[LoginSpec<'_>], erased: &[ErasedLogin<'_>], mut each: impl FnMut(u32, &str)) {
        for h in &self.held[..self.len] {
            if !rows.iter().any(|r| r.id == h.id) && !erased.iter().any(|e| e.id == h.id) {
                let len = h.name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
                each(h.id, core::str::from_utf8(&h.name[..len]).unwrap_or("?"));
            }
        }
    }

    /// A confirmed boot's accounts: the `erased` rows destroyed, then the new `rows` the boot did not write settled in the
    /// room that leaves. No other entry is freed: new accounts that still do not fit are all refused.
    pub fn at_confirm(
        &mut self,
        rows: &[LoginSpec<'_>],
        erased: &[ErasedLogin<'_>],
        draw: impl FnMut(&mut [u8; SECRET_LEN]) -> bool,
    ) -> Confirmed {
        let erased = self.erase(erased);
        let mut next = self.clone();
        let settled = next.settle(rows, draw);
        let full = settled.refused.contains(&Some(Refused::Full));
        let mut added = 0;
        if settled.changed {
            added = next.len - self.len;
            *self = next;
        }
        Confirmed { erased, added, full }
    }

    /// Whether no entry `rows` name is held, by id and name: read back after an erase that failed, whether its first write landed.
    pub fn none_held(&self, rows: &[ErasedLogin<'_>]) -> bool {
        !rows.iter().any(|r| self.holds(r.id, &r.padded_name()))
    }

    /// Destroy the entries `rows` name, by id and name. How many there were. The ids stay given.
    pub fn erase(&mut self, rows: &[ErasedLogin<'_>]) -> usize {
        let mut n = 0;
        for row in rows {
            let Some(i) = self.find(row.id).filter(|&i| self.held[i].name == row.padded_name()) else { continue };
            // **Canary** `account-erase-skip-canary`: the entry is reported destroyed and stays.
            if !cfg!(feature = "account-erase-skip-canary") {
                self.len -= 1;
                self.held.swap(i, self.len);
                secure_zero(&mut self.held[self.len].secret);
                self.held[self.len] = FREE;
            }
            n += 1;
        }
        n
    }
}

/// The floor sector with the counter floor `floor`, from the sector as read: the accounts stay as they were.
pub fn floor_sector(old: &[u8; 512], floor: u64) -> [u8; 512] {
    // **Canary** `account-floor-wipe-canary`: raising the floor clears the accounts.
    let mut out = if cfg!(feature = "account-floor-wipe-canary") { [0u8; 512] } else { *old };
    let rec = crate::device_record::topo_floor_encode(floor);
    out[..rec.len()].copy_from_slice(&rec);
    out
}

const _: () = assert!(LOGIN_ID_MAX < u32::MAX);
