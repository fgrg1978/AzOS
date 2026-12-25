// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The SSH key of the user a device made for itself ([`crate::first_user`]), who no signed `[login.NAME]` row gives one to.
//!
//! ```text
//!   324  4   magic "KSSH"
//!   328  4   version 2, zeros
//!   332  4   the user's id, u32 little-endian
//!   336  8   the number of this change, u64 little-endian
//!   344  32  ssh-ed25519 public key
//!   376  32  HMAC-SHA256(key of the board's root and the account's secret, device id, bytes 324..376)
//! ```
//!
//! A TPM counts the changes, and a record of any number but its present one is no key, so a copy of the sector from before a
//! change brings nothing back. With no TPM the number is 0, and whoever kept such a copy can put a removed key back.

use crate::adopted;
use crate::device_record::DEVICE_ID_LEN;
use crate::paired::{self, Claim, Flush, Medium};

/// First byte of the record in the device sector.
pub const AT: usize = adopted::AT + adopted::LEN;
const BODY: usize = 52;
/// Bytes of the record.
pub const LEN: usize = BODY + 32;
/// The record of no key.
pub const NONE: [u8; LEN] = [0; LEN];
const HEAD: [u8; 8] = *b"KSSH\x02\0\0\0";
const _: () = assert!(AT == 324 && AT + LEN <= paired::CONTENT);

/// One key of one user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshKey {
    /// The user's account.
    pub id: u32,
    key: [u8; 32],
}

impl SshKey {
    /// `None` for bytes that are no key, or one whose signatures anybody can make (a point of small order, zeros among them).
    pub fn of(id: u32, key: &[u8; 32]) -> Option<Self> {
        (id != 0 && azos_crypto::ed25519::usable_key(key)).then_some(Self { id, key: *key })
    }

    /// The public key.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The record of `device` that change number `change` writes, sealed under `seal`.
    pub fn seal(&self, change: u64, device: &[u8; DEVICE_ID_LEN], seal: &[u8; 32]) -> [u8; LEN] {
        let mut rec = NONE;
        rec[..8].copy_from_slice(&HEAD);
        rec[8..12].copy_from_slice(&self.id.to_le_bytes());
        rec[12..20].copy_from_slice(&change.to_le_bytes());
        rec[20..BODY].copy_from_slice(&self.key);
        adopted::seal_record(&mut rec, device, seal);
        rec
    }

    /// The key `device` sealed at change number `change`; `None` for anything else.
    pub fn open(rec: &[u8; LEN], change: u64, device: &[u8; DEVICE_ID_LEN], seal: &[u8; 32]) -> Option<Self> {
        if !adopted::is_sealed(rec, device, seal) || rec[..8] != HEAD {
            return None;
        }
        if rec[12..20] != change.to_le_bytes() {
            return None;
        }
        let mut key = [0; 32];
        key.copy_from_slice(&rec[20..BODY]);
        Self::of(u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]), &key)
    }
}

/// The record's bytes in the device sector.
pub fn of_sector(sector: &[u8; 512]) -> [u8; LEN] {
    let mut out = NONE;
    out.copy_from_slice(&sector[AT..AT + LEN]);
    out
}

/// The device sector with the record, every other byte as it was.
pub fn into_sector(sector: &mut [u8; 512], rec: &[u8; LEN]) {
    sector[AT..AT + LEN].copy_from_slice(rec);
}

/// Write the record `make` gives ([`NONE`] removes it) over both copies, so the key before it is in neither. `None`: another
/// writer holds `claim`, and `make` was not called. With no record from `make` nothing is written.
pub fn write(device: &impl Medium, claim: &Claim, make: &mut dyn FnMut() -> Option<[u8; LEN]>) -> Option<Flush> {
    let _writing = claim.try_take()?;
    let Some(rec) = make() else { return Some(Flush::Failed) };
    Some(paired::rewrite_both(device, |s| into_sector(s, &rec)))
}
