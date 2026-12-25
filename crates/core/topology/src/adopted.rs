// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The signed files an installed machine took over from its medium. They name the device the medium was made for, and the
//! machine makes an id of its own at its first boot. That boot, and no other, keeps the SHA-256 of the medium's CONFIG.INI
//! and CAPS.TOM under the machine's key: those exact bytes are good here under the other name, and no other file is. Their
//! signature and their counter are checked at every load like any file's.
//!
//! ```text
//!   220  4   magic "KADO"
//!   224  4   version 1, zeros
//!   228  32  SHA-256 of CONFIG.INI; zeros: none taken over
//!   260  32  SHA-256 of CAPS.TOM, which binds SCHED.TOM; zeros: none taken over
//!   292  32  HMAC-SHA256(key of the board's root, device id, bytes 220..292)
//! ```

use azos_crypto::ct::ct_eq;
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::sha256::sha256;

use crate::device_record::DEVICE_ID_LEN;
use crate::{first_user, paired};

/// First byte of the record in the device sector.
pub const AT: usize = first_user::AT + first_user::LEN;
const BODY: usize = 72;
/// Bytes of the record.
pub const LEN: usize = BODY + 32;
const HEAD: [u8; 8] = *b"KADO\x01\0\0\0";
const _: () = assert!(AT == 220 && AT + LEN <= paired::CONTENT);

/// Write the tag of a record of `device` over its last 32 bytes.
pub(crate) fn seal_record(rec: &mut [u8], device: &[u8; DEVICE_ID_LEN], key: &[u8; 32]) {
    let (body, tag) = rec.split_at_mut(rec.len() - 32);
    tag.copy_from_slice(&hmac_sha256(key, &[device, body]));
}

/// Whether `device` wrote the tag of `rec` under `key`.
pub(crate) fn is_sealed(rec: &[u8], device: &[u8; DEVICE_ID_LEN], key: &[u8; 32]) -> bool {
    let (body, tag) = rec.split_at(rec.len() - 32);
    ct_eq(tag, &hmac_sha256(key, &[device, body]))
}

/// What was taken over. A digest of zeros is no file's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adopted {
    config: [u8; 32],
    caps: [u8; 32],
}

impl Adopted {
    /// The files whose signature the caller has checked.
    pub fn of(config: Option<&[u8]>, caps: Option<&[u8]>) -> Self {
        Self { config: config.map_or([0; 32], sha256), caps: caps.map_or([0; 32], sha256) }
    }

    /// Is `ini` the CONFIG.INI taken over?
    pub fn is_config(&self, ini: &[u8]) -> bool {
        self.config != [0; 32] && self.config == sha256(ini)
    }

    /// Is `caps` the CAPS.TOM taken over?
    pub fn is_caps(&self, caps: &[u8]) -> bool {
        self.caps != [0; 32] && self.caps == sha256(caps)
    }

    /// Put the record of `device` on its sector.
    pub fn seal(&self, sector: &mut [u8; 512], device: &[u8; DEVICE_ID_LEN], key: &[u8; 32]) {
        let rec = &mut sector[AT..AT + LEN];
        rec[..8].copy_from_slice(&HEAD);
        rec[8..40].copy_from_slice(&self.config);
        rec[40..BODY].copy_from_slice(&self.caps);
        seal_record(rec, device, key);
    }

    /// The record `device` sealed; `None` for anything else.
    pub fn open(sector: &[u8; 512], device: &[u8; DEVICE_ID_LEN], key: &[u8; 32]) -> Option<Self> {
        let rec = &sector[AT..AT + LEN];
        if !is_sealed(rec, device, key) || rec[..8] != HEAD {
            return None;
        }
        let mut a = Self::default();
        a.config.copy_from_slice(&rec[8..40]);
        a.caps.copy_from_slice(&rec[40..BODY]);
        Some(a)
    }
}
