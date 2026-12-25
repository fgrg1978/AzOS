// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The keys that may log in, and how a key is written: its wire form and the fingerprint `ssh` prints.
//! A login is a signature by a key the signed topology lists for that name (`[login.NAME]`, one per key). No volume file adds a key.

use alloc::vec::Vec;
use azos_crypto::sha256::Sha256;

/// What the wire form of an ed25519 key starts with (RFC 8709 section 4): the type's name and the length of the key, each behind its length.
const BLOB_HEAD: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthKey {
    pub user: Vec<u8>,
    pub key: [u8; 32],
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub keys: Vec<AuthKey>,
    pub skipped: usize,
}

impl Parsed {
    pub fn add(&mut self, user: &[u8], key: &[u8]) {
        match <[u8; 32]>::try_from(key) {
            Ok(key) if !user.is_empty() && key != [0; 32] => self.keys.push(AuthKey { user: user.to_vec(), key }),
            _ => self.skipped += 1,
        }
    }
}

/// The key of an OpenSSH `.pub` file's blob.
#[cfg(test)]
pub fn key_of_blob(blob: &[u8]) -> Option<[u8; 32]> {
    blob.strip_prefix(BLOB_HEAD)?.try_into().ok()
}

/// `SHA256:` and the unpadded base64 of the hash of the key's wire form. Same text `ssh` prints for the user to compare.
pub fn fingerprint(key: &[u8; 32]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(BLOB_HEAD);
    h.update(key);
    let mut out = b"SHA256:".to_vec();
    out.extend_from_slice(&base64_nopad(&h.finalize()));
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_nopad(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(B64[(n >> (18 - 6 * i)) as usize & 63]);
        }
    }
    out
}
