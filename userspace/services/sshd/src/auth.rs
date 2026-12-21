// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RFC 4252 public keys only (`ssh-ed25519`): no password, no keyboard-interactive, nothing to guess.
//! A login is a signature by a key the signed topology lists for that name (`[login.NAME]`, one per key). No volume file adds a key.

use crate::kex::HOSTKEY_ALG;
use crate::wire::{Reader, Writer, MSG_USERAUTH_REQUEST};
use alloc::vec::Vec;
use azos_crypto::ed25519::sig_verify_message;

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

pub fn key_of_blob(blob: &[u8]) -> Option<[u8; 32]> {
    let mut r = Reader::new(blob);
    if r.string()? != HOSTKEY_ALG.as_bytes() {
        return None;
    }
    let k = r.string()?;
    if r.remaining() != 0 {
        return None;
    }
    k.try_into().ok()
}

pub struct PublicKeyRequest<'a> {
    pub user: &'a [u8],
    pub service: &'a [u8],
    pub signed: bool,
    pub alg: &'a [u8],
    pub blob: &'a [u8],
    pub signature: &'a [u8],
}

pub enum Method<'a> {
    None,
    PublicKey(PublicKeyRequest<'a>),
    /// Any other method (password, keyboard-interactive, hostbased): not offered.
    Other,
}

pub fn parse_request(payload: &[u8]) -> Option<(&[u8], &[u8], Method<'_>)> {
    let mut r = Reader::new(payload);
    if r.u8()? != MSG_USERAUTH_REQUEST {
        return None;
    }
    let user = r.string()?;
    let service = r.string()?;
    let method = r.string()?;
    let m = match method {
        b"none" => Method::None,
        b"publickey" => {
            let signed = r.boolean()?;
            let alg = r.string()?;
            let blob = r.string()?;
            let signature = if signed { r.string()? } else { &[] };
            Method::PublicKey(PublicKeyRequest { user, service, signed, alg, blob, signature })
        }
        _ => Method::Other,
    };
    Some((user, service, m))
}

/// RFC 4252 section 7: the signature covers the session id and the request. The raw signature when it verifies.
pub fn signature_ok(session_id: &[u8; 32], req: &PublicKeyRequest, key: &[u8; 32]) -> Option<[u8; 64]> {
    let mut r = Reader::new(req.signature);
    let (Some(alg), Some(sig), 0) = (r.string(), r.string(), r.remaining()) else { return None };
    if alg != HOSTKEY_ALG.as_bytes() {
        return None;
    }
    let sig = <[u8; 64]>::try_from(sig).ok()?;
    let mut w = Writer::default();
    w.string(session_id);
    w.u8(MSG_USERAUTH_REQUEST);
    w.string(req.user);
    w.string(req.service);
    w.string(b"publickey");
    w.boolean(true);
    w.string(req.alg);
    w.string(req.blob);
    sig_verify_message(key, &sig, &w.buf).then_some(sig)
}
