// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `HKDF-SHA256(salt, ikm = root, info)` → 32 bytes, over `azos_crypto`.
//! Canary `hyp-kdf-salt-canary`: the salt is left out.

use azos_crypto::hkdf::hkdf;
use azos_hyp_api::{derive_req_error, DeriveReq, KEY_LEN};

pub fn derive(root: &[u8; KEY_LEN], req: &DeriveReq) -> Option<[u8; KEY_LEN]> {
    if derive_req_error(req).is_some() {
        return None;
    }
    let salt: &[u8] = if cfg!(feature = "hyp-kdf-salt-canary") { &[] } else { req.salt() };
    let mut out = [0u8; KEY_LEN];
    hkdf(salt, root, req.info(), &mut out).then_some(out)
}
