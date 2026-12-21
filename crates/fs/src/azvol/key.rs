// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel derives the azvol root from the provisioned board seed with `seed_key(Use::Azvol)`.
//! For each sealed row, HKDF-SHA256 takes that root as input, the row name as salt and `INFO` as its label.
//! The engine combines the resulting row key with the volume UUID to derive the key used to encrypt its blocks.

use azos_crypto::ct::secure_zero;
use azos_crypto::hkdf;

/// The HKDF `info`; another purpose of the same seed takes another label.
pub(crate) const INFO: &[u8] = b"azos-azvol volume key v1";

/// Derive the row key, returning `None` for an all-zero azvol root.
pub fn derive(root: &[u8; 32], name: &[u8]) -> Option<[u8; 32]> {
    if root.iter().all(|&b| b == 0) {
        return None;
    }
    let mut prk = hkdf::extract(name, root);
    let mut key = [0u8; 32];
    let ok = hkdf::expand(&prk, INFO, &mut key);
    secure_zero(&mut prk);
    ok.then_some(key)
}
