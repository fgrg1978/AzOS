// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub fn boot_root(seed: &[u8; 32]) -> Option<[u8; 32]> {
    azos_crypto::board_seed::derive(seed, azos_crypto::board_seed::Use::Keystore)
}

pub fn verifier(seed: &[u8; 32], owner: u32, name: &[u8; 16], user: &[u8], pass: &[u8]) -> Option<[u8; 32]> {
    let root = boot_root(seed)?;
    azos_crypto::keystore::login_public(&root, owner.into(), name, &azos_login::credential(user, pass))
}
