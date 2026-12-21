// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::warrant::boot_root;
use azos_crypto::noise::StaticSecret;

/// A repeated wire epoch must still give different warrant roots.
///
/// **Canary.** Keeping only the first four nonce bytes makes the second assertion fail.
#[test]
fn warrant_root_is_per_boot() {
    let node = StaticSecret::new(&[7; 32]);
    let nonce = [1; 32];
    let mut next = nonce;
    next[31] ^= 1;
    let root = boot_root(&node, &nonce).unwrap();
    assert_eq!(boot_root(&node, &nonce), Some(root), "stable within a boot");
    assert_ne!(boot_root(&node, &next).unwrap(), root, "a root outlived its boot");
    assert_ne!(boot_root(&StaticSecret::new(&[8; 32]), &nonce).unwrap(), root, "another node, the same root");
}
