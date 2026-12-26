// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A name for the network of a peer, for a program that tells networks apart and has no right to their addresses.

use super::{isn_key, isn_secret_ready};

/// The first 64 bits of the HMAC of `program` (its root Domain) and `network` under the boot secret: the same for one network and one program until the
/// secret changes, so two programs cannot find out that they serve the same client. The label keeps it apart from what else that secret signs.
/// `None` for no program, and before the pool has its seed: a secret that can be guessed gives the address away. Never 0.
pub fn peer_tag(program: u32, network: &[u8]) -> Option<u64> {
    if program == 0 || !isn_secret_ready() {
        return None;
    }
    let (secret, _) = isn_key();
    let mac = azos_crypto::hkdf::hmac_sha256(&secret, &[b"azos-peer-network", &program.to_be_bytes(), network]);
    Some(mac[..8].iter().fold(0u64, |n, &b| n << 8 | u64::from(b)).max(1))
}
