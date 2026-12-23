// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TLS 1.3 named-group identifiers (IANA "TLS Supported Groups") of the hybrid post-quantum key exchanges, kept for them.
//! No build implements one: [`crate::provider`] holds X25519 alone, so none is offered, and a peer that offers only these is refused. QUIC takes its groups from the same provider.
//! An identifier leaves this list for the provider only with its key exchange, its test vectors and a test that it negotiates.

use rustls::crypto::CryptoProvider;

pub const SECP256R1_MLKEM768: u16 = 0x11EB;
pub const X25519_MLKEM768: u16 = 0x11EC;
pub const SECP384R1_MLKEM1024: u16 = 0x11ED;
/// Pre-standard Kyber768 hybrids, obsoleted by the ML-KEM ones. Reserved so no build offers them by accident.
pub const X25519_KYBER768_DRAFT00: u16 = 0x6399;
pub const SECP256R1_KYBER768_DRAFT00: u16 = 0x639A;

pub const RESERVED_HYBRID_GROUPS: [u16; 5] = [
    SECP256R1_MLKEM768,
    X25519_MLKEM768,
    SECP384R1_MLKEM1024,
    X25519_KYBER768_DRAFT00,
    SECP256R1_KYBER768_DRAFT00,
];

pub fn is_reserved_hybrid(id: u16) -> bool {
    RESERVED_HYBRID_GROUPS.contains(&id)
}

/// The identifiers of the key-exchange groups `p` offers and accepts.
pub fn group_ids(p: &CryptoProvider) -> Vec<u16> {
    p.kx_groups.iter().map(|g| u16::from(g.name())).collect()
}
