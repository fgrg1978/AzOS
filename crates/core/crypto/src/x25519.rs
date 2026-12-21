// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! X25519 (RFC 7748) via `curve25519-dalek`'s constant-time Montgomery ladder.

/// Curve25519 base point, u = 9 (RFC 7748).
pub const BASEPOINT: [u8; 32] = {
    let mut bp = [0u8; 32];
    bp[0] = 9;
    bp
};

/// RFC 7748 scalar multiplication; `mul_clamped` clamps `scalar`.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    use curve25519_dalek::MontgomeryPoint;
    let p = MontgomeryPoint(*point);
    p.mul_clamped(*scalar).0
}

/// Returns `None` for an all-zero product (RFC 7748 §6.1). A low-order peer key produces that value for every
/// private scalar. Use it for every peer-supplied key (Noise, SSH key exchange, link keys), so the exchange aborts
/// instead of deriving keys from a known value.
pub fn x25519_checked(scalar: &[u8; 32], point: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = x25519(scalar, point);
    // Constant-time: OR every byte so the check does not leak which one was set.
    let mut acc = 0u8;
    for b in shared.iter() {
        acc |= *b;
    }
    if core::hint::black_box(acc) == 0 {
        return None;
    }
    Some(shared)
}

/// Public key for `private_key` (RFC 7748).
pub fn x25519_pubkey(private_key: &[u8; 32]) -> [u8; 32] {
    x25519(private_key, &BASEPOINT)
}
