// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! NIST P-256 ECDH with an ephemeral key, over RustCrypto's `p256`.

#![no_std]
#![forbid(unsafe_code)]

use azos_crypto::ct::secure_zero;
use p256::{ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};

pub use p256::elliptic_curve::zeroize::Zeroizing;

/// The ephemeral public point and the shared x coordinate; the secret is erased on drop.
pub struct Agreement {
    pub public_x: [u8; 32],
    pub public_y: [u8; 32],
    pub peer_x: [u8; 32],
    shared_x: [u8; 32],
}

impl Agreement {
    pub fn shared_x(&self) -> &[u8; 32] {
        &self.shared_x
    }
}

impl Drop for Agreement {
    fn drop(&mut self) {
        secure_zero(&mut self.shared_x);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Zero or not below the group order.
    Scalar,
    /// Not SEC1 uncompressed, or not a point on the curve.
    Peer,
}

/// `peer` is `04 || x || y`.
pub fn agree(scalar: &[u8; 32], peer: &[u8; 65]) -> Result<Agreement, Refused> {
    let secret = SecretKey::from_slice(scalar).map_err(|_| Refused::Scalar)?;
    let peer_bytes = peer;
    let peer = PublicKey::from_sec1_bytes(peer).map_err(|_| Refused::Peer)?;
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let local = secret.public_key().to_encoded_point(false);
    let (Some(x), Some(y)) = (local.x(), local.y()) else { return Err(Refused::Scalar) };
    Ok(Agreement {
        public_x: (*x).into(),
        public_y: (*y).into(),
        peer_x: peer_bytes[1..33].try_into().map_err(|_| Refused::Peer)?,
        shared_x: (*shared.raw_secret_bytes()).into(),
    })
}
