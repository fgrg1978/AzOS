// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! NIST P-256 ECDH with an ephemeral key, over RustCrypto's `p256`.

#![no_std]
#![forbid(unsafe_code)]

use azos_crypto::ct::{scrub_area, secure_zero};
use p256::{ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};

pub use p256::elliptic_curve::zeroize::Zeroizing;

/// Bytes [`agree`] zeroes below its frame on return: deeper than the two scalar multiplications go in a host build. A kernel image is not measured.
pub const STACK_SCRUB_BYTES: usize = 6144;

/// The ephemeral public point and the shared x coordinate; the secret is erased on drop.
/// [`agree`] fills it where the caller keeps it, so the secret is never moved.
pub struct Agreement {
    pub public_x: [u8; 32],
    pub public_y: [u8; 32],
    pub peer_x: [u8; 32],
    shared_x: [u8; 32],
}

impl Agreement {
    pub const fn new() -> Self {
        Agreement { public_x: [0; 32], public_y: [0; 32], peer_x: [0; 32], shared_x: [0; 32] }
    }

    pub fn shared_x(&self) -> &[u8; 32] {
        &self.shared_x
    }

    fn clear(&mut self) {
        secure_zero(&mut self.shared_x);
        self.public_x = [0; 32];
        self.public_y = [0; 32];
        self.peer_x = [0; 32];
    }
}

impl Default for Agreement {
    fn default() -> Self {
        Self::new()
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

/// `peer` is `04 || x || y`. A refusal leaves `out` all zeros. The scalar's and the secret's copies on the stack are
/// zeroed before the return.
pub fn agree(scalar: &[u8; 32], peer: &[u8; 65], out: &mut Agreement) -> Result<(), Refused> {
    out.clear();
    let r = agree_inner(scalar, peer, out);
    scrub();
    r
}

#[inline(never)]
fn scrub() {
    scrub_area::<{ STACK_SCRUB_BYTES / 8 }>();
}

// Out of line, so its frames and p256's sit where `scrub` zeroes.
#[inline(never)]
fn agree_inner(scalar: &[u8; 32], peer: &[u8; 65], out: &mut Agreement) -> Result<(), Refused> {
    let secret = SecretKey::from_slice(scalar).map_err(|_| Refused::Scalar)?;
    let point = PublicKey::from_sec1_bytes(peer).map_err(|_| Refused::Peer)?;
    let nonzero = Zeroizing::new(secret.to_nonzero_scalar());
    let shared = diffie_hellman(&*nonzero, point.as_affine());
    let local = secret.public_key().to_encoded_point(false);
    let (Some(x), Some(y)) = (local.x(), local.y()) else { return Err(Refused::Scalar) };
    out.public_x.copy_from_slice(x);
    out.public_y.copy_from_slice(y);
    out.peer_x.copy_from_slice(&peer[1..33]);
    out.shared_x.copy_from_slice(shared.raw_secret_bytes());
    Ok(())
}
