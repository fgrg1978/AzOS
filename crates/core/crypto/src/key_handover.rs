// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The change of the operator's key, the one that releases the emergency stop: what the old key signs to hand over to the new one,
//! and the new one to show that somebody holds it.
//!
//! ```text
//!   0  20   "AZOS-OPERATOR-KEY-v1"
//!  20  16   device id
//!  36  16   fingerprint of the old key
//!  52  32   new key
//!  84   8   sequence, u64 big-endian
//! ```
//!
//! No release warrant starts with that context, so neither can be taken for the other.

use crate::ed25519::sig_verify;
use crate::sha256::sha256;

/// First bytes of the signed message.
pub const CONTEXT: &[u8; 20] = b"AZOS-OPERATOR-KEY-v1";
/// Bytes of the signed message.
pub const MESSAGE_LEN: usize = 92;
/// Bytes of a key's fingerprint.
pub const FP_BYTES: usize = 16;
/// The highest sequence: the flight recorder's pin keeps 24 bits of it.
pub const SEQUENCE_MAX: u32 = 0xFF_FFFF;

/// Who answers for a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// The old key signed [`message`].
    Handover([u8; 64]),
    /// The old key is lost. The topology key answers, by the signature over the file that says so.
    Lost,
}

/// A change of key, as the signed topology declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    /// The key it replaces.
    pub previous: [u8; 32],
    /// Above the one of every change before it, up to [`SEQUENCE_MAX`].
    pub sequence: u32,
    pub proof: Proof,
    /// The new key signed [`message`]. Without it a mistyped key, or one whose private half is gone, would leave a robot nobody can release.
    pub accepted: [u8; 64],
}

/// Leading bytes of the key's SHA-256.
pub fn fingerprint(key: &[u8; 32]) -> [u8; FP_BYTES] {
    let mut fp = [0u8; FP_BYTES];
    fp.copy_from_slice(&sha256(key)[..FP_BYTES]);
    fp
}

/// What the old key signs, and the new one. The keys differ, so neither signature is the other's.
pub fn message(device: &[u8; 16], previous: &[u8; 32], new: &[u8; 32], sequence: u32) -> [u8; MESSAGE_LEN] {
    let mut m = [0u8; MESSAGE_LEN];
    m[..20].copy_from_slice(CONTEXT);
    m[20..36].copy_from_slice(device);
    m[36..52].copy_from_slice(&fingerprint(previous));
    m[52..84].copy_from_slice(new);
    m[84..].copy_from_slice(&u64::from(sequence).to_be_bytes());
    m
}

impl Rotation {
    /// Whether the holder of `new` takes over the stop of `device`. False for a key that can verify nothing.
    pub fn accepted_by(&self, device: &[u8; 16], new: &[u8; 32]) -> bool {
        sig_verify(new, &self.accepted, &message(device, &self.previous, new, self.sequence))
    }

    /// Whether the old key handed `device` over to `new`. False for [`Proof::Lost`].
    pub fn handed_over(&self, device: &[u8; 16], new: &[u8; 32]) -> bool {
        match &self.proof {
            Proof::Handover(sig) => sig_verify(&self.previous, sig, &message(device, &self.previous, new, self.sequence)),
            Proof::Lost => false,
        }
    }
}
