// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The node's static Noise key, which stays in the kernel behind a Diffie-Hellman oracle.
//!
//! Neither the seed nor the DICE key reaches ring 3: this task gets the public half and
//! X25519 results. The key is the service's, not an image's: a new image of the same service
//! authenticates with the key peers already pin, and a different service gets a key no peer accepts.

use azos_crypto::ct::secure_zero;
use azos_crypto::hkdf::hmac_sha256;
pub use azos_crypto::noise::StaticDh;
use azos_crypto::noise::DH_LEN;
use azos_crypto::x25519::BASEPOINT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    Refused(u32),
    Zero,
}

/// X25519 of the node key with a peer point. The key never leaves whoever implements this.
pub trait Oracle {
    fn dh(&self, peer: &[u8; DH_LEN]) -> Result<[u8; DH_LEN], u32>;
}

impl<F: Fn(&[u8; DH_LEN]) -> Result<[u8; DH_LEN], u32>> Oracle for F {
    fn dh(&self, peer: &[u8; DH_LEN]) -> Result<[u8; DH_LEN], u32> {
        self(peer)
    }
}

/// The node's static key as seen from ring 3: its public half and the oracle.
#[derive(Clone)]
pub struct NodeDh<O: Oracle> {
    oracle: O,
    pk: [u8; DH_LEN],
}

impl<O: Oracle> NodeDh<O> {
    /// Asks the oracle for the public half. `Err` when it refuses, or the answer is all zero.
    pub fn acquire(oracle: O) -> Result<Self, KeyError> {
        let pk = oracle.dh(&BASEPOINT).map_err(KeyError::Refused)?;
        if pk.iter().all(|&b| b == 0) {
            return Err(KeyError::Zero);
        }
        Ok(NodeDh { oracle, pk })
    }
}

impl<O: Oracle> StaticDh for NodeDh<O> {
    fn public(&self) -> [u8; DH_LEN] {
        self.pk
    }

    fn dh(&self, peer: &[u8; DH_LEN]) -> Option<[u8; DH_LEN]> {
        self.oracle.dh(peer).ok().filter(|r| r.iter().any(|&b| b != 0))
    }
}

/// A secret only the holder of the static key can compute: HMAC of `X25519(key, public)` under `label`.
pub fn derive(dh: &impl StaticDh, label: &[u8]) -> Option<[u8; DH_LEN]> {
    let mut shared = dh.dh(&dh.public())?;
    let out = hmac_sha256(&shared, &[label]);
    secure_zero(&mut shared);
    Some(out)
}

/// One `LinkKey::node_dh` round trip for [`Oracle::dh`]: `call` takes the peer as four words and gives the result as four.
pub fn dh_words(peer: &[u8; DH_LEN], call: impl FnOnce([u64; 4]) -> Result<[u64; 4], u32>) -> Result<[u8; DH_LEN], u32> {
    let mut out = call(core::array::from_fn(|i| u64::from_le_bytes(core::array::from_fn(|j| peer[i * 8 + j]))))?;
    let mut bytes = [0u8; DH_LEN];
    for (c, x) in bytes.chunks_exact_mut(8).zip(out.iter()) {
        c.copy_from_slice(&x.to_le_bytes());
    }
    secure_zero(&mut out);
    Ok(bytes)
}
