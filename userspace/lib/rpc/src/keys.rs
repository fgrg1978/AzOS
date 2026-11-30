// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The node's static Noise key, the kernel's DICE identity.
//!
//! The seed never reaches ring 3, and an image other than the one the topology pinned
//! gets a key no peer accepts. The key is handed out once and every copy is wiped.

use azos_crypto::ct::secure_zero;
use azos_crypto::noise::DH_LEN;

use crate::chan;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    Refused(u32),
    Zero,
}

pub struct NodeKey {
    sk: [u8; DH_LEN],
}

impl NodeKey {
    /// The kernel's four words (`LinkKey::node_key`); they are wiped here. `Err` when
    /// the kernel gives none, or all zeros.
    pub fn acquire(fetch: impl FnOnce() -> Result<[u64; 4], u32>) -> Result<NodeKey, KeyError> {
        let mut w = fetch().map_err(KeyError::Refused)?;
        let mut sk = [0u8; DH_LEN];
        for (c, x) in sk.chunks_exact_mut(8).zip(w.iter()) {
            c.copy_from_slice(&x.to_le_bytes());
        }
        secure_zero(&mut w);
        if sk.iter().all(|&b| b == 0) {
            return Err(KeyError::Zero);
        }
        Ok(NodeKey { sk })
    }

    pub fn public(&self) -> [u8; DH_LEN] {
        chan::static_public_key(&self.sk)
    }

    /// The secret half, for `Host::static_key`. The caller wipes its copy ([`chan::wipe`]).
    pub fn secret(&self) -> [u8; DH_LEN] {
        self.sk
    }
}

impl Drop for NodeKey {
    fn drop(&mut self) {
        secure_zero(&mut self.sk);
    }
}
