// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AES-128 (FIPS 197) and CTR, on `aes`'s fixsliced software backend: no table indexed by a secret.

use aes::cipher::{BlockEncrypt, InnerIvInit, KeyInit, StreamCipher, StreamCipherCoreWrapper};
use ctr::{flavors::Ctr32BE, CtrCore};

pub const AES_BLOCK_SIZE: usize = 16;

pub const AES_KEY_SIZE: usize = 16;

/// Longest message. The 32-bit counter starts at 1 and may not wrap, and `ctr`'s stream wrapper keeps one block back.
pub const CTR_MAX_LEN: u64 = (u32::MAX as u64 - 1) * AES_BLOCK_SIZE as u64;

/// `ctr_encrypt` / `ctr_decrypt` refused a message longer than [`CTR_MAX_LEN`]. Nothing was modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrTooLong;

pub struct Aes128(aes::Aes128);

impl Aes128 {
    pub fn new(key: &[u8; AES_KEY_SIZE]) -> Self {
        Self(aes::Aes128::new(key.into()))
    }

    pub fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_SIZE]) {
        self.0.encrypt_block(block.into());
    }

    /// In-place CTR. `nonce` is 12 bytes. The counter is the last 4 bytes, big-endian, starting at 1 (RFC 3686). At most [`CTR_MAX_LEN`].
    pub fn ctr_encrypt(&self, nonce: &[u8; 12], data: &mut [u8]) -> Result<(), CtrTooLong> {
        if data.len() as u64 > CTR_MAX_LEN {
            return Err(CtrTooLong);
        }
        let mut iv = [0u8; AES_BLOCK_SIZE];
        iv[..12].copy_from_slice(nonce);
        iv[12..].copy_from_slice(&1u32.to_be_bytes());
        let core = CtrCore::<aes::Aes128, Ctr32BE>::inner_iv_init(self.0.clone(), (&iv).into());
        StreamCipherCoreWrapper::from_core(core).apply_keystream(data);
        Ok(())
    }

    pub fn ctr_decrypt(&self, nonce: &[u8; 12], data: &mut [u8]) -> Result<(), CtrTooLong> {
        self.ctr_encrypt(nonce, data)
    }
}
