// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ChaCha20-Poly1305 (RFC 8439), in place, tag detached.

use crate::ct::secure_zero;
use chacha20::cipher::consts::{U10, U64};
use chacha20::cipher::inout::InOutBuf;
use chacha20::cipher::{Block, KeyIvInit, StreamCipherCore, StreamCipherSeekCore};
use chacha20::ChaChaCore;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use poly1305::Poly1305;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
/// Keystream starts at block 1. The 32-bit counter must not wrap, so at most 2^32 - 2 blocks.
pub const MAX_DATA_LEN: u64 = (u32::MAX as u64 - 1) * 64;

fn core(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> ChaChaCore<U10> {
    let mut c = ChaChaCore::<U10>::new(key.into(), nonce.into());
    c.set_block_pos(counter);
    c
}

/// One 64-byte ChaCha20 keystream block (RFC 8439 §2.3).
pub fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    azos_crng::chacha::block(key, counter, nonce)
}

/// XOR `data` with the keystream from block `counter`.
/// False, and `data` untouched, if the 32-bit block counter would wrap.
pub fn chacha20_xor(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) -> bool {
    let blocks = (data.len() as u64).div_ceil(64);
    if blocks > (u32::MAX as u64) - counter as u64 + 1 {
        return false;
    }
    // The partial-block API rejects the last valid counter, so handle the tail directly.
    let mut c = core(key, counter, nonce);
    let (blocks, mut tail) = InOutBuf::from(data).into_chunks::<U64>();
    c.apply_keystream_blocks_inout(blocks);
    if !tail.is_empty() {
        let mut ks = Block::<ChaChaCore<U10>>::default();
        c.write_keystream_block(&mut ks);
        tail.xor_in2out(&ks[..tail.len()]);
        secure_zero(&mut ks[..]);
    }
    true
}

/// One-shot Poly1305 (RFC 8439 §2.5: a partial block ends with 0x01, not the high bit).
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
    Poly1305::new(key.into()).compute_unpadded(msg).into()
}

/// Encrypt `data` in place and return the tag. `None` past `MAX_DATA_LEN` (nothing is modified).
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
) -> Option<[u8; TAG_LEN]> {
    if data.len() as u64 > MAX_DATA_LEN {
        return None;
    }
    let tag = ChaCha20Poly1305::new(key.into()).encrypt_in_place_detached(nonce.into(), aad, data).ok()?;
    Some(tag.into())
}

/// Check `tag` over `aad` and ciphertext `data`, and decrypt in place only on a match. On failure `data` is left as received.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    if data.len() as u64 > MAX_DATA_LEN {
        return false;
    }
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(nonce.into(), aad, data, tag.into())
        .is_ok()
}
