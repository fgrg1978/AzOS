// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ChaCha20-Poly1305 on file data, directory blocks, tree nodes and the inode table's data.
//! Superblocks, the free-space bitmap and this table stay plain: geometry and tags, no file content. The allocation pattern stays visible.
//! A table entry is 24 bytes: the 16-byte Poly1305 tag and the 8-byte write sequence number. A bad tag is [`Error::Auth`] and the block is not returned.
//! The table is updated in place at commit. Only blocks no committed tree names are resealed.
//! The nonce is the sequence number (8 bytes) then the block number (4), so a sealed volume holds fewer than 2^32 blocks.
//! The sequence number is `generation << 28 | counter`. A block is rewritten at a later generation, so copy-on-write does not reuse a nonce.
//! The counter never goes back within a mount, not even across an aborted change group. An open transaction overwrites in place, and the allocator can hand a freed block back inside it.
//! A cut leaves the ciphertext, and the next mount reuses the generation. [`super::Volume::mount_sealed`] commits a new generation before it returns, so no generation is opened twice.
//! Past 2^28 block writes in one transaction, or generation 2^36, a write fails with [`Error::NonceExhausted`] instead of repeating a nonce.
//! The block number and the volume uuid are associated data, so a block moved, or moved to another volume under the same key, fails its tag.
//! The block key is `HKDF-SHA256(salt = uuid, ikm = master)`. The uuid must be fresh for every format, or two volumes share a stream.
//! `key_id` is a second derivation, compared before any data is touched ([`Error::WrongKey`]), and it reveals nothing of the key. `wrapped_key` stays zero.
//! An old block restored with its old table entry is accepted. This layer does not authenticate the table against rollback.

use azos_crypto::chachapoly;
use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::hkdf;

use super::layout::{BLOCK_SIZE, SEAL_ENTRY_SIZE};
use super::Error;

pub const ALG_CHACHA20_POLY1305: u32 = 1;

pub const COUNTER_BITS: u32 = 28;
pub const MAX_GENERATION: u64 = (1 << (64 - COUNTER_BITS)) - 1;

const KEY_INFO: &[u8] = b"azvol/chacha20-poly1305/v1 volume key";
const ID_INFO: &[u8] = b"azvol/chacha20-poly1305/v1 key id";

/// Wiped on drop.
pub struct VolumeKey([u8; chachapoly::KEY_LEN]);

impl VolumeKey {
    pub fn from_bytes(key: &[u8; chachapoly::KEY_LEN]) -> VolumeKey {
        VolumeKey(*key)
    }

    pub fn key_id(&self, uuid: &[u8; 16]) -> [u8; 16] {
        let mut id = [0u8; 16];
        let ok = hkdf::hkdf(uuid, &self.0, ID_INFO, &mut id);
        debug_assert!(ok);
        id
    }

    pub fn sealer(&self, uuid: &[u8; 16]) -> Sealer {
        let mut key = [0u8; chachapoly::KEY_LEN];
        let ok = hkdf::hkdf(uuid, &self.0, KEY_INFO, &mut key);
        debug_assert!(ok);
        Sealer { key, uuid: *uuid, gen: 0, counter: 0 }
    }
}

impl Drop for VolumeKey {
    fn drop(&mut self) {
        secure_zero(&mut self.0);
    }
}

pub fn seq(gen: u64, counter: u64) -> u64 {
    debug_assert!(gen <= MAX_GENERATION && counter < (1 << COUNTER_BITS));
    gen << COUNTER_BITS | counter
}

pub fn seq_generation(seq: u64) -> u64 {
    seq >> COUNTER_BITS
}

pub fn nonce(seq: u64, blk: u64) -> [u8; chachapoly::NONCE_LEN] {
    let mut n = [0u8; chachapoly::NONCE_LEN];
    n[..8].copy_from_slice(&seq.to_le_bytes());
    n[8..].copy_from_slice(&(blk as u32).to_le_bytes());
    n
}

pub fn encode_entry(tag: &[u8; chachapoly::TAG_LEN], seq: u64, out: &mut [u8]) {
    out[..chachapoly::TAG_LEN].copy_from_slice(tag);
    out[chachapoly::TAG_LEN..SEAL_ENTRY_SIZE].copy_from_slice(&seq.to_le_bytes());
}

pub fn decode_entry(b: &[u8]) -> ([u8; chachapoly::TAG_LEN], u64) {
    let mut tag = [0u8; chachapoly::TAG_LEN];
    tag.copy_from_slice(&b[..chachapoly::TAG_LEN]);
    let mut s = [0u8; 8];
    s.copy_from_slice(&b[chachapoly::TAG_LEN..SEAL_ENTRY_SIZE]);
    (tag, u64::from_le_bytes(s))
}

pub struct Sealer {
    key: [u8; chachapoly::KEY_LEN],
    uuid: [u8; 16],
    gen: u64,
    counter: u64,
}

impl Sealer {
    pub fn next_seq(&mut self, gen: u64) -> Result<u64, Error> {
        if gen != self.gen {
            self.gen = gen;
            self.counter = 0;
        }
        if gen > MAX_GENERATION || self.counter >= 1 << COUNTER_BITS {
            return Err(Error::NonceExhausted);
        }
        let s = seq(gen, self.counter);
        self.counter += 1;
        Ok(s)
    }

    fn aad(&self, blk: u64) -> [u8; 24] {
        let mut a = [0u8; 24];
        a[..8].copy_from_slice(&blk.to_le_bytes());
        a[8..].copy_from_slice(&self.uuid);
        a
    }

    pub fn seal(&self, blk: u64, seq: u64, data: &mut [u8]) -> [u8; chachapoly::TAG_LEN] {
        debug_assert_eq!(data.len(), BLOCK_SIZE);
        chachapoly::seal(&self.key, &nonce(seq, blk), &self.aad(blk), data).expect("a block is far below the AEAD limit")
    }

    /// `false`: the tag fails and `data` is left as received.
    pub fn open(&self, blk: u64, seq: u64, tag: &[u8; chachapoly::TAG_LEN], data: &mut [u8]) -> bool {
        debug_assert_eq!(data.len(), BLOCK_SIZE);
        chachapoly::open(&self.key, &nonce(seq, blk), &self.aad(blk), data, tag)
    }
}

/// Constant-time compare of a stored key id and the one a key derives.
pub fn ids_match(stored: &[u8; 16], derived: &[u8; 16]) -> bool {
    ct_eq(stored, derived)
}

impl Drop for Sealer {
    fn drop(&mut self) {
        secure_zero(&mut self.key);
    }
}
