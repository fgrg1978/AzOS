// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SHA-256 (FIPS 180-4). Padding is `block-buffer`'s. The block function is [`super::compress_blocks`].

use super::compress_blocks;
use crate::ct::secure_zero;
use digest::block_buffer::Eager;
use digest::core_api::{
    BlockSizeUser, Buffer, BufferKindUser, CoreWrapper, FixedOutputCore, OutputSizeUser, UpdateCore,
};
use digest::generic_array::GenericArray;
use digest::typenum::{U32, U64};
use digest::{FixedOutput, HashMarker, Output, Update};

/// Initial hash values H0 (FIPS 180-4 §5.3.3).
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub type Block = GenericArray<u8, U64>;

pub type Digest = [u8; 32];

#[derive(Clone)]
pub struct Core {
    state: [u32; 8],
    blocks: u64,
}

impl Default for Core {
    fn default() -> Self {
        Self { state: H0, blocks: 0 }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        secure_zero(&mut self.state);
    }
}

impl HashMarker for Core {}

impl BlockSizeUser for Core {
    type BlockSize = U64;
}

impl BufferKindUser for Core {
    type BufferKind = Eager;
}

impl OutputSizeUser for Core {
    type OutputSize = U32;
}

impl UpdateCore for Core {
    fn update_blocks(&mut self, blocks: &[Block]) {
        self.blocks += blocks.len() as u64;
        compress_blocks(&mut self.state, blocks);
    }
}

impl FixedOutputCore for Core {
    fn finalize_fixed_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
        let bit_len = 8 * (self.blocks * 64 + buffer.get_pos() as u64);
        let state = &mut self.state;
        buffer.len64_padding_be(bit_len, |b| compress_blocks(state, core::slice::from_ref(b)));
        for (word, v) in out.chunks_exact_mut(4).zip(state.iter()) {
            word.copy_from_slice(&v.to_be_bytes());
        }
    }
}

pub type Hasher = CoreWrapper<Core>;

#[derive(Clone, Default)]
pub struct Sha256(Hasher);

impl Sha256 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }

    pub fn finalize(self) -> Digest {
        self.0.finalize_fixed().into()
    }
}

pub fn sha256(data: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// What a TPM's SHA-256 extend index holds after `data` is extended into `old`.
#[must_use]
pub fn chained(old: &Digest, data: &Digest) -> Digest {
    let mut h = Sha256::new();
    h.update(old);
    h.update(data);
    h.finalize()
}
