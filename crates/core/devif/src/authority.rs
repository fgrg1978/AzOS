// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The engine parses its link; the kernel extension checks and answers each frame.

use crate::outcome::Out;
use crate::stop::StopTaken;
use azos_idl::azos_interface;

pub const AUTHORITY_ID: u32 = 0x4155_5448;

/// Payload limit sized for a device-hold release (mode ID, nonce, signature, and device).
pub const AUTHORITY_PAYLOAD_BYTES: usize = 96;
/// A request holds eight words; the header and offset take two.
pub const PUT_WORDS: usize = 6;
pub const PUT_BYTES: usize = PUT_WORDS * 8;

/// Pack up to [`PUT_BYTES`] bytes into little-endian words.
pub fn put_words(chunk: &[u8]) -> [u64; PUT_WORDS] {
    let mut w = [0u64; PUT_WORDS];
    for (i, b) in chunk.iter().take(PUT_BYTES).enumerate() {
        w[i / 8] |= (*b as u64) << (8 * (i % 8));
    }
    w
}

/// Unpack little-endian words into bytes.
pub fn put_bytes(words: &[u64; PUT_WORDS]) -> [u8; PUT_BYTES] {
    let mut out = [0u8; PUT_BYTES];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (words[i / 8] >> (8 * (i % 8))) as u8;
    }
    out
}

/// Stage the payload in [`PUT_BYTES`] chunks before submitting the frame. Return what the frame did, or the first refusal.
pub fn submit<A: AuthorityCall + ?Sized>(a: &mut A, kind: u8, payload: &[u8]) -> Result<StopTaken, u32> {
    if payload.len() > AUTHORITY_PAYLOAD_BYTES {
        return Err(crate::outcome::BAD_ARGUMENT);
    }
    for (i, chunk) in payload.chunks(PUT_BYTES).enumerate() {
        crate::outcome::served(a.put((i * PUT_BYTES) as u32, put_words(chunk)))?;
    }
    crate::outcome::served(a.frame(kind as u32, payload.len() as u32))
}

#[azos_interface(id = 0x4155_5448, level = 2)]
pub trait Authority {
    /// Stage [`PUT_BYTES`] at a byte offset below [`AUTHORITY_PAYLOAD_BYTES`] and divisible by [`PUT_BYTES`].
    /// Needs `WRITE`. Invalid offsets return `BAD_ARGUMENT`, and slots held by other tasks can cause `NO_RESOURCE`.
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn put(&mut self, offset: u32, words: [u64; PUT_WORDS]) -> Out<()>;
    /// Submit the protocol type byte `kind` and first `len` staged bytes, then clear the stage. Oversize is `BAD_ARGUMENT`.
    /// Needs `WRITE` without containment. `OK` includes recorded refusals, and `UNSUPPORTED` means no extension answers.
    /// The value says what a stop frame did, and is [`StopTaken::NotTaken`] for every other kind.
    #[on_failure(escalate)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 1_000]
    fn frame(&mut self, kind: u32, len: u32) -> Out<StopTaken>;
}
