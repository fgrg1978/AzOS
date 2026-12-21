// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ChaCha20 block function, RFC 8439 section 2.3: 32-bit counter, 96-bit nonce, 20 rounds.
//!
//! Hand-written (no dependencies beyond core) behind `azos_crypto::chachapoly::chacha20_block`; the AEAD and
//! `chacha20_xor` still use the `chacha20` crate. tests/host/crypto-tests checks it against the RFC vectors.

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn word(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
}

/// The initial state (it holds the key) and the permuted one (it runs back to the key); wiped on drop.
struct State {
    init: [u32; 16],
    s: [u32; 16],
}

impl State {
    /// Fills `self` in place: no local copy of the key words is made.
    fn load(&mut self, key: &[u8; 32], counter: u32, nonce: &[u8; 12]) {
        self.init[..4].copy_from_slice(&SIGMA);
        for i in 0..8 {
            self.init[4 + i] = word(key, i);
        }
        self.init[12] = counter;
        for i in 0..3 {
            self.init[13 + i] = word(nonce, i);
        }
        self.s = self.init;
    }

    /// Runs the 20 rounds and returns the keystream block.
    fn run(&mut self) -> [u8; 64] {
        let s = &mut self.s;
        for _ in 0..10 {
            quarter(s, 0, 4, 8, 12);
            quarter(s, 1, 5, 9, 13);
            quarter(s, 2, 6, 10, 14);
            quarter(s, 3, 7, 11, 15);
            quarter(s, 0, 5, 10, 15);
            quarter(s, 1, 6, 11, 12);
            quarter(s, 2, 7, 8, 13);
            quarter(s, 3, 4, 9, 14);
        }
        let mut out = [0u8; 64];
        for (i, (w, i0)) in s.iter().zip(self.init.iter()).enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.wrapping_add(*i0).to_le_bytes());
        }
        out
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !cfg!(feature = "canary-block-state-kept") {
            crate::wipe(&mut self.init);
            crate::wipe(&mut self.s);
        }
    }
}

/// One keystream block, then a stack scrub: optimised code spills key words in its own frame.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let out = block_raw(key, counter, nonce);
    crate::scrub_stack();
    out
}

/// [`block`] without the scrub (a draw of many blocks scrubs once), out of line so its frame is the scrub's.
#[inline(never)]
pub(crate) fn block_raw(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut st = State { init: [0; 16], s: [0; 16] };
    st.load(key, counter, nonce);
    st.run()
}
