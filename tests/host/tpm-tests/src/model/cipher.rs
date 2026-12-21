// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_crypto::aes::Aes128;
use ring::hmac;

pub fn kdfa(key: &[u8], label: &str, u: &[u8], v: &[u8], bytes: usize) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let bits = u32::try_from(bytes * 8).unwrap().to_be_bytes();
    let mut out = Vec::with_capacity(bytes);
    for counter in 1..=bytes.div_ceil(32) {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&(counter as u32).to_be_bytes());
        ctx.update(label.as_bytes());
        ctx.update(&[0]);
        ctx.update(u);
        ctx.update(v);
        ctx.update(&bits);
        out.extend_from_slice(ctx.sign().as_ref());
    }
    out.truncate(bytes);
    out
}

pub fn cfb(key_iv: &[u8; 32], data: &mut [u8], encrypt: bool) {
    let cipher = Aes128::new(key_iv[..16].try_into().unwrap());
    let mut feedback = key_iv[16..].try_into().unwrap();
    for block in data.chunks_mut(16) {
        cipher.encrypt_block(&mut feedback);
        for (byte, state) in block.iter_mut().zip(&mut feedback) {
            let input = *byte;
            *byte ^= *state;
            *state = if encrypt { *byte } else { input };
        }
    }
}
