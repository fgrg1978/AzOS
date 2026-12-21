// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GGML dequantisers. Each writes at most `out.len()` floats.

/// binary16 to `f32`. Inf and NaN become 0.0. Either would otherwise take over any dot product it touches.
#[inline(always)]
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h as u32) >> 15) & 1;
    let exp  = ((h as u32) >> 10) & 0x1F;
    let mant =  (h as u32)        & 0x3FF;
    match exp {
        0 => {
            let f = (mant as f32) * (1.0f32 / (1u32 << 24) as f32);
            if sign != 0 { -f } else { f }
        }
        31 => 0.0f32,
        _ => {
            let bits = (sign << 31) | ((exp + 127 - 15) << 23) | (mant << 13);
            f32::from_bits(bits)
        }
    }
}

/// Q8_0 blocks are 34 bytes: an f16 scale, then 32 `i8` values.
pub fn dequant_q8_0(data: &[u8], out: &mut [f32]) {
    const BSIZ: usize = 34;
    let n    = out.len();
    let mut elem = 0usize;
    let mut off  = 0usize;
    while elem < n && off + BSIZ <= data.len() {
        let scale = f16_to_f32(u16::from_le_bytes([data[off], data[off + 1]]));
        off += 2;
        for i in 0..32 {
            if elem >= n { break; }
            out[elem] = (data[off + i] as i8) as f32 * scale;
            elem += 1;
        }
        off += 32;
    }
}

/// Q4_0 blocks are 18 bytes: an f16 scale, then 16 nibble bytes. A nibble is 0..15 and means `nibble - 8`.
pub fn dequant_q4_0(data: &[u8], out: &mut [f32]) {
    const BSIZ: usize = 18;
    let n    = out.len();
    let mut elem = 0usize;
    let mut off  = 0usize;
    while elem < n && off + BSIZ <= data.len() {
        let scale = f16_to_f32(u16::from_le_bytes([data[off], data[off + 1]]));
        off += 2;
        for i in 0..16 {
            // Both stores. `elem + 1` still lets an odd `n` write `out[n]`, and `panic = "abort"` resets the board.
            if elem + 2 > n { break; }
            let byte = data[off + i];
            out[elem]     = ((byte & 0xF) as i32 - 8) as f32 * scale;
            out[elem + 1] = (((byte >> 4) & 0xF) as i32 - 8) as f32 * scale;
            elem += 2;
        }
        off += 16;
    }
}

/// Little-endian f32 words, four bytes each.
pub fn dequant_f32(data: &[u8], out: &mut [f32]) {
    let n = out.len().min(data.len() / 4);
    for i in 0..n {
        out[i] = f32::from_le_bytes([data[i*4], data[i*4+1], data[i*4+2], data[i*4+3]]);
    }
}
