// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No heap, one weight row at a time. A 2-layer GGUF MLP on tensors `w1`, `b1`, `w2`, `b2`.

use crate::quant::{dequant_q8_0, dequant_q4_0, dequant_f32};
use crate::gguf::{GgufFile, GgmlType};

/// Widest layer that still fits in the stack temporaries.
pub const MAX_WIDTH: usize = 256;

/// `out[i] = act(bias[i] + dot(W[i], x))` for F32, Q8_0, or Q4_0 weights.
/// Bias is little-endian f32, four bytes per output. `activation` 0 is linear, 1 is ReLU.
pub fn linear_layer(
    w_data: &[u8], w_type: GgmlType,
    b_data: &[u8],
    x:      &[f32],
    out:    &mut [f32],
    activation: u8,
) {
    linear_layer_with(dot, w_data, w_type, b_data, x, out, activation)
}

/// [`linear_layer`] with the caller's dot product. Same loop, same dequantisers.
pub fn linear_layer_with(
    dot: impl Fn(&[f32], &[f32]) -> f32,
    w_data: &[u8], w_type: GgmlType,
    b_data: &[u8],
    x:      &[f32],
    out:    &mut [f32],
    activation: u8,
) {
    let out_sz = out.len();
    let in_sz  = x.len();
    if in_sz > MAX_WIDTH || out_sz > MAX_WIDTH { return; }

    let row_bytes = match w_type {
        GgmlType::F32  => in_sz * 4,
        GgmlType::Q8_0 => ((in_sz + 31) / 32) * 34,
        GgmlType::Q4_0 => ((in_sz + 31) / 32) * 18,
        _              => return,
    };

    let mut row_buf = [0.0f32; MAX_WIDTH];
    let row_buf = &mut row_buf[..in_sz];

    for i in 0..out_sz {
        let start = i * row_bytes;
        let end   = start + row_bytes;
        if end > w_data.len() { break; }

        match w_type {
            GgmlType::F32  => dequant_f32 (&w_data[start..end], row_buf),
            GgmlType::Q8_0 => dequant_q8_0(&w_data[start..end], row_buf),
            GgmlType::Q4_0 => dequant_q4_0(&w_data[start..end], row_buf),
            _              => {}
        }

        let bias = if b_data.len() >= (i + 1) * 4 {
            f32::from_le_bytes([b_data[i*4], b_data[i*4+1], b_data[i*4+2], b_data[i*4+3]])
        } else { 0.0 };

        let val = bias + dot(row_buf, x);
        out[i] = if activation == 1 && val < 0.0 { 0.0 } else { val };
    }
}

/// Tensors `w1`, `b1`, `w2`, `b2`.
/// `input.len()` is `w1.dims[0]`, `w2.dims[0]` is `w1.dims[1]`, and `output.len()` is `w2.dims[1]`.
/// A missing tensor, or a size that disagrees, returns `false`.
pub fn gguf_mlp_infer(gguf: &GgufFile, input: &[f32], output: &mut [f32]) -> bool {
    gguf_mlp_infer_with(dot, gguf, input, output)
}

/// [`gguf_mlp_infer`] with the caller's dot product. Same checks; the same `dot` gives the same result.
pub fn gguf_mlp_infer_with(
    dot: impl Fn(&[f32], &[f32]) -> f32 + Copy,
    gguf: &GgufFile, input: &[f32], output: &mut [f32],
) -> bool {
    let in_sz  = input.len();
    let out_sz = output.len();
    if in_sz > MAX_WIDTH || out_sz > MAX_WIDTH { return false; }

    let Some((w1d, w1t, _)) = gguf.tensor_data(b"w1") else { return false; };
    let Some((b1d, _,   _)) = gguf.tensor_data(b"b1") else { return false; };
    let Some((w2d, w2t, _)) = gguf.tensor_data(b"w2") else { return false; };
    let Some((b2d, _,   _)) = gguf.tensor_data(b"b2") else { return false; };

    // Hidden width is `w1.dims[1]`: the row count of layer 1.
    let Some(w1i) = gguf.tensor_info(b"w1") else { return false; };
    let Some(w2i) = gguf.tensor_info(b"w2") else { return false; };
    let hid_sz = w1i.dims[1] as usize;
    if hid_sz > MAX_WIDTH { return false; }

    // `linear_layer` strides by the caller's length, not `dims[0]`, so the file has to match before either call.
    // `w2.dims[0]` is the hidden width and has to equal `w1.dims[1]` on its own, whatever the byte lengths suggest.
    if w1i.dims[0] as usize != in_sz { return false; }
    if w2i.dims[0] as usize != hid_sz { return false; }
    if w2i.dims[1] as usize != out_sz { return false; }

    let mut hidden = [0.0f32; MAX_WIDTH];
    linear_layer_with(dot, w1d, w1t, b1d, input, &mut hidden[..hid_sz], 1 /*relu*/);

    linear_layer_with(dot, w2d, w2t, b2d, &hidden[..hid_sz], output, 0 /*linear*/);

    true
}

pub fn argmax(v: &[f32]) -> usize {
    let mut best = 0;
    for i in 1..v.len() { if v[i] > v[best] { best = i; } }
    best
}

#[inline(always)]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    crate::dot(a, b)
}
