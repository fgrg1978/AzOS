// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Comparisons are wrapping differences: a bare `<` or `+` is wrong across 2^32, the `+` panics under `overflow-checks`, and 2^31 apart has no order.

pub fn seq_in_window(seq_num: u32, win_start: u32, win_size: u32) -> bool {
    let offset = seq_num.wrapping_sub(win_start);
    offset < win_size
}

/// The FIN consumes one sequence number, so the next ACK is `seq + payload_len + 1`.
pub fn fin_next_ack(seq: u32, payload_len: usize) -> u32 {
    seq.wrapping_add(payload_len as u32).wrapping_add(1)
}

pub fn seq_lt(a: u32, b: u32) -> bool {
    let d = b.wrapping_sub(a);
    d != 0 && d < 1 << 31
}

pub fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

pub fn is_ack_advancing(ack_num: u32, retx_seq: u32, retx_len: usize) -> bool {
    if retx_len == 0 { return false; }
    let end = retx_seq.wrapping_add(retx_len as u32);
    let past_start = ack_num.wrapping_sub(retx_seq) > 0
        && ack_num.wrapping_sub(retx_seq) <= retx_len as u32;
    past_start || ack_num == end
}
