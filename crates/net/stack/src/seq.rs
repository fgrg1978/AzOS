// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TCP sequence numbers, modulo 2^32.
//!
//! Comparisons are wrapping differences: a bare `<` or `+` is wrong across the
//! wrap, and with `overflow-checks = true` the `+` panics. Split out of
//! `tcp.rs` so a host test can `#[path]` this file without the rest of the stack.

/// Check if a sequence number falls within the receive window.
/// Window is [win_start, win_start + win_size) using wrapping arithmetic.
pub fn seq_in_window(seq_num: u32, win_start: u32, win_size: u32) -> bool {
    let offset = seq_num.wrapping_sub(win_start);
    offset < win_size
}

/// Sequence number to acknowledge after a segment that carries FIN.
///
/// A FIN consumes one sequence number after the payload, so the peer expects
/// `seq + payload_len + 1`. Off by one, it retransmits a FIN we think we
/// acknowledged. Wrapping: a bare `+` across the modulus panics.
pub fn fin_next_ack(seq: u32, payload_len: usize) -> u32 {
    seq.wrapping_add(payload_len as u32).wrapping_add(1)
}

/// `a` comes strictly before `b` in sequence space.
///
/// "Before" is only meaningful within half the space: two numbers 2^31 apart
/// have no order, and that one ambiguous distance is read as "not before" so
/// neither `seq_lt(a, b)` nor `seq_lt(b, a)` holds. Every range this is used on
/// — the send queue, a receive window, a SACK block — is far smaller.
pub fn seq_lt(a: u32, b: u32) -> bool {
    let d = b.wrapping_sub(a);
    d != 0 && d < 1 << 31
}

/// `a` is `b` or comes before it in sequence space.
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
