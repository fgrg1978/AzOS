// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The connection table's memory before it is a table.

use super::{conn_table_bytes, TcpConn, TCP_BUF_SIZE, TCP_SND_BUF_SIZE};
use core::mem::{offset_of, size_of};

/// Zero `len` slots and the index after them. Panics on a short `run`.
/// The two rings of a slot, nearly all of its size, stay as they are: any byte will do there.
pub(super) fn clear(run: &mut [u8], len: usize) {
    let (slots, index) = run[..conn_table_bytes(len)].split_at_mut(len * size_of::<TcpConn>());
    let mut rings = [(offset_of!(TcpConn, rx_buf), TCP_BUF_SIZE), (offset_of!(TcpConn, tx_buf), TCP_SND_BUF_SIZE)];
    rings.sort_unstable();
    for slot in slots.chunks_exact_mut(size_of::<TcpConn>()) {
        let mut at = 0;
        for (start, len) in rings {
            slot[at..start].fill(0);
            at = start + len;
        }
        slot[at..].fill(0);
    }
    index.fill(0);
}
