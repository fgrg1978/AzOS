// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The connection table is made from the kernel heap's pages, so a build whose table passes its share of the heap is refused.

use super::{conn_table_bytes, TCP_MAX_CONNS};

/// Maximum bytes of the table made at boot.
pub const CONN_TABLE_BYTES: usize = conn_table_bytes(TCP_MAX_CONNS);

/// A table of `table` bytes is at most `pct` percent of a heap of `heap` bytes.
pub const fn fits_heap(table: usize, heap: usize, pct: usize) -> bool {
    table as u128 * 100 <= heap as u128 * pct as u128
}

const _: () = assert!(
    fits_heap(CONN_TABLE_BYTES, azos_limits::KERNEL_HEAP_SIZE_BYTES, azos_limits::TCP_HEAP_SHARE_PCT as usize),
    "the TCP table is more than TCP_HEAP_SHARE_PCT percent of KERNEL_HEAP_SIZE: lower TCP_MAX_CONNS or TCP_BUF_SIZE, or raise KERNEL_HEAP_SIZE"
);
