// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TCP table is made from the kernel heap's pages, so it must fit under `KERNEL_HEAP_SIZE`.

use super::tcp::heap_fit::{fits_heap, CONN_TABLE_BYTES};
use azos_limits::{KERNEL_HEAP_SIZE_BYTES, TCP_BUF_SIZE, TCP_HEAP_SHARE_PCT, TCP_MAX_CONNS};

/// Canary: `fits_heap` with a bound off by one (`<` for `<=`) fails the boundary case.
#[test]
fn table_fits_configured_heap() {
    assert!(
        fits_heap(CONN_TABLE_BYTES, KERNEL_HEAP_SIZE_BYTES, TCP_HEAP_SHARE_PCT as usize),
        "the table of {TCP_MAX_CONNS} x 2 x {TCP_BUF_SIZE} B rings ({CONN_TABLE_BYTES} B) passes \
         {TCP_HEAP_SHARE_PCT}% of the {KERNEL_HEAP_SIZE_BYTES} B heap"
    );
}

#[test]
fn heap_share_bound_is_exact() {
    assert!(fits_heap(100, 200, 50));
    assert!(!fits_heap(101, 200, 50));
    assert!(fits_heap(0, 0, 1));
    assert!(!fits_heap(1, 0, 100));
    assert!(fits_heap(usize::MAX, usize::MAX, 100));
    assert!(!fits_heap(usize::MAX, usize::MAX / 2, 100));
}

/// `check_presets.py` judges every preset on the rings alone; that is a bound only while the table holds them.
#[test]
fn rings_bound_the_table() {
    assert!(CONN_TABLE_BYTES >= TCP_MAX_CONNS * 2 * TCP_BUF_SIZE);
}
