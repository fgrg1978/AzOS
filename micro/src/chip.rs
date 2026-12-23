// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `mmio.N` is a row of this table. While the chip stays this one, a topology row keeps naming the same window.
//! A different chip needs a different table.

use crate::pmp_core::{R, W};

#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    pub base: usize,
    pub size: usize,
    pub perm: u8,
}

/// 16550 console, then the test finisher. Writing the magic value powers the machine off.
/// The finisher only takes writes, which the PMP cannot grant alone, so no row can hold it.
pub const MMIO: [Mmio; 2] = [
    Mmio { base: azos_limits::MICRO_UART_BASE, size: 0x100, perm: R | W },
    Mmio { base: 0x0010_0000, size: 0x1000, perm: W },
];
