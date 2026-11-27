// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `mmio.N` is a row of this table, so a topology row means the same window for as long as the chip is this one. A new chip is a new table.

use crate::pmp_core::{R, W};

#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    pub base: usize,
    pub size: usize,
    pub perm: u8,
}

/// 16550 console, then the test finisher. A write of the magic value powers the machine off.
pub const MMIO: [Mmio; 2] = [
    Mmio { base: azos_limits::MICRO_UART_BASE, size: 0x100, perm: R | W },
    Mmio { base: 0x0010_0000, size: 0x1000, perm: W },
];
