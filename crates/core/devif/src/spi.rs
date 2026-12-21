// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The bus and chip select in the badge confine access to one device. Even reads need `WRITE` because they send commands.
//! Never retry lost wire replies. Use a higher-level interface to observe a device and a stream ring for bulk data.

use crate::i2c::Bytes;
use crate::outcome::Out;
use azos_idl::azos_interface;

/// The interface id (ASCII "SPI ").
pub const SPI_ID: u32 = 0x5350_4920;

/// Most bytes one transfer carries (the I2C interface's bound).
pub const MAX_BYTES: usize = crate::i2c::MAX_BYTES;
/// SPI modes: 0..=3, `CPOL << 1 | CPHA`.
pub const MODES: u32 = 4;
/// Slowest clock a port accepts, Hz.
pub const SPEED_MIN_HZ: u32 = 1_000;
/// Fastest clock a port accepts, Hz.
pub const SPEED_MAX_HZ: u32 = 50_000_000;
/// The clock of a port nobody has configured, Hz.
pub const SPEED_DEFAULT_HZ: u32 = 1_000_000;

/// The badge of chip select `cs` on `bus`.
pub const fn badge(bus: u8, cs: u8) -> u32 {
    ((bus as u32) << 8) | cs as u32
}

/// The bus and the chip select a badge names.
pub const fn unbadge(badge: u32) -> (u8, u8) {
    ((badge >> 8) as u8, badge as u8)
}

/// A port must serialize the bus and apply that chip select’s setup before each transfer.
/// Configuration needs `EXEC`, except chip-select hold, which needs `WRITE`.
#[azos_interface(id = 0x5350_4920, level = 1)]
pub trait Spi {
    /// Full duplex returns as many bytes as sent (1..=[`MAX_BYTES`]) and needs `WRITE`.
    /// Invalid lengths give `BAD_ARGUMENT`, no device gives `NO_RESOURCE`, and bus failure gives `FAULT`.
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 500]
    fn transfer(&mut self, data: Bytes) -> Out<Bytes>;
    /// Clock `data` out and discard what comes in. Same bounds and refusals as
    /// `transfer`. Needs `WRITE`.
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 500]
    fn write(&mut self, data: Bytes) -> Out<()>;
    /// Send `reg` (0..=255), then read `len` (1..=[`MAX_BYTES`]); invalid bounds return `BAD_ARGUMENT`.
    /// Needs `WRITE` because the device may interpret `reg` as a command.
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 500]
    fn read(&mut self, reg: u32, len: u32) -> Out<Bytes>;
    /// Set the clock mode (`0..`[`MODES`], else `BAD_ARGUMENT`). `UNSUPPORTED`
    /// when the controller cannot run it. Needs `EXEC`.
    #[idempotent]
    fn set_mode(&mut self, mode: u32) -> Out<()>;
    /// Set the clock in [`SPEED_MIN_HZ`]..=[`SPEED_MAX_HZ`]; needs `EXEC`.
    /// Returns `BAD_ARGUMENT` outside the range or `UNSUPPORTED` if the controller cannot run it.
    #[idempotent]
    fn set_speed(&mut self, hz: u32) -> Out<()>;
    /// Hold chip select across calls to make several transfers one transaction. Needs `WRITE`.
    /// A controller that releases chip select after every transfer returns `UNSUPPORTED`.
    #[idempotent]
    fn hold_cs(&mut self, hold: bool) -> Out<()>;
}

/// `tx` and `rx` must have equal lengths; transfers are at most [`MAX_BYTES`].
/// The caller must hold chip select across chunks if the transaction requires it.
pub fn transfer_all<C: SpiCall + ?Sized>(spi: &mut C, tx: &[u8], rx: &mut [u8]) -> Result<(), u32> {
    if tx.len() != rx.len() {
        return Err(crate::outcome::BAD_ARGUMENT);
    }
    for (t, r) in tx.chunks(MAX_BYTES).zip(rx.chunks_mut(MAX_BYTES)) {
        let got = crate::outcome::served(spi.transfer(Bytes::from_slice(t)))?;
        if got.copy_to(r) != r.len() {
            return Err(crate::outcome::FAULT);
        }
    }
    Ok(())
}
