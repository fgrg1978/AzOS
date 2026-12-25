// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Enumerators and drivers share `hwbus` as the device discovery and binding table.

#![no_std]

pub mod i2c;
pub mod i2c_port;
pub mod i2c_txn;

#[cfg(feature = "i2c-dw")]
pub mod i2c_dw;

/// The SMBus of a PC's chipset, as bus [`smbus::BUS`].
#[cfg(feature = "smbus-i801")]
pub mod smbus;
#[cfg(feature = "smbus-i801")]
pub mod smbus_i801;

// The K1 advances an I²C transfer one byte per step.
#[cfg(feature = "spacemit")]
pub mod i2c_k1;

#[allow(dead_code, reason = "its private items are used only by the feature-gated drivers")]
pub mod spi;

#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
pub mod spi_ctl;
#[cfg(feature = "spi-pl022")]
pub mod spi_pl022;
#[cfg(feature = "spi-dw")]
pub mod spi_dw;

pub mod can;

#[cfg(feature = "can-mcp2515")]
pub mod mcp2515;

pub mod uart_bridge;

/// Capability lookups use the same device table as enumeration and driver binding.
pub mod hwbus;
