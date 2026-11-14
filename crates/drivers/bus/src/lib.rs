// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Buses: I2C, SPI, CAN, USB host and device controllers, the UART bridge to
//! the companion radio, and the kernel's hardware bus (`hwbus`: the runtime
//! device table every enumerator fills and every driver binds through).

#![no_std]

pub mod i2c;
pub mod i2c_port;
pub mod i2c_txn;

// The DesignWare controller's identity check and bring-up (Kconfig
// I2C_DESIGNWARE): what `i2c.rs` attaches a JH7110, RP1 or Intel LPSS
// controller with.
#[cfg(feature = "i2c-dw")]
pub mod i2c_dw;

// SpacemiT K1 I2C master: the byte-at-a-time state machine `i2c.rs` drives
// on the K1 board.
#[cfg(feature = "spacemit")]
pub mod i2c_k1;

// SPI master: the `Spi` interface over the board's controllers (or the
// simulation, or none).
#[allow(dead_code)]
pub mod spi;

// What the SPI master drivers share, and the drivers (Kconfig SPI_PL022,
// SPI_DESIGNWARE).
#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
pub mod spi_ctl;
#[cfg(feature = "spi-pl022")]
pub mod spi_pl022;
#[cfg(feature = "spi-dw")]
pub mod spi_dw;

// The CAN controller behind the `Can` interface: the loopback (Kconfig
// CAN_LOOPBACK) or an MCP2515 on SPI (Kconfig CAN_MCP2515).
pub mod can;

#[cfg(feature = "can-mcp2515")]
pub mod mcp2515;

// UART bridge driver for ESP32-C3 WiFi relay (VF2 UART1; stub on others).
pub mod uart_bridge;

/// The kernel's hardware bus instance (`azos_hwbus`) and the lookups the
/// capability layer uses.
pub mod hwbus;
