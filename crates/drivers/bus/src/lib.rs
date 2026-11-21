// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! I2C, SPI, CAN, USB host and device, the UART bridge, and the hardware bus
//! (`hwbus`: the device table every enumerator fills and every driver binds through).

#![no_std]

pub mod i2c;
pub mod i2c_port;
pub mod i2c_txn;

// DesignWare I2C identity and bring-up (Kconfig `I2C_DESIGNWARE`).
#[cfg(feature = "i2c-dw")]
pub mod i2c_dw;

// SpacemiT K1 I2C: one byte per step.
#[cfg(feature = "spacemit")]
pub mod i2c_k1;

#[allow(dead_code)]
pub mod spi;

// Shared by the SPI masters (Kconfig `SPI_PL022`, `SPI_DESIGNWARE`).
#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
pub mod spi_ctl;
#[cfg(feature = "spi-pl022")]
pub mod spi_pl022;
#[cfg(feature = "spi-dw")]
pub mod spi_dw;

// CAN: loopback (`CAN_LOOPBACK`) or an MCP2515 (`CAN_MCP2515`).
pub mod can;

#[cfg(feature = "can-mcp2515")]
pub mod mcp2515;

// UART bridge to the ESP32-C3 (VF2 UART1; stub otherwise).
pub mod uart_bridge;

/// The kernel's hardware bus instance (`azos_hwbus`) and the lookups the
/// capability layer uses.
pub mod hwbus;
