// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the monitor sits and what it publishes: what every host needs and
//! the chip logic does not decide. A host of the `.az` module
//! (`userspace/drivers/ina_drv`, feature `az`) includes this file by path and
//! links no chip logic.

/// Default I2C address.
pub const INA219_ADDR: u8 = 0x40;
/// I2C bus the monitor sits on (shared with the ADS1115).
pub const INA219_BUS: u8 = 1;
/// Rate the driver loop samples the chip at. The mAh integration does not
/// assume it: each sample is weighted by the time the driver's clock measured
/// since the previous one (`Ina219::poll`).
pub const INA219_POLL_HZ: u32 = 10;
/// Bytes `Ina219::read_power` writes: voltage_mv u16, current_ma u16,
/// mah_used u32, capacity_pct u8, sag u8, failsafe u8, pad u8 (all LE).
pub const POWER_DATA_SIZE: usize = 12;
