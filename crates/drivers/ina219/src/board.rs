// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const INA219_ADDR: u8 = 0x40;
/// I2C bus the monitor sits on (shared with the ADS1115).
pub const INA219_BUS: u8 = 1;
/// Driver-loop sample rate. mAh integration does not assume it: each sample is weighted by the time since the previous one (`Ina219::poll`).
pub const INA219_POLL_HZ: u32 = 10;
/// Bytes `Ina219::read_power` writes, all LE: voltage_mv u16, current_ma u16, mah_used u32, capacity_pct u8, sag u8, failsafe u8, pad u8.
pub const POWER_DATA_SIZE: usize = 12;
