// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Driver-loop sample rate. mAh integration does not assume it: each sample is weighted by the time since the previous one (`Ina219::poll`).
pub const INA219_POLL_HZ: u32 = 10;
/// Bytes `Ina219::read_power` writes (`azos_abi::sensor_sample::power_record`).
pub const POWER_DATA_SIZE: usize = azos_devif::powermon::RECORD_BYTES;
